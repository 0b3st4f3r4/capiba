#![forbid(unsafe_code)]

//! mTLS configuration and verification over HTTPS for S2/P3 communication between Capiba nodes.
//!
//! - HTTP client (`build_federation_http_client`): loads root CA (`reqwest::Certificate::from_pem`)
//!   and client identity (`reqwest::Identity::from_pem`) for outbound mTLS connections.
//! - HTTP server (`verify_inbound_mtls`): validates mTLS identity headers injected by the
//!   Caddy reverse proxy (`X-Capiba-Mtls-Fingerprint` and `X-Capiba-Mtls-Subject`) only when
//!   `trust_proxy == true`, enforcing fail-closed (`401`/`403`) when `mtls_required == true`.

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use axum::http::HeaderMap;
use capiba_store::env_file::EnvSource;
use capiba_store::error::{StoreError, StoreResult};
use serde::{Deserialize, Serialize};

use crate::security::{SecurityConfig, header_str};

pub const HEADER_MTLS_FINGERPRINT: &str = "x-capiba-mtls-fingerprint";
pub const HEADER_MTLS_SUBJECT: &str = "x-capiba-mtls-subject";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MtlsConfig {
    pub mtls_required: bool,
    pub ca_cert_path: Option<PathBuf>,
    pub client_cert_path: Option<PathBuf>,
    pub client_key_path: Option<PathBuf>,
    pub allowed_fingerprints: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtlsPeerIdentity {
    pub fingerprint_sha256: String,
    pub subject: String,
}

/// Normalizes a SHA-256 fingerprint (`AB:CD:...` -> `abcd...`).
pub fn normalize_fingerprint_hex(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if cleaned.len() != 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(cleaned)
}

impl MtlsConfig {
    pub fn from_env_source(env: &EnvSource) -> Self {
        let mtls_required = env.get_bool("CAPIBA_MTLS_REQUIRED", false);
        let ca_cert_path = env
            .get("CAPIBA_MTLS_CA_CERT_PATH")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let client_cert_path = env
            .get("CAPIBA_MTLS_CLIENT_CERT_PATH")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let client_key_path = env
            .get("CAPIBA_MTLS_CLIENT_KEY_PATH")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let allowed_fingerprints = env
            .get("CAPIBA_MTLS_ALLOWED_FINGERPRINTS")
            .map(|raw| {
                raw.split(',')
                    .filter_map(normalize_fingerprint_hex)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        Self {
            mtls_required,
            ca_cert_path,
            client_cert_path,
            client_key_path,
            allowed_fingerprints,
        }
    }

    pub fn from_env() -> Self {
        Self::from_env_source(&EnvSource::load_default())
    }
}

/// Builds a `reqwest::Client` configured with the federation root CA and mTLS client certificate
/// (when configured), bypassing proxy for loopback and with explicit timeouts.
pub fn build_federation_http_client(cfg: &MtlsConfig) -> StoreResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30));

    if let Some(ca_path) = &cfg.ca_cert_path {
        let pem = std::fs::read(ca_path).map_err(|e| {
            StoreError::BadRequest(format!(
                "Falha ao ler certificado CA mTLS {}: {e}",
                ca_path.display()
            ))
        })?;
        let cert = reqwest::Certificate::from_pem(&pem).map_err(|e| {
            StoreError::Crypto(format!(
                "Certificado CA mTLS inválido em {}: {e}",
                ca_path.display()
            ))
        })?;
        builder = builder.add_root_certificate(cert);
    }

    match (&cfg.client_cert_path, &cfg.client_key_path) {
        (Some(cert_path), Some(key_path)) => {
            let mut combined_pem = std::fs::read(cert_path).map_err(|e| {
                StoreError::BadRequest(format!(
                    "Falha ao ler certificado cliente mTLS {}: {e}",
                    cert_path.display()
                ))
            })?;
            if !combined_pem.ends_with(b"\n") {
                combined_pem.push(b'\n');
            }
            let key_pem = std::fs::read(key_path).map_err(|e| {
                StoreError::BadRequest(format!(
                    "Falha ao ler chave privada cliente mTLS {}: {e}",
                    key_path.display()
                ))
            })?;
            combined_pem.extend_from_slice(&key_pem);

            let identity = reqwest::Identity::from_pem(&combined_pem).map_err(|e| {
                StoreError::Crypto(format!(
                    "Identidade mTLS (cert+key PEM) inválida ({}, {}): {e}",
                    cert_path.display(),
                    key_path.display()
                ))
            })?;
            builder = builder.identity(identity);
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(StoreError::BadRequest(String::from(
                "CAPIBA_MTLS_CLIENT_CERT_PATH e CAPIBA_MTLS_CLIENT_KEY_PATH devem ser definidos juntos.",
            )));
        }
        (None, None) => {}
    }

    builder
        .build()
        .map_err(|e| StoreError::Crypto(format!("Falha ao construir cliente HTTP mTLS: {e}")))
}

/// Verifies inbound mTLS identity propagated by Caddy (`X-Capiba-Mtls-Fingerprint` + `X-Capiba-Mtls-Subject`).
///
/// When `cfg.mtls_required == true`:
/// - Requires `security.trust_proxy == true` (otherwise `401`, preventing direct spoofing without trusted proxy);
/// - When `peer_ip` is `Some(ip)`, requires `security.is_trusted_proxy(ip)` (otherwise `401`);
/// - Requires valid `X-Capiba-Mtls-Fingerprint` (64-char SHA-256 hex) and non-empty `X-Capiba-Mtls-Subject`;
/// - Requires fingerprint to be in `cfg.allowed_fingerprints` (otherwise `403`, fail-closed if list empty).
pub fn verify_inbound_mtls(
    cfg: &MtlsConfig,
    security: &SecurityConfig,
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
) -> StoreResult<Option<MtlsPeerIdentity>> {
    if !security.trust_proxy {
        if cfg.mtls_required {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from(
                    "mTLS obrigatório exige CAPIBA_TRUST_PROXY=true para confiar nos cabeçalhos do proxy reverso.",
                ),
            });
        }
        return Ok(None);
    }

    if let Some(ip) = peer_ip
        && !security.is_trusted_proxy(ip)
    {
        if cfg.mtls_required {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from(
                    "Cabeçalhos mTLS rejeitados: conexão não originada de proxy confiável (CAPIBA_TRUSTED_PROXIES).",
                ),
            });
        }
        return Ok(None);
    }

    if cfg.mtls_required && cfg.allowed_fingerprints.is_empty() {
        return Err(StoreError::Auth {
            status: 403,
            message: String::from(
                "Nenhuma impressão digital autorizada configurada em CAPIBA_MTLS_ALLOWED_FINGERPRINTS (fail-closed).",
            ),
        });
    }

    let raw_fp = header_str(headers, HEADER_MTLS_FINGERPRINT);
    let raw_subj = header_str(headers, HEADER_MTLS_SUBJECT);

    let Some(fp_val) = raw_fp else {
        if cfg.mtls_required {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from(
                    "Certificado mTLS de cliente ausente (X-Capiba-Mtls-Fingerprint).",
                ),
            });
        }
        return Ok(None);
    };

    let normalized_fp = normalize_fingerprint_hex(&fp_val).ok_or_else(|| StoreError::Auth {
        status: 401,
        message: String::from(
            "Impressão digital mTLS inválida (esperado SHA-256 hexadecimal de 64 dígitos).",
        ),
    })?;

    let subject = match raw_subj {
        Some(s) => s,
        None if cfg.mtls_required => {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("Sujeito do certificado mTLS ausente (X-Capiba-Mtls-Subject)."),
            });
        }
        None => String::new(),
    };

    if cfg.mtls_required {
        if cfg.allowed_fingerprints.is_empty() {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Nenhuma impressão digital autorizada configurada em CAPIBA_MTLS_ALLOWED_FINGERPRINTS.",
                ),
            });
        }
        if !cfg
            .allowed_fingerprints
            .iter()
            .any(|allowed| allowed == &normalized_fp)
        {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Certificado mTLS de cliente não autorizado na lista CAPIBA_MTLS_ALLOWED_FINGERPRINTS.",
                ),
            });
        }
    } else if !cfg.allowed_fingerprints.is_empty()
        && !cfg
            .allowed_fingerprints
            .iter()
            .any(|allowed| allowed == &normalized_fp)
    {
        return Err(StoreError::Auth {
            status: 403,
            message: String::from("Certificado mTLS de cliente não autorizado."),
        });
    }

    Ok(Some(MtlsPeerIdentity {
        fingerprint_sha256: normalized_fp,
        subject,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn normalize_fingerprint_strips_colons_and_lowercases() {
        let raw = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
        let norm = normalize_fingerprint_hex(raw).expect("valid sha256");
        assert_eq!(norm.len(), 64);
        assert_eq!(
            norm,
            "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
        );
        assert!(normalize_fingerprint_hex("short").is_none());
        assert!(normalize_fingerprint_hex(&"zz".repeat(32)).is_none());
    }

    #[test]
    fn verify_inbound_mtls_enforces_trust_proxy_and_allowlist() {
        let allowed_fp = "11".repeat(32);
        let cfg = MtlsConfig {
            mtls_required: true,
            ca_cert_path: None,
            client_cert_path: None,
            client_key_path: None,
            allowed_fingerprints: vec![allowed_fp.clone()],
        };

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            HEADER_MTLS_FINGERPRINT,
            HeaderValue::from_str(&allowed_fp).unwrap(),
        );
        hdrs.insert(
            HEADER_MTLS_SUBJECT,
            HeaderValue::from_static("CN=capiba-regional-ne1"),
        );

        // Without trust_proxy, headers are NOT trusted -> 401
        let sec_no_proxy = SecurityConfig {
            trust_proxy: false,
            ..SecurityConfig::default()
        };
        let err = verify_inbound_mtls(&cfg, &sec_no_proxy, None, &hdrs).unwrap_err();
        assert!(matches!(err, StoreError::Auth { status: 401, .. }));

        // With trust_proxy and matching allowlist -> Ok(Some(..))
        let sec_proxy = SecurityConfig {
            trust_proxy: true,
            ..SecurityConfig::default()
        };
        let id = verify_inbound_mtls(&cfg, &sec_proxy, None, &hdrs)
            .expect("valid mtls")
            .expect("identity");
        assert_eq!(id.fingerprint_sha256, allowed_fp);
        assert_eq!(id.subject, "CN=capiba-regional-ne1");

        // Untrusted peer IP with trust_proxy=true and mtls_required=true -> 401
        let untrusted_ip: IpAddr = "203.0.113.9".parse().unwrap();
        let err = verify_inbound_mtls(&cfg, &sec_proxy, Some(untrusted_ip), &hdrs).unwrap_err();
        assert!(matches!(err, StoreError::Auth { status: 401, .. }));

        // Untrusted peer IP with trust_proxy=true and mtls_required=false -> Ok(None)
        let mut cfg_opt = cfg.clone();
        cfg_opt.mtls_required = false;
        assert!(
            verify_inbound_mtls(&cfg_opt, &sec_proxy, Some(untrusted_ip), &hdrs)
                .expect("untrusted non-required")
                .is_none()
        );

        // Trusted loopback and IPv4-mapped IPv6 loopback -> Ok(Some(..))
        let trusted_v4: IpAddr = "127.0.0.1".parse().unwrap();
        let trusted_v6_mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(verify_inbound_mtls(&cfg, &sec_proxy, Some(trusted_v4), &hdrs).is_ok());
        assert!(verify_inbound_mtls(&cfg, &sec_proxy, Some(trusted_v6_mapped), &hdrs).is_ok());

        // Untrusted fingerprint -> 403
        let mut bad_hdrs = HeaderMap::new();
        bad_hdrs.insert(
            HEADER_MTLS_FINGERPRINT,
            HeaderValue::from_str(&"22".repeat(32)).unwrap(),
        );
        bad_hdrs.insert(HEADER_MTLS_SUBJECT, HeaderValue::from_static("CN=rogue"));
        let err = verify_inbound_mtls(&cfg, &sec_proxy, None, &bad_hdrs).unwrap_err();
        assert!(matches!(err, StoreError::Auth { status: 403, .. }));

        // Missing header when required -> 401
        let err = verify_inbound_mtls(&cfg, &sec_proxy, None, &HeaderMap::new()).unwrap_err();
        assert!(matches!(err, StoreError::Auth { status: 401, .. }));
    }
}
