#![forbid(unsafe_code)]

//! PostgreSQL TLS (`rustls` + WebPKI roots + optional custom CA bundle) for
//! [`tokio_postgres`] / [`deadpool_postgres`] without OpenSSL or `unsafe`.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use capiba_core::sha256::sha256;
use deadpool_postgres::SslMode;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream as RustlsClientStream;

use crate::env_file::EnvSource;
use crate::error::{StoreError, StoreResult};

/// Connector factory implementing [`MakeTlsConnect`] backed by `rustls` and `webpki-roots`.
#[derive(Clone)]
pub struct MakeRustlsConnect {
    connector: TlsConnector,
}

impl std::fmt::Debug for MakeRustlsConnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MakeRustlsConnect").finish_non_exhaustive()
    }
}

impl MakeRustlsConnect {
    /// Builds a fail-closed `rustls` TLS connector using WebPKI roots and optional extra PEM CAs.
    pub fn new(extra_ca_paths: &[&Path]) -> StoreResult<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        for ca_path in extra_ca_paths {
            let iter = CertificateDer::pem_file_iter(ca_path).map_err(|e| {
                StoreError::Crypto(format!(
                    "Falha ao abrir CA TLS PostgreSQL '{}': {e}",
                    ca_path.display()
                ))
            })?;
            for item in iter {
                let cert = item.map_err(|e| {
                    StoreError::Crypto(format!(
                        "Falha ao decodificar certificado PEM em '{}': {e}",
                        ca_path.display()
                    ))
                })?;
                roots.add(cert).map_err(|e| {
                    StoreError::Crypto(format!(
                        "Certificado CA inválido em '{}': {e}",
                        ca_path.display()
                    ))
                })?;
            }
        }

        let config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| StoreError::Crypto(format!("Falha ao configurar TLS 1.2/1.3 PostgreSQL: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();

        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
        })
    }

    /// Reads optional `CAPIBA_PG_CA_CERT_PATH` / `CAPIBA_CA_CERT_PATH` and builds [`MakeRustlsConnect`].
    pub fn from_env() -> StoreResult<Self> {
        let env = EnvSource::load_default();
        let mut owned_paths = Vec::new();
        for key in ["CAPIBA_PG_CA_CERT_PATH", "CAPIBA_CA_CERT_PATH"] {
            if let Some(raw) = env.get(key) {
                for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if !owned_paths.iter().any(|p| p == part) {
                        owned_paths.push(part.to_owned());
                    }
                }
            }
        }
        let path_refs: Vec<&Path> = owned_paths.iter().map(Path::new).collect();
        Self::new(&path_refs)
    }
}

impl<S> MakeTlsConnect<S> for MakeRustlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsPgStream<S>;
    type TlsConnect = RustlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, hostname: &str) -> Result<Self::TlsConnect, Self::Error> {
        let clean_host = hostname.trim().trim_matches(['[', ']']);
        let server_name = ServerName::try_from(clean_host.to_owned()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Nome/IP do servidor PostgreSQL inválido para TLS ('{hostname}'): {e}"),
            )
        })?;
        Ok(RustlsConnect {
            connector: self.connector.clone(),
            server_name,
        })
    }
}

/// Per-connection TLS handshake state for `tokio-postgres`.
pub struct RustlsConnect {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

impl<S> TlsConnect<S> for RustlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsPgStream<S>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Stream, Self::Error>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            let tls_stream = self
                .connector
                .connect(self.server_name, stream)
                .await
                .map_err(|e| io::Error::other(format!("Handshake TLS PostgreSQL falhou: {e}")))?;
            Ok(RustlsPgStream(tls_stream))
        })
    }
}

/// `tokio-postgres` TLS stream wrapper exposing RFC 5929 `tls-server-end-point` channel binding.
pub struct RustlsPgStream<S>(RustlsClientStream<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RustlsPgStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RustlsPgStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for RustlsPgStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        let (_, conn) = self.0.get_ref();
        match conn.peer_certificates().and_then(|certs| certs.first()) {
            Some(cert) => ChannelBinding::tls_server_end_point(sha256(cert.as_ref()).to_vec()),
            None => ChannelBinding::none(),
        }
    }
}

fn has_explicit_sslmode(database_url: &str) -> bool {
    let lower = database_url.to_ascii_lowercase();
    if let Some((_, query)) = lower.split_once('?') {
        return query
            .split('&')
            .any(|pair| pair.trim_start().starts_with("sslmode="));
    }
    lower
        .split_whitespace()
        .any(|tok| tok.starts_with("sslmode="))
}

fn is_loopback_pg_host(database_url: &str) -> bool {
    let trimmed = database_url.trim();
    if let Some(after_scheme) = trimmed
        .strip_prefix("postgres://")
        .or_else(|| trimmed.strip_prefix("postgresql://"))
    {
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("");
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(authority);
        if host_port.is_empty() {
            return false;
        }
        // Multiple hosts comma-separated: all must be loopback to downgrade default to Prefer.
        return host_port.split(',').all(is_single_host_loopback);
    }

    for token in trimmed.split_whitespace() {
        if let Some(raw_host) = token
            .strip_prefix("host=")
            .or_else(|| token.strip_prefix("hostaddr="))
        {
            let clean = raw_host.trim_matches(['\'', '"']);
            if !clean.is_empty() {
                return clean.split(',').all(is_single_host_loopback);
            }
        }
    }
    false
}

fn is_single_host_loopback(host_port: &str) -> bool {
    let clean = host_port.trim();
    if let Some(rest) = clean.strip_prefix('[')
        && let Some((v6, _)) = rest.split_once(']')
    {
        return v6 == "::1" || v6.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    }
    let host = clean
        .rsplit_once(':')
        .map(|(h, port)| if port.chars().all(|c| c.is_ascii_digit()) { h } else { clean })
        .unwrap_or(clean);
    host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Determines the default [`SslMode`] when the connection string omits `sslmode=`.
///
/// - Remote hosts default to [`SslMode::Require`] (fail-closed encrypted transport).
/// - Loopback hosts (`localhost`, `127.0.0.1`, `::1`) default to [`SslMode::Prefer`] so local
///   development and CI `postgres:16-alpine` containers continue functioning seamlessly.
/// - Explicit `sslmode=` parameters in `database_url` are preserved untouched (`None`).
pub(crate) fn infer_default_ssl_mode(database_url: &str) -> Option<SslMode> {
    if has_explicit_sslmode(database_url) {
        return None;
    }
    if is_loopback_pg_host(database_url) {
        Some(SslMode::Prefer)
    } else {
        Some(SslMode::Require)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_require_for_remote_and_prefer_for_loopback() {
        assert_eq!(
            infer_default_ssl_mode("postgres://capiba:secret@db.capiba.internal:5432/capiba"),
            Some(SslMode::Require)
        );
        assert_eq!(
            infer_default_ssl_mode("postgresql://capiba:secret@10.43.0.15:5432/capiba"),
            Some(SslMode::Require)
        );
        assert_eq!(
            infer_default_ssl_mode("postgres://capiba:secret@127.0.0.1:5432/capiba"),
            Some(SslMode::Prefer)
        );
        assert_eq!(
            infer_default_ssl_mode("postgres://capiba:secret@localhost:5432/capiba"),
            Some(SslMode::Prefer)
        );
        assert_eq!(
            infer_default_ssl_mode("postgres://capiba:secret@[::1]:5432/capiba"),
            Some(SslMode::Prefer)
        );
        assert_eq!(
            infer_default_ssl_mode("host=pg.cluster.local dbname=capiba user=capiba"),
            Some(SslMode::Require)
        );
        assert_eq!(
            infer_default_ssl_mode("host=127.0.0.1 dbname=capiba user=capiba"),
            Some(SslMode::Prefer)
        );
        assert_eq!(
            infer_default_ssl_mode("postgres://capiba:secret@db.internal:5432/capiba?sslmode=disable"),
            None
        );
        assert_eq!(
            infer_default_ssl_mode("host=db.internal dbname=capiba sslmode=require"),
            None
        );
    }

    #[test]
    fn builds_rustls_connector_without_custom_ca() {
        let mut maker = MakeRustlsConnect::new(&[]).expect("make rustls");
        <MakeRustlsConnect as MakeTlsConnect<tokio::net::TcpStream>>::make_tls_connect(
            &mut maker,
            "pg.capiba.org",
        )
        .expect("server name ok");
    }
}
