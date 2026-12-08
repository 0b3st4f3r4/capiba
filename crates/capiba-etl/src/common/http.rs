//! Cliente HTTP/TLS oficial (`reqwest` + CA bundle institucional), encoding de query
//! e download streaming com escrita atômica e hash SHA-256 simultâneo.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use capiba_core::sha256::{Sha256, hex_encode};
use serde_json::Value;

pub const CA_BUNDLE_ENV_VARS: [&str; 4] = [
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
];

/// Resolves institutional/proxy CA certificate file paths from an [`EnvSource`].
pub fn resolve_ca_cert_paths(env: &capiba_store::env_file::EnvSource) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for var in CA_BUNDLE_ENV_VARS {
        if let Some(path) = env.get(var) {
            let p = PathBuf::from(path);
            if p.is_file() {
                out.push(p);
                break;
            }
        }
    }
    out
}

/// Applies pre-resolved CA certificate bundles/PEMs to a `reqwest::ClientBuilder`.
pub fn apply_ca_cert_paths(
    mut builder: reqwest::ClientBuilder,
    paths: &[PathBuf],
) -> reqwest::ClientBuilder {
    for path in paths {
        if let Ok(bytes) = std::fs::read(path) {
            if let Ok(certs) = reqwest::Certificate::from_pem_bundle(&bytes) {
                for cert in certs {
                    builder = builder.add_root_certificate(cert);
                }
            } else if let Ok(cert) = reqwest::Certificate::from_pem(&bytes) {
                builder = builder.add_root_certificate(cert);
            }
            break;
        }
    }
    builder
}

/// Applies institutional/proxy CA roots from environment variables / `.env`.
pub fn apply_env_ca_roots(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    let mut paths = Vec::new();
    for var in CA_BUNDLE_ENV_VARS {
        if let Some(path) = capiba_store::env_file::get_env_var(var) {
            paths.push(PathBuf::from(path));
            break;
        }
    }
    apply_ca_cert_paths(builder, &paths)
}

/// Builds an HTTP client configured with pre-resolved institutional CA roots.
pub fn build_http_client_with_ca_paths(
    timeout_secs: u64,
    ca_paths: &[PathBuf],
) -> Result<reqwest::Client, reqwest::Error> {
    let builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("CapibaCivicTech/0.2 (https://github.com/capiba)");
    apply_ca_cert_paths(builder, ca_paths).build()
}

/// Constrói um `reqwest::Client` respeitando certificados CA institucionais/proxy padrão
/// (`SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`) sem nunca
/// desabilitar validação TLS.
pub fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client, reqwest::Error> {
    let builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("CapibaCivicTech/0.2 (https://github.com/capiba)");
    apply_env_ca_roots(builder).build()
}

/// Variante de [`build_http_client`] com adição explícita de certificados intermediários DER
/// confiáveis (ex.: RNP ICPEdu / GlobalSign para servidores com cadeia incompleta) e opção HTTP/1.1,
/// mantendo verificação TLS estrita sempre ativa.
pub fn build_http_client_with_extra_der(
    timeout_secs: u64,
    extra_der_certs: &[&[u8]],
    http1_only: bool,
) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = apply_env_ca_roots(
        reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .user_agent("CapibaCivicTech/0.2 (https://github.com/capiba)"),
    );
    if http1_only {
        builder = builder.http1_only();
    }
    for der in extra_der_certs {
        if let Ok(cert) = reqwest::Certificate::from_der(der) {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder.build()
}

pub const MAX_ETL_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024;

async fn read_response_bytes_bounded(
    mut resp: reqwest::Response,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(format!(
            "Resposta HTTP de {url} excede limite de {max_bytes} bytes (Content-Length={cl})."
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Erro ao ler corpo HTTP de {url}: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "Corpo HTTP de {url} excede limite máximo de {max_bytes} bytes."
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub async fn safe_get_json(client: &reqwest::Client, url: &str) -> Result<Value, String> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let resp = resp.error_for_status().map_err(|e| e.to_string())?;
    let bytes = read_response_bytes_bounded(resp, url, MAX_ETL_HTTP_BODY_BYTES).await?;
    serde_json::from_slice::<Value>(&bytes).map_err(|e| e.to_string())
}

/// Realiza `GET` com tentativas e backoff exponencial em respostas transientes
/// (`429`, `502`, `503`, `504` ou erro/timeout de rede), retornando `(status, bytes)`.
pub async fn get_bytes_with_retry(
    client: &reqwest::Client,
    url: &str,
    extra_headers: &[(&str, &str)],
    max_retries: usize,
) -> Result<(u16, Vec<u8>), String> {
    let mut last_err = String::from("Falha HTTP desconhecida");
    for attempt in 0..=max_retries {
        let mut req = client.get(url);
        for &(k, v) in extra_headers {
            req = req.header(k, v);
        }
        match req.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let retry_after_ms = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .map(|s| s.saturating_mul(1000).min(15_000));
                if matches!(status, 429 | 502 | 503 | 504) && attempt < max_retries {
                    let backoff = retry_after_ms.unwrap_or_else(|| 400_u64.saturating_mul(1_u64 << attempt.min(5)));
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                    last_err = format!("HTTP {status} em {url}");
                    continue;
                }
                let bytes = read_response_bytes_bounded(resp, url, MAX_ETL_HTTP_BODY_BYTES).await?;
                return Ok((status, bytes));
            }
            Err(e) => {
                last_err = format!("Erro de rede/timeout em {url}: {e}");
                if attempt < max_retries {
                    let backoff = 400_u64.saturating_mul(1_u64 << attempt.min(5));
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                }
            }
        }
    }
    Err(last_err)
}

pub fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            b' ' => out.push_str("%20"),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn source_cache_dir(raw_cache_dir: &Path, subdir: &str) -> PathBuf {
    if raw_cache_dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(subdir))
    {
        raw_cache_dir.to_path_buf()
    } else {
        raw_cache_dir.join(subdir)
    }
}

pub async fn stream_download_to_cache(
    client: &reqwest::Client,
    urls: &[&str],
    dest_path: &Path,
) -> Result<(String, String), String> {
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Falha ao criar diretório de cache {}: {e}", parent.display()))?;
    }
    let part_path = dest_path.with_extension("part");
    let mut last_err = String::from("Nenhuma URL oficial respondeu.");

    for &url in urls {
        for attempt in 1..=3 {
            let _ = std::fs::remove_file(&part_path);
            let resp = match client.get(url).send().await {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    last_err = format!("HTTP {} em {url} (tentativa {attempt})", r.status());
                    continue;
                }
                Err(e) => {
                    last_err = format!("Erro HTTP em {url} (tentativa {attempt}): {e}");
                    continue;
                }
            };
            let expected_len = resp.content_length();
            let mut file = match File::create(&part_path) {
                Ok(f) => f,
                Err(e) => return Err(format!("Erro ao criar {}: {e}", part_path.display())),
            };
            let mut hasher = Sha256::new();
            let mut written: u64 = 0;
            let mut resp = resp;
            let mut stream_ok = true;
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if let Err(e) = file.write_all(&chunk) {
                            last_err = format!("Erro ao gravar cache: {e}");
                            stream_ok = false;
                            break;
                        }
                        hasher.update(&chunk);
                        written += chunk.len() as u64;
                    }
                    Ok(None) => break,
                    Err(e) => {
                        last_err =
                            format!("Interrupção de stream em {url} (tentativa {attempt}): {e}");
                        stream_ok = false;
                        break;
                    }
                }
            }
            if !stream_ok || written == 0 {
                let _ = std::fs::remove_file(&part_path);
                continue;
            }
            if let Some(exp) = expected_len
                && exp > 0
                && written < exp
            {
                last_err = format!(
                    "Download incompleto em {url} ({written}/{exp} bytes, tentativa {attempt})"
                );
                let _ = std::fs::remove_file(&part_path);
                continue;
            }
            if let Err(e) = file.flush() {
                last_err = format!("Erro ao finalizar arquivo {}: {e}", part_path.display());
                let _ = std::fs::remove_file(&part_path);
                continue;
            }
            drop(file);
            std::fs::rename(&part_path, dest_path).map_err(|e| {
                format!(
                    "Erro ao mover cache {} -> {}: {e}",
                    part_path.display(),
                    dest_path.display()
                )
            })?;
            return Ok((url.to_owned(), hex_encode(&hasher.finalize())));
        }
    }
    Err(last_err)
}

/// Lista entradas de um diretório `ftp://` usando `/usr/bin/curl` (sem invocação de shell).
pub fn list_ftp_dir_curl(ftp_dir_url: &str) -> Result<Vec<String>, String> {
    if !ftp_dir_url.starts_with("ftp://") {
        return Err(String::from("Apenas URLs ftp:// são suportadas por list_ftp_dir_curl."));
    }
    let out = std::process::Command::new("curl")
        .args(["-fsSL", "--list-only", "--max-time", "30", ftp_dir_url])
        .output()
        .map_err(|e| format!("Falha ao executar curl --list-only em {ftp_dir_url}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl --list-only em {ftp_dir_url} retornou status {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Baixa um arquivo `ftp://` em streaming via `curl` com escrita atômica e cálculo de SHA-256.
pub fn stream_download_ftp_curl(ftp_url: &str, dest_path: &Path) -> Result<String, String> {
    if !ftp_url.starts_with("ftp://") {
        return Err(String::from("Apenas URLs ftp:// são suportadas por stream_download_ftp_curl."));
    }
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Falha ao criar cache {}: {e}", parent.display()))?;
    }
    let part_path = dest_path.with_extension("part");
    let _ = std::fs::remove_file(&part_path);
    let out = std::process::Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "1800",
            "-o",
            &part_path.to_string_lossy(),
            ftp_url,
        ])
        .output()
        .map_err(|e| format!("Falha ao executar curl em {ftp_url}: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&part_path);
        return Err(format!(
            "curl em {ftp_url} falhou ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let sha = crate::common::hash::sha256_file(&part_path)
        .map_err(|e| format!("Falha ao calcular SHA-256 de {}: {e}", part_path.display()))?;
    std::fs::rename(&part_path, dest_path).map_err(|e| {
        let _ = std::fs::remove_file(&part_path);
        format!("Erro ao promover cache {}: {e}", dest_path.display())
    })?;
    Ok(sha)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn read_response_bytes_bounded_rejects_oversized_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let body = "a".repeat(1024);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let url = format!("http://{addr}/test");
        let client = reqwest::Client::builder().no_proxy().build().expect("client");

        let resp_too_big = client.get(&url).send().await.expect("send 1");
        let err = read_response_bytes_bounded(resp_too_big, &url, 128)
            .await
            .expect_err("must reject body > 128 bytes");
        assert!(err.contains("excede limite"));

        let resp_ok = client.get(&url).send().await.expect("send 2");
        let bytes = read_response_bytes_bounded(resp_ok, &url, 2048)
            .await
            .expect("must accept body <= 2048 bytes");
        assert_eq!(bytes.len(), 1024);

        let _ = srv.await;
    }
}
