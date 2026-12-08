#![forbid(unsafe_code)]

//! Transactional email transport for verification and OTP 2FA (SMTP TLS/STARTTLS,
//! HTTP webhook, or local console mode in development).

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use capiba_store::env_file::EnvSource;
use capiba_store::error::StoreError;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const DELIVERY_TIMEOUT: Duration = Duration::from_secs(15);

fn shared_webhook_client(is_loopback: bool) -> Result<&'static reqwest::Client, StoreError> {
    static LOOPBACK_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    static REMOTE_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    let slot = if is_loopback {
        &LOOPBACK_CLIENT
    } else {
        &REMOTE_CLIENT
    };
    let res = slot.get_or_init(|| {
        let mut builder = reqwest::Client::builder().timeout(DELIVERY_TIMEOUT);
        if is_loopback {
            builder = builder.no_proxy();
        }
        builder.build().map_err(|e| e.to_string())
    });
    res.as_ref()
        .map_err(|e| StoreError::Crypto(format!("Falha ao inicializar cliente HTTP de e-mail: {e}")))
}

#[derive(Clone, Debug)]
pub struct EmailConfig {
    pub from: String,
    pub smtp_host: Option<String>,
    pub smtp_port: u16,
    pub smtp_username: Option<String>,
    pub smtp_password: Option<String>,
    pub smtp_tls: String,
    pub webhook_url: Option<String>,
    pub webhook_token: Option<String>,
    pub dev_mode: bool,
    pub expose_dev_code: bool,
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            from: String::from("Capiba <noreply@capiba.org>"),
            smtp_host: None,
            smtp_port: 587,
            smtp_username: None,
            smtp_password: None,
            smtp_tls: String::from("starttls"),
            webhook_url: None,
            webhook_token: None,
            dev_mode: true,
            expose_dev_code: true,
        }
    }
}

fn is_loopback_bind(bind_addr: &str) -> bool {
    let trimmed = bind_addr.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return sa.ip().is_loopback();
    }
    let host = trimmed
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(trimmed)
        .trim_matches(['[', ']']);
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

impl EmailConfig {
    pub fn from_env_source(env: &EnvSource) -> Self {
        let from = env
            .get("CAPIBA_EMAIL_FROM")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| String::from("Capiba <noreply@capiba.org>"));
        let smtp_host = env
            .get("CAPIBA_SMTP_HOST")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let smtp_port = env
            .get_u32("CAPIBA_SMTP_PORT", 587)
            .try_into()
            .unwrap_or(587);
        let smtp_username = env
            .get("CAPIBA_SMTP_USERNAME")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let smtp_password = env
            .get("CAPIBA_SMTP_PASSWORD")
            .filter(|s| !s.is_empty());
        let smtp_tls = env
            .get("CAPIBA_SMTP_TLS")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| matches!(s.as_str(), "starttls" | "tls" | "none"))
            .unwrap_or_else(|| String::from("starttls"));
        let webhook_url = env
            .get("CAPIBA_EMAIL_WEBHOOK_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let webhook_token = env
            .get("CAPIBA_EMAIL_WEBHOOK_TOKEN")
            .filter(|s| !s.is_empty());

        let has_transport = webhook_url.is_some() || smtp_host.is_some();
        let bind_addr = env
            .get("CAPIBA_BIND")
            .unwrap_or_else(|| String::from("127.0.0.1:8000"));
        let default_dev = !has_transport && is_loopback_bind(&bind_addr);

        let dev_mode = env.get_bool("CAPIBA_EMAIL_DEV_MODE", default_dev);
        let expose_dev_code = env.get_bool("CAPIBA_EMAIL_DEV_EXPOSE_CODE", dev_mode);

        Self {
            from,
            smtp_host,
            smtp_port,
            smtp_username,
            smtp_password,
            smtp_tls,
            webhook_url,
            webhook_token,
            dev_mode,
            expose_dev_code,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EmailDeliveryReport {
    pub delivery_mode: &'static str,
    pub dev_otp_code: Option<String>,
}

fn strip_crlf(raw: &str) -> String {
    raw.chars().filter(|&c| c != '\r' && c != '\n').collect()
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn build_email_bodies(display_name: &str, intro: &str, code: &str) -> (String, String) {
    let safe_name = strip_crlf(display_name);
    let safe_code = strip_crlf(code);
    let text_body = format!(
        "Olá, {safe_name}.\n\n{intro}\n\nCódigo: {safe_code}\n\nEste código expira em 10 minutos e não deve ser compartilhado.\nSe você não solicitou este acesso, ignore esta mensagem.\n\nCapiba · Comuns de Contrapoder Cívico"
    );
    let html_name = escape_html(&safe_name);
    let html_intro = escape_html(intro);
    let html_code = escape_html(&safe_code);
    let html_body = format!(
        "<p>Olá, <strong>{html_name}</strong>.</p><p>{html_intro}</p><p style=\"font-size:24px;font-weight:700;letter-spacing:4px;font-family:monospace;\">{html_code}</p><p>Este código expira em <strong>10 minutos</strong>. Se você não solicitou este acesso, ignore esta mensagem.</p>"
    );
    (text_body, html_body)
}

fn extract_envelope_addr(from_header: &str) -> String {
    let cleaned = strip_crlf(from_header);
    if let (Some(start), Some(end)) = (cleaned.find('<'), cleaned.rfind('>'))
        && start < end
    {
        return cleaned[start + 1..end].trim().to_owned();
    }
    cleaned.trim().to_owned()
}

fn purpose_labels(purpose: &str) -> (&'static str, &'static str) {
    match purpose {
        "register_verify" => (
            "Confirme seu cadastro no Capiba",
            "Use o código abaixo para confirmar seu e-mail e ativar sua conta cidadã no Capiba:",
        ),
        "verify_email" => (
            "Confirmação de e-mail — Capiba",
            "Use o código abaixo para confirmar seu endereço de e-mail no Capiba:",
        ),
        _ => (
            "Código de acesso (2FA) — Capiba",
            "Use o código de verificação em 2 fatores abaixo para entrar na sua conta cidadã:",
        ),
    }
}

pub async fn send_two_factor_code_email(
    cfg: &EmailConfig,
    to_email: &str,
    display_name: &str,
    code: &str,
    purpose: &str,
) -> Result<EmailDeliveryReport, StoreError> {
    let (subject, intro) = purpose_labels(purpose);
    let safe_to = strip_crlf(to_email);
    let safe_from = strip_crlf(&cfg.from);
    let (text_body, html_body) = build_email_bodies(display_name, intro, code);

    if let Some(ref webhook_url) = cfg.webhook_url {
        let is_loopback = reqwest::Url::parse(webhook_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .is_some_and(|h| {
                let clean = h.trim_matches(['[', ']']);
                clean.eq_ignore_ascii_case("localhost")
                    || clean
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
        let client = shared_webhook_client(is_loopback)?;
        let mut req = client.post(webhook_url).json(&json!({
            "from": safe_from,
            "to": safe_to,
            "subject": subject,
            "text": text_body,
            "html": html_body,
            "purpose": purpose,
            "code": code,
        }));
        if let Some(ref token) = cfg.webhook_token {
            req = req.bearer_auth(token);
        }
        let resp = req.send().await.map_err(|e| {
            StoreError::Auth {
                status: 502,
                message: format!("Falha ao enviar código 2FA pelo webhook de e-mail: {e}"),
            }
        })?;
        if !resp.status().is_success() {
            return Err(StoreError::Auth {
                status: 502,
                message: format!(
                    "Serviço de e-mail retornou status {} ao enviar código 2FA.",
                    resp.status()
                ),
            });
        }
        return Ok(EmailDeliveryReport {
            delivery_mode: "webhook",
            dev_otp_code: None,
        });
    }

    if let Some(ref smtp_host) = cfg.smtp_host {
        tokio::time::timeout(
            DELIVERY_TIMEOUT,
            send_smtp_message(
                smtp_host,
                cfg.smtp_port,
                cfg.smtp_username.as_deref(),
                cfg.smtp_password.as_deref(),
                &cfg.smtp_tls,
                &safe_from,
                &safe_to,
                subject,
                &text_body,
            ),
        )
        .await
        .map_err(|_| StoreError::Auth {
            status: 504,
            message: String::from("Tempo esgotado ao conectar ao servidor SMTP para envio do 2FA."),
        })??;
        return Ok(EmailDeliveryReport {
            delivery_mode: "smtp",
            dev_otp_code: None,
        });
    }

    if cfg.dev_mode {
        tracing::warn!(
            to = %safe_to,
            purpose = %purpose,
            code = %code,
            "Modo dev de e-mail ativo: código 2FA registrado localmente (sem SMTP/Webhook)"
        );
        return Ok(EmailDeliveryReport {
            delivery_mode: "dev_console",
            dev_otp_code: if cfg.expose_dev_code {
                Some(String::from(code))
            } else {
                None
            },
        });
    }

    Err(StoreError::Auth {
        status: 503,
        message: String::from(
            "Serviço de envio de e-mail 2FA não configurado no servidor (configure CAPIBA_SMTP_HOST ou CAPIBA_EMAIL_WEBHOOK_URL).",
        ),
    })
}

fn build_rustls_connector() -> Result<TlsConnector, StoreError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| StoreError::Crypto(format!("Falha TLS: {e}")))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn read_smtp_response<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
) -> Result<(u16, String), StoreError> {
    let mut full = String::new();
    let mut code = 0u16;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.map_err(|e| StoreError::Auth {
            status: 502,
            message: format!("Erro de leitura SMTP: {e}"),
        })?;
        if n == 0 {
            return Err(StoreError::Auth {
                status: 502,
                message: String::from("Conexão SMTP encerrada inesperadamente."),
            });
        }
        full.push_str(&line);
        let bytes = line.as_bytes();
        if bytes.len() >= 3 && bytes[..3].iter().all(u8::is_ascii_digit) {
            code = line[..3].parse::<u16>().unwrap_or(0);
            if bytes.len() == 3 || bytes[3] == b' ' {
                break;
            }
        } else {
            break;
        }
    }
    Ok((code, full))
}

async fn smtp_command<R: AsyncBufReadExt + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    cmd: &str,
    expected_prefix: u16,
) -> Result<(u16, String), StoreError> {
    writer
        .write_all(cmd.as_bytes())
        .await
        .map_err(|e| StoreError::Auth {
            status: 502,
            message: format!("Erro ao escrever comando SMTP: {e}"),
        })?;
    writer.write_all(b"\r\n").await.map_err(|e| StoreError::Auth {
        status: 502,
        message: format!("Erro ao finalizar comando SMTP: {e}"),
    })?;
    writer.flush().await.map_err(|e| StoreError::Auth {
        status: 502,
        message: format!("Erro ao enviar comando SMTP: {e}"),
    })?;
    let (code, msg) = read_smtp_response(reader).await?;
    if code / 100 != expected_prefix {
        return Err(StoreError::Auth {
            status: 502,
            message: format!("SMTP rejeitou comando ({code}): {}", msg.trim()),
        });
    }
    Ok((code, msg))
}

#[allow(clippy::too_many_arguments)]
async fn complete_smtp_session<R: AsyncBufReadExt + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    username: Option<&str>,
    password: Option<&str>,
    from_header: &str,
    to_addr: &str,
    subject: &str,
    text_body: &str,
) -> Result<(), StoreError> {
    if let (Some(user), Some(pass)) = (username, password) {
        let auth_raw = format!("\0{user}\0{pass}");
        let encoded = B64_STANDARD.encode(auth_raw.as_bytes());
        smtp_command(reader, writer, &format!("AUTH PLAIN {encoded}"), 2).await?;
    }

    let mail_from = extract_envelope_addr(from_header);
    smtp_command(reader, writer, &format!("MAIL FROM:<{mail_from}>"), 2).await?;
    smtp_command(reader, writer, &format!("RCPT TO:<{to_addr}>"), 2).await?;
    smtp_command(reader, writer, "DATA", 3).await?;

    let mut payload = format!(
        "From: {from_header}\r\nTo: <{to_addr}>\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n"
    );
    for line in text_body.lines() {
        if line.starts_with('.') {
            payload.push('.');
        }
        payload.push_str(line);
        payload.push_str("\r\n");
    }
    payload.push_str(".\r\n");

    writer
        .write_all(payload.as_bytes())
        .await
        .map_err(|e| StoreError::Auth {
            status: 502,
            message: format!("Erro ao enviar corpo do e-mail SMTP: {e}"),
        })?;
    writer.flush().await.map_err(|e| StoreError::Auth {
        status: 502,
        message: format!("Erro ao finalizar envio SMTP: {e}"),
    })?;
    let (data_code, data_msg) = read_smtp_response(reader).await?;
    if data_code / 100 != 2 {
        return Err(StoreError::Auth {
            status: 502,
            message: format!("SMTP rejeitou mensagem ({data_code}): {}", data_msg.trim()),
        });
    }
    let _ = smtp_command(reader, writer, "QUIT", 2).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn send_smtp_message(
    host: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
    tls_mode: &str,
    from_header: &str,
    to_addr: &str,
    subject: &str,
    text_body: &str,
) -> Result<(), StoreError> {
    let tcp = TcpStream::connect((host, port))
        .await
        .map_err(|e| StoreError::Auth {
            status: 502,
            message: format!("Não foi possível conectar ao SMTP {host}:{port}: {e}"),
        })?;

    if tls_mode == "tls" {
        let connector = build_rustls_connector()?;
        let server_name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|e| {
            StoreError::Auth {
                status: 502,
                message: format!("Host SMTP inválido para TLS: {e}"),
            }
        })?;
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| StoreError::Auth {
                status: 502,
                message: format!("Falha no handshake TLS SMTP: {e}"),
            })?;
        let (rx, mut tx) = tokio::io::split(tls_stream);
        let mut reader = BufReader::new(rx);
        let (greet_code, greet_msg) = read_smtp_response(&mut reader).await?;
        if greet_code / 100 != 2 {
            return Err(StoreError::Auth {
                status: 502,
                message: format!("Banner SMTP inválido: {}", greet_msg.trim()),
            });
        }
        smtp_command(&mut reader, &mut tx, "EHLO capiba.org", 2).await?;
        return complete_smtp_session(
            &mut reader,
            &mut tx,
            username,
            password,
            from_header,
            to_addr,
            subject,
            text_body,
        )
        .await;
    }

    let (rx, mut tx) = tcp.into_split();
    let mut reader = BufReader::new(rx);
    let (greet_code, greet_msg) = read_smtp_response(&mut reader).await?;
    if greet_code / 100 != 2 {
        return Err(StoreError::Auth {
            status: 502,
            message: format!("Banner SMTP inválido: {}", greet_msg.trim()),
        });
    }
    smtp_command(&mut reader, &mut tx, "EHLO capiba.org", 2).await?;

    if tls_mode == "starttls" {
        smtp_command(&mut reader, &mut tx, "STARTTLS", 2).await?;
        let tcp_reunited = reader
            .into_inner()
            .reunite(tx)
            .map_err(|e| StoreError::Crypto(format!("Falha ao reunir stream TCP SMTP: {e}")))?;
        let connector = build_rustls_connector()?;
        let server_name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|e| {
            StoreError::Auth {
                status: 502,
                message: format!("Host SMTP inválido para STARTTLS: {e}"),
            }
        })?;
        let tls_stream = connector
            .connect(server_name, tcp_reunited)
            .await
            .map_err(|e| StoreError::Auth {
                status: 502,
                message: format!("Falha no handshake STARTTLS SMTP: {e}"),
            })?;
        let (tls_rx, mut tls_tx) = tokio::io::split(tls_stream);
        let mut tls_reader = BufReader::new(tls_rx);
        smtp_command(&mut tls_reader, &mut tls_tx, "EHLO capiba.org", 2).await?;
        return complete_smtp_session(
            &mut tls_reader,
            &mut tls_tx,
            username,
            password,
            from_header,
            to_addr,
            subject,
            text_body,
        )
        .await;
    }

    complete_smtp_session(
        &mut reader,
        &mut tx,
        username,
        password,
        from_header,
        to_addr,
        subject,
        text_body,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_html_body_escapes_display_name_and_crlf() {
        let (text, html) = build_email_bodies(
            "Maria <script>alert(1)</script>\r\nBcc: evil@attacker.tld",
            "Use o código & confirme:",
            "123456<tag>",
        );
        assert!(!text.contains('\r'));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<tag>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&amp; confirme:"));
    }
}
