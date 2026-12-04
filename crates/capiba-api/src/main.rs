#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use capiba_api::scheduler::{checkpoint_wal_on_shutdown, spawn_background_jobs};
use capiba_api::security::validate_startup_secrets;
use capiba_api::{AppState, create_router};
use capiba_store::env_file::EnvSource;
use tracing_subscriber::EnvFilter;

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %e, "Falha ao instalar handler SIGINT");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "Falha ao instalar handler SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {
            tracing::info!("Sinal SIGINT recebido: iniciando desligamento gracioso");
        }
        () = terminate => {
            tracing::info!("Sinal SIGTERM recebido: iniciando desligamento gracioso");
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env = EnvSource::load_default();
    let env_bind = env.get("CAPIBA_BIND");
    let bind_addr = match resolve_bind_addr(&args, env_bind.as_deref()) {
        Ok(Some(addr)) => addr,
        Ok(None) => {
            println!(
                "Uso: capiba-api [--port <PORTA> | -p <PORTA>] [--host <HOST>] [--bind <HOST:PORTA> | -b <HOST:PORTA>]"
            );
            return;
        }
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };

    let log_filter = EnvFilter::try_from_default_env()
        .or_else(|_| {
            env.get("RUST_LOG")
                .map_or_else(| | Ok(EnvFilter::new("info")), EnvFilter::try_new)
        })
        .unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::fmt()
        .with_env_filter(log_filter)
        .init();

    if let Err(msg) = validate_startup_secrets(&bind_addr, &env) {
        eprintln!("{msg}");
        std::process::exit(1);
    }

    let state = match AppState::from_env_source(&env) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Falha ao inicializar AppState do Capiba: {e}");
            std::process::exit(1);
        }
    };

    let db_path_for_shutdown = state.db_path.clone();
    let pub_info = state.keypair.public_key_info();
    let env_file_display = env
        .source_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| String::from("none"));
    tracing::info!(
        bind = %bind_addr,
        env_file = %env_file_display,
        db = %state.db_path.display(),
        pqc_scheme = %pub_info.signature_scheme,
        key_fp = %pub_info.key_fingerprint_sha256,
        hsts = state.security.hsts_enabled,
        trust_proxy = state.security.trust_proxy,
        rl_read = state.security.rate_limit_read_per_min,
        rl_write = state.security.rate_limit_write_per_min,
        etl_cron_hours = state.scheduler.etl_cron_hours,
        merkle_anchor_hours = state.scheduler.merkle_anchor_hours,
        profile_updates_max = state.profile_update_policy.max_updates,
        profile_updates_window_days = state.profile_update_policy.window_days,
        llm_provider = state.search.llm_provider.as_str(),
        ai_configured = state.search.is_server_ai_configured(),
        "Capiba API (Rust + Axum + PQC + Hardening) iniciado"
    );

    let bg_handles = spawn_background_jobs(
        state.db_path.clone(),
        Arc::clone(&state.keypair),
        state.scheduler.clone(),
    );

    let app = create_router(state);
    let listener = match tokio::net::TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Falha ao abrir porta {bind_addr}: {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    {
        eprintln!("Erro no servidor HTTP Capiba: {e}");
        std::process::exit(1);
    }

    for h in bg_handles {
        h.abort();
    }
    checkpoint_wal_on_shutdown(&db_path_for_shutdown);
}

fn resolve_bind_addr(args: &[String], env_bind: Option<&str>) -> Result<Option<String>, String> {
    let mut cli_bind: Option<String> = None;
    let mut cli_host: Option<String> = None;
    let mut cli_port: Option<u16> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(None),
            "-p" | "--port" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| String::from("Faltou o número da porta após --port / -p."))?;
                cli_port = Some(parse_port(raw)?);
            }
            _ if arg.starts_with("--port=") => {
                cli_port = Some(parse_port(&arg["--port=".len()..])?);
            }
            "--host" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| String::from("Faltou o endereço após --host."))?;
                let host = raw.trim();
                if host.is_empty() {
                    return Err(String::from("Valor vazio para --host."));
                }
                cli_host = Some(host.to_owned());
            }
            _ if arg.starts_with("--host=") => {
                let host = arg["--host=".len()..].trim();
                if host.is_empty() {
                    return Err(String::from("Valor vazio para --host=."));
                }
                cli_host = Some(host.to_owned());
            }
            "-b" | "--bind" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| String::from("Faltou HOST:PORTA após --bind / -b."))?;
                let bind = raw.trim();
                if bind.is_empty() {
                    return Err(String::from("Valor vazio para --bind / -b."));
                }
                cli_bind = Some(bind.to_owned());
            }
            _ if arg.starts_with("--bind=") => {
                let bind = arg["--bind=".len()..].trim();
                if bind.is_empty() {
                    return Err(String::from("Valor vazio para --bind=."));
                }
                cli_bind = Some(bind.to_owned());
            }
            other => {
                return Err(format!(
                    "Argumento desconhecido: {other}. Use --help para ver as opções."
                ));
            }
        }
        i += 1;
    }

    if let Some(bind) = cli_bind {
        return Ok(Some(bind));
    }

    let base = env_bind
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1:8000");

    if cli_host.is_none() && cli_port.is_none() {
        return Ok(Some(base.to_owned()));
    }

    let (base_host, base_port) = base.rsplit_once(':').unwrap_or((base, "8000"));
    let host = cli_host.unwrap_or_else(|| base_host.to_owned());
    let port = cli_port
        .map(|p| p.to_string())
        .unwrap_or_else(|| base_port.to_owned());

    Ok(Some(format!("{host}:{port}")))
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    trimmed
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("Porta inválida '{trimmed}': informe um inteiro entre 1 e 65535."))
}

#[cfg(test)]
mod tests {
    use super::resolve_bind_addr;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn resolves_cli_port_host_bind_and_env_precedence() {
        assert_eq!(
            resolve_bind_addr(&args(&["--port", "8008"]), None).unwrap(),
            Some(String::from("127.0.0.1:8008"))
        );
        assert_eq!(
            resolve_bind_addr(&args(&["--port=8008"]), Some("0.0.0.0:8000")).unwrap(),
            Some(String::from("0.0.0.0:8008"))
        );
        assert_eq!(
            resolve_bind_addr(&args(&["--host", "0.0.0.0", "--port", "9000"]), None).unwrap(),
            Some(String::from("0.0.0.0:9000"))
        );
        assert_eq!(
            resolve_bind_addr(&args(&["--bind", "0.0.0.0:8080", "--port", "9000"]), None)
                .unwrap(),
            Some(String::from("0.0.0.0:8080"))
        );
        assert_eq!(
            resolve_bind_addr(&args(&[]), Some("127.0.0.1:8123")).unwrap(),
            Some(String::from("127.0.0.1:8123"))
        );
        assert_eq!(
            resolve_bind_addr(&args(&["--help"]), None).unwrap(),
            None
        );
        assert!(resolve_bind_addr(&args(&["--port", "abc"]), None).is_err());
        assert!(resolve_bind_addr(&args(&["--port", "0"]), None).is_err());
    }
}
