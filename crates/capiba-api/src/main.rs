#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use capiba_api::scheduler::{
    FederationJobContext, S2SyncJobContext, backup_custody_and_anchors_once,
    checkpoint_wal_on_shutdown_db, spawn_background_jobs_with_store_and_shutdown,
};
#[cfg(feature = "sqlite")]
use capiba_api::scheduler::checkpoint_wal_on_shutdown;
use capiba_api::security::{is_loopback_bind, validate_startup_secrets};
use capiba_api::{AppState, create_router};
use capiba_store::env_file::EnvSource;
use tracing_subscriber::EnvFilter;

async fn shutdown_signal(draining: Arc<AtomicBool>, drain_delay_secs: u64) {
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
            tracing::info!("Sinal SIGINT recebido: iniciando dreno (/readyz -> 503) e desligamento gracioso");
        }
        () = terminate => {
            tracing::info!("Sinal SIGTERM recebido: iniciando dreno (/readyz -> 503) e desligamento gracioso");
        }
    }
    draining.store(true, Ordering::SeqCst);
    if drain_delay_secs > 0 {
        tracing::info!(drain_delay_secs, "Aguardando janela de dreno de conexões em trânsito");
        tokio::time::sleep(Duration::from_secs(drain_delay_secs)).await;
    }
}

fn resolve_runtime_threads_from(
    worker_raw: Option<&str>,
    blocking_raw: Option<&str>,
    available_cpus: usize,
) -> (usize, usize) {
    let default_workers = available_cpus.clamp(1, 4);
    let worker_threads = worker_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<usize>().ok())
        .map(|n| n.clamp(1, 16))
        .unwrap_or(default_workers);

    let max_blocking_threads = blocking_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<usize>().ok())
        .map(|n| n.clamp(4, 128))
        .unwrap_or(16);

    (worker_threads, max_blocking_threads)
}

fn resolve_runtime_threads(env: &EnvSource) -> (usize, usize) {
    let available = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    resolve_runtime_threads_from(
        env.get("CAPIBA_WORKER_THREADS").as_deref(),
        env.get("CAPIBA_MAX_BLOCKING_THREADS").as_deref(),
        available,
    )
}

fn main() {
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

    let (worker_threads, max_blocking_threads) = resolve_runtime_threads(&env);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(worker_threads)
        .max_blocking_threads(max_blocking_threads)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Falha ao inicializar runtime Tokio do Capiba: {e}");
            std::process::exit(1);
        }
    };

    runtime.block_on(run_server(
        env,
        bind_addr,
        worker_threads,
        max_blocking_threads,
    ));
}

async fn run_server(
    env: EnvSource,
    bind_addr: String,
    worker_threads: usize,
    max_blocking_threads: usize,
) {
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

    let mut state = match AppState::from_env_source(&env) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Falha ao inicializar AppState do Capiba: {e}");
            std::process::exit(1);
        }
    };
    state.search.bind_is_non_loopback = !is_loopback_bind(&bind_addr);
    if let Err(e) = state.ensure_oltp_schema().await {
        eprintln!("Falha ao inicializar schema OLTP do Capiba: {e}");
        std::process::exit(1);
    }

    let role_for_shutdown = state.role;
    let custody_backend_for_shutdown = state.custody_ledger.backend_name();
    let db_path_for_shutdown = state.db_path.clone();
    #[cfg(feature = "sqlite")]
    let identity_db_path_for_shutdown = state.identity_db_path.clone();
    let custody_path_for_shutdown = state.custody_path.clone();
    let federation_for_shutdown = Arc::clone(&state.federation);
    let scheduler_for_shutdown = state.scheduler.clone();
    let pub_info = state.keypair.public_key_info();
    let env_file_display = env
        .source_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| String::from("none"));
    tracing::info!(
        bind = %bind_addr,
        env_file = %env_file_display,
        db = %state.db_path.display(),
        oltp_backend = state.oltp.backend_kind().as_str(),
        custody_backend = custody_backend_for_shutdown,
        pqc_scheme = %pub_info.signature_scheme,
        key_fp = %pub_info.key_fingerprint_sha256,
        worker_threads = worker_threads,
        max_blocking_threads = max_blocking_threads,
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
        policy_epoch = state.policy_params.params.policy_epoch,
        policy_params_sha256 = %state.policy_params.sha256_hex,
        "Capiba API (Rust + Axum + PQC + Hardening) iniciado"
    );

    let s2_ctx = (!state.role.is_read_replica()).then(|| S2SyncJobContext {
        node_id: state.node_id.clone(),
        ed_seed: state.ed_signing_seed_bytes,
        mtls: state.mtls.clone(),
        metrics: Arc::clone(&state.metrics),
    });
    let local_base_url = if let Some(port) = bind_addr.strip_prefix("0.0.0.0:") {
        format!("http://127.0.0.1:{port}")
    } else {
        format!("http://{bind_addr}")
    };
    let fed_ctx = (!state.role.is_read_replica()).then(|| FederationJobContext {
        mtls: state.mtls.clone(),
        client_cfg: state.federation_client.clone(),
        local_base_url: Some(local_base_url),
        metrics: Arc::clone(&state.metrics),
    });
    let civic_db = match state.civic_sql_db() {
        Ok(db) => db,
        Err(e) => {
            eprintln!("Falha ao abrir camada SQL cívica do Capiba: {e}");
            std::process::exit(1);
        }
    };
    let civic_db_for_shutdown = civic_db.clone();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let bg_handles = spawn_background_jobs_with_store_and_shutdown(
        civic_db,
        Arc::clone(&state.oltp),
        state.db_path.clone(),
        Arc::clone(&state.keypair),
        state.scheduler.clone(),
        s2_ctx,
        fed_ctx,
        shutdown_rx,
    );

    let draining_for_shutdown = Arc::clone(&state.draining);
    let drain_delay_secs = env.get_u64("CAPIBA_SHUTDOWN_DRAIN_SECS", 0).min(60);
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
    .with_graceful_shutdown(shutdown_signal(draining_for_shutdown, drain_delay_secs))
    .await
    {
        eprintln!("Erro no servidor HTTP Capiba: {e}");
        std::process::exit(1);
    }

    let _ = shutdown_tx.send(true);
    for mut h in bg_handles {
        if tokio::time::timeout(Duration::from_secs(10), &mut h)
            .await
            .is_err()
        {
            tracing::warn!("Timeout aguardando tarefa de fundo no shutdown; abortando");
            h.abort();
        }
    }
    if !role_for_shutdown.is_read_replica() {
        checkpoint_wal_on_shutdown_db(&civic_db_for_shutdown, Some(&db_path_for_shutdown));
    }
    #[cfg(feature = "sqlite")]
    if !civic_db_for_shutdown.is_postgres()
        && role_for_shutdown.has_identity_db()
        && identity_db_path_for_shutdown != db_path_for_shutdown
        && identity_db_path_for_shutdown.exists()
    {
        checkpoint_wal_on_shutdown(&identity_db_path_for_shutdown);
    }
    if custody_backend_for_shutdown == "redb"
        && let Some(backup_dir) = scheduler_for_shutdown.backup_dir.clone().or_else(|| {
            custody_path_for_shutdown
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.join("backups"))
        })
        && custody_path_for_shutdown.is_file()
        && backup_dir != Path::new("")
    {
        match backup_custody_and_anchors_once(
            &federation_for_shutdown,
            &custody_path_for_shutdown,
            &scheduler_for_shutdown.merkle_anchor_path,
            &backup_dir,
        ) {
            Ok(receipt) => tracing::info!(
                custody_backup = %receipt.custody_backup_path.display(),
                custody_sha256 = %receipt.custody_sha256_hex,
                control_active_seq = receipt.control_active_seq,
                "Backup verificado de custódia redb e âncoras Merkle concluído no shutdown"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                "Falha ao executar backup de custódia/âncoras no shutdown"
            ),
        }
    }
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
    use super::{resolve_bind_addr, resolve_runtime_threads_from};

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

    #[test]
    fn resolves_runtime_thread_limits_safely() {
        assert_eq!(resolve_runtime_threads_from(None, None, 16), (4, 16));
        assert_eq!(resolve_runtime_threads_from(None, None, 1), (1, 16));
        assert_eq!(
            resolve_runtime_threads_from(Some("0"), Some("1"), 8),
            (1, 4)
        );
        assert_eq!(
            resolve_runtime_threads_from(Some("64"), Some("512"), 8),
            (16, 128)
        );
        assert_eq!(
            resolve_runtime_threads_from(Some("invalid"), Some(" 12 "), 8),
            (4, 12)
        );
    }
}
