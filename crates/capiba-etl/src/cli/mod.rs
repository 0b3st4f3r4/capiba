//! CLI runner, shared JSON output emitter, and top-level action dispatch.

pub mod args;
pub mod custody;
pub mod db;
pub mod dispatch_fiscal;
pub mod dispatch_geo;
pub mod dispatch_social;
pub mod subcommands;

use std::fmt::Display;
use std::path::PathBuf;

use serde::Serialize;

use self::args::{Action, parse_cli_args};
use self::db::{open_cli_db, resolve_postgres_url};

/// Serializes a report as pretty JSON to stdout (returning 0) or prints an error to stderr (returning 1).
pub fn emit_json_result<T: Serialize, E: Display>(
    result: Result<T, E>,
    error_context: &str,
) -> i32 {
    match result {
        Ok(rep) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&rep).unwrap_or_else(|_| String::from("{}"))
            );
            0
        }
        Err(err) => {
            eprintln!("{error_context}: {err}");
            1
        }
    }
}

/// Executes the `capiba-etl` CLI and returns the desired process exit code.
pub async fn run() -> i32 {
    if let Some(code) = subcommands::handle_subcommand().await {
        return code;
    }

    let mut parsed = parse_cli_args(std::env::args().skip(1));

    if !parsed.opts.explicit_db_path && PathBuf::from("data/capiba_brasil.db").exists() {
        parsed.opts.etl.db_path = PathBuf::from("data/capiba_brasil.db");
    }

    let resolved_pg = match resolve_postgres_url(parsed.opts.postgres_url.as_deref()) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("{err}");
            return 1;
        }
    };
    let is_postgres = resolved_pg.is_some();

    let (db, db_label) = match open_cli_db(resolved_pg.as_deref(), &parsed.opts.etl.db_path) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("Erro ao conectar banco ETL: {err}");
            return 1;
        }
    };

    match parsed.action {
        Action::Fiscal(action) => dispatch_fiscal::dispatch(&db, &parsed.opts, action).await,
        Action::Social(action) => dispatch_social::dispatch(&db, &parsed.opts, action).await,
        Action::Geo(action) => {
            dispatch_geo::dispatch(db, &db_label, &mut parsed.opts, is_postgres, action).await
        }
    }
}
