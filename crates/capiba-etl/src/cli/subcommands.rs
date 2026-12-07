//! Positional subcommand handlers (`purge-synthetic`, `migrate-identity`, `sync-tse-dump`,
//! `re-enrich-offline`, `sync-hero-bank`, `dedupe-indicators`).

use std::path::PathBuf;

use capiba_etl::EtlOptions;
use capiba_etl::connectors::hero_bank::sync_capitals_hero_bank;
use capiba_etl::connectors::tse::{TseDumpSyncInput, sync_tse_dump_db};
use capiba_etl::maintenance::{
    dedupe_indicators_db, migrate_identity_db, purge_synthetic_db, re_enrich_offline_db,
};
use capiba_store::sql_db::CivicSqlDb;

use super::db::{open_cli_db, open_identity_cli_db, resolve_postgres_url};
use super::emit_json_result;

fn open_subcommand_db(
    postgres_url: Option<&str>,
    db_path: Option<PathBuf>,
    usage: &str,
) -> Result<(CivicSqlDb, String), i32> {
    let pg_resolved = resolve_postgres_url(postgres_url);
    if pg_resolved.as_ref().ok().and_then(|o| o.as_ref()).is_none() && db_path.is_none() {
        eprintln!("{usage}");
        return Err(1);
    }
    let fallback_db = db_path.unwrap_or_else(|| PathBuf::from("data/capiba_brasil.db"));
    open_cli_db(postgres_url, &fallback_db).map_err(|err| {
        eprintln!("{err}");
        1
    })
}

fn run_purge_or_migrate(cmd: &str, mut raw_args: impl Iterator<Item = String>) -> i32 {
    let mut db_path: Option<PathBuf> = None;
    let mut postgres_url: Option<String> = None;
    let mut identity_db_path: Option<PathBuf> = None;
    let mut identity_postgres_url: Option<String> = None;

    while let Some(arg) = raw_args.next() {
        match arg.as_str() {
            "--db" | "--db-path" => db_path = raw_args.next().map(PathBuf::from),
            "--postgres-url" => postgres_url = raw_args.next(),
            "--identity-db" => identity_db_path = raw_args.next().map(PathBuf::from),
            "--identity-postgres-url" => identity_postgres_url = raw_args.next(),
            _ => {}
        }
    }

    let usage = format!("Uso: capiba-etl {cmd} (--db <caminho_db> | --postgres-url <url>)");
    let (db, db_label) = match open_subcommand_db(postgres_url.as_deref(), db_path, &usage) {
        Ok(v) => v,
        Err(code) => return code,
    };

    if cmd == "purge-synthetic" {
        return emit_json_result(
            purge_synthetic_db(&db, &db_label),
            "Erro ao executar purge-synthetic",
        );
    }

    let (id_db, id_label) = match open_identity_cli_db(
        identity_postgres_url.as_deref(),
        identity_db_path.as_deref(),
    ) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("Uso: capiba-etl migrate-identity --db <public_db> --identity-db <identity_db> ({err})");
            return 1;
        }
    };
    emit_json_result(
        migrate_identity_db(&db, &id_db, &db_label, &id_label),
        "Erro ao executar migrate-identity",
    )
}

fn run_sync_tse_dump(mut raw_args: impl Iterator<Item = String>) -> i32 {
    let mut db_path: Option<PathBuf> = None;
    let mut postgres_url: Option<String> = None;
    let mut cand_zip: Option<PathBuf> = None;
    let mut votes_zip: Option<PathBuf> = None;
    let mut accounts_zip: Option<PathBuf> = None;
    let mut year: Option<i64> = None;
    let mut expected_cand_sha256: Option<String> = None;
    let mut expected_votes_sha256: Option<String> = None;
    let mut expected_accounts_sha256: Option<String> = None;
    let mut uf_filter: Option<String> = None;

    while let Some(arg) = raw_args.next() {
        match arg.as_str() {
            "--db" | "--db-path" => db_path = raw_args.next().map(PathBuf::from),
            "--postgres-url" => postgres_url = raw_args.next(),
            "--cand-zip" => cand_zip = raw_args.next().map(PathBuf::from),
            "--votes-zip" => votes_zip = raw_args.next().map(PathBuf::from),
            "--accounts-zip" => accounts_zip = raw_args.next().map(PathBuf::from),
            "--year" => {
                year = raw_args.next().and_then(|v| v.trim().parse::<i64>().ok());
            }
            "--expected-cand-sha256" => expected_cand_sha256 = raw_args.next(),
            "--expected-votes-sha256" => expected_votes_sha256 = raw_args.next(),
            "--expected-accounts-sha256" => expected_accounts_sha256 = raw_args.next(),
            "--uf" => uf_filter = raw_args.next(),
            _ => {}
        }
    }

    let Some(yr) = year else {
        eprintln!(
            "Uso: capiba-etl sync-tse-dump (--db <path> | --postgres-url <url>) [--cand-zip <zip>] [--votes-zip <zip>] [--accounts-zip <zip>] --year <2020|2022|2024|2026> [--expected-cand-sha256 <hex>] [--expected-votes-sha256 <hex>] [--expected-accounts-sha256 <hex>]"
        );
        return 1;
    };
    if cand_zip.is_none() && accounts_zip.is_none() {
        eprintln!(
            "Uso: capiba-etl sync-tse-dump (--db <path> | --postgres-url <url>) [--cand-zip <zip>] [--accounts-zip <zip>] --year <2020|2022|2024|2026>"
        );
        return 1;
    }

    let (db, _) = match open_subcommand_db(
        postgres_url.as_deref(),
        db_path,
        "Uso: capiba-etl sync-tse-dump (--db <path> | --postgres-url <url>) [--cand-zip <zip>] ...",
    ) {
        Ok(v) => v,
        Err(code) => return code,
    };

    let input = TseDumpSyncInput {
        cand_zip: cand_zip.as_deref(),
        votes_zip: votes_zip.as_deref(),
        accounts_zip: accounts_zip.as_deref(),
        year: yr,
        expected_cand_sha256: expected_cand_sha256.as_deref(),
        expected_votes_sha256: expected_votes_sha256.as_deref(),
        expected_accounts_sha256: expected_accounts_sha256.as_deref(),
        uf_filter: uf_filter.as_deref(),
    };
    emit_json_result(sync_tse_dump_db(&db, &input), "Erro ao executar sync-tse-dump")
}

async fn run_re_enrich_offline(mut raw_args: impl Iterator<Item = String>) -> i32 {
    let mut db_path: Option<PathBuf> = None;
    let mut postgres_url: Option<String> = None;
    let mut static_dir: Option<PathBuf> = None;
    let mut limit: Option<usize> = None;
    let mut online = false;
    let mut dry_run = false;

    while let Some(arg) = raw_args.next() {
        match arg.as_str() {
            "--db" | "--db-path" => db_path = raw_args.next().map(PathBuf::from),
            "--postgres-url" => postgres_url = raw_args.next(),
            "--static-dir" => static_dir = raw_args.next().map(PathBuf::from),
            "--limit" => {
                limit = raw_args.next().and_then(|v| v.trim().parse::<usize>().ok());
            }
            "--online" => online = true,
            "--dry-run" => dry_run = true,
            _ => {}
        }
    }

    let (db, db_label) = match open_subcommand_db(
        postgres_url.as_deref(),
        db_path,
        "Uso: capiba-etl re-enrich-offline (--db <path> | --postgres-url <url>) --static-dir <dir> [--limit <N>] [--online] [--dry-run]",
    ) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let stat = static_dir.unwrap_or_else(|| EtlOptions::default().static_dir);
    emit_json_result(
        re_enrich_offline_db(&db, &db_label, &stat, limit, online, dry_run).await,
        "Erro ao executar re-enrich-offline",
    )
}

fn run_dedupe_indicators(mut raw_args: impl Iterator<Item = String>) -> i32 {
    let mut db_path: Option<PathBuf> = None;
    let mut postgres_url: Option<String> = None;
    let mut dry_run = false;

    while let Some(arg) = raw_args.next() {
        match arg.as_str() {
            "--db" | "--db-path" => db_path = raw_args.next().map(PathBuf::from),
            "--postgres-url" => postgres_url = raw_args.next(),
            "--dry-run" => dry_run = true,
            _ => {}
        }
    }

    let (db, db_label) = match open_subcommand_db(
        postgres_url.as_deref(),
        db_path,
        "Uso: capiba-etl dedupe-indicators (--db <path> | --postgres-url <url>) [--dry-run]",
    ) {
        Ok(v) => v,
        Err(code) => return code,
    };
    emit_json_result(
        dedupe_indicators_db(&db, &db_label, dry_run),
        "Erro ao executar dedupe-indicators",
    )
}

async fn run_sync_hero_bank(mut raw_args: impl Iterator<Item = String>) -> i32 {
    let mut output_dir = PathBuf::from("web/assets/hero");
    while let Some(arg) = raw_args.next() {
        match arg.as_str() {
            "--output" | "--out-dir" => {
                if let Some(v) = raw_args.next() {
                    output_dir = PathBuf::from(v);
                }
            }
            "--capitals" => {}
            _ => {}
        }
    }
    emit_json_result(
        sync_capitals_hero_bank(&output_dir).await,
        "Erro ao sincronizar banco curado hero",
    )
}

/// Checks if `argv[1]` matches one of the 6 positional subcommands and executes it if so.
pub async fn handle_subcommand() -> Option<i32> {
    let mut raw_args = std::env::args().skip(1).peekable();
    let first = raw_args.peek()?.clone();
    if !matches!(
        first.as_str(),
        "purge-synthetic"
            | "migrate-identity"
            | "sync-tse-dump"
            | "re-enrich-offline"
            | "sync-hero-bank"
            | "dedupe-indicators"
    ) {
        return None;
    }
    let cmd = raw_args.next()?;
    let code = match cmd.as_str() {
        "purge-synthetic" | "migrate-identity" => run_purge_or_migrate(&cmd, raw_args),
        "sync-tse-dump" => run_sync_tse_dump(raw_args),
        "re-enrich-offline" => run_re_enrich_offline(raw_args).await,
        "dedupe-indicators" => run_dedupe_indicators(raw_args),
        "sync-hero-bank" => run_sync_hero_bank(raw_args).await,
        _ => return None,
    };
    Some(code)
}
