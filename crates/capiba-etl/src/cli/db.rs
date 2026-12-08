//! Database connection helpers for the `capiba-etl` CLI (SQLite & optional PostgreSQL).

use std::path::Path;

use capiba_store::sql_db::CivicSqlDb;

/// Resolves an explicit or environment-configured PostgreSQL connection URL.
pub fn resolve_postgres_url(explicit_url: Option<&str>) -> Result<Option<String>, String> {
    if let Some(u) = explicit_url.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(u.to_owned()));
    }
    let backend = capiba_store::env_file::get_env_var("CAPIBA_OLTP_BACKEND")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let env_pg = capiba_store::env_file::get_env_var("CAPIBA_POSTGRES_URL")
        .or_else(|| capiba_store::env_file::get_env_var("CAPIBA_DATABASE_URL"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if backend == "postgres" || backend == "postgresql" {
        return env_pg.map(Some).ok_or_else(|| {
            String::from(
                "CAPIBA_OLTP_BACKEND=postgres exige --postgres-url, CAPIBA_POSTGRES_URL ou CAPIBA_DATABASE_URL definida.",
            )
        });
    }
    Ok(capiba_store::env_file::get_env_var("CAPIBA_POSTGRES_URL")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}

/// Opens the primary OLTP database (PostgreSQL if configured, otherwise SQLite at `db_path`).
pub fn open_cli_db(postgres_url: Option<&str>, db_path: &Path) -> Result<(CivicSqlDb, String), String> {
    if let Some(pg_url) = resolve_postgres_url(postgres_url)? {
        #[cfg(feature = "postgres")]
        {
            let db = CivicSqlDb::connect_postgres(&pg_url).map_err(|e| e.to_string())?;
            return Ok((db, String::from("postgres")));
        }
        #[cfg(not(feature = "postgres"))]
        {
            let _ = pg_url;
            return Err(String::from(
                "Backend PostgreSQL solicitado, mas este binário capiba-etl foi compilado sem `--features postgres`.",
            ));
        }
    }
    #[cfg(feature = "sqlite")]
    {
        let db = CivicSqlDb::open_sqlite(db_path).map_err(|e| e.to_string())?;
        Ok((db, db_path.display().to_string()))
    }
    #[cfg(not(feature = "sqlite"))]
    {
        let _ = db_path;
        Err(String::from(
            "Backend SQLite indisponível (compilado sem `--features sqlite`); informe --postgres-url ou CAPIBA_POSTGRES_URL.",
        ))
    }
}

/// Opens the identity vault database (PostgreSQL if configured, otherwise SQLite at `identity_db_path`).
pub fn open_identity_cli_db(
    identity_postgres_url: Option<&str>,
    identity_db_path: Option<&Path>,
) -> Result<(CivicSqlDb, String), String> {
    let env_id_pg = capiba_store::env_file::get_env_var("CAPIBA_IDENTITY_POSTGRES_URL")
        .or_else(|| capiba_store::env_file::get_env_var("CAPIBA_IDENTITY_DATABASE_URL"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let pg_opt = identity_postgres_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(env_id_pg);
    if let Some(pg_url) = pg_opt {
        #[cfg(feature = "postgres")]
        {
            let db = CivicSqlDb::connect_postgres(&pg_url).map_err(|e| e.to_string())?;
            return Ok((db, String::from("postgres_identity")));
        }
        #[cfg(not(feature = "postgres"))]
        {
            let _ = pg_url;
            return Err(String::from(
                "Backend PostgreSQL de identidade solicitado, mas `capiba-etl` foi compilado sem `--features postgres`.",
            ));
        }
    }
    #[cfg(feature = "sqlite")]
    {
        let Some(id_path) = identity_db_path else {
            return Err(String::from(
                "Informe --identity-db <identity_db> ou --identity-postgres-url <url>",
            ));
        };
        let id_conn =
            capiba_store::db::open_identity_connection(id_path).map_err(|e| e.to_string())?;
        let db = CivicSqlDb::from_sqlite_connection(id_conn);
        Ok((db, id_path.display().to_string()))
    }
    #[cfg(not(feature = "sqlite"))]
    {
        let _ = identity_db_path;
        Err(String::from(
            "Backend SQLite de identidade indisponível (compilado sem `--features sqlite`); informe --identity-postgres-url ou CAPIBA_IDENTITY_POSTGRES_URL.",
        ))
    }
}
