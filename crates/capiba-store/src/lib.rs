#![forbid(unsafe_code)]

//! Persistence layer (`sqlite` WAL mode and/or `postgres`), hybrid PQC cryptography (`ed25519+ml-dsa-65`)
//! + Argon2id, and Capiba domain repositories.

#[cfg(not(any(feature = "sqlite", feature = "postgres")))]
compile_error!(
    "capiba-store requires at least one database backend feature: `sqlite` or `postgres`."
);

pub mod algedonia_repo;
pub mod auth_repo;
pub mod capital_repo;
pub mod comparison_repo;
pub mod conformance;
pub mod db;
pub mod env_file;
pub mod error;
pub mod federation_sync_repo;
pub mod geo_repo;
pub mod ledger_repo;
pub mod migrations;
pub mod notifications_repo;
pub mod official_index;
pub mod policy_config;
pub mod ports;
#[cfg(feature = "postgres")]
pub mod postgres_adapter;
pub mod pqc;
pub mod regional_repo;
pub mod reputation_repo;
pub mod routing_repo;
pub mod safe_channel_repo;
pub mod sql_db;
#[cfg(feature = "sqlite")]
pub mod sqlite_adapter;
pub mod territory_repo;
pub mod vault_repo;

#[cfg(all(test, feature = "postgres"))]
pub(crate) fn pg_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[cfg(all(test, feature = "sqlite"))]
#[path = "lib_tests.rs"]
mod tests;
