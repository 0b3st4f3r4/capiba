#![forbid(unsafe_code)]

//! Estado compartilhado da aplicação (`AppState`), executor bloqueante de SQLite (`run_db`)
//! e utilitários de autenticação por token Bearer.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::http::HeaderMap;
use capiba_etl::brazil::{ensure_national_foundation, seed_fallback_municipalities_catalog};
use capiba_store::auth_repo::{CitizenAccount, ProfileUpdatePolicy, get_citizen_by_token};
use capiba_store::db::{
    Connection, init_identity_schema, init_schema, open_connection, open_identity_connection,
};
use capiba_store::env_file::EnvSource;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::pqc::HybridKeypair;

use crate::error::{ApiError, ApiResult};
use crate::scheduler::SchedulerConfig;
use crate::security::SecurityConfig;

pub const DEFAULT_DEV_SALT: &str = "capiba-dev-salt-brasil-v1";
pub const DEFAULT_DEV_IDENTITY_PEPPER: &str = "capiba-dev-identity-pepper-brasil-v1";
pub const DEFAULT_DEV_SIGNING_SEED: &str = "capiba-dev-pqc-signing-seed-brasil-v1";

#[derive(Clone)]
pub struct SearchConfig {
    pub ddg_api_url: String,
    pub deepseek_base_url: String,
    pub deepseek_model: String,
    pub deepseek_api_key: Option<String>,
    pub allow_local_llm: bool,
}

impl std::fmt::Debug for SearchConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchConfig")
            .field("ddg_api_url", &self.ddg_api_url)
            .field("deepseek_base_url", &self.deepseek_base_url)
            .field("deepseek_model", &self.deepseek_model)
            .field(
                "deepseek_api_key",
                &self.deepseek_api_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            ddg_api_url: String::from("https://api.duckduckgo.com"),
            deepseek_base_url: String::from("https://api.deepseek.com"),
            deepseek_model: String::from("deepseek-chat"),
            deepseek_api_key: None,
            allow_local_llm: false,
        }
    }
}

impl SearchConfig {
    pub fn from_env_source(env: &EnvSource) -> Self {
        let ddg_api_url = env
            .get("CAPIBA_DDG_API_URL")
            .unwrap_or_else(|| String::from("https://api.duckduckgo.com"));
        let deepseek_base_url = env
            .get("CAPIBA_DEEPSEEK_BASE_URL")
            .unwrap_or_else(|| String::from("https://api.deepseek.com"));
        let deepseek_model = env
            .get("CAPIBA_DEEPSEEK_MODEL")
            .unwrap_or_else(|| String::from("deepseek-chat"));
        let deepseek_api_key = env
            .get("CAPIBA_DEEPSEEK_API_KEY")
            .or_else(|| env.get("DEEPSEEK_API_KEY"));
        let allow_local_llm = env.get_bool("CAPIBA_ALLOW_LOCAL_LLM", false);

        Self {
            ddg_api_url,
            deepseek_base_url,
            deepseek_model,
            deepseek_api_key,
            allow_local_llm,
        }
    }

    pub fn from_env() -> Self {
        Self::from_env_source(&EnvSource::load_default())
    }
}

pub fn default_identity_db_path(db_path: &Path) -> PathBuf {
    if db_path.to_str() == Some(":memory:") {
        PathBuf::from(":memory:")
    } else {
        db_path.with_file_name("capiba_identity.db")
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db_path: PathBuf,
    pub identity_db_path: PathBuf,
    pub static_data_dir: PathBuf,
    pub web_dir: PathBuf,
    pub salt: String,
    pub identity_pepper: String,
    pub operator_public_keys_hex: Vec<String>,
    pub keypair: Arc<HybridKeypair>,
    pub security: SecurityConfig,
    pub scheduler: SchedulerConfig,
    pub search: SearchConfig,
    pub profile_update_policy: ProfileUpdatePolicy,
}

impl AppState {
    pub fn from_env() -> StoreResult<Self> {
        Self::from_env_source(&EnvSource::load_default())
    }

    pub fn from_env_file(path: &Path) -> StoreResult<Self> {
        Self::from_env_source(&EnvSource::from_file(path))
    }

    pub fn from_env_source(env: &EnvSource) -> StoreResult<Self> {
        let db_path = env
            .get("CAPIBA_DB_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("data/capiba_brasil.db"));
        let identity_db_path = env
            .get("CAPIBA_IDENTITY_DB_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| default_identity_db_path(&db_path));
        let static_data_dir = env
            .get("CAPIBA_STATIC_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("data/static"));
        let web_dir = env
            .get("CAPIBA_WEB_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("web"));
        let salt = env
            .get("CAPIBA_SALT")
            .unwrap_or_else(|| String::from(DEFAULT_DEV_SALT));
        let identity_pepper = env
            .get("CAPIBA_IDENTITY_PEPPER")
            .unwrap_or_else(|| salt.clone());
        let signing_seed = env
            .get("CAPIBA_SIGNING_SEED")
            .unwrap_or_else(|| String::from(DEFAULT_DEV_SIGNING_SEED));
        let operator_public_keys_hex: Vec<String> = env
            .get("CAPIBA_OPERATOR_PUBKEYS")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let mut state = Self::new_with_identity(
            db_path,
            identity_db_path,
            static_data_dir,
            web_dir,
            salt,
            identity_pepper,
            &signing_seed,
        )?;
        state.operator_public_keys_hex = operator_public_keys_hex;
        state.security = SecurityConfig::from_env_source(env);
        state.scheduler = SchedulerConfig::from_env_source(env);
        state.search = SearchConfig::from_env_source(env);
        state.profile_update_policy = ProfileUpdatePolicy::from_env_source(env);
        Ok(state)
    }

    pub fn new(
        db_path: PathBuf,
        static_data_dir: PathBuf,
        web_dir: PathBuf,
        salt: String,
        signing_seed: &str,
    ) -> StoreResult<Self> {
        let identity_db_path = default_identity_db_path(&db_path);
        let identity_pepper = salt.clone();
        Self::new_with_identity(
            db_path,
            identity_db_path,
            static_data_dir,
            web_dir,
            salt,
            identity_pepper,
            signing_seed,
        )
    }

    pub fn new_with_identity(
        db_path: PathBuf,
        identity_db_path: PathBuf,
        static_data_dir: PathBuf,
        web_dir: PathBuf,
        salt: String,
        identity_pepper: String,
        signing_seed: &str,
    ) -> StoreResult<Self> {
        let conn = open_connection(&db_path)?;
        init_schema(&conn)?;
        ensure_national_foundation(&conn)?;
        seed_fallback_municipalities_catalog(&conn)?;

        let id_conn = open_identity_connection(&identity_db_path)?;
        init_identity_schema(&id_conn)?;

        let keypair = Arc::new(HybridKeypair::from_seed_material(signing_seed)?);
        Ok(Self {
            db_path,
            identity_db_path,
            static_data_dir,
            web_dir,
            salt,
            identity_pepper,
            operator_public_keys_hex: Vec::new(),
            keypair,
            security: SecurityConfig::default(),
            scheduler: SchedulerConfig::default(),
            search: SearchConfig::default(),
            profile_update_policy: ProfileUpdatePolicy::default(),
        })
    }
}

pub async fn run_db<T, F>(state: &AppState, f: F) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> StoreResult<T> + Send + 'static,
{
    let db_path = state.db_path.clone();
    tokio::task::spawn_blocking(move || {
        let mut conn = open_connection(&db_path)?;
        f(&mut conn)
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))?
    .map_err(ApiError)
}

pub async fn run_identity_db<T, F>(state: &AppState, f: F) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> StoreResult<T> + Send + 'static,
{
    let id_path = state.identity_db_path.clone();
    tokio::task::spawn_blocking(move || {
        let mut id_conn = open_identity_connection(&id_path)?;
        f(&mut id_conn)
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))?
    .map_err(ApiError)
}

pub async fn run_dual_db<T, F>(state: &AppState, f: F) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection, &mut Connection) -> StoreResult<T> + Send + 'static,
{
    let id_path = state.identity_db_path.clone();
    let pub_path = state.db_path.clone();
    tokio::task::spawn_blocking(move || {
        let mut id_conn = open_identity_connection(&id_path)?;
        let mut pub_conn = open_connection(&pub_path)?;
        f(&mut id_conn, &mut pub_conn)
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))?
    .map_err(ApiError)
}

/// Extrai token de sessão priorizando cookie `capiba_session=...` e fazendo fallback para `Authorization: Bearer ...`.
pub fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    for raw_cookie in headers.get_all("cookie") {
        if let Ok(cookie_str) = raw_cookie.to_str() {
            for part in cookie_str.split(';') {
                let trimmed = part.trim();
                if let Some((name, val)) = trimmed.split_once('=')
                    && name.trim() == "capiba_session"
                {
                    let tok = val.trim();
                    if !tok.is_empty() {
                        return Some(tok.to_owned());
                    }
                }
            }
        }
    }
    extract_bearer_token(headers)
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get("authorization")?.to_str().ok()?.trim();
    if let Some(rest) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
    {
        let tok = rest.trim();
        if !tok.is_empty() {
            return Some(tok.to_owned());
        }
    }
    None
}

pub fn require_citizen_sync(conn: &Connection, token: Option<&str>) -> StoreResult<CitizenAccount> {
    let Some(tok) = token else {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from(
                "Autenticação obrigatória: faça login com CPF único para executar esta ação.",
            ),
        });
    };
    let Some(acc) = get_citizen_by_token(conn, tok)? else {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Sessão inválida ou expirada. Faça login novamente."),
        });
    };
    Ok(acc)
}
