#![forbid(unsafe_code)]

//! Estado compartilhado da aplicação (`AppState`), executor bloqueante de SQLite (`run_db`)
//! e utilitários de autenticação por token Bearer.

use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use axum::http::HeaderMap;
use capiba_core::sha256::hmac_sha256;
use capiba_etl::brazil::{ensure_national_foundation, seed_fallback_municipalities_catalog};
use capiba_federation::{
    CustodyHeads, CustodyLedger, FederationError, GuardianNodeInfo, HyParViewOverlay,
    LockFreeMetrics, SingleUseNonceStore, SolarWatchdogConfig, SolarWatchdogEngine,
};
use capiba_store::auth_repo::{CitizenAccount, ProfileUpdatePolicy, get_citizen_by_token};
use capiba_store::db::{
    Connection, init_identity_schema, init_schema, open_connection, open_identity_connection,
};
use capiba_store::env_file::EnvSource;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::pqc::HybridKeypair;

use crate::email::EmailConfig;
use crate::error::{ApiError, ApiResult};
use crate::govbr::GovBrConfig;
use crate::llm::LlmProvider;
use crate::scheduler::SchedulerConfig;
use crate::security::SecurityConfig;

pub const DEFAULT_DEV_SALT: &str = "capiba-dev-salt-brasil-v1";
pub const DEFAULT_DEV_IDENTITY_PEPPER: &str = "capiba-dev-identity-pepper-brasil-v1";
pub const DEFAULT_DEV_SIGNING_SEED: &str = "capiba-dev-pqc-signing-seed-brasil-v1";

#[derive(Clone)]
pub struct SearchConfig {
    pub ddg_api_url: String,
    pub llm_provider: LlmProvider,
    pub deepseek_base_url: String,
    pub deepseek_model: String,
    pub deepseek_api_key: Option<String>,
    pub allow_local_llm: bool,
    pub online_server_override: Option<bool>,
}

impl std::fmt::Debug for SearchConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchConfig")
            .field("ddg_api_url", &self.ddg_api_url)
            .field("llm_provider", &self.llm_provider)
            .field("deepseek_base_url", &self.deepseek_base_url)
            .field("deepseek_model", &self.deepseek_model)
            .field(
                "deepseek_api_key",
                &self.deepseek_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("allow_local_llm", &self.allow_local_llm)
            .field("online_server_override", &self.online_server_override)
            .finish()
    }
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            ddg_api_url: String::from("https://api.duckduckgo.com"),
            llm_provider: LlmProvider::DeepSeek,
            deepseek_base_url: String::from(LlmProvider::DeepSeek.default_base_url()),
            deepseek_model: String::from(LlmProvider::DeepSeek.default_model()),
            deepseek_api_key: None,
            allow_local_llm: false,
            online_server_override: None,
        }
    }
}

fn provider_api_key_from_env(env: &EnvSource, provider: LlmProvider) -> Option<String> {
    env.get("CAPIBA_LLM_API_KEY").or_else(|| match provider {
        LlmProvider::DeepSeek => env
            .get("CAPIBA_DEEPSEEK_API_KEY")
            .or_else(|| env.get("DEEPSEEK_API_KEY")),
        LlmProvider::OpenAi => env.get("OPENAI_API_KEY"),
        LlmProvider::Anthropic => env.get("ANTHROPIC_API_KEY"),
        LlmProvider::Gemini => env.get("GEMINI_API_KEY").or_else(|| env.get("GOOGLE_API_KEY")),
        LlmProvider::OpenRouter => env.get("OPENROUTER_API_KEY"),
        LlmProvider::Groq => env.get("GROQ_API_KEY"),
        LlmProvider::Mistral => env.get("MISTRAL_API_KEY"),
        LlmProvider::Xai => env.get("XAI_API_KEY"),
        LlmProvider::Ollama | LlmProvider::LmStudio | LlmProvider::OpenAiCompatible => None,
    })
}

fn provider_base_url_from_env(env: &EnvSource, provider: LlmProvider) -> String {
    let specific = match provider {
        LlmProvider::DeepSeek => env.get("CAPIBA_DEEPSEEK_BASE_URL"),
        LlmProvider::OpenAi => env.get("OPENAI_BASE_URL"),
        LlmProvider::Anthropic => env.get("ANTHROPIC_BASE_URL"),
        LlmProvider::Gemini => env.get("GEMINI_BASE_URL"),
        LlmProvider::OpenRouter => env.get("OPENROUTER_BASE_URL"),
        LlmProvider::Groq => env.get("GROQ_BASE_URL"),
        LlmProvider::Mistral => env.get("MISTRAL_BASE_URL"),
        LlmProvider::Xai => env.get("XAI_BASE_URL"),
        LlmProvider::Ollama => env
            .get("CAPIBA_OLLAMA_BASE_URL")
            .or_else(|| env.get("OLLAMA_HOST")),
        LlmProvider::LmStudio => env.get("CAPIBA_LMSTUDIO_BASE_URL"),
        LlmProvider::OpenAiCompatible => None,
    };
    let resolved = specific
        .or_else(|| env.get("CAPIBA_LLM_BASE_URL"))
        .unwrap_or_else(|| String::from(provider.default_base_url()));
    resolved.trim_end_matches('/').to_owned()
}

fn provider_model_from_env(env: &EnvSource, provider: LlmProvider) -> String {
    let specific = match provider {
        LlmProvider::DeepSeek => env.get("CAPIBA_DEEPSEEK_MODEL"),
        LlmProvider::OpenAi => env.get("OPENAI_MODEL"),
        LlmProvider::Anthropic => env.get("ANTHROPIC_MODEL"),
        LlmProvider::Gemini => env.get("GEMINI_MODEL"),
        LlmProvider::OpenRouter => env.get("OPENROUTER_MODEL"),
        LlmProvider::Groq => env.get("GROQ_MODEL"),
        LlmProvider::Mistral => env.get("MISTRAL_MODEL"),
        LlmProvider::Xai => env.get("XAI_MODEL"),
        LlmProvider::Ollama => env.get("CAPIBA_OLLAMA_MODEL"),
        LlmProvider::LmStudio => env.get("CAPIBA_LMSTUDIO_MODEL"),
        LlmProvider::OpenAiCompatible => None,
    };
    specific
        .or_else(|| env.get("CAPIBA_LLM_MODEL"))
        .unwrap_or_else(|| String::from(provider.default_model()))
}

fn parse_optional_bool(env: &EnvSource, key: &str) -> Option<bool> {
    env.get(key)
        .and_then(|v| match v.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        })
}

impl SearchConfig {
    pub fn is_server_ai_configured(&self) -> bool {
        self.deepseek_api_key.is_some() || (self.llm_provider.local_only() && self.allow_local_llm)
    }

    pub fn from_env_source(env: &EnvSource) -> Self {
        let ddg_api_url = env
            .get("CAPIBA_DDG_API_URL")
            .unwrap_or_else(|| String::from("https://api.duckduckgo.com"));
        let allow_local_llm = env.get_bool("CAPIBA_ALLOW_LOCAL_LLM", false);
        let online_server_override = parse_optional_bool(env, "CAPIBA_ONLINE_SERVER");

        let explicit_provider = env
            .get("CAPIBA_LLM_PROVIDER")
            .and_then(|raw| LlmProvider::parse(&raw));

        let (llm_provider, deepseek_api_key) = if let Some(provider) = explicit_provider {
            let key = provider_api_key_from_env(env, provider);
            (provider, key)
        } else if let Some(k) = env
            .get("CAPIBA_DEEPSEEK_API_KEY")
            .or_else(|| env.get("DEEPSEEK_API_KEY"))
        {
            (LlmProvider::DeepSeek, Some(k))
        } else if let Some(k) = env.get("OPENAI_API_KEY") {
            (LlmProvider::OpenAi, Some(k))
        } else if let Some(k) = env.get("ANTHROPIC_API_KEY") {
            (LlmProvider::Anthropic, Some(k))
        } else if let Some(k) = env
            .get("GEMINI_API_KEY")
            .or_else(|| env.get("GOOGLE_API_KEY"))
        {
            (LlmProvider::Gemini, Some(k))
        } else if let Some(k) = env.get("OPENROUTER_API_KEY") {
            (LlmProvider::OpenRouter, Some(k))
        } else if let Some(k) = env.get("GROQ_API_KEY") {
            (LlmProvider::Groq, Some(k))
        } else if let Some(k) = env.get("MISTRAL_API_KEY") {
            (LlmProvider::Mistral, Some(k))
        } else if let Some(k) = env.get("XAI_API_KEY") {
            (LlmProvider::Xai, Some(k))
        } else if let Some(k) = env.get("CAPIBA_LLM_API_KEY") {
            let inferred = env
                .get("CAPIBA_LLM_BASE_URL")
                .and_then(|u| LlmProvider::infer_from_base_url(&u))
                .unwrap_or(LlmProvider::OpenAiCompatible);
            (inferred, Some(k))
        } else if allow_local_llm
            && (env.get("CAPIBA_OLLAMA_BASE_URL").is_some() || env.get("OLLAMA_HOST").is_some())
        {
            (LlmProvider::Ollama, None)
        } else {
            (LlmProvider::DeepSeek, None)
        };

        let deepseek_base_url = provider_base_url_from_env(env, llm_provider);
        let deepseek_model = provider_model_from_env(env, llm_provider);

        Self {
            ddg_api_url,
            llm_provider,
            deepseek_base_url,
            deepseek_model,
            deepseek_api_key,
            allow_local_llm,
            online_server_override,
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

pub fn default_custody_path(db_path: &Path) -> PathBuf {
    if db_path.to_str() == Some(":memory:") {
        std::env::temp_dir().join(format!("capiba_custody_{}.redb", std::process::id()))
    } else {
        db_path.with_file_name("capiba_custody.redb")
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FederationPeerRecord {
    pub peer_id_hex: String,
    pub endpoint_url: String,
    pub epoch: u64,
    pub ed25519_public_key_hex: String,
    pub guardian_info: Option<GuardianNodeInfo>,
    pub view: String,
}

pub struct FederationRuntime {
    pub overlay: HyParViewOverlay,
    pub nonce_store: SingleUseNonceStore,
    pub solar_watchdog: SolarWatchdogEngine,
    pub custody_ledger: CustodyLedger,
    pub metrics: LockFreeMetrics,
    pub frost_threshold: u16,
    pub frost_total_signers: u16,
    pub peers: BTreeMap<String, FederationPeerRecord>,
    pub next_proposal_id: u64,
    pub ceremony_attempts: BTreeMap<([u8; 32], [u8; 32]), u64>,
    pub ed_seed: [u8; 32],
    pub pqc_seed: [u8; 32],
}

static FEDERATION_REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<FederationRuntime>>>>> =
    OnceLock::new();

fn federation_registry() -> &'static Mutex<HashMap<PathBuf, Weak<Mutex<FederationRuntime>>>> {
    FEDERATION_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => out.push(comp),
            },
            other => out.push(other),
        }
    }
    out
}

fn normalize_custody_path(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let clean = lexical_normalize(&abs);

    let mut suffix = Vec::new();
    let mut cursor = clean.as_path();
    while !cursor.exists() {
        let Some(name) = cursor.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            break;
        };
        cursor = parent;
    }

    let mut base = std::fs::canonicalize(cursor).unwrap_or_else(|_| cursor.to_path_buf());
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    lexical_normalize(&base)
}

impl FederationRuntime {
    /// Abre ou reutiliza o `FederationRuntime` compartilhado no processo para `custody_path`,
    /// evitando contenção do lock exclusivo do `redb` entre instâncias de `AppState`.
    pub fn open_shared(custody_path: &Path, signing_seed: &str) -> StoreResult<Arc<Mutex<Self>>> {
        let key = normalize_custody_path(custody_path);
        let mut registry = federation_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        registry.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = registry.get(&key).and_then(Weak::upgrade) {
            return Ok(existing);
        }

        let runtime = Arc::new(Mutex::new(Self::open(custody_path, signing_seed)?));
        registry.insert(key, Arc::downgrade(&runtime));
        Ok(runtime)
    }

    pub fn open(custody_path: &Path, signing_seed: &str) -> StoreResult<Self> {
        if let Some(parent) = custody_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                StoreError::BadRequest(format!("Falha ao criar diretório de custódia: {e}"))
            })?;
        }
        let custody_mac_key = hmac_sha256(signing_seed.as_bytes(), b"capiba:custody-hmac:v1");
        let ed_seed = hmac_sha256(signing_seed.as_bytes(), b"capiba:ed25519:v1");
        let pqc_seed = hmac_sha256(signing_seed.as_bytes(), b"capiba:ml-dsa-65:v1");

        let custody_ledger = CustodyLedger::open_with_key(custody_path, custody_mac_key)
            .map_err(|e| StoreError::Crypto(format!("Falha ao abrir CustodyLedger: {e}")))?;
        let overlay = HyParViewOverlay::new(16, 64)
            .map_err(|e| StoreError::Crypto(format!("Falha ao inicializar HyParView: {e}")))?;
        let solar_watchdog = SolarWatchdogEngine::new(SolarWatchdogConfig::default_calibrated())
            .map_err(|e| StoreError::Crypto(format!("Falha ao inicializar SolarWatchdog: {e}")))?;

        Ok(Self {
            overlay,
            nonce_store: SingleUseNonceStore::new(),
            solar_watchdog,
            custody_ledger,
            metrics: LockFreeMetrics::new(),
            frost_threshold: 3,
            frost_total_signers: 5,
            peers: BTreeMap::new(),
            next_proposal_id: 1,
            ceremony_attempts: BTreeMap::new(),
            ed_seed,
            pqc_seed,
        })
    }

    pub fn custody_tip(&self) -> Result<(CustodyHeads, String), FederationError> {
        let heads = self.custody_ledger.heads()?;
        let tip_hash = if heads.control_active_seq == 0 {
            hex::encode([0_u8; 32])
        } else {
            let rec = self.custody_ledger.read_control(heads.control_active_seq)?;
            hex::encode(rec.seal_hash)
        };
        Ok((heads, tip_hash))
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db_path: PathBuf,
    pub identity_db_path: PathBuf,
    pub custody_path: PathBuf,
    pub static_data_dir: PathBuf,
    pub web_dir: PathBuf,
    pub salt: String,
    pub identity_pepper: String,
    pub operator_public_keys_hex: Vec<String>,
    pub keypair: Arc<HybridKeypair>,
    pub federation: Arc<Mutex<FederationRuntime>>,
    pub security: SecurityConfig,
    pub scheduler: SchedulerConfig,
    pub search: SearchConfig,
    pub profile_update_policy: ProfileUpdatePolicy,
    pub email: EmailConfig,
    pub govbr: GovBrConfig,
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
        let custody_path = env
            .get("CAPIBA_CUSTODY_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| default_custody_path(&db_path));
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

        let mut state = Self::new_with_paths(
            db_path,
            identity_db_path,
            custody_path,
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
        state.email = EmailConfig::from_env_source(env);
        state.govbr = GovBrConfig::from_env_source(env);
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
        let custody_path = default_custody_path(&db_path);
        Self::new_with_paths(
            db_path,
            identity_db_path,
            custody_path,
            static_data_dir,
            web_dir,
            salt,
            identity_pepper,
            signing_seed,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_paths(
        db_path: PathBuf,
        identity_db_path: PathBuf,
        custody_path: PathBuf,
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
        let _ = capiba_store::notifications_repo::sync_notifications_from_data(&conn, None);

        let id_conn = open_identity_connection(&identity_db_path)?;
        init_identity_schema(&id_conn)?;

        let keypair = Arc::new(HybridKeypair::from_seed_material(signing_seed)?);
        let federation = FederationRuntime::open_shared(&custody_path, signing_seed)?;
        Ok(Self {
            db_path,
            identity_db_path,
            custody_path,
            static_data_dir,
            web_dir,
            salt,
            identity_pepper,
            operator_public_keys_hex: Vec::new(),
            keypair,
            federation,
            security: SecurityConfig::default(),
            scheduler: SchedulerConfig::default(),
            search: SearchConfig::default(),
            profile_update_policy: ProfileUpdatePolicy::default(),
            email: EmailConfig::default(),
            govbr: GovBrConfig::default(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_federation_runtime_reuses_live_handle_and_releases_on_drop() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_state_redb_registry_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir tmp");

        let db_path = tmp.join("app.db");
        let static_dir = tmp.join("static");
        let web_dir = tmp.join("web");

        let state_a = AppState::new(
            db_path.clone(),
            static_dir.clone(),
            web_dir.clone(),
            String::from("salt"),
            "seed-a",
        )
        .expect("first AppState");

        let unnormalized_db = tmp.join("nested").join("..").join("app.db");
        let state_b = AppState::new(
            unnormalized_db,
            static_dir.clone(),
            web_dir.clone(),
            String::from("salt"),
            "seed-a",
        )
        .expect("second AppState on same custody_path");

        assert!(Arc::ptr_eq(&state_a.federation, &state_b.federation));
        let weak = Arc::downgrade(&state_a.federation);

        drop(state_a);
        assert!(weak.upgrade().is_some());

        drop(state_b);
        assert!(
            weak.upgrade().is_none(),
            "last AppState drop must release the FederationRuntime and redb file lock"
        );

        // Opening again after all AppState instances drop must succeed and allocate a fresh runtime.
        let state_c = AppState::new(
            db_path,
            static_dir,
            web_dir,
            String::from("salt"),
            "seed-a",
        )
        .expect("reopen after drop");
        assert!(weak.upgrade().is_none());
        drop(state_c);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
