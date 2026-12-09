#![forbid(unsafe_code)]

//! Shared application state (`AppState`), SQLite/PostgreSQL backend adapters,
//! and Bearer token authentication helpers.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use axum::http::HeaderMap;
use capiba_core::policy_params::PolicyParams;
use capiba_core::sha256::{hmac_sha256, sha256};
#[cfg(feature = "sqlite")]
use capiba_etl::brazil::{ensure_national_foundation, seed_fallback_municipalities_catalog};
#[cfg(feature = "postgres")]
use capiba_etl::brazil::{ensure_national_foundation_db, seed_fallback_municipalities_catalog_db};
use capiba_federation::{
    AllostaticCareLedger, CustodyHeads, CustodyKvBackend, CustodyLedger, FederationError,
    GuardianNodeInfo, HyParViewOverlay, LockFreeMetrics, SingleUseNonceStore, SolarWatchdogConfig,
    SolarWatchdogEngine,
};
use capiba_federation::frost::{
    AnchorStoreBackendKind, HaNonceConfig, NonceStoreBackendKind, SharedNonceBackend,
};
use capiba_lakehouse::CapibaLakehouse;
use capiba_lakehouse::vector::{
    DeterministicHashEmbedder, EmbeddingPort, HttpEmbeddingAdapter, HttpEmbeddingDialect,
    resolve_local_embedding_profile,
};
use capiba_store::auth_repo::{
    CitizenAccount, ProfileUpdatePolicy, derive_identity_at_rest_key,
};
#[cfg(feature = "sqlite")]
use capiba_store::auth_repo::get_citizen_by_token;
#[cfg(feature = "sqlite")]
use capiba_store::db::{
    Connection, init_identity_schema, init_schema, open_connection, open_identity_connection,
    open_readonly_connection,
};
use capiba_store::env_file::EnvSource;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::{
    consume_frost_nonce_db, delete_frost_pending_nonce_db, frost_nonce_highest_attempt_db,
    is_frost_nonce_consumed_db, list_pqc_key_epochs_db, record_pqc_key_epoch_tx,
    store_frost_pending_nonce_db, take_frost_pending_nonce_db, utc_now_iso,
};
use capiba_store::policy_config::{LoadedPolicyParams, load_policy_params};
use capiba_store::ports::{CivicOltpStore, IdentityVaultStore, OutboxSignerContext};
#[cfg(feature = "postgres")]
use capiba_store::postgres_adapter::{PostgresCivicStore, PostgresIdentityStore};
use capiba_store::pqc::{
    HYBRID_SIGNATURE_SCHEME, HybridKeypair, HybridPublicKeyInfo, PqcKeyEpoch,
    coalesce_pqc_key_epochs, derive_custody_mac_key,
};
use capiba_store::sql_db::CivicSqlDb;
#[cfg(feature = "sqlite")]
use capiba_store::sqlite_adapter::{SqliteCivicStore, SqliteIdentityStore};

use crate::email::EmailConfig;
use crate::federation_client::FederationClientConfig;
use crate::govbr::GovBrConfig;
use crate::llm::LlmProvider;
use crate::mtls::MtlsConfig;
use crate::scheduler::SchedulerConfig;
use crate::security::{SecurityConfig, is_loopback_bind};
use crate::sql_custody::SqlCustodyBackend;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    #[default]
    Primary,
    Idp,
    ReadReplica,
    RegionalS1,
    PartnerS1,
    FrostGuardian,
    EtlWorker,
}

impl NodeRole {
    pub fn parse(raw: &str) -> StoreResult<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "" | "primary" => Ok(Self::Primary),
            "idp" => Ok(Self::Idp),
            "read_replica" | "readreplica" | "replica" => Ok(Self::ReadReplica),
            "regional_s1" | "regionals1" => Ok(Self::RegionalS1),
            "partner_s1" | "partners1" => Ok(Self::PartnerS1),
            "frost_guardian" | "frostguardian" | "guardian" => Ok(Self::FrostGuardian),
            "etl_worker" | "etlworker" | "etl" => Ok(Self::EtlWorker),
            other => Err(StoreError::BadRequest(format!(
                "CAPIBA_NODE_ROLE inválido '{other}'. Valores válidos: primary, idp, read_replica, regional_s1, partner_s1, frost_guardian, etl_worker."
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Idp => "idp",
            Self::ReadReplica => "read_replica",
            Self::RegionalS1 => "regional_s1",
            Self::PartnerS1 => "partner_s1",
            Self::FrostGuardian => "frost_guardian",
            Self::EtlWorker => "etl_worker",
        }
    }

    pub const fn has_identity_db(self) -> bool {
        matches!(self, Self::Primary | Self::Idp)
    }

    pub const fn is_read_replica(self) -> bool {
        matches!(self, Self::ReadReplica)
    }
}

pub fn parse_trusted_idp_pubkeys(raw: &str) -> StoreResult<Vec<HybridPublicKeyInfo>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        return serde_json::from_str::<Vec<HybridPublicKeyInfo>>(trimmed).map_err(|e| {
            StoreError::BadRequest(format!(
                "CAPIBA_TRUSTED_IDP_PUBKEYS JSON array inválido: {e}"
            ))
        });
    }
    if trimmed.starts_with('{') {
        let one = serde_json::from_str::<HybridPublicKeyInfo>(trimmed).map_err(|e| {
            StoreError::BadRequest(format!(
                "CAPIBA_TRUSTED_IDP_PUBKEYS JSON objeto inválido: {e}"
            ))
        })?;
        return Ok(vec![one]);
    }

    let mut out = Vec::new();
    for entry in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = entry.split(':').map(str::trim).collect();
        let (ed_hex, pqc_hex) = match parts.as_slice() {
            [ed, pqc] => (*ed, *pqc),
            [_fp, ed, pqc] => (*ed, *pqc),
            _ => {
                return Err(StoreError::BadRequest(String::from(
                    "CAPIBA_TRUSTED_IDP_PUBKEYS inválido: use JSON ou '<ed25519_hex>:<ml_dsa_65_hex>' separados por vírgula.",
                )));
            }
        };
        let ed_bytes = hex::decode(ed_hex).map_err(|e| {
            StoreError::BadRequest(format!("ed25519 hex inválido em CAPIBA_TRUSTED_IDP_PUBKEYS: {e}"))
        })?;
        let pqc_bytes = hex::decode(pqc_hex).map_err(|e| {
            StoreError::BadRequest(format!("ml-dsa-65 hex inválido em CAPIBA_TRUSTED_IDP_PUBKEYS: {e}"))
        })?;
        let mut fp_input = Vec::with_capacity(ed_bytes.len() + pqc_bytes.len());
        fp_input.extend_from_slice(&ed_bytes);
        fp_input.extend_from_slice(&pqc_bytes);
        out.push(HybridPublicKeyInfo {
            signature_scheme: String::from(HYBRID_SIGNATURE_SCHEME),
            ed25519_public_key_hex: hex::encode(&ed_bytes),
            ml_dsa_65_public_key_hex: hex::encode(&pqc_bytes),
            key_fingerprint_sha256: hex::encode(sha256(&fp_input)),
        });
    }
    Ok(out)
}

pub const DEFAULT_DEV_SALT: &str = "capiba-dev-salt-brasil-v1";
pub const DEFAULT_DEV_IDENTITY_PEPPER: &str = "capiba-dev-identity-pepper-brasil-v1";
pub const DEFAULT_DEV_SIGNING_SEED: &str = "capiba-dev-pqc-signing-seed-brasil-v1";

fn is_weak_or_placeholder_secret(val: &str, default_val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() < 16 || trimmed == default_val {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("change-me") || lower.contains("replace-with")
}

#[derive(Clone)]
pub struct SearchConfig {
    pub ddg_api_url: String,
    pub llm_provider: LlmProvider,
    pub deepseek_base_url: String,
    pub deepseek_model: String,
    pub deepseek_api_key: Option<String>,
    pub allow_local_llm: bool,
    pub online_server_override: Option<bool>,
    pub bind_is_non_loopback: bool,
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
            .field("bind_is_non_loopback", &self.bind_is_non_loopback)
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
            bind_is_non_loopback: false,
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
        let bind_is_non_loopback = env
            .get("CAPIBA_BIND")
            .is_some_and(|bind| !is_loopback_bind(&bind));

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
            bind_is_non_loopback,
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

pub const MAX_CARE_LEDGER_KEYS: usize = 256;
pub const MAX_CARE_LEDGER_KEY_LEN: usize = 128;
pub const MAX_CEREMONY_ATTEMPT_CACHE: usize = 4096;

pub struct FederationRuntime {
    pub overlay: HyParViewOverlay,
    pub nonce_store: SingleUseNonceStore,
    pub solar_watchdog: SolarWatchdogEngine,
    pub custody_ledger: Arc<CustodyLedger>,
    pub care_ledger: AllostaticCareLedger,
    pub care_ledgers: BTreeMap<String, AllostaticCareLedger>,
    pub last_halt_was_survival_and_gov: bool,
    pub metrics: Arc<LockFreeMetrics>,
    pub frost_threshold: u16,
    pub frost_total_signers: u16,
    pub peers: BTreeMap<String, FederationPeerRecord>,
    pub next_proposal_id: u64,
    pub ceremony_attempts: BTreeMap<([u8; 32], [u8; 32]), u64>,
    pub ceremony_attempt_order: VecDeque<([u8; 32], [u8; 32])>,
    pub in_flight_ceremonies: BTreeSet<([u8; 32], [u8; 32], u64)>,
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
    /// Opens or reuses the process-shared `FederationRuntime` for `custody_path`,
    /// avoiding exclusive `redb` lock contention across `AppState` instances.
    pub fn open_shared(custody_path: &Path, signing_seed: &str) -> StoreResult<Arc<Mutex<Self>>> {
        Self::open_shared_with_mac_key(custody_path, signing_seed, None)
    }

    /// Opens or reuses the process-shared `FederationRuntime` using an explicit
    /// `CAPIBA_CUSTODY_MAC_KEY` decoupled from `CAPIBA_SIGNING_SEED` when provided.
    pub fn open_shared_with_mac_key(
        custody_path: &Path,
        signing_seed: &str,
        custody_mac_secret: Option<&str>,
    ) -> StoreResult<Arc<Mutex<Self>>> {
        let key = normalize_custody_path(custody_path);
        let mut registry = federation_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        registry.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = registry.get(&key).and_then(Weak::upgrade) {
            return Ok(existing);
        }

        let runtime = Arc::new(Mutex::new(Self::open_with_mac_key(
            custody_path,
            signing_seed,
            custody_mac_secret,
        )?));
        registry.insert(key, Arc::downgrade(&runtime));
        Ok(runtime)
    }

    /// Opens a `FederationRuntime` over local `redb` storage at `custody_path`.
    pub fn open(custody_path: &Path, signing_seed: &str) -> StoreResult<Self> {
        Self::open_with_mac_key(custody_path, signing_seed, None)
    }

    /// Opens a `FederationRuntime` over local `redb` storage with an optional independent MAC key.
    pub fn open_with_mac_key(
        custody_path: &Path,
        signing_seed: &str,
        custody_mac_secret: Option<&str>,
    ) -> StoreResult<Self> {
        if let Some(parent) = custody_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                StoreError::BadRequest(format!("Falha ao criar diretório de custódia: {e}"))
            })?;
        }
        let backend = Arc::new(
            capiba_federation::RedbCustodyBackend::open(custody_path)
                .map_err(|e| StoreError::Crypto(format!("Falha ao abrir RedbCustodyBackend: {e}")))?,
        );
        Self::open_with_backend_and_mac_key(backend, signing_seed, custody_mac_secret)
    }

    /// Opens a `FederationRuntime` over any pluggable [`CustodyKvBackend`] (`redb`, PostgreSQL, etc.).
    pub fn open_with_backend(
        backend: Arc<dyn CustodyKvBackend>,
        signing_seed: &str,
    ) -> StoreResult<Self> {
        Self::open_with_backend_and_mac_key(backend, signing_seed, None)
    }

    /// Opens a `FederationRuntime` over any pluggable [`CustodyKvBackend`] using an independent
    /// `CAPIBA_CUSTODY_MAC_KEY` when provided, or a segregated dev/test fallback with explicit warning.
    pub fn open_with_backend_and_mac_key(
        backend: Arc<dyn CustodyKvBackend>,
        signing_seed: &str,
        custody_mac_secret: Option<&str>,
    ) -> StoreResult<Self> {
        let clean_mac_secret = custody_mac_secret
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if clean_mac_secret.is_none() {
            tracing::warn!(
                "CAPIBA_CUSTODY_MAC_KEY ausente; usando derivação segregada apenas dev/test — configure CAPIBA_CUSTODY_MAC_KEY independente em produção para rotacionar CAPIBA_SIGNING_SEED sem invalidar a custódia."
            );
        }
        let custody_mac_key =
            derive_custody_mac_key(clean_mac_secret.map(str::as_bytes), signing_seed);
        let ed_seed = hmac_sha256(signing_seed.as_bytes(), b"capiba:ed25519:v1");
        let pqc_seed = hmac_sha256(signing_seed.as_bytes(), b"capiba:ml-dsa-65:v1");

        let metrics = Arc::new(LockFreeMetrics::new());
        let custody_ledger = Arc::new(
            CustodyLedger::open_with_backend(backend, custody_mac_key)
                .map_err(|e| StoreError::Crypto(format!("Falha ao abrir CustodyLedger: {e}")))?,
        );
        let overlay = HyParViewOverlay::new(16, 64)
            .map_err(|e| StoreError::Crypto(format!("Falha ao inicializar HyParView: {e}")))?;
        let solar_watchdog = SolarWatchdogEngine::new_hydrated_from_custody(
            SolarWatchdogConfig::default_calibrated(),
            custody_ledger.as_ref(),
            &metrics,
        )
        .map_err(|e| StoreError::Crypto(format!("Falha ao inicializar SolarWatchdog: {e}")))?;
        let mut care_ledgers = AllostaticCareLedger::load_all_from_custody(custody_ledger.as_ref())
            .map_err(|e| StoreError::Crypto(format!("Falha ao hidratar AllostaticCareLedger: {e}")))?;
        let care_ledger = *care_ledgers
            .entry(String::from("default"))
            .or_insert_with(|| AllostaticCareLedger::new(1_000_000));

        Ok(Self {
            overlay,
            nonce_store: SingleUseNonceStore::new(),
            solar_watchdog,
            custody_ledger,
            care_ledger,
            care_ledgers,
            last_halt_was_survival_and_gov: false,
            metrics,
            frost_threshold: 3,
            frost_total_signers: 5,
            peers: BTreeMap::new(),
            next_proposal_id: 1,
            ceremony_attempts: BTreeMap::new(),
            ceremony_attempt_order: VecDeque::new(),
            in_flight_ceremonies: BTreeSet::new(),
            ed_seed,
            pqc_seed,
        })
    }

    pub fn any_care_floor_breached(&self, floor_threshold: u64) -> bool {
        self.care_ledgers
            .values()
            .any(|l| l.vital_floor_breached(floor_threshold))
            || self.care_ledger.vital_floor_breached(floor_threshold)
    }

    pub fn breached_care_keys_count(&self, floor_threshold: u64) -> usize {
        self.care_ledgers
            .values()
            .filter(|l| l.vital_floor_breached(floor_threshold))
            .count()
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

    pub fn record_ceremony_attempt(&mut self, pair: ([u8; 32], [u8; 32]), attempt: u64) {
        if let Some(prev) = self.ceremony_attempts.get_mut(&pair) {
            *prev = (*prev).max(attempt);
            return;
        }
        while self.ceremony_attempts.len() >= MAX_CEREMONY_ATTEMPT_CACHE {
            if let Some(oldest) = self.ceremony_attempt_order.pop_front() {
                self.ceremony_attempts.remove(&oldest);
            } else if self.ceremony_attempts.pop_first().is_none() {
                break;
            }
        }
        self.ceremony_attempts.insert(pair, attempt);
        self.ceremony_attempt_order.push_back(pair);
        if self.ceremony_attempt_order.len() >= MAX_CEREMONY_ATTEMPT_CACHE * 2 {
            let live = &self.ceremony_attempts;
            self.ceremony_attempt_order.retain(|k| live.contains_key(k));
        }
    }
}

impl Drop for FederationRuntime {
    fn drop(&mut self) {
        self.ed_seed.zeroize();
        self.pqc_seed.zeroize();
    }
}

/// Process-local keyed async lock pool scoped to an [`AppState`] instance.
#[derive(Clone, Default)]
pub struct KeyedAsyncLockPool {
    locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

impl KeyedAsyncLockPool {
    pub fn lock_for(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self
            .locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() > 2048 {
            guard.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        guard
            .entry(key.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }
}

/// Non-secret runtime feature flags and CA cert paths injected into [`AppState`] at startup.
#[derive(Debug, Clone)]
pub struct AppRuntimeFlags {
    pub osc_vigil_tick_secs: i64,
    pub geojson_on_demand_enrich: bool,
    pub hero_remote_fetch: bool,
    pub wiki_remote_fetch: bool,
    pub extra_ca_cert_paths: Vec<PathBuf>,
}

impl Default for AppRuntimeFlags {
    fn default() -> Self {
        Self {
            osc_vigil_tick_secs: 86_400,
            geojson_on_demand_enrich: true,
            hero_remote_fetch: true,
            wiki_remote_fetch: true,
            extra_ca_cert_paths: Vec::new(),
        }
    }
}

impl AppRuntimeFlags {
    pub fn from_env_source(env: &EnvSource) -> Self {
        let osc_vigil_tick_secs = env
            .get("CAPIBA_OSC_VIGIL_TICK_SECS")
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(86_400);
        Self {
            osc_vigil_tick_secs,
            geojson_on_demand_enrich: env.get_bool("CAPIBA_GEOJSON_ON_DEMAND_ENRICH", true),
            hero_remote_fetch: env.get_bool("CAPIBA_HERO_REMOTE_FETCH", true),
            wiki_remote_fetch: env.get_bool("CAPIBA_WIKI_REMOTE_FETCH", true),
            extra_ca_cert_paths: capiba_etl::common::http::resolve_ca_cert_paths(env),
        }
    }
}

#[derive(Clone)]
pub struct AppState(Arc<AppStateInner>);

impl std::ops::Deref for AppState {
    type Target = AppStateInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for AppState {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.0)
    }
}

/// Persistent SQLite/PostgreSQL [`SharedNonceBackend`] backed by `frost_consumed_nonces`
/// and `frost_pending_nonces` via [`CivicSqlDb`].
pub struct SqlNonceBackend {
    db: CivicSqlDb,
}

impl SqlNonceBackend {
    pub fn new(db: CivicSqlDb) -> StoreResult<Self> {
        if !db.is_read_only() && !db.is_postgres() {
            db.execute(
                "CREATE TABLE IF NOT EXISTS frost_consumed_nonces (
                    nonce_consumption_id_hex TEXT PRIMARY KEY,
                    ceremony_id_hex TEXT,
                    assembly_id_hex TEXT NOT NULL,
                    ucan_cid_hex TEXT NOT NULL,
                    attempt INTEGER NOT NULL CHECK (attempt >= 1),
                    guardian_id INTEGER NOT NULL DEFAULT 0,
                    consumed_at TEXT NOT NULL
                )",
                &[],
            )?;
            db.execute(
                "CREATE TABLE IF NOT EXISTS frost_pending_nonces (
                    ceremony_id_hex TEXT NOT NULL,
                    guardian_id INTEGER NOT NULL,
                    assembly_id_hex TEXT NOT NULL,
                    ucan_cid_hex TEXT NOT NULL,
                    attempt INTEGER NOT NULL CHECK (attempt >= 1),
                    sealed_nonce_hex TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (ceremony_id_hex, guardian_id)
                )",
                &[],
            )?;
        }
        Ok(Self { db })
    }
}

impl SharedNonceBackend for SqlNonceBackend {
    fn consume_frost_nonce(
        &self,
        nonce_consumption_id_hex: &str,
        ceremony_id_hex: Option<&str>,
        assembly_id_hex: &str,
        ucan_cid_hex: &str,
        attempt: u64,
        guardian_id: u16,
    ) -> Result<bool, FederationError> {
        consume_frost_nonce_db(
            &self.db,
            nonce_consumption_id_hex,
            ceremony_id_hex,
            assembly_id_hex,
            ucan_cid_hex,
            attempt,
            guardian_id,
        )
        .map_err(|e| FederationError::FrostProtocol(e.to_string()))
    }

    fn is_nonce_consumed(&self, nonce_consumption_id_hex: &str) -> Result<bool, FederationError> {
        is_frost_nonce_consumed_db(&self.db, nonce_consumption_id_hex)
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))
    }

    fn highest_consumed_attempt(
        &self,
        assembly_id_hex: &str,
        ucan_cid_hex: &str,
        guardian_id: u16,
    ) -> Result<Option<u64>, FederationError> {
        frost_nonce_highest_attempt_db(&self.db, assembly_id_hex, ucan_cid_hex, guardian_id)
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))
    }

    fn store_pending_nonce(
        &self,
        ceremony_id_hex: &str,
        guardian_id: u16,
        assembly_id_hex: &str,
        ucan_cid_hex: &str,
        attempt: u64,
        sealed_nonce_hex: &str,
    ) -> Result<(), FederationError> {
        store_frost_pending_nonce_db(
            &self.db,
            ceremony_id_hex,
            guardian_id,
            assembly_id_hex,
            ucan_cid_hex,
            attempt,
            sealed_nonce_hex,
        )
        .map_err(|e| FederationError::FrostProtocol(e.to_string()))
    }

    fn take_pending_nonce(
        &self,
        ceremony_id_hex: &str,
        guardian_id: u16,
    ) -> Result<Option<(String, String, u64, String)>, FederationError> {
        take_frost_pending_nonce_db(&self.db, ceremony_id_hex, guardian_id)
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))
    }

    fn abort_pending_nonce(
        &self,
        ceremony_id_hex: &str,
        guardian_id: u16,
    ) -> Result<bool, FederationError> {
        delete_frost_pending_nonce_db(&self.db, ceremony_id_hex, guardian_id)
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))
    }

    fn backend_name(&self) -> &'static str {
        if self.db.is_postgres() {
            "postgres"
        } else {
            "sqlite"
        }
    }
}

#[derive(Clone)]
pub struct AppStateInner {
    pub role: NodeRole,
    pub node_id: String,
    pub db_path: PathBuf,
    pub identity_db_path: PathBuf,
    pub custody_path: PathBuf,
    pub static_data_dir: PathBuf,
    pub web_dir: PathBuf,
    pub salt: String,
    pub identity_pepper: String,
    pub nullifier_secret: Option<String>,
    pub custody_mac_key_independent: bool,
    pub operator_public_keys_hex: Vec<String>,
    pub trusted_idp_pubkeys: Vec<HybridPublicKeyInfo>,
    pub keypair: Arc<HybridKeypair>,
    pub ed_signing_seed_bytes: [u8; 32],
    pub metrics: Arc<LockFreeMetrics>,
    pub custody_ledger: Arc<CustodyLedger>,
    pub federation: Arc<Mutex<FederationRuntime>>,
    pub oltp: Arc<dyn CivicOltpStore>,
    pub identity_store: Option<Arc<dyn IdentityVaultStore>>,
    #[cfg(feature = "postgres")]
    pg_civic: Option<PostgresCivicStore>,
    #[cfg(feature = "postgres")]
    pg_identity: Option<PostgresIdentityStore>,
    pub lakehouse: Arc<CapibaLakehouse>,
    pub embedder: Arc<dyn EmbeddingPort>,
    pub mtls: MtlsConfig,
    pub federation_client: FederationClientConfig,
    pub security: SecurityConfig,
    pub scheduler: SchedulerConfig,
    pub search: SearchConfig,
    pub profile_update_policy: ProfileUpdatePolicy,
    pub email: EmailConfig,
    pub govbr: GovBrConfig,
    pub runtime_flags: AppRuntimeFlags,
    pub geojson_enrich_locks: KeyedAsyncLockPool,
    pub geojson_bytes_cache: Arc<std::sync::RwLock<HashMap<String, (std::time::SystemTime, axum::body::Bytes)>>>,
    pub hero_fetch_locks: KeyedAsyncLockPool,
    pub wiki_fetch_locks: KeyedAsyncLockPool,
    pub ha_nonce_config: HaNonceConfig,
    pub identity_at_rest_encrypted: bool,
    pub policy_params: LoadedPolicyParams,
    pub draining: Arc<AtomicBool>,
}

impl Drop for AppStateInner {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.identity_pepper.zeroize();
        if let Some(ref mut s) = self.nullifier_secret {
            s.zeroize();
        }
        self.ed_signing_seed_bytes.zeroize();
    }
}

impl AppState {
    pub fn from_env() -> StoreResult<Self> {
        Self::from_env_source(&EnvSource::load_default())
    }

    pub fn from_env_file(path: &Path) -> StoreResult<Self> {
        Self::from_env_source(&EnvSource::from_file(path))
    }

    pub fn from_env_source(env: &EnvSource) -> StoreResult<Self> {
        let policy_params = load_policy_params(env)?;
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
        let role = env
            .get("CAPIBA_NODE_ROLE")
            .map(|r| NodeRole::parse(&r))
            .transpose()?
            .unwrap_or(NodeRole::Primary);
        let identity_pepper = env.get("CAPIBA_IDENTITY_PEPPER").unwrap_or_else(|| {
            if role.has_identity_db() {
                salt.clone()
            } else {
                String::new()
            }
        });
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

        let trusted_idp_pubkeys = env
            .get("CAPIBA_TRUSTED_IDP_PUBKEYS")
            .map(|raw| parse_trusted_idp_pubkeys(&raw))
            .transpose()?
            .unwrap_or_default();
        let custody_mac_secret = env
            .get("CAPIBA_CUSTODY_MAC_KEY")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let nullifier_secret_raw = env
            .get("CAPIBA_NULLIFIER_SECRET")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let identity_at_rest_secret_raw = env
            .get("CAPIBA_IDENTITY_AT_REST_KEY")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        if custody_mac_secret.as_deref() == Some(signing_seed.trim()) {
            return Err(StoreError::Auth {
                status: 500,
                message: String::from(
                    "CAPIBA_CUSTODY_MAC_KEY não pode ser idêntica a CAPIBA_SIGNING_SEED.",
                ),
            });
        }
        if nullifier_secret_raw.as_deref() == Some(signing_seed.trim()) {
            return Err(StoreError::Auth {
                status: 500,
                message: String::from(
                    "CAPIBA_NULLIFIER_SECRET não pode ser idêntico a CAPIBA_SIGNING_SEED.",
                ),
            });
        }
        if custody_mac_secret.is_some() && custody_mac_secret == nullifier_secret_raw {
            return Err(StoreError::Auth {
                status: 500,
                message: String::from(
                    "CAPIBA_CUSTODY_MAC_KEY e CAPIBA_NULLIFIER_SECRET devem ser chaves distintas.",
                ),
            });
        }
        if let Some(ref id_key_raw) = identity_at_rest_secret_raw {
            if is_weak_or_placeholder_secret(id_key_raw, DEFAULT_DEV_SIGNING_SEED) {
                return Err(StoreError::Auth {
                    status: 500,
                    message: String::from(
                        "CAPIBA_IDENTITY_AT_REST_KEY deve ter >= 16 caracteres e não pode ser placeholder.",
                    ),
                });
            }
            if id_key_raw == signing_seed.trim()
                || Some(id_key_raw) == custody_mac_secret.as_ref()
                || Some(id_key_raw) == nullifier_secret_raw.as_ref()
            {
                return Err(StoreError::Auth {
                    status: 500,
                    message: String::from(
                        "CAPIBA_IDENTITY_AT_REST_KEY deve ser segregada de CAPIBA_SIGNING_SEED, CAPIBA_CUSTODY_MAC_KEY e CAPIBA_NULLIFIER_SECRET.",
                    ),
                });
            }
        }
        let identity_at_rest_key = identity_at_rest_secret_raw
            .as_deref()
            .map(derive_identity_at_rest_key);

        let allow_insecure_dev = env.get_bool("CAPIBA_ALLOW_INSECURE_DEV_SECRETS", false);
        let is_prod_env = env.get("CAPIBA_ENV").is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "prod" | "production"
            )
        });
        let strict_prod_explicit = env.get("CAPIBA_ALLOW_INSECURE_DEV_SECRETS").is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
        });
        let bind_non_loopback = env
            .get("CAPIBA_BIND")
            .is_some_and(|b| !is_loopback_bind(&b));
        let exposed_via_proxy_or_hsts =
            env.get_bool("CAPIBA_TRUST_PROXY", false) || env.get_bool("CAPIBA_HSTS_ENABLED", false);
        let prod_key_separation_required =
            !allow_insecure_dev && (strict_prod_explicit || (bind_non_loopback && exposed_via_proxy_or_hsts));

        if prod_key_separation_required {
            let mut key_problems: Vec<&'static str> = Vec::new();
            match custody_mac_secret.as_deref() {
                Some(v) if !is_weak_or_placeholder_secret(v, DEFAULT_DEV_SIGNING_SEED) => {}
                _ => key_problems.push("CAPIBA_CUSTODY_MAC_KEY"),
            }
            match nullifier_secret_raw.as_deref() {
                Some(v) if !is_weak_or_placeholder_secret(v, DEFAULT_DEV_SIGNING_SEED) => {}
                _ => key_problems.push("CAPIBA_NULLIFIER_SECRET"),
            }
            if !key_problems.is_empty() {
                return Err(StoreError::Auth {
                    status: 500,
                    message: format!(
                        "Desacoplamento estrito de chaves em produção exige variáveis independentes fortes (>= 16 caracteres, distintas de CAPIBA_SIGNING_SEED): {}.",
                        key_problems.join(", ")
                    ),
                });
            }
        }

        let nullifier_secret = match nullifier_secret_raw {
            Some(s) => Some(s),
            None => {
                tracing::warn!(
                    "CAPIBA_NULLIFIER_SECRET ausente; usando derivação segregada apenas dev/test — configure CAPIBA_NULLIFIER_SECRET independente em produção para rotacionar CAPIBA_SIGNING_SEED sem alterar nulificadores."
                );
                None
            }
        };
        let mtls = MtlsConfig::from_env_source(env);
        let federation_client = FederationClientConfig::from_env_source(env)?;

        #[cfg(feature = "sqlite")]
        let default_oltp_backend = "sqlite";
        #[cfg(all(feature = "postgres", not(feature = "sqlite")))]
        let default_oltp_backend = "postgres";
        let oltp_backend = env
            .get("CAPIBA_OLTP_BACKEND")
            .unwrap_or_else(|| String::from(default_oltp_backend))
            .trim()
            .to_ascii_lowercase();
        let use_postgres = match oltp_backend.as_str() {
            "" | "sqlite" | "sqlite_wal" => false,
            "postgres" | "postgresql" | "postgres_mvcc" => true,
            other => {
                return Err(StoreError::BadRequest(format!(
                    "CAPIBA_OLTP_BACKEND inválido ('{other}'); use 'sqlite' ou 'postgres'."
                )));
            }
        };

        let custody_backend_cfg = env
            .get("CAPIBA_CUSTODY_BACKEND")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let use_sql_custody = match custody_backend_cfg.as_str() {
            "" => use_postgres,
            "postgres" | "postgresql" | "sql" | "sqlite_custody" | "postgres_custody" => true,
            "redb" => false,
            other => {
                return Err(StoreError::BadRequest(format!(
                    "CAPIBA_CUSTODY_BACKEND inválido ('{other}'); use 'redb' ou 'postgres'/'sql'."
                )));
            }
        };

        #[cfg(not(feature = "sqlite"))]
        if !use_postgres {
            return Err(StoreError::BadRequest(String::from(
                "CAPIBA_OLTP_BACKEND=sqlite requer capiba-api compilado com --features sqlite.",
            )));
        }

        let pg_id_url_raw = env
            .get("CAPIBA_IDENTITY_DATABASE_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let identity_at_rest_attested = env.get_bool("CAPIBA_IDENTITY_AT_REST_ENCRYPTED", false);
        let pg_tls_attested = pg_id_url_raw.as_deref().is_some_and(|u| {
            let low = u.to_ascii_lowercase();
            low.contains("sslmode=require")
                || low.contains("sslmode=verify-ca")
                || low.contains("sslmode=verify-full")
        }) || env.get("CAPIBA_PG_SSLMODE").is_some_and(|m| {
            matches!(
                m.trim().to_ascii_lowercase().as_str(),
                "require" | "verify-ca" | "verify-full"
            )
        });
        let identity_at_rest_encrypted = identity_at_rest_key.is_some()
            || identity_at_rest_attested
            || (use_postgres && pg_tls_attested);
        if role.has_identity_db() && is_prod_env && !allow_insecure_dev && !identity_at_rest_encrypted {
            return Err(StoreError::Auth {
                status: 500,
                message: String::from(
                    "Custódia em repouso (CAPIBA_ENV=production): configure CAPIBA_IDENTITY_AT_REST_KEY (>= 16 caracteres) ou CAPIBA_IDENTITY_AT_REST_ENCRYPTED=1 / PostgreSQL TLS (sslmode=require|verify-ca|verify-full) para proteger capiba_identity.",
                ),
            });
        }

        let ha_nonce_config = HaNonceConfig::from_env_vars(
            env.get("CAPIBA_SHARED_NONCE_STORE").as_deref(),
            env.get("CAPIBA_NONCE_STORE_BACKEND").as_deref(),
            env.get("CAPIBA_ANCHOR_STORE_BACKEND").as_deref(),
            env.get("CAPIBA_REPLICAS").as_deref(),
            use_postgres,
        )
        .map_err(|e| StoreError::BadRequest(e.to_string()))?;

        let is_memory_sqlite = !use_postgres && db_path.to_str() == Some(":memory:");
        let wants_shared_nonce = ha_nonce_config.shared_nonce_store
            || ha_nonce_config.nonce_store_backend.is_persistent_db()
            || ha_nonce_config.replicas > 1;
        let preflight_has_shared_nonce = if wants_shared_nonce && ha_nonce_config.nonce_store_backend.is_persistent_db() {
            match ha_nonce_config.nonce_store_backend {
                NonceStoreBackendKind::Postgres if !use_postgres => {
                    return Err(StoreError::BadRequest(String::from(
                        "CAPIBA_NONCE_STORE_BACKEND=postgres exige CAPIBA_OLTP_BACKEND=postgres.",
                    )));
                }
                NonceStoreBackendKind::Sqlite if use_postgres => {
                    return Err(StoreError::BadRequest(String::from(
                        "CAPIBA_NONCE_STORE_BACKEND=sqlite incompatível com CAPIBA_OLTP_BACKEND=postgres.",
                    )));
                }
                NonceStoreBackendKind::Sqlite if is_memory_sqlite => false,
                NonceStoreBackendKind::Postgres | NonceStoreBackendKind::Sqlite => true,
                NonceStoreBackendKind::Memory => false,
            }
        } else {
            false
        };
        let has_persisted_anchor_backend = match ha_nonce_config.anchor_store_backend {
            AnchorStoreBackendKind::Postgres => {
                if !use_postgres {
                    return Err(StoreError::BadRequest(String::from(
                        "CAPIBA_ANCHOR_STORE_BACKEND=postgres exige CAPIBA_OLTP_BACKEND=postgres.",
                    )));
                }
                true
            }
            AnchorStoreBackendKind::Sqlite => {
                if use_postgres {
                    return Err(StoreError::BadRequest(String::from(
                        "CAPIBA_ANCHOR_STORE_BACKEND=sqlite incompatível com CAPIBA_OLTP_BACKEND=postgres.",
                    )));
                }
                !is_memory_sqlite
            }
            AnchorStoreBackendKind::Jsonl => {
                env.get_bool("CAPIBA_ANCHOR_PERSISTED_PVC", false)
                    || (!is_prod_env && ha_nonce_config.replicas == 1 && !is_memory_sqlite)
            }
        };
        ha_nonce_config
            .validate_ha_invariants(
                preflight_has_shared_nonce,
                has_persisted_anchor_backend,
                is_prod_env && !allow_insecure_dev,
            )
            .map_err(|e| StoreError::BadRequest(e.to_string()))?;

        #[cfg(feature = "postgres")]
        let (pg_civic_pre, pg_identity_pre) = if use_postgres {
            let pg_url = env
                .get("CAPIBA_DATABASE_URL")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StoreError::BadRequest(String::from(
                        "CAPIBA_DATABASE_URL é obrigatória quando CAPIBA_OLTP_BACKEND=postgres.",
                    ))
                })?;
            let pg_civic = PostgresCivicStore::connect(&pg_url, role.is_read_replica())?;
            let pg_identity = if role.has_identity_db() {
                let pg_id_url = pg_id_url_raw.clone().ok_or_else(|| {
                    StoreError::BadRequest(String::from(
                        "CAPIBA_IDENTITY_DATABASE_URL é obrigatória quando CAPIBA_OLTP_BACKEND=postgres em nó com banco de identidade.",
                    ))
                })?;
                Some(PostgresIdentityStore::connect_with_at_rest_key(
                    &pg_id_url,
                    pg_civic.clone(),
                    identity_at_rest_key,
                )?)
            } else {
                None
            };
            (Some(pg_civic), pg_identity)
        } else {
            (None, None)
        };
        #[cfg(not(feature = "postgres"))]
        if use_postgres {
            return Err(StoreError::BadRequest(String::from(
                "CAPIBA_OLTP_BACKEND=postgres requer capiba-api compilado com --features postgres.",
            )));
        }

        let custody_override: Option<Arc<dyn CustodyKvBackend>> = if use_sql_custody {
            #[cfg(feature = "postgres")]
            if let Some(ref pg_civic) = pg_civic_pre {
                Some(Arc::new(SqlCustodyBackend::new(pg_civic.sql_db())?))
            } else {
                None
            }
            #[cfg(not(feature = "postgres"))]
            {
                None
            }
        } else {
            None
        };

        #[cfg(feature = "postgres")]
        let oltp_override: Option<Arc<dyn CivicOltpStore>> = pg_civic_pre
            .as_ref()
            .map(|pg| Arc::new(pg.clone()) as Arc<dyn CivicOltpStore>);
        #[cfg(not(feature = "postgres"))]
        let oltp_override: Option<Arc<dyn CivicOltpStore>> = None;

        #[cfg(feature = "postgres")]
        let identity_override: Option<Arc<dyn IdentityVaultStore>> = pg_identity_pre
            .as_ref()
            .map(|pg_id| Arc::new(pg_id.clone()) as Arc<dyn IdentityVaultStore>);
        #[cfg(not(feature = "postgres"))]
        let identity_override: Option<Arc<dyn IdentityVaultStore>> = None;

        let mut state = Self::new_with_paths_and_role_inner(
            db_path.clone(),
            identity_db_path,
            custody_path,
            static_data_dir,
            web_dir,
            salt,
            identity_pepper,
            &signing_seed,
            custody_mac_secret.as_deref(),
            identity_at_rest_key,
            role,
            !use_postgres,
            custody_override,
            use_sql_custody && !use_postgres,
            oltp_override,
            identity_override,
        )?;
        #[cfg(feature = "postgres")]
        {
            state.pg_identity = pg_identity_pre;
            state.pg_civic = pg_civic_pre;
        }

        let mut has_shared_nonce_backend = false;
        if preflight_has_shared_nonce {
            let sql_db = state.civic_sql_db()?;
            let nonce_backend = Arc::new(SqlNonceBackend::new(sql_db)?);
            let pending_seal_key = hmac_sha256(
                custody_mac_secret
                    .as_deref()
                    .unwrap_or(&signing_seed)
                    .as_bytes(),
                b"capiba:frost-pending-nonce-key:v1",
            );
            let mut rt = state.federation.lock().map_err(|_| {
                StoreError::Crypto(String::from("Mutex da federação corrompido."))
            })?;
            rt.nonce_store
                .attach_shared_backend(nonce_backend, pending_seal_key);
            has_shared_nonce_backend = true;
        }
        ha_nonce_config
            .validate_ha_invariants(
                has_shared_nonce_backend,
                has_persisted_anchor_backend,
                is_prod_env && !allow_insecure_dev,
            )
            .map_err(|e| StoreError::BadRequest(e.to_string()))?;
        {
            let inner = Arc::make_mut(&mut state.0);
            inner.ha_nonce_config = ha_nonce_config;
            inner.identity_at_rest_encrypted = identity_at_rest_encrypted;
        }
        let lk_dir = env
            .get("CAPIBA_LAKEHOUSE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| state.lakehouse.root_dir.clone());
        state.lakehouse = Arc::new(
            CapibaLakehouse::open_from_env_source(lk_dir, env)
                .map_err(|e| StoreError::BadRequest(e.to_string()))?,
        );
        if let Some(emb_url) = env
            .get("CAPIBA_EMBEDDING_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            let prov = env
                .get("CAPIBA_EMBEDDING_PROVIDER")
                .unwrap_or_else(|| String::from("ollama"));
            let model = env
                .get("CAPIBA_EMBEDDING_MODEL")
                .unwrap_or_else(|| String::from("nomic-embed-text"));
            let dims = env
                .get("CAPIBA_EMBEDDING_DIMS")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(768);
            let dialect = match prov.to_ascii_lowercase().as_str() {
                "gemini" => HttpEmbeddingDialect::Gemini,
                "openai" | "lmstudio" => HttpEmbeddingDialect::OpenAiCompatible,
                _ => HttpEmbeddingDialect::Ollama,
            };
            let api_key = env.get("CAPIBA_EMBEDDING_API_KEY");
            if let Ok(adapter) = HttpEmbeddingAdapter::new(dialect, &prov, &model, emb_url, api_key, dims) {
                state.embedder = Arc::new(adapter);
            }
        } else if let Some(profile_name) = env
            .get("CAPIBA_EMBEDDING_PROFILE")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            && let Some(profile) = resolve_local_embedding_profile(&profile_name)
        {
            let model = env
                .get("CAPIBA_EMBEDDING_MODEL")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| String::from(profile.model_id));
            let dims = env
                .get("CAPIBA_EMBEDDING_DIMS")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(profile.dims);
            let url = String::from(profile.default_url);
            if let Ok(adapter) =
                HttpEmbeddingAdapter::new(profile.dialect, profile.provider_id, &model, url, None, dims)
            {
                state.embedder = Arc::new(adapter);
            }
        }
        if let Some(nid) = env
            .get("CAPIBA_NODE_ID")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            state.node_id = nid;
        }
        state.operator_public_keys_hex = operator_public_keys_hex;
        state.trusted_idp_pubkeys = trusted_idp_pubkeys;
        state.nullifier_secret = nullifier_secret;
        state.mtls = mtls;
        state.federation_client = federation_client;
        state.security = SecurityConfig::from_env_source(env);
        state.scheduler = SchedulerConfig::from_env_source(env);
        state.search = SearchConfig::from_env_source(env);
        state.profile_update_policy = ProfileUpdatePolicy::from_env_source(env);
        state.email = EmailConfig::from_env_source(env);
        state.govbr = GovBrConfig::from_env_source(env);
        state.runtime_flags = AppRuntimeFlags::from_env_source(env);
        {
            let inner = Arc::make_mut(&mut state.0);
            inner.policy_params = policy_params;
        }

        let previous_signing_seeds: Vec<String> = env
            .get("CAPIBA_PREVIOUS_SIGNING_SEEDS")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let auto_register_epoch = env.get_bool("CAPIBA_AUTO_REGISTER_PQC_EPOCH", false);
        let rotation_reason = env
            .get("CAPIBA_PQC_KEY_ROTATION_REASON")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if !role.is_read_replica() && (!previous_signing_seeds.is_empty() || auto_register_epoch) {
            state.reconcile_pqc_key_epochs_sync(
                &previous_signing_seeds,
                rotation_reason.as_deref(),
            )?;
        }
        Ok(state)
    }

    #[cfg(feature = "sqlite")]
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

    #[cfg(feature = "sqlite")]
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

    #[cfg(feature = "sqlite")]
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
        Self::new_with_paths_and_role(
            db_path,
            identity_db_path,
            custody_path,
            static_data_dir,
            web_dir,
            salt,
            identity_pepper,
            signing_seed,
            NodeRole::Primary,
        )
    }

    #[cfg(feature = "sqlite")]
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_paths_and_role(
        db_path: PathBuf,
        identity_db_path: PathBuf,
        custody_path: PathBuf,
        static_data_dir: PathBuf,
        web_dir: PathBuf,
        salt: String,
        identity_pepper: String,
        signing_seed: &str,
        role: NodeRole,
    ) -> StoreResult<Self> {
        Self::new_with_paths_and_role_inner(
            db_path,
            identity_db_path,
            custody_path,
            static_data_dir,
            web_dir,
            salt,
            identity_pepper,
            signing_seed,
            None,
            None,
            role,
            true,
            None,
            false,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_paths_and_role_inner(
        db_path: PathBuf,
        identity_db_path: PathBuf,
        custody_path: PathBuf,
        static_data_dir: PathBuf,
        web_dir: PathBuf,
        salt: String,
        identity_pepper: String,
        signing_seed: &str,
        custody_mac_secret: Option<&str>,
        identity_at_rest_key: Option<[u8; 32]>,
        role: NodeRole,
        open_sqlite: bool,
        custody_override: Option<Arc<dyn CustodyKvBackend>>,
        use_sqlite_sql_custody: bool,
        oltp_override: Option<Arc<dyn CivicOltpStore>>,
        identity_override: Option<Arc<dyn IdentityVaultStore>>,
    ) -> StoreResult<Self> {
        if open_sqlite {
            #[cfg(feature = "sqlite")]
            {
                if role.is_read_replica() {
                    let _ro = open_readonly_connection(&db_path)?;
                } else {
                    let conn = open_connection(&db_path)?;
                    init_schema(&conn)?;
                    ensure_national_foundation(&conn)?;
                    seed_fallback_municipalities_catalog(&conn)?;
                    let _ = capiba_store::notifications_repo::sync_notifications_from_data(&conn, None);
                }

                if role.has_identity_db() {
                    let id_conn = open_identity_connection(&identity_db_path)?;
                    init_identity_schema(&id_conn)?;
                }
            }
            #[cfg(not(feature = "sqlite"))]
            {
                return Err(StoreError::BadRequest(String::from(
                    "Backend SQLite indisponível sem a feature 'sqlite'.",
                )));
            }
        }

        let ed_signing_seed_bytes = hmac_sha256(signing_seed.as_bytes(), b"capiba:ed25519:v1");
        let keypair = Arc::new(HybridKeypair::from_seed_material(signing_seed)?);
        let default_node_id = format!(
            "capiba-node-{}",
            &keypair.public_key_info().key_fingerprint_sha256[..12]
        );
        let custody_mac_key_independent = custody_mac_secret
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let federation = if let Some(backend) = custody_override {
            Arc::new(Mutex::new(FederationRuntime::open_with_backend_and_mac_key(
                backend,
                signing_seed,
                custody_mac_secret,
            )?))
        } else if use_sqlite_sql_custody {
            #[cfg(feature = "sqlite")]
            {
                let sql_db = if role.is_read_replica() {
                    CivicSqlDb::open_sqlite_readonly(&db_path)?
                } else {
                    CivicSqlDb::open_sqlite(&db_path)?
                };
                let backend = Arc::new(SqlCustodyBackend::new(sql_db)?);
                Arc::new(Mutex::new(FederationRuntime::open_with_backend_and_mac_key(
                    backend,
                    signing_seed,
                    custody_mac_secret,
                )?))
            }
            #[cfg(not(feature = "sqlite"))]
            {
                return Err(StoreError::BadRequest(String::from(
                    "Custódia SQLite indisponível sem a feature 'sqlite'.",
                )));
            }
        } else {
            FederationRuntime::open_shared_with_mac_key(
                &custody_path,
                signing_seed,
                custody_mac_secret,
            )?
        };
        let (metrics, custody_ledger) = {
            let rt = federation
                .lock()
                .map_err(|_| StoreError::Crypto(String::from("Mutex da federação corrompido.")))?;
            (Arc::clone(&rt.metrics), Arc::clone(&rt.custody_ledger))
        };
        let oltp: Arc<dyn CivicOltpStore> = if let Some(store) = oltp_override {
            store
        } else {
            #[cfg(feature = "sqlite")]
            {
                Arc::new(SqliteCivicStore::new(db_path.clone(), role.is_read_replica()))
            }
            #[cfg(not(feature = "sqlite"))]
            {
                return Err(StoreError::BadRequest(String::from(
                    "Backend SQLite indisponível sem a feature 'sqlite'.",
                )));
            }
        };
        let identity_store: Option<Arc<dyn IdentityVaultStore>> =
            if identity_override.is_some() {
                identity_override
            } else if role.has_identity_db() {
                #[cfg(feature = "sqlite")]
                {
                    Some(Arc::new(SqliteIdentityStore::new_with_at_rest_key(
                        identity_db_path.clone(),
                        db_path.clone(),
                        identity_at_rest_key,
                    )) as Arc<dyn IdentityVaultStore>)
                }
                #[cfg(not(feature = "sqlite"))]
                {
                    None
                }
            } else {
                None
            };
        let lakehouse_dir = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("lakehouse"))
            .unwrap_or_else(|| PathBuf::from("data/lakehouse"));
        let lakehouse = Arc::new(CapibaLakehouse::open_local(lakehouse_dir));
        let embedder: Arc<dyn EmbeddingPort> = Arc::new(DeterministicHashEmbedder::default());
        Ok(Self(Arc::new(AppStateInner {
            role,
            node_id: default_node_id,
            db_path,
            identity_db_path,
            custody_path,
            static_data_dir,
            web_dir,
            salt,
            identity_pepper,
            nullifier_secret: None,
            custody_mac_key_independent,
            operator_public_keys_hex: Vec::new(),
            trusted_idp_pubkeys: Vec::new(),
            keypair,
            ed_signing_seed_bytes,
            metrics,
            custody_ledger,
            federation,
            oltp,
            identity_store,
            #[cfg(feature = "postgres")]
            pg_civic: None,
            #[cfg(feature = "postgres")]
            pg_identity: None,
            lakehouse,
            embedder,
            mtls: MtlsConfig::default(),
            federation_client: FederationClientConfig::default(),
            security: SecurityConfig::default(),
            scheduler: SchedulerConfig::default(),
            search: SearchConfig::default(),
            profile_update_policy: ProfileUpdatePolicy::default(),
            email: EmailConfig::default(),
            govbr: GovBrConfig::default(),
            runtime_flags: AppRuntimeFlags::default(),
            geojson_enrich_locks: KeyedAsyncLockPool::default(),
            geojson_bytes_cache: Arc::new(std::sync::RwLock::new(HashMap::new())),
            hero_fetch_locks: KeyedAsyncLockPool::default(),
            wiki_fetch_locks: KeyedAsyncLockPool::default(),
            ha_nonce_config: HaNonceConfig {
                shared_nonce_store: false,
                nonce_store_backend: NonceStoreBackendKind::Memory,
                anchor_store_backend: AnchorStoreBackendKind::Jsonl,
                replicas: 1,
            },
            identity_at_rest_encrypted: identity_at_rest_key.is_some(),
            policy_params: {
                let params = PolicyParams::default();
                let sha256_hex = params.canonical_hash_hex();
                LoadedPolicyParams {
                    params,
                    sha256_hex,
                    source_path: None,
                }
            },
            draining: Arc::new(AtomicBool::new(false)),
        })))
    }

    pub fn begin_draining(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }

    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    pub fn nullifier_pepper(&self) -> Option<&[u8]> {
        self.nullifier_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::as_bytes)
    }

    /// Initializes additional OLTP schemas when a PostgreSQL backend is configured.
    pub async fn ensure_oltp_schema(&self) -> StoreResult<()> {
        #[cfg(feature = "postgres")]
        {
            if let Some(ref pg) = self.pg_civic
                && !self.role.is_read_replica()
            {
                pg.init_schema().await?;
                let sql_db = pg.sql_db();
                tokio::task::spawn_blocking(move || -> StoreResult<()> {
                    ensure_national_foundation_db(&sql_db)?;
                    seed_fallback_municipalities_catalog_db(&sql_db)?;
                    let _ = capiba_store::notifications_repo::sync_notifications_from_data_db(
                        &sql_db,
                        None,
                    );
                    Ok(())
                })
                .await
                .map_err(|e| StoreError::BadRequest(format!("Erro ao inicializar fundação PG: {e}")))??;
            }
            if let Some(ref pg_id) = self.pg_identity {
                pg_id.init_identity_schema().await?;
            }
        }
        Ok(())
    }
}

/// Extracts session token prioritizing `capiba_session=...` cookie and falling back to `Authorization: Bearer ...`.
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

#[cfg(feature = "sqlite")]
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

impl AppState {
    pub fn outbox_ctx(&self) -> OutboxSignerContext {
        OutboxSignerContext {
            origin_node_id: self.node_id.clone(),
            ed_signing_seed_bytes: self.ed_signing_seed_bytes,
        }
    }

    pub fn civic_sql_db(&self) -> StoreResult<CivicSqlDb> {
        #[cfg(feature = "postgres")]
        if let Some(ref pg) = self.pg_civic {
            return Ok(pg.sql_db());
        }
        #[cfg(feature = "sqlite")]
        {
            if self.role.is_read_replica() {
                CivicSqlDb::open_sqlite_readonly(&self.db_path)
            } else {
                CivicSqlDb::open_sqlite(&self.db_path)
            }
        }
        #[cfg(not(feature = "sqlite"))]
        {
            Err(StoreError::BadRequest(String::from(
                "Backend SQLite indisponível sem a feature 'sqlite'. Configure CAPIBA_OLTP_BACKEND=postgres.",
            )))
        }
    }

    pub fn require_identity_store(&self) -> StoreResult<&Arc<dyn IdentityVaultStore>> {
        self.identity_store.as_ref().ok_or_else(|| StoreError::Auth {
            status: 403,
            message: format!(
                "Sessão cidadã direta indisponível no papel '{}'; utilize passe territorial ou chave de operador.",
                self.role.as_str()
            ),
        })
    }

    /// Reconciles historical (`CAPIBA_PREVIOUS_SIGNING_SEEDS`) and active PQC key epochs
    /// into `audit_ledger` idempotently on writable nodes, closing superseded open epochs.
    pub fn reconcile_pqc_key_epochs_sync(
        &self,
        previous_signing_seeds: &[String],
        rotation_reason: Option<&str>,
    ) -> StoreResult<Vec<PqcKeyEpoch>> {
        if self.role.is_read_replica() {
            return Ok(Vec::new());
        }
        let db = self.civic_sql_db()?;
        let active_kp = Arc::clone(&self.keypair);
        let active_fp = active_kp.public_key_info().key_fingerprint_sha256;
        let prev_kps: Vec<HybridKeypair> = previous_signing_seeds
            .iter()
            .map(|seed| HybridKeypair::from_seed_material(seed))
            .collect::<StoreResult<Vec<_>>>()?;
        let reason_owned = rotation_reason.map(str::to_owned);

        db.in_transaction(|tx| {
            let existing = list_pqc_key_epochs_db(tx)?;
            let coalesced = coalesce_pqc_key_epochs(&existing);
            let max_ledger_seq: i64 = tx
                .query_opt("SELECT COALESCE(MAX(seq), 0) FROM audit_ledger", &[])?
                .and_then(|r| r.get_opt_i64(0).ok().flatten())
                .unwrap_or(0);
            let max_cp_seq: i64 = tx
                .query_opt("SELECT COALESCE(MAX(seq_end), 0) FROM ledger_checkpoints", &[])?
                .and_then(|r| r.get_opt_i64(0).ok().flatten())
                .unwrap_or(0);
            let close_seq = max_cp_seq.max(max_ledger_seq).max(1);

            let mut last_prev_fp: Option<String> = None;
            let mut recorded = Vec::new();
            for prev_kp in &prev_kps {
                let fp = prev_kp.public_key_info().key_fingerprint_sha256;
                if fp == active_fp {
                    continue;
                }
                last_prev_fp = Some(fp.clone());
                let already_covered = coalesced
                    .iter()
                    .any(|e| e.public_key.key_fingerprint_sha256 == fp);
                if !already_covered {
                    let ep = record_pqc_key_epoch_tx(
                        tx,
                        prev_kp,
                        1,
                        Some(close_seq),
                        None,
                        Some("historical_previous_signing_seed"),
                        None,
                    )?;
                    recorded.push(ep);
                }
            }

            let active_already_open = coalesced.iter().any(|e| {
                e.public_key.key_fingerprint_sha256 == active_fp && e.valid_until_seq.is_none()
            });
            if !active_already_open {
                let now_ts = utc_now_iso();
                let mut rotated_from = last_prev_fp;
                let mut current_seq = max_ledger_seq;
                for old_ep in coalesced {
                    if old_ep.public_key.key_fingerprint_sha256 != active_fp
                        && old_ep.valid_until_seq.is_none()
                    {
                        rotated_from = Some(old_ep.public_key.key_fingerprint_sha256.clone());
                        let mut closed = old_ep.clone();
                        closed.valid_until_seq = Some(current_seq.max(old_ep.valid_from_seq));
                        closed.reason = Some(String::from("superseded_by_pqc_rotation"));
                        closed.registered_at = now_ts.clone();
                        let payload = serde_json::to_value(&closed).map_err(|e| {
                            StoreError::Crypto(format!("Erro ao serializar PqcKeyEpoch: {e}"))
                        })?;
                        let entry = capiba_store::ledger_repo::append_event_tx(
                            tx,
                            capiba_store::pqc::PQC_KEY_EPOCH_EVENT_TYPE,
                            &closed.epoch_id,
                            &payload,
                            Some(&now_ts),
                        )?;
                        current_seq = entry.seq;
                        recorded.push(closed);
                    }
                }
                let valid_from = if existing.is_empty() && current_seq == 0 {
                    1
                } else {
                    current_seq + 1
                };
                let ep = record_pqc_key_epoch_tx(
                    tx,
                    &active_kp,
                    valid_from,
                    None,
                    rotated_from.as_deref(),
                    reason_owned.as_deref().or(Some("active_pqc_epoch")),
                    None,
                )?;
                recorded.push(ep);
            }
            Ok(recorded)
        })
    }

    /// Idempotently ensures the active `self.keypair` has an open [`PqcKeyEpoch`] registered in
    /// `audit_ledger` via [`CivicOltpStore::register_pqc_key_epoch`].
    pub async fn ensure_active_pqc_key_epoch(
        &self,
        rotated_from_fingerprint: Option<&str>,
        reason: Option<&str>,
    ) -> StoreResult<Option<PqcKeyEpoch>> {
        if self.role.is_read_replica() {
            return Ok(None);
        }
        let existing = self.oltp.list_pqc_key_epochs().await?;
        let active_fp = self.keypair.public_key_info().key_fingerprint_sha256;
        let coalesced = coalesce_pqc_key_epochs(&existing);
        if coalesced
            .iter()
            .any(|e| e.public_key.key_fingerprint_sha256 == active_fp && e.valid_until_seq.is_none())
        {
            return Ok(None);
        }

        let cp_seq_end = self
            .oltp
            .latest_checkpoint()
            .await?
            .map(|c| c.seq_end)
            .unwrap_or(0);
        let ver = self.oltp.verify_incremental_from_checkpoint().await?;
        let current_seq = i64::try_from(ver.checked_entries).unwrap_or(cp_seq_end).max(cp_seq_end);

        let mut derived_prev_fp = rotated_from_fingerprint.map(str::to_owned);
        if derived_prev_fp.is_none() {
            derived_prev_fp = coalesced
                .iter()
                .rev()
                .find(|e| e.public_key.key_fingerprint_sha256 != active_fp)
                .map(|e| e.public_key.key_fingerprint_sha256.clone());
        }

        for old_ep in coalesced {
            if old_ep.public_key.key_fingerprint_sha256 != active_fp
                && old_ep.valid_until_seq.is_none()
            {
                let mut closed = old_ep.clone();
                closed.valid_until_seq = Some(current_seq.max(old_ep.valid_from_seq));
                closed.reason = Some(String::from("superseded_by_pqc_rotation"));
                let payload = serde_json::to_value(&closed).map_err(|e| {
                    StoreError::Crypto(format!("Erro ao serializar PqcKeyEpoch: {e}"))
                })?;
                let _ = self
                    .oltp
                    .append_event(
                        capiba_store::pqc::PQC_KEY_EPOCH_EVENT_TYPE,
                        &closed.epoch_id,
                        &payload,
                        None,
                    )
                    .await?;
            }
        }

        let valid_from_seq = if existing.is_empty() {
            1
        } else {
            current_seq + 1
        };
        let ep = self
            .oltp
            .register_pqc_key_epoch(
                Arc::clone(&self.keypair),
                valid_from_seq,
                None,
                derived_prev_fp.as_deref(),
                reason.or(Some("operational_pqc_key_epoch")),
            )
            .await?;
        Ok(Some(ep))
    }

    /// Rotates the active `CAPIBA_SIGNING_SEED` (`HybridKeypair` + `ed_signing_seed_bytes`)
    /// without altering `CustodyLedger` HMAC keys or `CAPIBA_NULLIFIER_SECRET`, while closing
    /// the prior epoch and registering the new [`PqcKeyEpoch`] in `audit_ledger`.
    pub async fn rotate_pqc_signing_seed(
        &mut self,
        new_signing_seed: &str,
        reason: Option<&str>,
    ) -> StoreResult<PqcKeyEpoch> {
        if self.role.is_read_replica() {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from("ReadReplica não pode rotacionar chave PQC no ledger."),
            });
        }
        let prev_fp = self.keypair.public_key_info().key_fingerprint_sha256;
        let _ = self
            .ensure_active_pqc_key_epoch(None, Some("pre_rotation_snapshot"))
            .await?;

        let new_kp = Arc::new(HybridKeypair::from_seed_material(new_signing_seed)?);
        let new_ed_seed = hmac_sha256(new_signing_seed.as_bytes(), b"capiba:ed25519:v1");
        let new_pqc_seed = hmac_sha256(new_signing_seed.as_bytes(), b"capiba:ml-dsa-65:v1");

        {
            let inner = Arc::make_mut(&mut self.0);
            inner.keypair = Arc::clone(&new_kp);
            inner.ed_signing_seed_bytes = new_ed_seed;
            let mut rt = inner
                .federation
                .lock()
                .map_err(|_| StoreError::Crypto(String::from("Mutex da federação corrompido.")))?;
            rt.ed_seed = new_ed_seed;
            rt.pqc_seed = new_pqc_seed;
        }

        self.ensure_active_pqc_key_epoch(Some(&prev_fp), reason.or(Some("planned_pqc_rotation")))
            .await?
            .ok_or_else(|| {
                StoreError::BadRequest(String::from("Época PQC para a nova chave já está ativa."))
            })
    }
}

pub async fn require_citizen_async(
    state: &AppState,
    token: Option<&str>,
) -> StoreResult<CitizenAccount> {
    let Some(tok) = token else {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from(
                "Autenticação obrigatória: faça login com CPF único para executar esta ação.",
            ),
        });
    };
    let id_store = state.require_identity_store()?;
    let Some(acc) = id_store.authenticate_token(tok).await? else {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Sessão inválida ou expirada. Faça login novamente."),
        });
    };
    Ok(acc)
}

#[cfg(all(test, feature = "sqlite"))]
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

    #[tokio::test]
    async fn decoupled_custody_mac_and_nullifier_survive_pqc_seed_rotation() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_state_key_decouple_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir tmp");

        let db_path = tmp.join("civic.db");
        let static_dir = tmp.join("static");
        let web_dir = tmp.join("web");
        std::fs::create_dir_all(&static_dir).expect("static");
        std::fs::create_dir_all(&web_dir).expect("web");

        // 1. Production mode (CAPIBA_ALLOW_INSECURE_DEV_SECRETS=false) must fail closed
        //    when CAPIBA_CUSTODY_MAC_KEY or CAPIBA_NULLIFIER_SECRET is missing.
        let missing_keys_env = EnvSource::parse(&format!(
            "CAPIBA_DB_PATH={}\nCAPIBA_STATIC_DATA_DIR={}\nCAPIBA_WEB_DIR={}\nCAPIBA_ALLOW_INSECURE_DEV_SECRETS=false\nCAPIBA_SALT=prod-salt-0123456789\nCAPIBA_IDENTITY_PEPPER=prod-pepper-0123456789\nCAPIBA_SIGNING_SEED=prod-signing-seed-v1\n",
            db_path.display(),
            static_dir.display(),
            web_dir.display(),
        ));
        assert!(
            AppState::from_env_source(&missing_keys_env).is_err(),
            "production mode without independent CAPIBA_CUSTODY_MAC_KEY and CAPIBA_NULLIFIER_SECRET must fail"
        );

        // 2. Boot with independent CAPIBA_CUSTODY_MAC_KEY + CAPIBA_NULLIFIER_SECRET + CAPIBA_SIGNING_SEED v1
        let env_v1 = EnvSource::parse(&format!(
            "CAPIBA_DB_PATH={}\nCAPIBA_STATIC_DATA_DIR={}\nCAPIBA_WEB_DIR={}\nCAPIBA_ALLOW_INSECURE_DEV_SECRETS=false\nCAPIBA_SALT=prod-salt-0123456789\nCAPIBA_IDENTITY_PEPPER=prod-pepper-0123456789\nCAPIBA_SIGNING_SEED=prod-signing-seed-v1-alpha\nCAPIBA_CUSTODY_MAC_KEY=prod-custody-mac-independent-v1\nCAPIBA_NULLIFIER_SECRET=prod-nullifier-secret-independent-v1\nCAPIBA_AUTO_REGISTER_PQC_EPOCH=true\n",
            db_path.display(),
            static_dir.display(),
            web_dir.display(),
        ));
        let state_v1 = AppState::from_env_source(&env_v1).expect("boot v1");
        assert!(state_v1.custody_mac_key_independent);
        let nullifier_v1 = state_v1.keypair.derive_action_nullifier_with_pepper(
            state_v1.nullifier_pepper(),
            "acct-001",
            "signal:recife",
        );
        let custody_rec = state_v1
            .custody_ledger
            .append_control(1_700_000_000, 1_700_000_000, b"seal-before-pqc-rotation")
            .expect("append custody");
        let cp1 = state_v1
            .oltp
            .create_signed_checkpoint(None, Some(Arc::clone(&state_v1.keypair)), None)
            .await
            .expect("cp1");
        drop(state_v1);

        // 3. Restart with ROTATED CAPIBA_SIGNING_SEED v2 while keeping CAPIBA_CUSTODY_MAC_KEY & CAPIBA_NULLIFIER_SECRET fixed
        let env_v2 = EnvSource::parse(&format!(
            "CAPIBA_DB_PATH={}\nCAPIBA_STATIC_DATA_DIR={}\nCAPIBA_WEB_DIR={}\nCAPIBA_ALLOW_INSECURE_DEV_SECRETS=false\nCAPIBA_SALT=prod-salt-0123456789\nCAPIBA_IDENTITY_PEPPER=prod-pepper-0123456789\nCAPIBA_SIGNING_SEED=prod-signing-seed-v2-beta\nCAPIBA_PREVIOUS_SIGNING_SEEDS=prod-signing-seed-v1-alpha\nCAPIBA_CUSTODY_MAC_KEY=prod-custody-mac-independent-v1\nCAPIBA_NULLIFIER_SECRET=prod-nullifier-secret-independent-v1\n",
            db_path.display(),
            static_dir.display(),
            web_dir.display(),
        ));
        let state_v2 = AppState::from_env_source(&env_v2).expect("boot v2 after PQC seed rotation");
        let read_back = state_v2
            .custody_ledger
            .read_control(custody_rec.seq)
            .expect("custody MAC must stay valid across PQC rotation");
        assert_eq!(read_back.payload, b"seal-before-pqc-rotation");

        let nullifier_v2 = state_v2.keypair.derive_action_nullifier_with_pepper(
            state_v2.nullifier_pepper(),
            "acct-001",
            "signal:recife",
        );
        assert_eq!(
            nullifier_v1, nullifier_v2,
            "action nullifiers must remain stable across PQC signing seed rotation"
        );

        let epochs = state_v2.oltp.list_pqc_key_epochs().await.expect("epochs");
        assert!(epochs.len() >= 2, "expected historical + active epochs, got {}", epochs.len());
        assert_eq!(
            capiba_store::ledger_repo::verify_checkpoint_hybrid_sig_with_epochs(
                &cp1,
                &state_v2.keypair,
                &epochs,
            ),
            Some(true),
            "historical checkpoint signed by seed-v1 must still verify under active seed-v2"
        );

        drop(state_v2);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn f1_and_f6_ha_nonce_store_and_identity_at_rest_key_enforce_fail_closed_and_persist() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_state_ha_f1_f6_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir tmp");

        let db_path = tmp.join("civic.db");
        let static_dir = tmp.join("static");
        let web_dir = tmp.join("web");
        std::fs::create_dir_all(&static_dir).expect("static");
        std::fs::create_dir_all(&web_dir).expect("web");

        // 1. CAPIBA_REPLICAS=2 with RAM nonce store fails closed
        let ha_ram_env = EnvSource::parse(&format!(
            "CAPIBA_DB_PATH={}\nCAPIBA_STATIC_DATA_DIR={}\nCAPIBA_WEB_DIR={}\nCAPIBA_REPLICAS=2\nCAPIBA_NONCE_STORE_BACKEND=memory\nCAPIBA_ANCHOR_STORE_BACKEND=sqlite\n",
            db_path.display(),
            static_dir.display(),
            web_dir.display(),
        ));
        assert!(
            AppState::from_env_source(&ha_ram_env).is_err(),
            "replicas > 1 with memory nonce store must fail closed"
        );

        // 2. CAPIBA_ENV=production without CAPIBA_IDENTITY_AT_REST_KEY / CAPIBA_IDENTITY_AT_REST_ENCRYPTED=1 fails closed
        let prod_no_id_key_env = EnvSource::parse(&format!(
            "CAPIBA_DB_PATH={}\nCAPIBA_STATIC_DATA_DIR={}\nCAPIBA_WEB_DIR={}\nCAPIBA_ENV=production\nCAPIBA_ALLOW_INSECURE_DEV_SECRETS=false\nCAPIBA_SALT=prod-salt-0123456789\nCAPIBA_IDENTITY_PEPPER=prod-pepper-0123456789\nCAPIBA_SIGNING_SEED=prod-signing-seed-v1-alpha\nCAPIBA_CUSTODY_MAC_KEY=prod-custody-mac-independent-v1\nCAPIBA_NULLIFIER_SECRET=prod-nullifier-secret-independent-v1\n",
            db_path.display(),
            static_dir.display(),
            web_dir.display(),
        ));
        assert!(
            AppState::from_env_source(&prod_no_id_key_env).is_err(),
            "CAPIBA_ENV=production without identity at-rest key/encryption must fail closed"
        );

        // 3. Valid production HA SQLite config connects SqlNonceBackend and encrypts identity at rest
        let ok_env = EnvSource::parse(&format!(
            "CAPIBA_DB_PATH={}\nCAPIBA_STATIC_DATA_DIR={}\nCAPIBA_WEB_DIR={}\nCAPIBA_ENV=production\nCAPIBA_ALLOW_INSECURE_DEV_SECRETS=false\nCAPIBA_SALT=prod-salt-0123456789\nCAPIBA_IDENTITY_PEPPER=prod-pepper-0123456789\nCAPIBA_SIGNING_SEED=prod-signing-seed-v1-alpha\nCAPIBA_CUSTODY_MAC_KEY=prod-custody-mac-independent-v1\nCAPIBA_NULLIFIER_SECRET=prod-nullifier-secret-independent-v1\nCAPIBA_IDENTITY_AT_REST_KEY=prod-identity-at-rest-key-0123456789\nCAPIBA_SHARED_NONCE_STORE=true\nCAPIBA_NONCE_STORE_BACKEND=sqlite\nCAPIBA_ANCHOR_STORE_BACKEND=sqlite\nCAPIBA_REPLICAS=2\n",
            db_path.display(),
            static_dir.display(),
            web_dir.display(),
        ));
        let state = AppState::from_env_source(&ok_env).expect("valid HA + at-rest state");
        assert!(state.identity_at_rest_encrypted);
        assert!(state.ha_nonce_config.shared_nonce_store);
        assert_eq!(state.ha_nonce_config.replicas, 2);
        {
            let mut rt = state.federation.lock().expect("fed lock");
            assert!(rt.nonce_store.has_shared_backend());
            assert_eq!(rt.nonce_store.shared_backend_name(), Some("sqlite"));
            let ck = capiba_federation::CeremonyKey {
                assembly_id: [0x11_u8; 32],
                ucan_cid: [0x22_u8; 32],
                attempt: 1,
            };
            rt.nonce_store
                .consume_ceremony_nonce(ck, 1)
                .expect("first consume");
        }
        drop(state);

        // 4. Reopening state on same DB rejects replay of attempt=1 from frost_consumed_nonces
        let state2 = AppState::from_env_source(&ok_env).expect("reopen HA state");
        let fresh = state2
            .oltp
            .consume_frost_nonce(
                &hex::encode(
                    capiba_federation::CeremonyKey {
                        assembly_id: [0x11_u8; 32],
                        ucan_cid: [0x22_u8; 32],
                        attempt: 1,
                    }
                    .nonce_consumption_id(1_u16.try_into().unwrap()),
                ),
                None,
                &hex::encode([0x11_u8; 32]),
                &hex::encode([0x22_u8; 32]),
                1,
                1,
            )
            .await
            .expect("consume check");
        assert!(
            !fresh,
            "persisted frost_consumed_nonces must reject replay across AppState restarts"
        );

        drop(state2);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn policy_params_fail_closed_and_expose_health_and_policy_routes() {
        use axum::body::{Body, to_bytes};
        use axum::http::{Request, StatusCode};
        use capiba_etl::run_offline_fixture;
        use tower::ServiceExt;

        let tmp = std::env::temp_dir().join(format!(
            "capiba_state_policy_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir tmp");
        let db_path = tmp.join("civic.db");
        let static_dir = tmp.join("static");
        let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
        run_offline_fixture(&db_path, &static_dir).expect("fixture");

        // 1. Fail-closed when CAPIBA_POLICY_PARAMS_FILE points to invalid TOML / unknown key
        let bad_toml = tmp.join("bad-policy.toml");
        std::fs::write(&bad_toml, "[capital]\nunknown_knob = 123\n").expect("write bad toml");
        let bad_env = EnvSource::parse(&format!(
            "CAPIBA_DB_PATH={}\nCAPIBA_STATIC_DATA_DIR={}\nCAPIBA_WEB_DIR={}\nCAPIBA_POLICY_PARAMS_FILE={}\n",
            db_path.display(),
            static_dir.display(),
            web_dir.display(),
            bad_toml.display(),
        ));
        assert!(
            AppState::from_env_source(&bad_env).is_err(),
            "AppState::from_env_source must fail closed on invalid policy-params.toml"
        );

        // 2. Valid override propagates to /api/policy/params and /api/health
        let good_toml = tmp.join("custom-policy.toml");
        std::fs::write(
            &good_toml,
            "schema_version = 1\n\
             policy_epoch = 7\n\
             [capital]\n\
             high_electoral_hhi_10000 = 3_100\n",
        )
        .expect("write good toml");
        let good_env = EnvSource::parse(&format!(
            "CAPIBA_DB_PATH={}\nCAPIBA_STATIC_DATA_DIR={}\nCAPIBA_WEB_DIR={}\nCAPIBA_POLICY_PARAMS_FILE={}\n",
            db_path.display(),
            static_dir.display(),
            web_dir.display(),
            good_toml.display(),
        ));
        let state = AppState::from_env_source(&good_env).expect("valid policy state");
        let expected_sha = state.policy_params.sha256_hex.clone();
        let app = crate::create_router(state);

        let policy_resp = app
            .clone()
            .oneshot(
                Request::get("/api/policy/params")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(policy_resp.status(), StatusCode::OK);
        let policy_body = to_bytes(policy_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let policy_json: serde_json::Value = serde_json::from_slice(&policy_body).unwrap();
        assert_eq!(policy_json["schema_version"], 1);
        assert_eq!(policy_json["policy_epoch"], 7);
        assert_eq!(policy_json["sha256"], expected_sha);
        assert_eq!(policy_json["source_file"], "custom-policy.toml");
        assert_eq!(policy_json["capital"]["high_electoral_hhi_10000"], 3_100);

        let health_resp = app
            .oneshot(Request::get("/api/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);
        let health_body = to_bytes(health_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let health_json: serde_json::Value = serde_json::from_slice(&health_body).unwrap();
        assert_eq!(health_json["policy_epoch"], 7);
        assert_eq!(health_json["policy_params_sha256"], expected_sha);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
