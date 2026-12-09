#![forbid(unsafe_code)]

//! Lightweight configuration and `.env` file reader (zero external dependencies,
//! `#![forbid(unsafe_code)]`-compatible).
//!
//! Precedence (highest to lowest):
//! 1. Process environment (`std::env::var(key)`)
//! 2. Secret file reference (`std::env::var(format!("{key}_FILE"))`)
//! 3. Discovered `.env` file
//! 4. Discovered `config/capiba.toml` file (non-secret defaults)

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static DEFAULT_ENV_CACHE: OnceLock<EnvSource> = OnceLock::new();

#[derive(Clone, Debug, Default)]
pub struct EnvSource {
    values: HashMap<String, String>,
    source_path: Option<PathBuf>,
}

/// Discovers the base non-secret TOML configuration file starting from `start_dir`:
///
/// 1. If `CAPIBA_CONFIG_FILE` is set and non-empty in the environment, returns that path;
/// 2. Walks `start_dir` and its ancestors looking for `config/capiba.toml`, stopping at the
///    project root (directory containing `.git` or `Cargo.lock`);
/// 3. Checks standard container/Kubernetes mount `/etc/capiba/capiba.toml`.
pub fn discover_config_file_from(start_dir: &Path) -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("CAPIBA_CONFIG_FILE") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }

    for dir in start_dir.ancestors() {
        let candidate = dir.join("config").join("capiba.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        if dir.join(".git").exists() || dir.join("Cargo.lock").is_file() {
            break;
        }
    }

    let container_path = Path::new("/etc/capiba/capiba.toml");
    if container_path.is_file() {
        return Some(container_path.to_path_buf());
    }

    None
}

/// Discovers the default `config/capiba.toml` file starting from `std::env::current_dir()`.
pub fn discover_default_config_file() -> Option<PathBuf> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    discover_config_file_from(&cwd)
}

/// Discovers the most appropriate `.env` file starting from `start_dir`:
///
/// 1. If `CAPIBA_ENV_FILE` is set and non-empty in the environment, returns that path;
/// 2. Walks `start_dir` and its ancestors looking for `.env`, stopping after the project
///    root (directory containing `.git` or `Cargo.lock`) so it does not leak outside the repo;
/// 3. Finally checks standard container/Kubernetes paths (`/etc/capiba-env/.env` and `/app/data/.env`).
pub fn discover_env_file_from(start_dir: &Path) -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("CAPIBA_ENV_FILE") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }

    for dir in start_dir.ancestors() {
        let candidate = dir.join(".env");
        if candidate.is_file() {
            return Some(candidate);
        }
        if dir.join(".git").exists() || dir.join("Cargo.lock").is_file() {
            break;
        }
    }

    for container_path in ["/etc/capiba-env/.env", "/app/data/.env"] {
        let candidate = Path::new(container_path);
        if candidate.is_file() {
            return Some(candidate.to_path_buf());
        }
    }

    None
}

/// Discovers the default `.env` file starting from the current working directory (`std::env::current_dir()`).
pub fn discover_default_env_file() -> Option<PathBuf> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    discover_env_file_from(&cwd)
}

fn parse_env_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    if let Some(after_open) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after_open.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                },
                other => out.push(other),
            }
        }
        return out;
    }

    if let Some(after_open) = trimmed.strip_prefix('\'') {
        if let Some(end_idx) = after_open.find('\'') {
            return after_open[..end_idx].to_owned();
        }
        return after_open.to_owned();
    }

    // Unquoted value: strip inline `# ...` comment only when preceded by whitespace.
    let mut prev_ws = false;
    for (idx, ch) in trimmed.char_indices() {
        if ch == '#' && prev_ws {
            return trimmed[..idx].trim_end().to_owned();
        }
        prev_ws = ch.is_whitespace();
    }
    trimmed.to_owned()
}

fn strip_toml_inline_comment(raw: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => {}
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return raw[..idx].trim_end(),
            _ => {}
        }
    }
    raw.trim()
}

fn parse_toml_scalar(raw: &str) -> Option<String> {
    let stripped = strip_toml_inline_comment(raw).trim();
    if stripped.is_empty() || stripped.starts_with('[') || stripped.starts_with('{') {
        return None;
    }
    if stripped.starts_with('"') || stripped.starts_with('\'') {
        let val = parse_env_value(stripped);
        return (!val.is_empty()).then_some(val);
    }
    Some(stripped.to_owned())
}

fn map_toml_key_to_env(section: &str, key: &str) -> String {
    if key.starts_with("CAPIBA_") || key == "RUST_LOG" {
        return key.to_owned();
    }
    match (section, key) {
        ("server", "bind") => String::from("CAPIBA_BIND"),
        ("server", "web_dir") => String::from("CAPIBA_WEB_DIR"),
        ("server", "node_role") => String::from("CAPIBA_NODE_ROLE"),
        ("server", "node_id") => String::from("CAPIBA_NODE_ID"),
        ("server", "rust_log") => String::from("RUST_LOG"),
        ("database", "oltp_backend") => String::from("CAPIBA_OLTP_BACKEND"),
        ("database", "db_path") => String::from("CAPIBA_DB_PATH"),
        ("database", "identity_db_path") => String::from("CAPIBA_IDENTITY_DB_PATH"),
        ("database", "custody_path") => String::from("CAPIBA_CUSTODY_PATH"),
        ("database", "sqlite_read_pool_max") => String::from("CAPIBA_SQLITE_READ_POOL_MAX"),
        ("database", "pg_pool_max_size") => String::from("CAPIBA_PG_POOL_MAX_SIZE"),
        ("security", "hsts_enabled") => String::from("CAPIBA_HSTS_ENABLED"),
        ("security", "trust_proxy") => String::from("CAPIBA_TRUST_PROXY"),
        ("security", "allow_insecure_dev_secrets") => {
            String::from("CAPIBA_ALLOW_INSECURE_DEV_SECRETS")
        }
        ("security", "rate_limit_read_per_min") => String::from("CAPIBA_RATE_LIMIT_READ_PER_MIN"),
        ("security", "rate_limit_write_per_min") => String::from("CAPIBA_RATE_LIMIT_WRITE_PER_MIN"),
        ("security", "request_timeout_secs") => String::from("CAPIBA_REQUEST_TIMEOUT_SECS"),
        ("security", "profile_updates_max") => String::from("CAPIBA_PROFILE_UPDATES_MAX"),
        ("security", "profile_updates_window_days") => {
            String::from("CAPIBA_PROFILE_UPDATES_WINDOW_DAYS")
        }
        ("security", "allowed_origins") => String::from("CAPIBA_ALLOWED_ORIGINS"),
        ("scheduler", "etl_cron_hours") => String::from("CAPIBA_ETL_CRON_HOURS"),
        ("scheduler", "merkle_anchor_hours") => String::from("CAPIBA_MERKLE_ANCHOR_HOURS"),
        ("scheduler", "merkle_anchor_path") => String::from("CAPIBA_MERKLE_ANCHOR_PATH"),
        ("scheduler", "osc_vigil_tick_secs") => String::from("CAPIBA_OSC_VIGIL_TICK_SECS"),
        ("features", "geojson_on_demand_enrich") => {
            String::from("CAPIBA_GEOJSON_ON_DEMAND_ENRICH")
        }
        ("features", "hero_remote_fetch") => String::from("CAPIBA_HERO_REMOTE_FETCH"),
        ("features", "wiki_remote_fetch") => String::from("CAPIBA_WIKI_REMOTE_FETCH"),
        ("etl", "static_data_dir") => String::from("CAPIBA_STATIC_DATA_DIR"),
        ("etl", "backup_dir") => String::from("CAPIBA_BACKUP_DIR"),
        ("lakehouse", "dir") => String::from("CAPIBA_LAKEHOUSE_DIR"),
        ("lakehouse", "sync_snapshot_limit") => {
            String::from("CAPIBA_LAKEHOUSE_SYNC_SNAPSHOT_LIMIT")
        }
        ("lakehouse", "bronze_s3_bucket") => String::from("CAPIBA_BRONZE_S3_BUCKET"),
        ("lakehouse", "bronze_s3_region") => String::from("CAPIBA_BRONZE_S3_REGION"),
        ("lakehouse", "bronze_s3_endpoint") => String::from("CAPIBA_BRONZE_S3_ENDPOINT"),
        ("lakehouse", "bronze_s3_prefix") => String::from("CAPIBA_BRONZE_S3_PREFIX"),
        ("policy", "params_file") => String::from("CAPIBA_POLICY_PARAMS_FILE"),
        ("", other) => format!("CAPIBA_{}", other.to_ascii_uppercase()),
        (sec, other) => format!(
            "CAPIBA_{}_{}",
            sec.to_ascii_uppercase(),
            other.to_ascii_uppercase()
        ),
    }
}

impl EnvSource {
    /// Parses a minimal non-secret TOML configuration file (`[section]` + `key = value`)
    /// into canonical `CAPIBA_*` key-value pairs.
    pub fn parse_toml(content: &str) -> HashMap<String, String> {
        let mut values = HashMap::new();
        let clean = content.strip_prefix('\u{FEFF}').unwrap_or(content);
        let mut section = String::new();

        for raw_line in clean.lines() {
            let line = strip_toml_inline_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix('[')
                && let Some(sec_end) = rest.find(']')
            {
                section = rest[..sec_end].trim().to_ascii_lowercase();
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            if key.is_empty() {
                continue;
            }
            if let Some(val) = parse_toml_scalar(raw_val) {
                let env_key = map_toml_key_to_env(&section, key);
                values.insert(env_key, val);
            }
        }

        values
    }

    /// Parses the contents of a `.env` file.
    pub fn parse(content: &str) -> Self {
        let mut values = HashMap::new();
        let clean = content.strip_prefix('\u{FEFF}').unwrap_or(content);

        for raw_line in clean.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let without_export = line
                .strip_prefix("export ")
                .or_else(|| line.strip_prefix("export\t"))
                .unwrap_or(line)
                .trim_start();
            let Some((raw_key, raw_val)) = without_export.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            if key.is_empty() {
                continue;
            }
            let val = parse_env_value(raw_val);
            values.insert(key.to_owned(), val);
        }

        Self {
            values,
            source_path: None,
        }
    }

    /// Loads a `.env` file from `path`, returning empty if missing or unreadable.
    pub fn from_file(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(content) => {
                let mut parsed = Self::parse(&content);
                parsed.source_path = Some(path.to_path_buf());
                parsed
            }
            Err(_) => Self::default(),
        }
    }

    /// Loads `config/capiba.toml` (when present) overlaid by the discovered `.env` file.
    /// Process environment variables and `*_FILE` references always take precedence at lookup.
    pub fn load_default() -> Self {
        let cfg_path = discover_default_config_file();
        let env_path = discover_default_env_file();
        Self::load_from_paths(cfg_path.as_deref(), env_path.as_deref())
    }

    /// Loads an optional base TOML config overlaid by an optional `.env` file.
    pub fn load_from_paths(config_toml_path: Option<&Path>, env_path: Option<&Path>) -> Self {
        let mut merged = HashMap::new();
        if let Some(cfg_path) = config_toml_path
            && let Ok(content) = std::fs::read_to_string(cfg_path)
        {
            merged.extend(Self::parse_toml(&content));
        }

        let mut env_source_path = None;
        if let Some(path) = env_path {
            let parsed = Self::from_file(path);
            env_source_path = parsed.source_path;
            merged.extend(parsed.values);
        }

        Self {
            values: merged,
            source_path: env_source_path,
        }
    }

    /// Path of the loaded `.env` file, when present.
    pub fn source_path(&self) -> Option<&Path> {
        self.source_path.as_deref()
    }

    /// Gets the non-empty value for `key`, prioritizing `std::env::var`, then `{key}_FILE`,
    /// then `.env` / `config/capiba.toml`.
    pub fn get(&self, key: &str) -> Option<String> {
        if let Ok(v) = std::env::var(key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
        let file_var = format!("{key}_FILE");
        if let Ok(path) = std::env::var(&file_var) {
            let trimmed_path = path.trim();
            if !trimmed_path.is_empty()
                && let Ok(file_val) = std::fs::read_to_string(trimmed_path)
            {
                let trimmed_val = file_val.trim();
                if !trimmed_val.is_empty() {
                    return Some(trimmed_val.to_owned());
                }
            }
        }
        self.values
            .get(key)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    }

    /// Reads a boolean (`1|true|yes|on` or `0|false|no|off`), returning `default` if absent.
    pub fn get_bool(&self, key: &str, default: bool) -> bool {
        match self.get(key) {
            Some(v) => match v.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => true,
                "0" | "false" | "no" | "off" => false,
                _ => default,
            },
            None => default,
        }
    }

    /// Reads a `u32`, returning `default` if absent or invalid.
    pub fn get_u32(&self, key: &str, default: u32) -> u32 {
        self.get(key)
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(default)
    }

    /// Reads a `u64`, returning `default` if absent or invalid.
    pub fn get_u64(&self, key: &str, default: u64) -> u64 {
        self.get(key)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(default)
    }
}

/// Checks `std::env::var` first and then the cached default `.env` file (`OnceLock`).
pub fn get_env_var(key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(key) {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    DEFAULT_ENV_CACHE
        .get_or_init(EnvSource::load_default)
        .get(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dotenv_with_bom_exports_quotes_escapes_and_comments() {
        let raw = "\u{FEFF}# Comentário inicial\n\
                   \n\
                   export DEEPSEEK_API_KEY=\"sk-demo-123\" # inline comment\n\
                   CAPIBA_SALT='seed#with#hash'\n\
                   MULTILINE=\"linha1\\nlinha2\\t\\\"ok\\\"\\\\fim\"\n\
                   PLAIN_VAL = valor_simples   # comentario inline\n\
                   HASH_NO_SPACE=abc#123\n\
                   EMPTY_KEY=\n";

        let parsed = EnvSource::parse(raw);
        assert_eq!(parsed.get("DEEPSEEK_API_KEY").as_deref(), Some("sk-demo-123"));
        assert_eq!(parsed.get("CAPIBA_SALT").as_deref(), Some("seed#with#hash"));
        assert_eq!(
            parsed.get("MULTILINE").as_deref(),
            Some("linha1\nlinha2\t\"ok\"\\fim")
        );
        assert_eq!(parsed.get("PLAIN_VAL").as_deref(), Some("valor_simples"));
        assert_eq!(parsed.get("HASH_NO_SPACE").as_deref(), Some("abc#123"));
        assert_eq!(parsed.get("EMPTY_KEY"), None);
    }

    #[test]
    fn loads_from_file_and_parses_typed_values() {
        let tmp = std::env::temp_dir().join(format!("capiba_env_test_{}.env", std::process::id()));
        std::fs::write(
            &tmp,
            "CAPIBA_TEST_BOOL=true\nCAPIBA_TEST_U32=120\nCAPIBA_TEST_U64=24\n",
        )
        .expect("write tmp env");

        let src = EnvSource::from_file(&tmp);
        assert_eq!(src.source_path(), Some(tmp.as_path()));
        assert!(src.get_bool("CAPIBA_TEST_BOOL", false));
        assert_eq!(src.get_u32("CAPIBA_TEST_U32", 10), 120);
        assert_eq!(src.get_u64("CAPIBA_TEST_U64", 0), 24);
        assert!(!src.get_bool("CAPIBA_MISSING_BOOL", false));

        let missing = EnvSource::from_file(Path::new("/tmp/capiba_nonexistent_dotenv_12345.env"));
        assert_eq!(missing.source_path(), None);
        assert_eq!(missing.get("ANY"), None);

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn discovers_project_root_dotenv_from_nested_subdir_and_stops_at_project_boundary() {
        let base = std::env::temp_dir().join(format!("capiba_env_discover_{}", std::process::id()));
        let outer = base.join("outer");
        let root = outer.join("project_root");
        let nested = root.join("crates").join("capiba-api").join("src");
        std::fs::create_dir_all(&nested).expect("create nested dirs");

        // `.env` above project root must NOT be read across a project boundary (Cargo.lock / .git).
        std::fs::write(outer.join(".env"), "OUTER_LEAK=1\n").expect("write outer .env");
        std::fs::write(root.join("Cargo.lock"), "# lock\n").expect("write Cargo.lock");

        // 1. Without `.env` at project root: returns None (does not walk up to `outer`).
        assert_eq!(discover_env_file_from(&nested), None);

        // 2. With `.env` at project root: discovers it from any subdirectory.
        let root_env = root.join(".env");
        std::fs::write(&root_env, "CAPIBA_LOCAL_ONLY=sim\n").expect("write root .env");
        let found = discover_env_file_from(&nested);
        assert_eq!(found.as_deref(), Some(root_env.as_path()));

        let loaded = EnvSource::from_file(found.as_deref().unwrap());
        assert_eq!(loaded.source_path(), Some(root_env.as_path()));
        assert_eq!(loaded.get("CAPIBA_LOCAL_ONLY").as_deref(), Some("sim"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn parses_toml_config_and_respects_overlay_precedence() {
        let toml_raw = "\
            # comment\n\
            [server]\n\
            bind = \"0.0.0.0:9000\" # inline\n\
            node_role = 'idp'\n\
            [features]\n\
            geojson_on_demand_enrich = false\n\
            [scheduler]\n\
            osc_vigil_tick_secs = 3600\n";
        let parsed = EnvSource::parse_toml(toml_raw);
        assert_eq!(parsed.get("CAPIBA_BIND").map(String::as_str), Some("0.0.0.0:9000"));
        assert_eq!(parsed.get("CAPIBA_NODE_ROLE").map(String::as_str), Some("idp"));
        assert_eq!(
            parsed.get("CAPIBA_GEOJSON_ON_DEMAND_ENRICH").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            parsed.get("CAPIBA_OSC_VIGIL_TICK_SECS").map(String::as_str),
            Some("3600")
        );

        let base = std::env::temp_dir().join(format!("capiba_toml_disc_{}", std::process::id()));
        let cfg_dir = base.join("config");
        std::fs::create_dir_all(&cfg_dir).expect("mkdir config");
        std::fs::write(base.join("Cargo.lock"), "# lock\n").expect("write lock");
        let cfg_path = cfg_dir.join("capiba.toml");
        std::fs::write(&cfg_path, toml_raw).expect("write capiba.toml");
        assert_eq!(discover_config_file_from(&base).as_deref(), Some(cfg_path.as_path()));

        let env_path = base.join(".env");
        std::fs::write(&env_path, "CAPIBA_NODE_ROLE=primary\n").expect("write .env");
        let layered = EnvSource::load_from_paths(Some(&cfg_path), Some(&env_path));
        assert_eq!(layered.get("CAPIBA_BIND").as_deref(), Some("0.0.0.0:9000"));
        assert_eq!(layered.get("CAPIBA_NODE_ROLE").as_deref(), Some("primary"));
        assert!(!layered.get_bool("CAPIBA_GEOJSON_ON_DEMAND_ENRICH", true));
        assert_eq!(layered.get_u64("CAPIBA_OSC_VIGIL_TICK_SECS", 86400), 3600);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn maps_operational_pool_timeout_and_s3_bronze_toml_knobs() {
        let toml_raw = "\
            [database]\n\
            sqlite_read_pool_max = 12\n\
            pg_pool_max_size = 24\n\
            [security]\n\
            request_timeout_secs = 45\n\
            [lakehouse]\n\
            bronze_s3_bucket = \"capiba-bronze\"\n\
            bronze_s3_region = \"sa-east-1\"\n\
            bronze_s3_endpoint = \"https://s3.example.invalid\"\n\
            bronze_s3_prefix = \"prod\"\n";
        let parsed = EnvSource::parse_toml(toml_raw);
        assert_eq!(parsed.get("CAPIBA_SQLITE_READ_POOL_MAX").map(String::as_str), Some("12"));
        assert_eq!(parsed.get("CAPIBA_PG_POOL_MAX_SIZE").map(String::as_str), Some("24"));
        assert_eq!(parsed.get("CAPIBA_REQUEST_TIMEOUT_SECS").map(String::as_str), Some("45"));
        assert_eq!(parsed.get("CAPIBA_BRONZE_S3_BUCKET").map(String::as_str), Some("capiba-bronze"));
        assert_eq!(parsed.get("CAPIBA_BRONZE_S3_REGION").map(String::as_str), Some("sa-east-1"));
        assert_eq!(
            parsed.get("CAPIBA_BRONZE_S3_ENDPOINT").map(String::as_str),
            Some("https://s3.example.invalid")
        );
        assert_eq!(parsed.get("CAPIBA_BRONZE_S3_PREFIX").map(String::as_str), Some("prod"));
    }
}
