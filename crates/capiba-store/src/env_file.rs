#![forbid(unsafe_code)]

//! Lightweight `.env` file reader (zero external dependencies, `#![forbid(unsafe_code)]`-compatible).
//!
//! Variables already set in the process environment (`std::env::var`) always take precedence
//! over values loaded from the `.env` file.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static DEFAULT_ENV_CACHE: OnceLock<EnvSource> = OnceLock::new();

#[derive(Clone, Debug, Default)]
pub struct EnvSource {
    values: HashMap<String, String>,
    source_path: Option<PathBuf>,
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

impl EnvSource {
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

    /// Loads the file pointed to by `CAPIBA_ENV_FILE`, `.env` at the project root (if present),
    /// or optional container paths. Returns `EnvSource::default()` if none exist.
    pub fn load_default() -> Self {
        match discover_default_env_file() {
            Some(path) => Self::from_file(&path),
            None => Self::default(),
        }
    }

    /// Path of the loaded `.env` file, when present.
    pub fn source_path(&self) -> Option<&Path> {
        self.source_path.as_deref()
    }

    /// Gets the non-empty value for `key`, prioritizing `std::env::var` over `.env`.
    pub fn get(&self, key: &str) -> Option<String> {
        if let Ok(v) = std::env::var(key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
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
}
