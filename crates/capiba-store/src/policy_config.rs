#![forbid(unsafe_code)]

//! Fail-closed loader for versioned analytical policy parameters (`config/policy-params.toml`).

use std::path::{Path, PathBuf};

use capiba_core::policy_params::PolicyParams;

use crate::env_file::EnvSource;
use crate::error::{StoreError, StoreResult};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedPolicyParams {
    pub params: PolicyParams,
    pub sha256_hex: String,
    pub source_path: Option<PathBuf>,
}

/// Discovers the policy parameters TOML file starting from `start_dir`:
///
/// 1. If `CAPIBA_POLICY_PARAMS_FILE` is set in `env` (or process environment / `.env` / `capiba.toml`),
///    returns that path (resolving relative paths against `start_dir` if needed).
/// 2. Walks `start_dir` and its ancestors looking for `config/policy-params.toml`, stopping at
///    `.git` or `Cargo.lock`.
/// 3. Checks `/etc/capiba/policy-params.toml`.
pub fn discover_policy_params_file_from(start_dir: &Path, env: &EnvSource) -> Option<PathBuf> {
    if let Some(explicit) = env.get("CAPIBA_POLICY_PARAMS_FILE") {
        let path = PathBuf::from(explicit);
        if path.is_absolute() || path.exists() {
            return Some(path);
        }
        return Some(start_dir.join(path));
    }

    for dir in start_dir.ancestors() {
        let candidate = dir.join("config").join("policy-params.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        if dir.join(".git").exists() || dir.join("Cargo.lock").is_file() {
            break;
        }
    }

    let container_path = Path::new("/etc/capiba/policy-params.toml");
    if container_path.is_file() {
        return Some(container_path.to_path_buf());
    }

    None
}

/// Loads and validates `PolicyParams` fail-closed from `start_dir` + `env`.
pub fn load_policy_params_from_dir(
    start_dir: &Path,
    env: &EnvSource,
) -> StoreResult<LoadedPolicyParams> {
    let explicit_configured = env.get("CAPIBA_POLICY_PARAMS_FILE").is_some();
    let Some(path) = discover_policy_params_file_from(start_dir, env) else {
        if explicit_configured {
            return Err(StoreError::BadRequest(String::from(
                "CAPIBA_POLICY_PARAMS_FILE configurado, mas caminho não pôde ser resolvido.",
            )));
        }
        let params = PolicyParams::default();
        let sha256_hex = params.canonical_hash_hex();
        return Ok(LoadedPolicyParams {
            params,
            sha256_hex,
            source_path: None,
        });
    };

    let raw = std::fs::read_to_string(&path).map_err(|e| {
        StoreError::BadRequest(format!(
            "Falha ao ler arquivo de parâmetros de política '{}': {e}",
            path.display()
        ))
    })?;
    let params = PolicyParams::parse_toml(&raw).map_err(|e| {
        StoreError::BadRequest(format!(
            "Parâmetros de política inválidos em '{}': {e}",
            path.display()
        ))
    })?;
    let sha256_hex = params.canonical_hash_hex();
    Ok(LoadedPolicyParams {
        params,
        sha256_hex,
        source_path: Some(path),
    })
}

/// Loads and validates `PolicyParams` using the current working directory and `env`.
pub fn load_policy_params(env: &EnvSource) -> StoreResult<LoadedPolicyParams> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    load_policy_params_from_dir(&cwd, env)
}

/// Loads and validates `PolicyParams` using the default `EnvSource`.
pub fn load_default_policy_params() -> StoreResult<LoadedPolicyParams> {
    let env = EnvSource::load_default();
    load_policy_params(&env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_repo_policy_params_toml_matches_core_defaults_exactly() {
        let repo_toml = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("config")
            .join("policy-params.toml");
        let env = EnvSource::parse(&format!(
            "CAPIBA_POLICY_PARAMS_FILE={}\n",
            repo_toml.display()
        ));
        let loaded = load_policy_params(&env).expect("repo config/policy-params.toml must parse");
        let defaults = PolicyParams::default();
        assert_eq!(loaded.params, defaults);
        assert_eq!(loaded.sha256_hex, defaults.canonical_hash_hex());
        assert!(loaded.source_path.is_some());
    }

    #[test]
    fn override_policy_params_via_env_source_updates_epoch_values_and_hash() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_policy_override_{}.toml",
            std::process::id()
        ));
        std::fs::write(
            &tmp,
            "schema_version = 1\n\
             policy_epoch = 4\n\
             [capital]\n\
             high_electoral_hhi_10000 = 3_000\n",
        )
        .expect("write tmp toml");

        let env = EnvSource::parse(&format!("CAPIBA_POLICY_PARAMS_FILE={}\n", tmp.display()));
        let loaded = load_policy_params(&env).expect("valid override must load");
        assert_eq!(loaded.params.policy_epoch, 4);
        assert_eq!(loaded.params.capital.high_electoral_hhi_10000, 3_000);
        assert_ne!(loaded.sha256_hex, PolicyParams::default().canonical_hash_hex());

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn load_policy_params_is_fail_closed_for_missing_unknown_or_invalid_files() {
        // 1. Explicit missing file fails closed
        let missing = EnvSource::parse(
            "CAPIBA_POLICY_PARAMS_FILE=/tmp/capiba_nonexistent_policy_params_99999.toml\n",
        );
        assert!(load_policy_params(&missing).is_err());

        // 2. Unknown key fails closed
        let tmp_bad_key = std::env::temp_dir().join(format!(
            "capiba_policy_bad_key_{}.toml",
            std::process::id()
        ));
        std::fs::write(&tmp_bad_key, "[capital]\nnot_a_real_key = 1\n").expect("write bad key");
        let env_bad_key = EnvSource::parse(&format!(
            "CAPIBA_POLICY_PARAMS_FILE={}\n",
            tmp_bad_key.display()
        ));
        assert!(load_policy_params(&env_bad_key).is_err());
        let _ = std::fs::remove_file(&tmp_bad_key);

        // 3. Constitutional floor violation fails closed
        let tmp_bad_floor = std::env::temp_dir().join(format!(
            "capiba_policy_bad_floor_{}.toml",
            std::process::id()
        ));
        std::fs::write(
            &tmp_bad_floor,
            "[regional]\nintersectional_min_population = 1000\n",
        )
        .expect("write bad floor");
        let env_bad_floor = EnvSource::parse(&format!(
            "CAPIBA_POLICY_PARAMS_FILE={}\n",
            tmp_bad_floor.display()
        ));
        assert!(load_policy_params(&env_bad_floor).is_err());
        let _ = std::fs::remove_file(&tmp_bad_floor);
    }
}
