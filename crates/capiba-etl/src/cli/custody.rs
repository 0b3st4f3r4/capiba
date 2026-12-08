//! PQC custody resolution for `--apply-corpus-bundle` and custody verification tests.

use std::path::Path;

pub fn parse_trusted_signers_json(
    raw: &str,
) -> Result<Vec<capiba_store::pqc::HybridPublicKeyInfo>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(String::from("JSON de assinantes confiáveis está vazio."));
    }
    let val: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("JSON inválido de assinante PQC confiável: {e}"))?;
    let pks: Vec<capiba_store::pqc::HybridPublicKeyInfo> = if val.is_array() {
        serde_json::from_value(val)
            .map_err(|e| format!("Lista de HybridPublicKeyInfo inválida: {e}"))?
    } else {
        let one: capiba_store::pqc::HybridPublicKeyInfo = serde_json::from_value(val)
            .map_err(|e| format!("Objeto HybridPublicKeyInfo inválido: {e}"))?;
        vec![one]
    };
    if pks.is_empty() {
        return Err(String::from(
            "Lista de assinantes PQC confiáveis não pode ser vazia.",
        ));
    }
    Ok(pks)
}

pub fn resolve_trusted_bundle_signers_with_env(
    pk_json_path: Option<&Path>,
    env_signers_json: Option<&str>,
    allow_unsigned_dev: bool,
    is_debug_build: bool,
    capiba_env: Option<&str>,
) -> Result<Vec<capiba_store::pqc::HybridPublicKeyInfo>, String> {
    if let Some(path) = pk_json_path {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            format!(
                "Falha ao ler --trusted-signer-pk-json '{}': {e}",
                path.display()
            )
        })?;
        return parse_trusted_signers_json(&raw);
    }
    if let Some(raw_env) = env_signers_json.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_trusted_signers_json(raw_env);
    }
    if allow_unsigned_dev {
        let is_prod = capiba_env
            .map(str::trim)
            .is_some_and(|v| v.eq_ignore_ascii_case("prod") || v.eq_ignore_ascii_case("production"));
        if !is_debug_build || is_prod {
            return Err(String::from(
                "Recusado (fail-closed): --allow-unsigned-dev-bundle é proibido em builds release ou CAPIBA_ENV=prod/production.",
            ));
        }
        return Ok(Vec::new());
    }
    Err(String::from(
        "Informe --trusted-signer-pk-json <path> (ou CAPIBA_TRUSTED_BUNDLE_SIGNERS_FILE / CAPIBA_TRUSTED_BUNDLE_SIGNERS_JSON), ou use --allow-unsigned-dev-bundle apenas em desenvolvimento local (debug).",
    ))
}

pub fn resolve_trusted_bundle_signers(
    pk_json_path: Option<&Path>,
    env_signers_json: Option<&str>,
    allow_unsigned_dev: bool,
) -> Result<Vec<capiba_store::pqc::HybridPublicKeyInfo>, String> {
    let capiba_env = capiba_store::env_file::get_env_var("CAPIBA_ENV");
    resolve_trusted_bundle_signers_with_env(
        pk_json_path,
        env_signers_json,
        allow_unsigned_dev,
        cfg!(debug_assertions),
        capiba_env.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "sqlite")]
    use capiba_etl::corpus_bundle::{apply_corpus_bundle_db, export_corpus_bundle_db};
    use capiba_store::pqc::HybridKeypair;
    #[cfg(feature = "sqlite")]
    use capiba_store::sql_db::CivicSqlDb;

    #[test]
    fn apply_corpus_bundle_custody_fails_closed_without_trusted_signers() {
        let err = resolve_trusted_bundle_signers_with_env(None, None, false, true, None)
            .expect_err("must fail-closed without trusted signers");
        assert!(err.contains("--trusted-signer-pk-json"));
    }

    #[test]
    fn apply_corpus_bundle_custody_allows_dev_opt_in_only_in_non_prod_debug() {
        let pks = resolve_trusted_bundle_signers_with_env(None, None, true, true, Some("dev"))
            .expect("explicit debug non-prod opt-in succeeds");
        assert!(pks.is_empty());

        let err_rel =
            resolve_trusted_bundle_signers_with_env(None, None, true, false, Some("dev"))
                .expect_err("release build must refuse --allow-unsigned-dev-bundle");
        assert!(err_rel.contains("proibido em builds release"));

        let err_prod =
            resolve_trusted_bundle_signers_with_env(None, None, true, true, Some("production"))
                .expect_err("CAPIBA_ENV=production must refuse --allow-unsigned-dev-bundle");
        assert!(err_prod.contains("CAPIBA_ENV=prod/production"));
    }

    #[test]
    fn apply_corpus_bundle_custody_parses_single_and_array_public_keys_and_rejects_malformed() {
        let kp = HybridKeypair::from_seed_material("wave2a-test-seed").expect("kp");
        let pk = kp.public_key_info();
        let tmp = std::env::temp_dir().join(format!(
            "capiba_wave2a_pk_parse_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");

        let single_path = tmp.join("single.json");
        std::fs::write(&single_path, serde_json::to_string(&pk).unwrap()).expect("write single");
        let parsed_single =
            resolve_trusted_bundle_signers_with_env(Some(&single_path), None, false, false, None)
                .expect("parse single");
        assert_eq!(parsed_single.len(), 1);
        assert_eq!(
            parsed_single[0].key_fingerprint_sha256,
            pk.key_fingerprint_sha256
        );

        let arr_json = serde_json::to_string(&vec![pk.clone()]).unwrap();
        let parsed_arr =
            resolve_trusted_bundle_signers_with_env(None, Some(&arr_json), false, false, None)
                .expect("parse array");
        assert_eq!(parsed_arr.len(), 1);
        assert_eq!(
            parsed_arr[0].key_fingerprint_sha256,
            pk.key_fingerprint_sha256
        );

        assert!(
            resolve_trusted_bundle_signers_with_env(None, Some("[]"), false, false, None).is_err()
        );
        assert!(
            resolve_trusted_bundle_signers_with_env(None, Some("{bad"), false, false, None)
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn apply_corpus_bundle_cli_path_cryptographically_rejects_unsigned_bundle_when_trusted_pk_configured() {
        let kp = HybridKeypair::from_seed_material("wave2a-e2e-trusted").expect("kp");
        let tmp = std::env::temp_dir().join(format!(
            "capiba_wave2a_e2e_bundle_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let src_db = tmp.join("src.db");
        let src_static = tmp.join("src_static");
        let dst_db = tmp.join("dst.db");
        let dst_static = tmp.join("dst_static");
        let bundle_dir = tmp.join("bundle");
        let staging_dir = tmp.join("staging");
        let pk_json_path = tmp.join("trusted_pk.json");

        capiba_etl::run_offline_fixture(&src_db, &src_static).expect("seed src");
        capiba_etl::run_offline_fixture(&dst_db, &dst_static).expect("seed dst");

        let src_sql = CivicSqlDb::open_sqlite(&src_db).expect("open src");
        export_corpus_bundle_db(&src_sql, &src_static, &bundle_dir, None)
            .expect("export unsigned bundle");

        std::fs::write(
            &pk_json_path,
            serde_json::to_string(&kp.public_key_info()).unwrap(),
        )
        .expect("write pk json");
        let trusted =
            resolve_trusted_bundle_signers_with_env(Some(&pk_json_path), None, false, false, None)
                .expect("resolve trusted pk");

        let dst_sql = CivicSqlDb::open_sqlite(&dst_db).expect("open dst");
        let err = apply_corpus_bundle_db(
            &dst_sql,
            "dst.db",
            &staging_dir,
            &dst_static,
            &bundle_dir,
            &trusted,
        )
        .expect_err("unsigned bundle must be cryptographically rejected when trusted_pks is non-empty");
        let msg = err.to_string();
        assert!(
            msg.contains("sem assinatura PQC"),
            "unexpected error for unsigned bundle: {msg}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
