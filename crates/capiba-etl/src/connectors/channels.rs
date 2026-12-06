//! Eixo F — Validador estrito de domínios institucionais brasileiros oficiais
//! (`.gov.br`, `.leg.br`, `.mp.br`, `.jus.br`, `.def.br`, `.tc.br`) e seed de canais federais.

use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{SqlExec, SqlParam, SqliteConnRef};
use capiba_store::territory_repo::upsert_data_provenance_db;
use serde_json::json;

use crate::common::merge_json_objects;

const OFFICIAL_BRAZILIAN_SUFFIXES: [&str; 6] =
    [".gov.br", ".leg.br", ".mp.br", ".jus.br", ".def.br", ".tc.br"];

fn host_matches_official_suffix(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with('.') || lower.contains("..") {
        return false;
    }
    OFFICIAL_BRAZILIAN_SUFFIXES
        .iter()
        .any(|suf| lower.len() > suf.len() && lower.ends_with(suf))
}

/// Validador estrito do Eixo F: aceita exclusivamente domínios governamentais/institucionais oficiais.
pub fn is_official_brazilian_domain(url_or_email: &str) -> bool {
    let raw = url_or_email.trim();
    if raw.is_empty() {
        return false;
    }
    if raw.contains("://") {
        let Ok(url) = reqwest::Url::parse(raw) else {
            return false;
        };
        if !matches!(url.scheme(), "http" | "https") {
            return false;
        }
        if !url.username().is_empty() || url.password().is_some() {
            return false;
        }
        return url.host_str().is_some_and(host_matches_official_suffix);
    }
    if raw.contains('@') {
        if raw
            .chars()
            .any(|c| matches!(c, '/' | '?' | '#' | ':' | '\\') || c.is_whitespace())
        {
            return false;
        }
        let Some((local, domain)) = raw.split_once('@') else {
            return false;
        };
        if local.is_empty() || domain.is_empty() || domain.contains('@') {
            return false;
        }
        let Ok(url) = reqwest::Url::parse(&format!("https://{domain}")) else {
            return false;
        };
        if !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return false;
        }
        return url.host_str().is_some_and(host_matches_official_suffix);
    }
    if raw.chars().any(char::is_whitespace) {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(&format!("https://{raw}")) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    url.host_str().is_some_and(host_matches_official_suffix)
}

/// Semeia canais oficiais federais validados por domínio estrito (`.gov.br`, `.mp.br`, `.def.br`, `.tc.br`).
pub fn seed_verified_federal_channels(conn: &Connection) -> StoreResult<usize> {
    seed_verified_federal_channels_db(&SqliteConnRef(conn))
}

/// Versão dual-SQL de [`seed_verified_federal_channels`] operando sobre [`SqlExec`].
pub fn seed_verified_federal_channels_db(db: &impl SqlExec) -> StoreResult<usize> {
    let now = utc_now_iso();
    let channels: &[(&str, &str, &str)] = &[
        ("cgu-br", "falabr", "https://falabr.cgu.gov.br/"),
        (
            "mdhc-br",
            "ouvidoria_disque100",
            "https://www.gov.br/mdh/pt-br/ondh",
        ),
        ("mec-br", "falabr", "https://falabr.cgu.gov.br/"),
        (
            "ms-br",
            "ouvidoria_sus",
            "https://www.gov.br/saude/pt-br/canais-de-atendimento/ouvsus",
        ),
        ("mds-br", "ouvidoria", "https://falabr.cgu.gov.br/"),
        ("mpf-br", "mpf_servicos", "https://www.mpf.mp.br/mpfservicos"),
        ("dpu-br", "atendimento", "https://www.dpu.def.br/"),
        ("tcu-br", "ouvidoria", "https://portal.tcu.gov.br/ouvidoria/"),
    ];

    let mut updated = 0_usize;
    for &(unit_id, key, url) in channels {
        if !is_official_brazilian_domain(url) {
            continue;
        }
        let Some(existing_row) = db.query_opt(
            "SELECT official_channels_json FROM authority_units WHERE id = ?1",
            &[SqlParam::from(unit_id)],
        )?
        else {
            continue;
        };
        let existing_raw = existing_row.get_opt_string(0)?.unwrap_or_default();
        let base_json = json!({
            key: url,
            "dominio_validado": true,
            "verified_at": now,
        })
        .to_string();
        let merged = merge_json_objects(&base_json, &existing_raw);
        let changed = db.execute(
            "UPDATE authority_units SET official_channels_json = ?1 WHERE id = ?2",
            &[SqlParam::from(merged), SqlParam::from(unit_id)],
        )?;
        if changed > 0 {
            updated += 1;
        }
    }

    let ref_year = now.get(..4).and_then(|s| s.parse::<i64>().ok());
    if updated > 0 {
        upsert_data_provenance_db(
            db,
            "br",
            "F",
            "falabr_cgu_ouvidorias",
            "CGU / Fala.BR — Rede Nacional de Ouvidorias e Canais Federais",
            "ingested",
            ref_year,
            updated as i64,
            Some("https://falabr.cgu.gov.br/"),
            None,
            &format!(
                "{updated} canais oficiais federais validados contra domínios .gov.br/.mp.br/.def.br/.tc.br."
            ),
            &now,
        )?;
    }

    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_brazilian_official_domain_validator() {
        assert!(is_official_brazilian_domain(
            "https://www25.senado.leg.br/perfil/1"
        ));
        assert!(is_official_brazilian_domain("sen.alanrick@senado.leg.br"));
        assert!(is_official_brazilian_domain("https://falabr.cgu.gov.br/"));
        assert!(is_official_brazilian_domain("ouvidoria@mppe.mp.br"));
        assert!(is_official_brazilian_domain("https://tjpe.jus.br"));
        assert!(!is_official_brazilian_domain(
            "https://gov.br.phishing.com/"
        ));
        assert!(!is_official_brazilian_domain("contato@empresa.com.br"));
    }

    #[test]
    fn seed_verified_federal_channels_preserves_runtime_keys() {
        let conn = capiba_store::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
        capiba_store::db::init_schema(&conn).expect("schema");
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, created_at)
             VALUES ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00+00:00');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, official_channels_json, created_at)
             VALUES ('cgu-br', 'CGU', 'audit_and_control', 'comptroller_or_ombudsman', 'federal',
                     '{\"authority_ed25519_pubkey_hex\":\"deadbeef\",\"verified_by_org\":\"org-1\"}',
                     '2026-01-01T00:00:00+00:00');",
        )
        .expect("seed");
        let n = seed_verified_federal_channels(&conn).expect("seed channels");
        assert_eq!(n, 1);
        let raw: String = conn
            .query_row(
                "SELECT official_channels_json FROM authority_units WHERE id = 'cgu-br'",
                [],
                |r| r.get(0),
            )
            .expect("select");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("json");
        assert_eq!(v["falabr"], "https://falabr.cgu.gov.br/");
        assert_eq!(v["authority_ed25519_pubkey_hex"], "deadbeef");
        assert_eq!(v["verified_by_org"], "org-1");
    }

    #[test]
    fn rejects_phishing_urls_bare_suffixes_credentials_and_malformed_emails() {
        assert!(!is_official_brazilian_domain("https://phishing.com?.gov.br"));
        assert!(!is_official_brazilian_domain("https://phishing.com#.gov.br"));
        assert!(!is_official_brazilian_domain("https://phishing.com/.gov.br"));
        assert!(!is_official_brazilian_domain("https://.gov.br"));
        assert!(!is_official_brazilian_domain(".gov.br"));
        assert!(!is_official_brazilian_domain("https://gov.br.evil.com/"));
        assert!(!is_official_brazilian_domain("https://user@cgu.gov.br/"));
        assert!(!is_official_brazilian_domain("https://user:pass@cgu.gov.br/"));
        assert!(!is_official_brazilian_domain("ftp://cgu.gov.br/"));
        assert!(!is_official_brazilian_domain("phishing@evil.com?.gov.br"));
        assert!(!is_official_brazilian_domain("phishing@evil.com#.gov.br"));
        assert!(!is_official_brazilian_domain("phishing@evil.com/.gov.br"));
        assert!(!is_official_brazilian_domain("phishing@evil.com:80.gov.br"));
        assert!(!is_official_brazilian_domain("a@b@cgu.gov.br"));
        assert!(!is_official_brazilian_domain("@cgu.gov.br"));
        assert!(is_official_brazilian_domain("atendimento@dpu.def.br"));
        assert!(is_official_brazilian_domain("ouvidoria@tce.pe.tc.br"));
        assert!(is_official_brazilian_domain("https://cgu.gov.br:8443/api"));
    }

    #[test]
    fn seed_verified_federal_channels_skips_ingested_provenance_when_zero_updated() {
        let conn = capiba_store::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
        capiba_store::db::init_schema(&conn).expect("schema");
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, created_at)
             VALUES ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00+00:00');",
        )
        .expect("seed br");

        let n = seed_verified_federal_channels(&conn).expect("seed 0");
        assert_eq!(n, 0);
        let prov_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM territory_data_provenance WHERE source_code = 'falabr_cgu_ouvidorias'",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(prov_cnt, 0, "must not record ingested provenance when updated == 0");
    }
}
