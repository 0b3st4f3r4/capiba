//! Eixo F — Validador estrito de domínios institucionais brasileiros oficiais
//! (`.gov.br`, `.leg.br`, `.mp.br`, `.jus.br`, `.def.br`, `.tc.br`) e seed de canais federais.

use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::territory_repo::upsert_data_provenance;
use rusqlite::params;
use serde_json::json;

/// Validador estrito do Eixo F: aceita exclusivamente domínios governamentais/institucionais oficiais.
pub fn is_official_brazilian_domain(url_or_email: &str) -> bool {
    let raw = url_or_email.trim().to_lowercase();
    let host = if let Some(after_at) = raw.rsplit('@').next()
        && raw.contains('@')
        && !raw.contains("://")
    {
        after_at
    } else {
        let stripped = raw
            .strip_prefix("https://")
            .or_else(|| raw.strip_prefix("http://"))
            .unwrap_or(&raw);
        stripped.split('/').next().unwrap_or("")
    };
    let host = host.split(':').next().unwrap_or("");
    [".gov.br", ".leg.br", ".mp.br", ".jus.br", ".def.br", ".tc.br"]
        .iter()
        .any(|suf| host.ends_with(suf))
}

/// Semeia canais oficiais federais validados por domínio estrito (`.gov.br`, `.mp.br`, `.def.br`, `.tc.br`).
pub fn seed_verified_federal_channels(conn: &Connection) -> StoreResult<usize> {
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
        let changed = conn.execute(
            "UPDATE authority_units
             SET official_channels_json = json_patch(
                 ?1,
                 CASE
                     WHEN json_valid(official_channels_json)
                      AND json_type(official_channels_json) = 'object'
                     THEN official_channels_json
                     ELSE '{}'
                 END
             )
             WHERE id = ?2",
            params![
                json!({
                    key: url,
                    "dominio_validado": true,
                    "verified_at": now,
                })
                .to_string(),
                unit_id
            ],
        )?;
        if changed > 0 {
            updated += 1;
        }
    }

    upsert_data_provenance(
        conn,
        "br",
        "F",
        "falabr_cgu_ouvidorias",
        "CGU / Fala.BR — Rede Nacional de Ouvidorias e Canais Federais",
        "ingested",
        Some(2026),
        updated as i64,
        Some("https://falabr.cgu.gov.br/"),
        None,
        &format!(
            "{updated} canais oficiais federais validados contra domínios .gov.br/.mp.br/.def.br/.tc.br."
        ),
        &now,
    )?;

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
}
