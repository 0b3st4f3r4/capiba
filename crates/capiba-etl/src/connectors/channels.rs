//! Eixo F — Validador estrito de domínios institucionais brasileiros oficiais
//! (`.gov.br`, `.leg.br`, `.mp.br`, `.jus.br`, `.def.br`, `.tc.br`) e seed de canais federais.

use std::collections::{BTreeMap, HashMap};

use capiba_core::cpf::normalize_pt_ascii;
#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqliteConnRef;
use capiba_store::territory_repo::upsert_data_provenance_db;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::csv::digits_only;
use crate::common::merge_json_objects;

const OFFICIAL_BRAZILIAN_SUFFIXES: [&str; 6] =
    [".gov.br", ".leg.br", ".mp.br", ".jus.br", ".def.br", ".tc.br"];
const NON_GOV_INSTITUTIONAL_SUFFIXES: [&str; 2] = [".com.br", ".org.br"];

fn host_matches_suffixes(host: &str, suffixes: &[&str]) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with('.') || lower.contains("..") {
        return false;
    }
    suffixes
        .iter()
        .any(|suf| lower.len() > suf.len() && lower.ends_with(suf))
}

fn validate_url_or_email_host(url_or_email: &str, suffixes: &[&str]) -> bool {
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
        return url
            .host_str()
            .is_some_and(|h| host_matches_suffixes(h, suffixes));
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
        return url
            .host_str()
            .is_some_and(|h| host_matches_suffixes(h, suffixes));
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
    url.host_str()
        .is_some_and(|h| host_matches_suffixes(h, suffixes))
}

/// Validador estrito do Eixo F: aceita exclusivamente domínios governamentais/institucionais oficiais.
pub fn is_official_brazilian_domain(url_or_email: &str) -> bool {
    validate_url_or_email_host(url_or_email, &OFFICIAL_BRAZILIAN_SUFFIXES)
}

/// Identifica domínios institucionais não-governamentais (`.com.br`, `.org.br`), típicos de
/// estatais, consórcios públicos e comitês de bacia hidrográfica (CBHs).
pub fn is_non_gov_institutional_domain(url_or_email: &str) -> bool {
    validate_url_or_email_host(url_or_email, &NON_GOV_INSTITUTIONAL_SUFFIXES)
}

/// Exceção auditada via Receita Federal (RFB) ou PNCP que autoriza despacho direto excepcional
/// para canal `.com.br` / `.org.br` (estatal/consórcio/CBH).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditedRfbPncpChannelException {
    pub source: String,
    pub cnpj: String,
    pub audit_ref: String,
}

/// Decisão determinística de elegibilidade para despacho direto (`can_receive_direct_dispatch`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelDispatchDecision {
    pub can_receive_direct_dispatch: i64,
    pub has_official_gov_channel: bool,
    pub has_non_gov_br_channel: bool,
    pub has_audited_rfb_pncp_exception: bool,
    pub dispatch_via_gov_authority_id: Option<String>,
    pub reason: String,
}

/// Relatório de aplicação da política de despacho direto em `authority_units`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelDispatchSyncReport {
    pub units_scanned: usize,
    pub units_updated: usize,
    pub units_blocked_non_gov_br: usize,
    pub units_allowed_by_rfb_pncp_exception: usize,
}

/// Extrai e valida eventual exceção RFB/PNCP auditada registrada em `official_channels_json`.
pub fn parse_audited_rfb_pncp_exception(
    channels_json: &Value,
) -> Option<AuditedRfbPncpChannelException> {
    let flag = channels_json
        .get("audited_rfb_pncp_exception")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !flag {
        return None;
    }
    let source = channels_json
        .get("exception_source")
        .or_else(|| channels_json.get("audited_source"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())?;
    if source != "rfb" && source != "pncp" {
        return None;
    }
    let cnpj_digits = channels_json
        .get("exception_cnpj")
        .or_else(|| channels_json.get("cnpj"))
        .and_then(Value::as_str)
        .map(digits_only)?;
    if cnpj_digits.len() != 14 {
        return None;
    }
    let audit_ref = channels_json
        .get("exception_audit_ref")
        .or_else(|| channels_json.get("audit_ref"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    Some(AuditedRfbPncpChannelException {
        source,
        cnpj: cnpj_digits,
        audit_ref,
    })
}

fn is_indirect_entity_kind_or_name(
    unit_kind: &str,
    unit_name: &str,
    taxonomy_code: Option<&str>,
) -> bool {
    if matches!(
        unit_kind.trim(),
        "state_owned_enterprise" | "public_consortium"
    ) {
        return true;
    }
    let check = |raw: &str| {
        let norm = normalize_pt_ascii(raw);
        norm.contains("comite de bacia")
            || norm.split_whitespace().any(|tok| tok == "cbh")
            || norm.starts_with("cbh ")
            || norm.contains("consorcio publico")
            || norm.contains("consorcio intermunicipal")
    };
    check(unit_name) || taxonomy_code.is_some_and(check)
}

fn inspect_channel_domains(channels_json: &Value) -> (bool, bool) {
    let Some(obj) = channels_json.as_object() else {
        return (false, false);
    };
    let mut has_gov = false;
    let mut has_non_gov = false;
    for (key, val) in obj {
        if matches!(
            key.as_str(),
            "verified_at"
                | "authority_ed25519_pubkey_hex"
                | "verified_by_org"
                | "exception_source"
                | "audited_source"
                | "exception_cnpj"
                | "cnpj"
                | "exception_audit_ref"
                | "audit_ref"
                | "dispatch_via_gov_authority_id"
                | "direct_dispatch_policy"
        ) {
            continue;
        }
        if let Some(s) = val.as_str() {
            if is_official_brazilian_domain(s) {
                has_gov = true;
            } else if is_non_gov_institutional_domain(s) {
                has_non_gov = true;
            }
        }
    }
    (has_gov, has_non_gov)
}

/// Avalia a política de despacho direto (`can_receive_direct_dispatch`) para uma unidade:
/// canais `.com.br`/`.org.br` (estatais/consórcios/CBHs) recebem `0` por padrão e despacham
/// pelo `.gov.br` do ente concedente/regulador, salvo exceção RFB/PNCP auditada.
pub fn evaluate_channel_dispatch_policy(
    unit_kind: &str,
    unit_name: &str,
    taxonomy_code: Option<&str>,
    channels_json: &Value,
    granting_or_regulator_gov_unit_id: Option<&str>,
) -> ChannelDispatchDecision {
    let (has_gov, has_non_gov) = inspect_channel_domains(channels_json);
    let indirect_entity = is_indirect_entity_kind_or_name(unit_kind, unit_name, taxonomy_code);
    let exception = parse_audited_rfb_pncp_exception(channels_json);
    let via_gov = granting_or_regulator_gov_unit_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if has_non_gov || (indirect_entity && !has_gov) {
        if let Some(exc) = exception {
            return ChannelDispatchDecision {
                can_receive_direct_dispatch: 1,
                has_official_gov_channel: has_gov,
                has_non_gov_br_channel: has_non_gov,
                has_audited_rfb_pncp_exception: true,
                dispatch_via_gov_authority_id: via_gov,
                reason: format!(
                    "excecao_auditada_{}_{}",
                    exc.source, exc.audit_ref
                ),
            };
        }
        return ChannelDispatchDecision {
            can_receive_direct_dispatch: 0,
            has_official_gov_channel: has_gov,
            has_non_gov_br_channel: has_non_gov,
            has_audited_rfb_pncp_exception: false,
            dispatch_via_gov_authority_id: via_gov,
            reason: String::from("bloqueado_canal_nao_gov_br_despacho_via_concedente_regulador"),
        };
    }

    ChannelDispatchDecision {
        can_receive_direct_dispatch: 1,
        has_official_gov_channel: has_gov,
        has_non_gov_br_channel: false,
        has_audited_rfb_pncp_exception: false,
        dispatch_via_gov_authority_id: None,
        reason: if has_gov {
            String::from("canal_oficial_gov_br_validado")
        } else {
            String::from("unidade_publica_sem_canal_nao_gov_br")
        },
    }
}

/// Atualiza o canal de uma unidade de autoridade aplicando estritamente a regra de despacho
/// `.com.br`/`.org.br` -> `can_receive_direct_dispatch = 0` (salvo exceção RFB/PNCP auditada).
pub fn upsert_authority_channel_with_policy_db(
    db: &impl SqlExec,
    unit_id: &str,
    channel_key: &str,
    channel_url_or_email: &str,
    exception: Option<&AuditedRfbPncpChannelException>,
    granting_or_regulator_gov_unit_id: Option<&str>,
) -> StoreResult<ChannelDispatchDecision> {
    let is_gov = is_official_brazilian_domain(channel_url_or_email);
    let is_non_gov = is_non_gov_institutional_domain(channel_url_or_email);
    if !is_gov && !is_non_gov {
        return Err(StoreError::BadRequest(format!(
            "Domínio de canal institucional inválido para {unit_id}: '{channel_url_or_email}'"
        )));
    }

    let row = db
        .query_opt(
            "SELECT name, unit_kind, institution_taxonomy_code, COALESCE(official_channels_json, '{}')
             FROM authority_units WHERE id = ?1",
            &[SqlParam::from(unit_id)],
        )?
        .ok_or_else(|| StoreError::NotFound(format!("authority_unit não encontrada: {unit_id}")))?;
    let unit_name = row.get_string(0)?;
    let unit_kind = row.get_string(1)?;
    let tax_code = row.get_opt_string(2)?;
    let existing_raw = row.get_string(3)?;

    let now = utc_now_iso();
    let mut patch = serde_json::Map::new();
    patch.insert(channel_key.to_owned(), json!(channel_url_or_email.trim()));
    patch.insert(String::from("dominio_validado"), json!(is_gov));
    patch.insert(String::from("verified_at"), json!(now));
    if let Some(exc) = exception {
        let cnpj_digits = digits_only(&exc.cnpj);
        let src_low = exc.source.trim().to_ascii_lowercase();
        if (src_low == "rfb" || src_low == "pncp")
            && cnpj_digits.len() == 14
            && !exc.audit_ref.trim().is_empty()
        {
            patch.insert(String::from("audited_rfb_pncp_exception"), json!(true));
            patch.insert(String::from("exception_source"), json!(src_low));
            patch.insert(String::from("exception_cnpj"), json!(cnpj_digits));
            patch.insert(
                String::from("exception_audit_ref"),
                json!(exc.audit_ref.trim()),
            );
        }
    }
    let merged_raw = merge_json_objects(&existing_raw, &Value::Object(patch).to_string());
    let merged_val: Value = serde_json::from_str(&merged_raw).unwrap_or(Value::Null);
    let decision = evaluate_channel_dispatch_policy(
        &unit_kind,
        &unit_name,
        tax_code.as_deref(),
        &merged_val,
        granting_or_regulator_gov_unit_id,
    );

    let mut final_patch = serde_json::Map::new();
    final_patch.insert(
        String::from("direct_dispatch_policy"),
        json!(decision.reason.as_str()),
    );
    if let Some(ref via_id) = decision.dispatch_via_gov_authority_id {
        final_patch.insert(
            String::from("dispatch_via_gov_authority_id"),
            json!(via_id),
        );
    }
    let final_json = merge_json_objects(&merged_raw, &Value::Object(final_patch).to_string());

    db.execute(
        "UPDATE authority_units
         SET official_channels_json = ?1,
             can_receive_direct_dispatch = ?2
         WHERE id = ?3",
        &[
            SqlParam::from(final_json),
            SqlParam::Int(decision.can_receive_direct_dispatch),
            SqlParam::from(unit_id),
        ],
    )?;

    Ok(decision)
}

/// Varre `authority_units` e garante `can_receive_direct_dispatch = 0` por padrão para
/// unidades com canal `.com.br`/`.org.br` (estatais/consórcios/CBHs), vinculando o despacho
/// ao ente concedente/regulador `.gov.br` quando disponível, salvo exceção RFB/PNCP auditada.
pub fn enforce_channel_dispatch_policy_db(
    db: &impl SqlExec,
) -> StoreResult<ChannelDispatchSyncReport> {
    let unit_rows = db.query_rows(
        "SELECT id, parent_unit_id, name, unit_kind, can_receive_direct_dispatch,
                COALESCE(official_channels_json, '{}'), institution_taxonomy_code
         FROM authority_units
         WHERE active = 1
         ORDER BY id ASC",
        &[],
    )?;

    struct UnitMeta {
        id: String,
        parent_id: Option<String>,
        name: String,
        unit_kind: String,
        can_dispatch: i64,
        channels_raw: String,
        channels_val: Value,
        tax_code: Option<String>,
        has_gov_channel: bool,
    }

    let mut units = Vec::with_capacity(unit_rows.len());
    let mut gov_capable: HashMap<String, bool> = HashMap::with_capacity(unit_rows.len());
    for r in unit_rows {
        let id = r.get_string(0)?;
        let parent_id = r.get_opt_string(1)?;
        let name = r.get_string(2)?;
        let unit_kind = r.get_string(3)?;
        let can_dispatch = r.get_i64(4)?;
        let channels_raw = r.get_string(5)?;
        let tax_code = r.get_opt_string(6)?;
        let channels_val: Value = serde_json::from_str(&channels_raw).unwrap_or(Value::Null);
        let (has_gov, has_non_gov) = inspect_channel_domains(&channels_val);
        let is_gov_capable = has_gov
            || (!has_non_gov
                && !is_indirect_entity_kind_or_name(&unit_kind, &name, tax_code.as_deref())
                && can_dispatch != 0);
        gov_capable.insert(id.clone(), is_gov_capable);
        units.push(UnitMeta {
            id,
            parent_id,
            name,
            unit_kind,
            can_dispatch,
            channels_raw,
            channels_val,
            tax_code,
            has_gov_channel: has_gov,
        });
    }

    // Mapeia ente concedente/regulador a partir de `regulated_concessions`
    let mut via_gov_by_unit: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(conc_rows) = db.query_rows(
        "SELECT au_op.id, rc.regulator_authority_id, rc.granting_authority_id
         FROM regulated_concessions rc
         JOIN contractors c ON c.id = rc.contractor_id
         JOIN authority_units au_op ON (
             lower(au_op.name) = lower(rc.operator_name)
             OR lower(au_op.name) = lower(c.legal_name)
         )
         WHERE rc.status = 'active'",
        &[],
    ) {
        for r in conc_rows {
            let op_uid = r.get_string(0)?;
            let reg_id = r.get_string(1)?;
            let grant_id = r.get_string(2)?;
            if gov_capable.get(&reg_id).copied().unwrap_or(false) {
                via_gov_by_unit.entry(op_uid).or_insert(reg_id);
            } else if gov_capable.get(&grant_id).copied().unwrap_or(false) {
                via_gov_by_unit.entry(op_uid).or_insert(grant_id);
            }
        }
    }

    // Fallback territorial para reguladora/executivo .gov.br cobrindo o mesmo território
    let mut terr_to_gov_unit: HashMap<String, String> = HashMap::new();
    let mut terrs_by_unit: HashMap<String, Vec<String>> = HashMap::new();
    if let Ok(at_rows) = db.query_rows(
        "SELECT at.authority_unit_id, at.territory_id, u.unit_kind
         FROM authority_territories at
         JOIN authority_units u ON u.id = at.authority_unit_id
         WHERE u.active = 1
         ORDER BY CASE u.unit_kind
             WHEN 'regulatory_agency' THEN 0
             WHEN 'executive_head' THEN 1
             WHEN 'secretariat_or_ministry' THEN 2
             ELSE 3
         END, u.id ASC",
        &[],
    ) {
        for r in at_rows {
            let uid = r.get_string(0)?;
            let tid = r.get_string(1)?;
            terrs_by_unit.entry(uid.clone()).or_default().push(tid.clone());
            if gov_capable.get(&uid).copied().unwrap_or(false) {
                terr_to_gov_unit.entry(tid).or_insert(uid);
            }
        }
    }

    let mut updated = 0_usize;
    let mut blocked = 0_usize;
    let mut allowed_exc = 0_usize;

    for u in &units {
        if u.unit_kind == "judicial_court_or_vara" && !u.has_gov_channel && u.can_dispatch == 0 {
            continue;
        }
        let fallback_via = via_gov_by_unit
            .get(&u.id)
            .cloned()
            .or_else(|| {
                u.parent_id
                    .as_ref()
                    .filter(|pid| gov_capable.get(*pid).copied().unwrap_or(false))
                    .cloned()
            })
            .or_else(|| {
                terrs_by_unit.get(&u.id).and_then(|tids| {
                    tids.iter()
                        .find_map(|tid| terr_to_gov_unit.get(tid).cloned())
                })
            });

        let decision = evaluate_channel_dispatch_policy(
            &u.unit_kind,
            &u.name,
            u.tax_code.as_deref(),
            &u.channels_val,
            fallback_via.as_deref(),
        );
        if decision.can_receive_direct_dispatch == 0 {
            blocked += 1;
        } else if decision.has_audited_rfb_pncp_exception {
            allowed_exc += 1;
        }

        let need_json_patch = (decision.can_receive_direct_dispatch == 0
            || decision.has_audited_rfb_pncp_exception)
            && (u.channels_val.get("direct_dispatch_policy").and_then(Value::as_str)
                != Some(decision.reason.as_str())
                || decision.dispatch_via_gov_authority_id.as_deref()
                    != u.channels_val
                        .get("dispatch_via_gov_authority_id")
                        .and_then(Value::as_str));

        if u.can_dispatch != decision.can_receive_direct_dispatch || need_json_patch {
            let merged_raw = if need_json_patch {
                let mut patch = serde_json::Map::new();
                patch.insert(
                    String::from("direct_dispatch_policy"),
                    json!(decision.reason.as_str()),
                );
                if let Some(ref via_id) = decision.dispatch_via_gov_authority_id {
                    patch.insert(
                        String::from("dispatch_via_gov_authority_id"),
                        json!(via_id),
                    );
                }
                merge_json_objects(&u.channels_raw, &Value::Object(patch).to_string())
            } else {
                u.channels_raw.clone()
            };
            db.execute(
                "UPDATE authority_units
                 SET can_receive_direct_dispatch = ?1,
                     official_channels_json = ?2
                 WHERE id = ?3",
                &[
                    SqlParam::Int(decision.can_receive_direct_dispatch),
                    SqlParam::from(merged_raw),
                    SqlParam::from(u.id.as_str()),
                ],
            )?;
            updated += 1;
        }
    }

    Ok(ChannelDispatchSyncReport {
        units_scanned: units.len(),
        units_updated: updated,
        units_blocked_non_gov_br: blocked,
        units_allowed_by_rfb_pncp_exception: allowed_exc,
    })
}

/// Wrapper SQLite de [`enforce_channel_dispatch_policy_db`].
#[cfg(feature = "sqlite")]
pub fn enforce_channel_dispatch_policy(
    conn: &Connection,
) -> StoreResult<ChannelDispatchSyncReport> {
    enforce_channel_dispatch_policy_db(&SqliteConnRef(conn))
}

/// Semeia canais oficiais federais validados por domínio estrito (`.gov.br`, `.mp.br`, `.def.br`, `.tc.br`).
#[cfg(feature = "sqlite")]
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

#[cfg(all(test, feature = "sqlite"))]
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

    #[test]
    fn non_gov_com_br_and_org_br_channels_default_to_no_direct_dispatch_unless_audited_exception() {
        assert!(is_non_gov_institutional_domain("https://www.sabesp.com.br/ouvidoria"));
        assert!(is_non_gov_institutional_domain("contato@consorciormr.org.br"));
        assert!(!is_non_gov_institutional_domain("https://com.br.evil.net/"));
        assert!(!is_non_gov_institutional_domain("https://falabr.cgu.gov.br/"));

        let conn = capiba_store::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
        capiba_store::db::init_schema(&conn).expect("schema");
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, created_at)
             VALUES ('br', NULL, 'country', 'Brasil', '2026-12-08T00:00:00Z'),
                    ('br-sp', 'br', 'state', 'São Paulo', '2026-12-08T00:00:00Z');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, official_channels_json, created_at) VALUES
                ('arsesp-sp', 'ARSESP', 'executive', 'regulatory_agency', 'state', 1, '{\"ouvidoria\":\"https://ouvidoria.arsesp.sp.gov.br\"}', '2026-12-08T00:00:00Z'),
                ('sabesp-sp', 'SABESP Estatal', 'executive', 'state_owned_enterprise', 'state', 1, '{\"portal\":\"https://www.sabesp.com.br/ouvidoria\"}', '2026-12-08T00:00:00Z'),
                ('cons-agua-sp', 'Consórcio Público Águas SP', 'executive', 'public_consortium', 'intermunicipal', 1, '{\"email\":\"ouvidoria@consorcioaguas.org.br\"}', '2026-12-08T00:00:00Z'),
                ('cbh-tiete', 'CBH Tietê-Sorocaba', 'participatory_council', 'regional_sector_office', 'regional_sectoral', 1, '{\"portal\":\"https://cbhtiete.org.br/atendimento\"}', '2026-12-08T00:00:00Z'),
                ('estatal-exc', 'Estatal Auditada RFB', 'executive', 'state_owned_enterprise', 'state', 0, '{\"portal\":\"https://www.estatal-auditada.com.br/\",\"audited_rfb_pncp_exception\":true,\"exception_source\":\"rfb\",\"exception_cnpj\":\"12345678000199\",\"exception_audit_ref\":\"RFB-2026-0091\"}', '2026-12-08T00:00:00Z');
             INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                ('arsesp-sp', 'br-sp', 'primary'),
                ('sabesp-sp', 'br-sp', 'primary'),
                ('cons-agua-sp', 'br-sp', 'primary'),
                ('cbh-tiete', 'br-sp', 'primary');",
        )
        .expect("seed channel units");

        let rep = enforce_channel_dispatch_policy(&conn).expect("enforce policy");
        assert_eq!(rep.units_scanned, 5);
        assert_eq!(rep.units_blocked_non_gov_br, 3);
        assert_eq!(rep.units_allowed_by_rfb_pncp_exception, 1);

        let fetch = |uid: &str| -> (i64, String) {
            conn.query_row(
                "SELECT can_receive_direct_dispatch, official_channels_json FROM authority_units WHERE id = ?1",
                [uid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };

        assert_eq!(fetch("arsesp-sp").0, 1);

        let (sabesp_disp, sabesp_json) = fetch("sabesp-sp");
        assert_eq!(sabesp_disp, 0);
        let sv: Value = serde_json::from_str(&sabesp_json).unwrap();
        assert_eq!(sv["dispatch_via_gov_authority_id"], "arsesp-sp");

        let (cons_disp, cons_json) = fetch("cons-agua-sp");
        assert_eq!(cons_disp, 0);
        let cv: Value = serde_json::from_str(&cons_json).unwrap();
        assert_eq!(cv["dispatch_via_gov_authority_id"], "arsesp-sp");

        let (cbh_disp, cbh_json) = fetch("cbh-tiete");
        assert_eq!(cbh_disp, 0);
        let cbv: Value = serde_json::from_str(&cbh_json).unwrap();
        assert_eq!(cbv["dispatch_via_gov_authority_id"], "arsesp-sp");

        assert_eq!(fetch("estatal-exc").0, 1);

        // upsert_authority_channel_with_policy_db blocks .com.br by default, allows with audited PNCP exception
        let dec1 = upsert_authority_channel_with_policy_db(
            &SqliteConnRef(&conn),
            "sabesp-sp",
            "ouvidoria_alternativa",
            "https://atendimento.sabesp.com.br/",
            None,
            Some("arsesp-sp"),
        )
        .expect("upsert non-gov");
        assert_eq!(dec1.can_receive_direct_dispatch, 0);
        assert_eq!(dec1.dispatch_via_gov_authority_id.as_deref(), Some("arsesp-sp"));

        let dec2 = upsert_authority_channel_with_policy_db(
            &SqliteConnRef(&conn),
            "sabesp-sp",
            "ouvidoria_alternativa",
            "https://atendimento.sabesp.com.br/",
            Some(&AuditedRfbPncpChannelException {
                source: String::from("pncp"),
                cnpj: String::from("43.776.517/0001-80"),
                audit_ref: String::from("PNCP-2026-001"),
            }),
            Some("arsesp-sp"),
        )
        .expect("upsert with pncp exception");
        assert_eq!(dec2.can_receive_direct_dispatch, 1);
        assert!(dec2.has_audited_rfb_pncp_exception);
    }
}
