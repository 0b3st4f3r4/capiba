//! Contas cidadãs (CPF único via HMAC + Argon2id), inclusão habitacional, estadias temporárias e Gov.br OIDC.

use capiba_core::cpf::{
    RawCpf, hash_address, hash_email, mask_email, normalize_and_validate_email, normalize_cep,
    normalize_pt_ascii,
};
use capiba_core::sha256::{ct_eq, hmac_sha256_hex, sha256, sha256_hex};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::env_file::{EnvSource, get_env_var};
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::utc_now_iso;
use crate::pqc::{
    DUMMY_ARGON2ID_HASH, HybridKeypair, HybridPublicKeyInfo, HybridSignatureEnvelope,
    derive_cpf_lookup_argon2id, hash_password_argon2id, verify_password_argon2id,
    verify_with_public_key,
};
use crate::routing_repo::get_territory_ancestry;

pub const SESSION_TTL_DAYS: i64 = 14;
pub const MAX_TEMP_STAY_DAYS: i64 = 90;
pub const DEFAULT_PROFILE_UPDATES_MAX: u32 = 2;
pub const DEFAULT_PROFILE_UPDATES_WINDOW_DAYS: u32 = 30;
pub const MAX_DAILY_ELIGIBILITY_PASSES: i64 = 16;
pub const EMAIL_OTP_TTL_SECS: i64 = 600;
pub const EMAIL_OTP_MAX_ATTEMPTS: i64 = 5;
pub const EMAIL_OTP_RESEND_COOLDOWN_SECS: i64 = 30;
pub const GOVBR_STATE_TTL_SECS: i64 = 600;
pub const GOVBR_PENDING_TTL_SECS: i64 = 900;

/// Política configurável via `.env` para controle de alterações no cadastro cidadão.
///
/// `max_updates == 0` desativa o limite de frequência.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileUpdatePolicy {
    pub max_updates: u32,
    pub window_days: u32,
}

impl Default for ProfileUpdatePolicy {
    fn default() -> Self {
        Self {
            max_updates: DEFAULT_PROFILE_UPDATES_MAX,
            window_days: DEFAULT_PROFILE_UPDATES_WINDOW_DAYS,
        }
    }
}

impl ProfileUpdatePolicy {
    pub fn from_env_source(env: &EnvSource) -> Self {
        let max_updates = env.get_u32(
            "CAPIBA_PROFILE_UPDATES_MAX",
            DEFAULT_PROFILE_UPDATES_MAX,
        );
        let window_days = env
            .get_u32(
                "CAPIBA_PROFILE_UPDATES_WINDOW_DAYS",
                DEFAULT_PROFILE_UPDATES_WINDOW_DAYS,
            )
            .max(1);
        Self {
            max_updates,
            window_days,
        }
    }

    pub fn from_env() -> Self {
        let max_updates = get_env_var("CAPIBA_PROFILE_UPDATES_MAX")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(DEFAULT_PROFILE_UPDATES_MAX);
        let window_days = get_env_var("CAPIBA_PROFILE_UPDATES_WINDOW_DAYS")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(DEFAULT_PROFILE_UPDATES_WINDOW_DAYS)
            .max(1);
        Self {
            max_updates,
            window_days,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileUpdateQuota {
    pub max_updates: u32,
    pub window_days: u32,
    pub used_in_window: u32,
    pub remaining: Option<u32>,
    pub allowed_now: bool,
    pub next_available_at: Option<String>,
    pub last_updated_at: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateCitizenProfileInput {
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub two_factor_email_enabled: Option<bool>,
    pub housing_status: Option<String>,
    pub cep: Option<String>,
    pub address_street: Option<String>,
    pub address_neighborhood: Option<String>,
    pub address_city: Option<String>,
    pub address_state: Option<String>,
    pub territory_id: Option<String>,
    pub reference_facility_id: Option<String>,
    pub clear_reference_facility: bool,
    pub public_exposure_status: Option<String>,
    pub public_exposure_role: Option<String>,
    pub public_exposure_org: Option<String>,
    pub public_exposure_relationship: Option<String>,
    pub current_password: Option<String>,
    pub new_password: Option<String>,
}

pub const PUBLIC_EXPOSURE_STATUSES: &[&str] =
    &["none", "public_servant", "politician_or_pep", "related_to_pep"];

pub const PUBLIC_EXPOSURE_RELATIONSHIPS: &[&str] = &[
    "spouse_partner",
    "first_degree_family",
    "other_relative",
    "close_associate",
    "business_partner",
];

pub fn public_exposure_status_label(status: &str) -> &'static str {
    match status {
        "none" => "Não sou PEP nem possuo vínculo público",
        "public_servant" => "Servidor(a) / agente público",
        "politician_or_pep" => "Pessoa Politicamente Exposta (PEP) / mandato eletivo",
        "related_to_pep" => "Familiar, cônjuge ou estreito colaborador de PEP / servidor",
        _ => "Outro",
    }
}

pub fn public_exposure_relationship_label(rel: &str) -> &'static str {
    match rel {
        "spouse_partner" => "Cônjuge / companheiro(a)",
        "first_degree_family" => "Familiar de 1º grau (pais, filhos, irmãos)",
        "other_relative" => "Outro parente",
        "close_associate" => "Estreito colaborador / assessor(a)",
        "business_partner" => "Sócio(a) / vínculo empresarial",
        _ => "Outro vínculo",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedPublicExposure {
    pub status: String,
    pub role: Option<String>,
    pub org: Option<String>,
    pub relationship: Option<String>,
}

fn sanitize_optional_exposure_text(
    raw: Option<&str>,
    field_label: &str,
) -> StoreResult<Option<String>> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.chars().any(|c| c.is_control()) || trimmed.chars().count() > 160 {
        return Err(StoreError::Auth {
            status: 422,
            message: format!(
                "{field_label} inválido (máx. 160 caracteres, sem caracteres de controle)."
            ),
        });
    }
    Ok(Some(trimmed.to_owned()))
}

pub fn normalize_and_validate_public_exposure(
    status_raw: &str,
    role_raw: Option<&str>,
    org_raw: Option<&str>,
    rel_raw: Option<&str>,
) -> StoreResult<NormalizedPublicExposure> {
    let trimmed_status = status_raw.trim();
    let status = if trimmed_status.is_empty() {
        "none"
    } else {
        trimmed_status
    };
    if !PUBLIC_EXPOSURE_STATUSES.contains(&status) {
        return Err(StoreError::Auth {
            status: 422,
            message: format!("Situação de exposição pública / PEP inválida: {status}"),
        });
    }

    if status == "none" {
        return Ok(NormalizedPublicExposure {
            status: String::from("none"),
            role: None,
            org: None,
            relationship: None,
        });
    }

    let role = sanitize_optional_exposure_text(role_raw, "Cargo ou função pública")?;
    let org = sanitize_optional_exposure_text(org_raw, "Órgão / entidade / casa legislativa")?;
    let rel_clean = sanitize_optional_exposure_text(rel_raw, "Tipo de vínculo / relação")?;

    match status {
        "public_servant" | "politician_or_pep" => {
            if role.as_deref().is_none_or(|r| r.chars().count() < 3) {
                return Err(StoreError::Auth {
                    status: 422,
                    message: String::from(
                        "Informe o cargo ou função pública (mín. 3 caracteres) para servidor público ou PEP.",
                    ),
                });
            }
            if org.as_deref().is_none_or(|o| o.chars().count() < 2) {
                return Err(StoreError::Auth {
                    status: 422,
                    message: String::from(
                        "Informe o órgão, entidade pública ou casa legislativa (mín. 2 caracteres).",
                    ),
                });
            }
            Ok(NormalizedPublicExposure {
                status: String::from(status),
                role,
                org,
                relationship: None,
            })
        }
        "related_to_pep" => {
            let Some(rel_val) = rel_clean else {
                return Err(StoreError::Auth {
                    status: 422,
                    message: String::from(
                        "Informe o tipo de vínculo com a pessoa politicamente exposta ou servidor.",
                    ),
                });
            };
            if !PUBLIC_EXPOSURE_RELATIONSHIPS.contains(&rel_val.as_str()) {
                return Err(StoreError::Auth {
                    status: 422,
                    message: format!("Tipo de vínculo PEP inválido: {rel_val}"),
                });
            }
            if org.as_deref().is_none_or(|o| o.chars().count() < 2) {
                return Err(StoreError::Auth {
                    status: 422,
                    message: String::from(
                        "Informe o órgão, entidade pública ou casa legislativa do vínculo (mín. 2 caracteres).",
                    ),
                });
            }
            if let Some(ref r) = role
                && r.chars().count() < 3
            {
                return Err(StoreError::Auth {
                    status: 422,
                    message: String::from(
                        "Quando informado, o cargo/função do vínculo deve ter pelo menos 3 caracteres.",
                    ),
                });
            }
            Ok(NormalizedPublicExposure {
                status: String::from(status),
                role,
                org,
                relationship: Some(rel_val),
            })
        }
        _ => unreachable!(),
    }
}

pub fn housing_status_label(status: &str) -> &'static str {
    match status {
        "fixed_residence" => "Residência fixa",
        "unhoused_vulnerability" => "Situação de rua / vulnerabilidade habitacional",
        "unhoused_nomadic_choice" => "Sem moradia fixa por opção / nômade",
        _ => "Outro",
    }
}

pub fn stay_reason_label(reason: &str) -> &'static str {
    match reason {
        "travel" => "Viagem / Trânsito",
        "work_or_study" => "Trabalho ou Estudo",
        "family_care" => "Cuidado Familiar",
        "medical_treatment" => "Tratamento de Saúde",
        "temporary_residence" => "Estadia / Moradia Temporária",
        "unhoused_mobility" => "Deslocamento / Permanência sem moradia fixa",
        _ => "Outro",
    }
}

#[derive(Debug, Clone)]
pub struct CitizenAccount {
    pub id: String,
    pub cpf_masked: String,
    pub display_name: String,
    pub email: Option<String>,
    pub email_masked: Option<String>,
    pub email_verified: bool,
    pub two_factor_email_enabled: bool,
    pub govbr_sub: Option<String>,
    pub govbr_level: Option<String>,
    pub govbr_linked_at: Option<String>,
    pub housing_status: String,
    pub cep: Option<String>,
    pub address_neighborhood: String,
    pub address_city: String,
    pub address_state: String,
    pub reference_facility_id: Option<String>,
    pub home_territory_id: String,
    pub home_rpa_id: Option<String>,
    pub public_exposure_status: String,
    pub public_exposure_role: Option<String>,
    pub public_exposure_org: Option<String>,
    pub public_exposure_relationship: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl CitizenAccount {
    #[must_use]
    pub fn is_publicly_exposed(&self) -> bool {
        self.public_exposure_status != "none"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemporaryStayOut {
    pub id: String,
    pub territory_id: String,
    pub territory_name: Option<String>,
    pub rpa_id: Option<String>,
    pub stay_reason: String,
    pub cep: Option<String>,
    pub starts_at: String,
    pub expires_at: String,
    pub active: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RegisterCitizenInput {
    pub cpf_raw: String,
    pub password: String,
    pub display_name: String,
    pub email: Option<String>,
    pub two_factor_email_enabled: Option<bool>,
    pub housing_status: String,
    pub cep: Option<String>,
    pub address_street: Option<String>,
    pub address_neighborhood: String,
    pub address_city: String,
    pub address_state: String,
    pub territory_id: Option<String>,
    pub reference_facility_id: Option<String>,
    pub public_exposure_status: String,
    pub public_exposure_role: Option<String>,
    pub public_exposure_org: Option<String>,
    pub public_exposure_relationship: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EligibilityResult {
    pub allowed: bool,
    pub relation: &'static str,
    pub matched_territory_id: Option<String>,
    pub reason: String,
}

fn derive_city_and_uf_from_territory(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<(String, String)> {
    let ancestry = get_territory_ancestry(conn, territory_id)?;
    let mut city = String::from("Brasil");
    let mut uf = String::from("BR");
    for tid in ancestry {
        let row: Option<(String, String, Option<String>)> = conn
            .query_row(
                "SELECT level, name, metadata_json FROM territories WHERE id = ?1",
                [&tid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((lvl, name, meta_raw)) = row {
            if lvl == "municipality" {
                city = name;
                if let Some(m) = meta_raw.and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    && let Some(u) = m.get("uf").and_then(Value::as_str)
                {
                    uf = u.to_uppercase();
                }
            } else if lvl == "state" && uf == "BR" {
                if let Some(m) = meta_raw.and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    && let Some(u) = m.get("uf").and_then(Value::as_str)
                {
                    uf = u.to_uppercase();
                } else {
                    uf = tid
                        .strip_prefix("br-")
                        .unwrap_or(&name)
                        .to_uppercase();
                }
            }
        }
    }
    Ok((city, uf))
}

fn find_rpa_for_territory(conn: &Connection, territory_id: &str) -> StoreResult<Option<String>> {
    let ancestry = get_territory_ancestry(conn, territory_id)?;
    for tid in ancestry {
        let lvl: Option<String> = conn
            .query_row("SELECT level FROM territories WHERE id = ?1", [&tid], |r| r.get(0))
            .optional()?;
        if lvl.as_deref() == Some("rpa_or_district") {
            return Ok(Some(tid));
        }
    }
    Ok(None)
}

pub fn resolve_address_to_territory(
    conn: &Connection,
    address_neighborhood: &str,
    territory_id: Option<&str>,
) -> StoreResult<(String, Option<String>, String)> {
    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        let name: Option<String> = conn
            .query_row("SELECT name FROM territories WHERE id = ?1", [tid], |r| r.get(0))
            .optional()?;
        let Some(name) = name else {
            return Err(StoreError::Auth {
                status: 422,
                message: format!("Território informado não encontrado: {tid}"),
            });
        };
        let rpa = find_rpa_for_territory(conn, tid)?;
        return Ok((String::from(tid), rpa, name));
    }

    let target_norm = normalize_pt_ascii(address_neighborhood);
    if target_norm.is_empty() {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from(
                "Informe o bairro do seu endereço ou selecione seu território.",
            ),
        });
    }

    let mut stmt = conn.prepare(
        "SELECT id, name FROM territories
         WHERE level IN ('neighborhood', 'rpa_or_district', 'municipality')
         ORDER BY CASE level WHEN 'neighborhood' THEN 0 WHEN 'rpa_or_district' THEN 1 ELSE 2 END",
    )?;
    let candidates: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;

    for (id, name) in &candidates {
        if normalize_pt_ascii(name) == target_norm {
            let rpa = find_rpa_for_territory(conn, id)?;
            return Ok((id.clone(), rpa, name.clone()));
        }
    }
    for (id, name) in &candidates {
        let norm = normalize_pt_ascii(name);
        if norm.contains(&target_norm) || target_norm.contains(&norm) {
            let rpa = find_rpa_for_territory(conn, id)?;
            return Ok((id.clone(), rpa, name.clone()));
        }
    }

    Err(StoreError::Auth {
        status: 422,
        message: format!(
            "Não encontramos o bairro/região '{address_neighborhood}' entre os territórios ativos. Selecione o município, distrito/região ou bairro correspondente."
        ),
    })
}

pub(crate) fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("cap_{}", hex::encode(bytes))
}

fn create_session(conn: &Connection, account_id: &str) -> StoreResult<(String, String)> {
    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let expires_at = (now + Duration::days(SESSION_TTL_DAYS))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let raw_token = generate_session_token();
    let token_hash = sha256_hex(raw_token.as_bytes());
    conn.execute(
        "INSERT INTO citizen_sessions (token_hash, account_id, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![token_hash, account_id, now_str, expires_at],
    )?;
    Ok((raw_token, expires_at))
}

pub fn create_session_for_account(
    conn: &Connection,
    account_id: &str,
) -> StoreResult<(String, String)> {
    create_session(conn, account_id)
}

fn row_to_account(r: &rusqlite::Row<'_>) -> rusqlite::Result<CitizenAccount> {
    Ok(CitizenAccount {
        id: r.get("id")?,
        cpf_masked: r.get("cpf_masked")?,
        display_name: r.get("display_name")?,
        email: r.get("email")?,
        email_masked: r.get("email_masked")?,
        email_verified: r.get::<_, i64>("email_verified")? != 0,
        two_factor_email_enabled: r.get::<_, i64>("two_factor_email_enabled")? != 0,
        govbr_sub: r.get("govbr_sub")?,
        govbr_level: r.get("govbr_level")?,
        govbr_linked_at: r.get("govbr_linked_at")?,
        housing_status: r.get("housing_status")?,
        cep: r.get("cep")?,
        address_neighborhood: r.get("address_neighborhood")?,
        address_city: r.get("address_city")?,
        address_state: r.get("address_state")?,
        reference_facility_id: r.get("reference_facility_id")?,
        home_territory_id: r.get("home_territory_id")?,
        home_rpa_id: r.get("home_rpa_id")?,
        public_exposure_status: r
            .get::<_, Option<String>>("public_exposure_status")?
            .unwrap_or_else(|| String::from("none")),
        public_exposure_role: r.get("public_exposure_role")?,
        public_exposure_org: r.get("public_exposure_org")?,
        public_exposure_relationship: r.get("public_exposure_relationship")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn ensure_email_available(
    id_conn: &Connection,
    email_hash_val: &str,
    exclude_account_id: Option<&str>,
) -> StoreResult<()> {
    let existing: Option<String> = match exclude_account_id {
        Some(acc_id) => id_conn
            .query_row(
                "SELECT id FROM citizen_accounts WHERE email_hash = ?1 AND id != ?2",
                params![email_hash_val, acc_id],
                |r| r.get(0),
            )
            .optional()?,
        None => id_conn
            .query_row(
                "SELECT id FROM citizen_accounts WHERE email_hash = ?1",
                [email_hash_val],
                |r| r.get(0),
            )
            .optional()?,
    };
    if existing.is_some() {
        return Err(StoreError::Auth {
            status: 409,
            message: String::from(
                "Este e-mail já está vinculado a outra conta no Capiba. Faça login para continuar.",
            ),
        });
    }
    Ok(())
}

pub fn register_citizen_account_only(
    id_conn: &Connection,
    pub_conn: &Connection,
    input: RegisterCitizenInput,
    secret_salt: &str,
) -> StoreResult<CitizenAccount> {
    // RawCpf é opaco: valida módulo 11 e jamais pode ser logado ou serializado!
    let raw_cpf = RawCpf::parse(&input.cpf_raw)?;
    let cpf_hash = derive_cpf_lookup_argon2id(&raw_cpf, secret_salt)?;
    let legacy_hmac = raw_cpf.to_hmac_hash(secret_salt);
    let cpf_masked = raw_cpf.to_masked();

    if !matches!(
        input.housing_status.as_str(),
        "fixed_residence" | "unhoused_vulnerability" | "unhoused_nomadic_choice"
    ) {
        return Err(StoreError::Auth {
            status: 422,
            message: format!("Situação de moradia inválida: {}", input.housing_status),
        });
    }

    let exposure = normalize_and_validate_public_exposure(
        &input.public_exposure_status,
        input.public_exposure_role.as_deref(),
        input.public_exposure_org.as_deref(),
        input.public_exposure_relationship.as_deref(),
    )?;

    let clean_name = input.display_name.trim();
    if clean_name.chars().count() < 2 {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from("Informe um nome ou apelido com pelo menos 2 caracteres."),
        });
    }

    let (email_norm, email_hash_opt, email_masked_opt) = match input
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_email) => {
            let norm = normalize_and_validate_email(raw_email)?;
            let eh = hash_email(&norm, secret_salt);
            ensure_email_available(id_conn, &eh, None)?;
            let em = mask_email(&norm);
            (Some(norm), Some(eh), Some(em))
        }
        None => (None, None, None),
    };
    let two_fa_enabled = match input.two_factor_email_enabled {
        Some(true) => {
            if email_norm.is_none() {
                return Err(StoreError::Auth {
                    status: 422,
                    message: String::from(
                        "Informe um e-mail válido para ativar a verificação em 2 fatores.",
                    ),
                });
            }
            true
        }
        Some(false) => false,
        None => email_norm.is_some(),
    };

    let clean_street = input.address_street.as_deref().unwrap_or("").trim();
    let cep_norm = if input.housing_status == "fixed_residence" {
        let c = normalize_cep(input.cep.as_deref().unwrap_or(""))?;
        if clean_street.chars().count() < 3 {
            return Err(StoreError::Auth {
                status: 422,
                message: String::from(
                    "Informe o logradouro/rua do endereço (ou selecione outra situação de moradia).",
                ),
            });
        }
        Some(c)
    } else if let Some(ref c) = input.cep
        && !c.trim().is_empty()
    {
        Some(normalize_cep(c)?)
    } else {
        None
    };

    let mut resolved_terr_id = input.territory_id.clone();
    if let Some(ref fac_id) = input.reference_facility_id
        && !fac_id.trim().is_empty()
    {
        let fac_terr: Option<String> = pub_conn
            .query_row(
                "SELECT territory_id FROM public_facilities WHERE id = ?1",
                [fac_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(ft) = fac_terr else {
            return Err(StoreError::Auth {
                status: 422,
                message: format!("Equipamento de referência não encontrado: {fac_id}"),
            });
        };
        if resolved_terr_id.as_deref().unwrap_or("").is_empty() {
            resolved_terr_id = Some(ft);
        }
    }

    let (home_territory_id, home_rpa_id, canonical_nb) = resolve_address_to_territory(
        pub_conn,
        &input.address_neighborhood,
        resolved_terr_id.as_deref(),
    )?;

    let dup: Option<String> = id_conn
        .query_row(
            "SELECT id FROM citizen_accounts WHERE cpf_hash = ?1 OR cpf_hash = ?2",
            params![cpf_hash, legacy_hmac.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    if dup.is_some() {
        return Err(StoreError::Auth {
            status: 409,
            message: String::from(
                "Este CPF já possui cadastro no Capiba. Faça login para continuar.",
            ),
        });
    }

    let pw_hash = hash_password_argon2id(&input.password)?;
    let addr_hash = if cep_norm.is_some() || !clean_street.is_empty() {
        Some(hash_address(
            cep_norm.as_deref().unwrap_or(""),
            clean_street,
            &canonical_nb,
            secret_salt,
        ))
    } else {
        None
    };

    let account_id = Uuid::new_v4().to_string();
    let now_str = utc_now_iso();

    // Deriva cidade e UF automaticamente da ancestralidade territorial caso não informados
    let (derived_city, derived_uf) =
        derive_city_and_uf_from_territory(pub_conn, &home_territory_id)?;
    let city_owned = if input.address_city.trim().is_empty() {
        derived_city
    } else {
        input.address_city.trim().to_owned()
    };
    let city = city_owned.as_str();
    let uf = if input.address_state.trim().is_empty() {
        derived_uf
    } else {
        input.address_state.trim().to_uppercase()
    };

    id_conn.execute(
        "INSERT INTO citizen_accounts (
            id, cpf_hash, cpf_masked, display_name,
            email, email_hash, email_masked, email_verified, two_factor_email_enabled,
            password_hash,
            housing_status, cep, address_neighborhood, address_city, address_state,
            address_hash, reference_facility_id, home_territory_id, home_rpa_id,
            public_exposure_status, public_exposure_role, public_exposure_org, public_exposure_relationship,
            created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)",
        params![
            account_id,
            cpf_hash,
            cpf_masked.as_str(),
            clean_name,
            email_norm,
            email_hash_opt,
            email_masked_opt,
            i64::from(two_fa_enabled),
            pw_hash,
            input.housing_status,
            cep_norm,
            canonical_nb,
            city,
            uf,
            addr_hash,
            input.reference_facility_id,
            home_territory_id,
            home_rpa_id,
            exposure.status,
            exposure.role,
            exposure.org,
            exposure.relationship,
            now_str,
            now_str
        ],
    )?;

    let account = id_conn.query_row(
        "SELECT * FROM citizen_accounts WHERE id = ?1",
        [&account_id],
        row_to_account,
    )?;
    Ok(account)
}

pub fn register_citizen(
    id_conn: &Connection,
    pub_conn: &Connection,
    input: RegisterCitizenInput,
    secret_salt: &str,
) -> StoreResult<(CitizenAccount, String, String)> {
    let account = register_citizen_account_only(id_conn, pub_conn, input, secret_salt)?;
    let (token, expires_at) = create_session(id_conn, &account.id)?;
    Ok((account, token, expires_at))
}

pub fn verify_citizen_credentials(
    id_conn: &Connection,
    identifier_raw: &str,
    password: &str,
    secret_salt: &str,
) -> StoreResult<CitizenAccount> {
    let trimmed_id = identifier_raw.trim();
    if trimmed_id.contains('@') {
        let email_norm = normalize_and_validate_email(trimmed_id)?;
        let eh = hash_email(&email_norm, secret_salt);
        let row: Option<(CitizenAccount, String)> = id_conn
            .query_row(
                "SELECT * FROM citizen_accounts WHERE email_hash = ?1",
                [&eh],
                |r| Ok((row_to_account(r)?, r.get::<_, String>("password_hash")?)),
            )
            .optional()?;
        let Some((account, stored_pw)) = row else {
            let _ = verify_password_argon2id(password, DUMMY_ARGON2ID_HASH);
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("CPF/e-mail ou senha inválidos."),
            });
        };
        if !verify_password_argon2id(password, &stored_pw) {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("CPF/e-mail ou senha inválidos."),
            });
        }
        return Ok(account);
    }

    let raw_cpf = RawCpf::parse(trimmed_id)?;
    let cpf_hash = derive_cpf_lookup_argon2id(&raw_cpf, secret_salt)?;
    let legacy_hmac = raw_cpf.to_hmac_hash(secret_salt);

    let mut matched_legacy = false;
    let mut row: Option<(CitizenAccount, String)> = id_conn
        .query_row(
            "SELECT * FROM citizen_accounts WHERE cpf_hash = ?1",
            [&cpf_hash],
            |r| Ok((row_to_account(r)?, r.get::<_, String>("password_hash")?)),
        )
        .optional()?;

    if row.is_none() {
        row = id_conn
            .query_row(
                "SELECT * FROM citizen_accounts WHERE cpf_hash = ?1",
                [legacy_hmac.as_str()],
                |r| Ok((row_to_account(r)?, r.get::<_, String>("password_hash")?)),
            )
            .optional()?;
        matched_legacy = row.is_some();
    }

    let Some((account, stored_pw)) = row else {
        // Mitiga timing oracle executando verificação Argon2id fictícia quando o CPF não existe.
        let _ = verify_password_argon2id(password, DUMMY_ARGON2ID_HASH);
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("CPF/e-mail ou senha inválidos."),
        });
    };

    if !verify_password_argon2id(password, &stored_pw) {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("CPF/e-mail ou senha inválidos."),
        });
    }

    if matched_legacy {
        id_conn.execute(
            "UPDATE citizen_accounts SET cpf_hash = ?1, updated_at = ?2 WHERE id = ?3",
            params![cpf_hash, utc_now_iso(), account.id],
        )?;
    }

    Ok(account)
}

pub fn authenticate_citizen(
    id_conn: &Connection,
    cpf_or_email: &str,
    password: &str,
    secret_salt: &str,
) -> StoreResult<(CitizenAccount, String, String)> {
    let account = verify_citizen_credentials(id_conn, cpf_or_email, password, secret_salt)?;
    let (token, expires_at) = create_session(id_conn, &account.id)?;
    Ok((account, token, expires_at))
}

pub fn get_citizen_by_token(
    id_conn: &Connection,
    raw_token: &str,
) -> StoreResult<Option<CitizenAccount>> {
    if raw_token.is_empty() {
        return Ok(None);
    }
    let now_str = utc_now_iso();
    let token_hash = sha256_hex(raw_token.as_bytes());
    let acc = id_conn
        .query_row(
            "SELECT ca.*
             FROM citizen_sessions cs
             JOIN citizen_accounts ca ON ca.id = cs.account_id
             WHERE cs.token_hash = ?1 AND cs.expires_at > ?2",
            params![token_hash, now_str],
            row_to_account,
        )
        .optional()?;
    Ok(acc)
}

pub fn revoke_session(id_conn: &Connection, raw_token: &str) -> StoreResult<bool> {
    let token_hash = sha256_hex(raw_token.as_bytes());
    let rows = id_conn.execute(
        "DELETE FROM citizen_sessions WHERE token_hash = ?1",
        [token_hash],
    )?;
    Ok(rows > 0)
}

pub fn create_temporary_stay(
    id_conn: &Connection,
    pub_conn: &Connection,
    account_id: &str,
    territory_id: &str,
    stay_reason: &str,
    cep: Option<&str>,
    duration_days: i64,
) -> StoreResult<TemporaryStayOut> {
    if !matches!(
        stay_reason,
        "travel"
            | "work_or_study"
            | "family_care"
            | "medical_treatment"
            | "temporary_residence"
            | "unhoused_mobility"
    ) {
        return Err(StoreError::Auth {
            status: 422,
            message: format!("Motivo de estadia inválido: {stay_reason}"),
        });
    }
    if !(1..=MAX_TEMP_STAY_DAYS).contains(&duration_days) {
        return Err(StoreError::Auth {
            status: 422,
            message: format!(
                "A duração da estadia temporária deve estar entre 1 e {MAX_TEMP_STAY_DAYS} dias."
            ),
        });
    }

    let terr_name: Option<String> = pub_conn
        .query_row(
            "SELECT name FROM territories WHERE id = ?1",
            [territory_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(terr_name) = terr_name else {
        return Err(StoreError::NotFound(format!(
            "Território de estadia inexistente: {territory_id}"
        )));
    };

    let cep_norm = match cep.filter(|c| !c.trim().is_empty()) {
        Some(c) => Some(normalize_cep(c)?),
        None => None,
    };
    let rpa_id = find_rpa_for_territory(pub_conn, territory_id)?;

    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let expires_at = (now + Duration::days(duration_days))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let stay_id = Uuid::new_v4().to_string();

    id_conn.execute(
        "INSERT INTO citizen_temporary_stays (
            id, account_id, territory_id, rpa_id, stay_reason,
            cep, starts_at, expires_at, active, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9)",
        params![
            stay_id,
            account_id,
            territory_id,
            rpa_id,
            stay_reason,
            cep_norm,
            now_str,
            expires_at,
            now_str
        ],
    )?;

    Ok(TemporaryStayOut {
        id: stay_id,
        territory_id: String::from(territory_id),
        territory_name: Some(terr_name),
        rpa_id,
        stay_reason: String::from(stay_reason),
        cep: cep_norm,
        starts_at: now_str,
        expires_at,
        active: true,
    })
}

pub fn list_active_temporary_stays(
    id_conn: &Connection,
    pub_conn: &Connection,
    account_id: &str,
) -> StoreResult<Vec<TemporaryStayOut>> {
    let now_str = utc_now_iso();
    let mut stmt = id_conn.prepare(
        "SELECT id, territory_id, rpa_id, stay_reason,
                cep, starts_at, expires_at, active
         FROM citizen_temporary_stays
         WHERE account_id = ?1 AND active = 1 AND expires_at > ?2
         ORDER BY expires_at DESC",
    )?;
    let mut rows = stmt
        .query_map(params![account_id, now_str], |r| {
            Ok(TemporaryStayOut {
                id: r.get(0)?,
                territory_id: r.get(1)?,
                territory_name: None,
                rpa_id: r.get(2)?,
                stay_reason: r.get(3)?,
                cep: r.get(4)?,
                starts_at: r.get(5)?,
                expires_at: r.get(6)?,
                active: r.get::<_, i64>(7)? != 0,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for row in &mut rows {
        row.territory_name = pub_conn
            .query_row(
                "SELECT name FROM territories WHERE id = ?1",
                [&row.territory_id],
                |r| r.get(0),
            )
            .optional()?;
    }
    Ok(rows)
}

pub fn cancel_temporary_stay(
    id_conn: &Connection,
    account_id: &str,
    stay_id: &str,
) -> StoreResult<bool> {
    let rows = id_conn.execute(
        "UPDATE citizen_temporary_stays SET active = 0
         WHERE id = ?1 AND account_id = ?2 AND active = 1",
        params![stay_id, account_id],
    )?;
    Ok(rows > 0)
}

pub(crate) fn compute_profile_update_quota_from_timestamps(
    timestamps: &[String],
    last_updated_at: Option<String>,
    policy: ProfileUpdatePolicy,
) -> ProfileUpdateQuota {
    let window_days = policy.window_days.max(1);
    let used_in_window = u32::try_from(timestamps.len()).unwrap_or(u32::MAX);
    if policy.max_updates == 0 {
        return ProfileUpdateQuota {
            max_updates: 0,
            window_days,
            used_in_window,
            remaining: None,
            allowed_now: true,
            next_available_at: None,
            last_updated_at,
        };
    }

    let remaining = policy.max_updates.saturating_sub(used_in_window);
    let allowed_now = used_in_window < policy.max_updates;
    let next_available_at = if allowed_now {
        None
    } else {
        let release_idx = timestamps.len().saturating_sub(policy.max_updates as usize);
        timestamps.get(release_idx).and_then(|ts| {
            DateTime::parse_from_rfc3339(ts).ok().map(|dt| {
                (dt.with_timezone(&Utc) + Duration::days(i64::from(window_days)))
                    .format("%Y-%m-%dT%H:%M:%S+00:00")
                    .to_string()
            })
        })
    };

    ProfileUpdateQuota {
        max_updates: policy.max_updates,
        window_days,
        used_in_window,
        remaining: Some(remaining),
        allowed_now,
        next_available_at,
        last_updated_at,
    }
}

pub fn get_profile_update_quota(
    conn: &Connection,
    account_id: &str,
    policy: ProfileUpdatePolicy,
) -> StoreResult<ProfileUpdateQuota> {
    let window_days = policy.window_days.max(1);
    let cutoff = (Utc::now() - Duration::days(i64::from(window_days)))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();

    let mut stmt = conn.prepare(
        "SELECT created_at
         FROM citizen_profile_updates
         WHERE account_id = ?1 AND created_at >= ?2
         ORDER BY created_at ASC",
    )?;
    let timestamps: Vec<String> = stmt
        .query_map(params![account_id, cutoff], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;

    let last_updated_at: Option<String> = conn
        .query_row(
            "SELECT created_at
             FROM citizen_profile_updates
             WHERE account_id = ?1
             ORDER BY created_at DESC
             LIMIT 1",
            [account_id],
            |r| r.get(0),
        )
        .optional()?;

    Ok(compute_profile_update_quota_from_timestamps(
        &timestamps,
        last_updated_at,
        policy,
    ))
}

fn validate_reference_facility(conn: &Connection, fac_id: &str) -> StoreResult<String> {
    let fac_terr: Option<String> = conn
        .query_row(
            "SELECT territory_id FROM public_facilities WHERE id = ?1",
            [fac_id],
            |r| r.get(0),
        )
        .optional()?;
    fac_terr.ok_or_else(|| StoreError::Auth {
        status: 422,
        message: format!("Equipamento de referência não encontrado: {fac_id}"),
    })
}

pub fn update_citizen_profile(
    id_conn: &Connection,
    pub_conn: &Connection,
    account_id: &str,
    input: UpdateCitizenProfileInput,
    secret_salt: &str,
    policy: ProfileUpdatePolicy,
) -> StoreResult<(CitizenAccount, ProfileUpdateQuota)> {
    let row: Option<(CitizenAccount, String, Option<String>)> = id_conn
        .query_row(
            "SELECT * FROM citizen_accounts WHERE id = ?1",
            [account_id],
            |r| {
                Ok((
                    row_to_account(r)?,
                    r.get::<_, String>("password_hash")?,
                    r.get::<_, Option<String>>("address_hash")?,
                ))
            },
        )
        .optional()?;
    let Some((current, current_pw_hash, current_addr_hash)) = row else {
        return Err(StoreError::Auth {
            status: 404,
            message: String::from("Conta cidadã não encontrada."),
        });
    };

    let mut changed_fields: Vec<&'static str> = Vec::new();

    let next_name = match input.display_name {
        Some(raw) => {
            let trimmed = raw.trim().to_owned();
            if trimmed.chars().count() < 2 {
                return Err(StoreError::Auth {
                    status: 422,
                    message: String::from("Informe um nome ou apelido com pelo menos 2 caracteres."),
                });
            }
            if trimmed != current.display_name {
                changed_fields.push("display_name");
            }
            trimmed
        }
        None => current.display_name.clone(),
    };

    let (next_email, next_email_hash, next_email_masked, next_email_verified) =
        if let Some(raw_email) = input.email.as_deref() {
            let trimmed_email = raw_email.trim();
            if trimmed_email.is_empty() {
                (
                    current.email.clone(),
                    current
                        .email
                        .as_deref()
                        .map(|e| hash_email(e, secret_salt)),
                    current.email_masked.clone(),
                    current.email_verified,
                )
            } else {
                let norm = normalize_and_validate_email(trimmed_email)?;
                let eh = hash_email(&norm, secret_salt);
                if current.email.as_deref() != Some(norm.as_str()) {
                    ensure_email_available(id_conn, &eh, Some(account_id))?;
                    changed_fields.push("email");
                    (Some(norm.clone()), Some(eh), Some(mask_email(&norm)), false)
                } else {
                    (
                        current.email.clone(),
                        Some(eh),
                        current.email_masked.clone(),
                        current.email_verified,
                    )
                }
            }
        } else {
            (
                current.email.clone(),
                current
                    .email
                    .as_deref()
                    .map(|e| hash_email(e, secret_salt)),
                current.email_masked.clone(),
                current.email_verified,
            )
        };

    let next_two_factor = match input.two_factor_email_enabled {
        Some(flag) => {
            if flag && next_email.is_none() {
                return Err(StoreError::Auth {
                    status: 422,
                    message: String::from(
                        "Cadastre um e-mail válido antes de ativar a verificação em 2 fatores.",
                    ),
                });
            }
            if flag != current.two_factor_email_enabled {
                changed_fields.push("two_factor_email_enabled");
            }
            flag
        }
        None => current.two_factor_email_enabled,
    };

    let next_housing = match input.housing_status {
        Some(raw) => {
            let clean = raw.trim().to_owned();
            if !matches!(
                clean.as_str(),
                "fixed_residence" | "unhoused_vulnerability" | "unhoused_nomadic_choice"
            ) {
                return Err(StoreError::Auth {
                    status: 422,
                    message: format!("Situação de moradia inválida: {clean}"),
                });
            }
            if clean != current.housing_status {
                changed_fields.push("housing_status");
            }
            clean
        }
        None => current.housing_status.clone(),
    };
    let housing_changed = next_housing != current.housing_status;

    let street_trimmed = input.address_street.as_deref().unwrap_or("").trim().to_owned();
    let street_provided = !street_trimmed.is_empty();
    if street_provided && street_trimmed.chars().count() < 3 {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from("Informe o logradouro/rua com pelo menos 3 caracteres."),
        });
    }

    let cep_trimmed = input.cep.as_deref().map(|c| c.trim().to_owned());
    let next_cep: Option<String> = if next_housing == "fixed_residence" {
        if let Some(ref raw_c) = cep_trimmed
            && !raw_c.is_empty()
        {
            Some(normalize_cep(raw_c)?)
        } else if let Some(ref existing_cep) = current.cep {
            Some(existing_cep.clone())
        } else {
            return Err(StoreError::Auth {
                status: 422,
                message: String::from(
                    "Informe o CEP ao alterar sua situação para residência fixa.",
                ),
            });
        }
    } else if let Some(ref raw_c) = cep_trimmed {
        if raw_c.is_empty() {
            None
        } else {
            Some(normalize_cep(raw_c)?)
        }
    } else if housing_changed {
        None
    } else {
        current.cep.clone()
    };

    if next_housing == "fixed_residence"
        && housing_changed
        && street_trimmed.chars().count() < 3
    {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from(
                "Informe o logradouro/rua (mín. 3 caracteres) ao mudar para residência fixa.",
            ),
        });
    }
    if next_cep != current.cep {
        changed_fields.push("cep");
    }

    let requested_ref_fac = input
        .reference_facility_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut fac_fallback_territory: Option<String> = None;
    let next_ref_fac: Option<String> = if next_housing == "fixed_residence"
        || input.clear_reference_facility
        || input
            .reference_facility_id
            .as_deref()
            .is_some_and(|s| s.trim().is_empty())
    {
        None
    } else if let Some(ref fac_id) = requested_ref_fac {
        fac_fallback_territory = Some(validate_reference_facility(pub_conn, fac_id)?);
        Some(fac_id.clone())
    } else {
        current.reference_facility_id.clone()
    };
    if next_ref_fac != current.reference_facility_id {
        changed_fields.push("reference_facility_id");
    }

    let explicit_terr = input
        .territory_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let nb_input = input
        .address_neighborhood
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let (next_home_terr, next_home_rpa, next_nb, next_city, next_uf) =
        if explicit_terr.is_some() || nb_input.is_some() || fac_fallback_territory.is_some() {
            let terr_target = explicit_terr.or(fac_fallback_territory);
            let nb_query = nb_input.unwrap_or_else(|| current.address_neighborhood.clone());
            let (home_terr, home_rpa, canonical_nb) =
                resolve_address_to_territory(pub_conn, &nb_query, terr_target.as_deref())?;
            let (derived_city, derived_uf) =
                derive_city_and_uf_from_territory(pub_conn, &home_terr)?;
            let city = input
                .address_city
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or(derived_city);
            let uf = input
                .address_state
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_uppercase)
                .unwrap_or(derived_uf);
            (home_terr, home_rpa, canonical_nb, city, uf)
        } else {
            (
                current.home_territory_id.clone(),
                current.home_rpa_id.clone(),
                current.address_neighborhood.clone(),
                current.address_city.clone(),
                current.address_state.clone(),
            )
        };

    if next_home_terr != current.home_territory_id || next_nb != current.address_neighborhood {
        changed_fields.push("home_territory_id");
    }

    if street_provided {
        changed_fields.push("address_street");
    }
    let next_addr_hash: Option<String> = if street_provided {
        Some(hash_address(
            next_cep.as_deref().unwrap_or(""),
            &street_trimmed,
            &next_nb,
            secret_salt,
        ))
    } else if next_housing != "fixed_residence" && housing_changed && next_cep.is_none() {
        None
    } else {
        current_addr_hash
    };

    let next_pw_hash = if let Some(ref new_pw) = input.new_password
        && !new_pw.is_empty()
    {
        let curr_pw = input.current_password.as_deref().unwrap_or("");
        if curr_pw.is_empty() || !verify_password_argon2id(curr_pw, &current_pw_hash) {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("Senha atual inválida ou não informada para alteração de senha."),
            });
        }
        changed_fields.push("password");
        hash_password_argon2id(new_pw)?
    } else {
        current_pw_hash
    };

    let target_exposure_status = input
        .public_exposure_status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&current.public_exposure_status);
    let merged_role: Option<String> = match input.public_exposure_role {
        Some(ref s) if s.trim().is_empty() => None,
        Some(ref s) => Some(s.clone()),
        None => current.public_exposure_role.clone(),
    };
    let merged_org: Option<String> = match input.public_exposure_org {
        Some(ref s) if s.trim().is_empty() => None,
        Some(ref s) => Some(s.clone()),
        None => current.public_exposure_org.clone(),
    };
    let merged_rel: Option<String> = match input.public_exposure_relationship {
        Some(ref s) if s.trim().is_empty() => None,
        Some(ref s) => Some(s.clone()),
        None => current.public_exposure_relationship.clone(),
    };
    let next_exposure = normalize_and_validate_public_exposure(
        target_exposure_status,
        merged_role.as_deref(),
        merged_org.as_deref(),
        merged_rel.as_deref(),
    )?;
    if next_exposure.status != current.public_exposure_status {
        changed_fields.push("public_exposure_status");
    }
    if next_exposure.role != current.public_exposure_role
        || next_exposure.org != current.public_exposure_org
        || next_exposure.relationship != current.public_exposure_relationship
    {
        changed_fields.push("public_exposure_details");
    }

    if changed_fields.is_empty() {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from("Nenhuma alteração detectada no cadastro."),
        });
    }

    let quota = get_profile_update_quota(id_conn, account_id, policy)?;
    if !quota.allowed_now {
        let retry_hint = quota
            .next_available_at
            .as_deref()
            .map(|ts| format!(" Próxima atualização liberada após {ts}."))
            .unwrap_or_default();
        return Err(StoreError::Auth {
            status: 429,
            message: format!(
                "Limite de {} atualizações cadastrais a cada {} dias atingido.{retry_hint}",
                quota.max_updates, quota.window_days
            ),
        });
    }

    let now_str = utc_now_iso();
    id_conn.execute(
        "UPDATE citizen_accounts
         SET display_name = ?1,
             email = ?2,
             email_hash = ?3,
             email_masked = ?4,
             email_verified = ?5,
             two_factor_email_enabled = ?6,
             password_hash = ?7,
             housing_status = ?8,
             cep = ?9,
             address_neighborhood = ?10,
             address_city = ?11,
             address_state = ?12,
             address_hash = ?13,
             reference_facility_id = ?14,
             home_territory_id = ?15,
             home_rpa_id = ?16,
             public_exposure_status = ?17,
             public_exposure_role = ?18,
             public_exposure_org = ?19,
             public_exposure_relationship = ?20,
             updated_at = ?21
         WHERE id = ?22",
        params![
            next_name,
            next_email,
            next_email_hash,
            next_email_masked,
            i64::from(next_email_verified),
            i64::from(next_two_factor),
            next_pw_hash,
            next_housing,
            next_cep,
            next_nb,
            next_city,
            next_uf,
            next_addr_hash,
            next_ref_fac,
            next_home_terr,
            next_home_rpa,
            next_exposure.status,
            next_exposure.role,
            next_exposure.org,
            next_exposure.relationship,
            now_str,
            account_id
        ],
    )?;

    let update_id = Uuid::new_v4().to_string();
    let fields_json = json!(changed_fields).to_string();
    id_conn.execute(
        "INSERT INTO citizen_profile_updates (id, account_id, changed_fields_json, created_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![update_id, account_id, fields_json, now_str],
    )?;

    let updated_account = id_conn.query_row(
        "SELECT * FROM citizen_accounts WHERE id = ?1",
        [account_id],
        row_to_account,
    )?;
    let updated_quota = get_profile_update_quota(id_conn, account_id, policy)?;
    Ok((updated_account, updated_quota))
}

pub fn check_territory_eligibility(
    id_conn: &Connection,
    pub_conn: &Connection,
    account: &CitizenAccount,
    target_territory_id: &str,
) -> StoreResult<EligibilityResult> {
    let target_anc = get_territory_ancestry(pub_conn, target_territory_id)?;
    let home_anc = get_territory_ancestry(pub_conn, &account.home_territory_id)?;
    let home_anchor = account
        .home_rpa_id
        .as_deref()
        .unwrap_or(&account.home_territory_id);

    if home_anc.iter().any(|t| t == target_territory_id)
        || target_anc.iter().any(|t| t == home_anchor || t == &account.home_territory_id)
    {
        return Ok(EligibilityResult {
            allowed: true,
            relation: "resident",
            matched_territory_id: Some(String::from(home_anchor)),
            reason: String::from("Território coberto pelo seu vínculo residencial/base."),
        });
    }

    let stays = list_active_temporary_stays(id_conn, pub_conn, &account.id)?;
    for stay in stays {
        let stay_anchor = stay.rpa_id.as_deref().unwrap_or(&stay.territory_id);
        let stay_anc = get_territory_ancestry(pub_conn, &stay.territory_id)?;
        if stay_anc.iter().any(|t| t == target_territory_id)
            || target_anc
                .iter()
                .any(|t| t == stay_anchor || t == &stay.territory_id)
        {
            return Ok(EligibilityResult {
                allowed: true,
                relation: "temporary_stay",
                matched_territory_id: Some(String::from(stay_anchor)),
                reason: format!(
                    "Autorizado por estadia temporária ativa ({}).",
                    stay_reason_label(&stay.stay_reason)
                ),
            });
        }
    }

    Ok(EligibilityResult {
        allowed: false,
        relation: "denied",
        matched_territory_id: None,
        reason: format!(
            "Seu vínculo base habilita a região '{home_anchor}'. Se você está em viagem, trabalho, estudo ou estadia temporária nesta região, declare uma estadia temporária ou confirme sua presença via GPS."
        ),
    })
}

/// Passe efêmero não-vinculável de elegibilidade territorial (zero PII, zero account_id).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerritorialEligibilityPass {
    pub territory_id: String,
    pub ephemeral_pubkey_hex: String,
    pub epoch_day: i64,
    pub signature: HybridSignatureEnvelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_key_fingerprint_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_nullifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_handle_sealed: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub actor_pep_declared: bool,
}

pub(crate) fn append_pass_pep_claim(base_msg: String, actor_pep_declared: bool) -> String {
    if actor_pep_declared {
        format!("{base_msg}|pep=1")
    } else {
        base_msg
    }
}

pub fn current_epoch_day() -> i64 {
    Utc::now().timestamp().div_euclid(86_400)
}

pub(crate) fn eligibility_pass_message(
    territory_id: &str,
    ephemeral_pubkey_hex: &str,
    epoch_day: i64,
    author_handle_sealed: &str,
) -> String {
    format!(
        "capiba:elig-pass:v1|{territory_id}|{ephemeral_pubkey_hex}|{epoch_day}|{author_handle_sealed}"
    )
}

pub(crate) fn scoped_eligibility_pass_message(
    territory_id: &str,
    ephemeral_pubkey_hex: &str,
    epoch_day: i64,
    action_scope: &str,
    action_nullifier: &str,
    author_handle_sealed: &str,
) -> String {
    format!(
        "capiba:elig-pass:v2|{territory_id}|{ephemeral_pubkey_hex}|{epoch_day}|{action_scope}|{action_nullifier}|{author_handle_sealed}"
    )
}

pub fn normalize_action_scope(raw: Option<&str>) -> StoreResult<Option<String>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.len() > 160 || s.contains('|') || s.chars().any(|c| c.is_control()) {
        return Err(StoreError::BadRequest(String::from(
            "action_scope inválido (máx. 160 chars, sem '|' ou caracteres de controle).",
        )));
    }
    Ok(Some(String::from(s)))
}

/// Emite um passe efêmero assinado PQC atestando elegibilidade territorial sem vincular
/// `ephemeral_pubkey_hex` a `account_id` em nenhuma tabela (cota diária cega apenas por `(account_id, epoch_day)`).
pub fn issue_territorial_eligibility_pass(
    id_conn: &Connection,
    pub_conn: &Connection,
    kp: &HybridKeypair,
    account: &CitizenAccount,
    territory_id: &str,
    ephemeral_pubkey_hex: &str,
    epoch_day: i64,
) -> StoreResult<TerritorialEligibilityPass> {
    issue_territorial_eligibility_pass_scoped(
        id_conn,
        pub_conn,
        kp,
        account,
        territory_id,
        ephemeral_pubkey_hex,
        epoch_day,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn issue_territorial_eligibility_pass_scoped(
    id_conn: &Connection,
    pub_conn: &Connection,
    kp: &HybridKeypair,
    account: &CitizenAccount,
    territory_id: &str,
    ephemeral_pubkey_hex: &str,
    epoch_day: i64,
    action_scope: Option<&str>,
) -> StoreResult<TerritorialEligibilityPass> {
    issue_territorial_eligibility_pass_scoped_with_pepper(
        id_conn,
        pub_conn,
        kp,
        None,
        account,
        territory_id,
        ephemeral_pubkey_hex,
        epoch_day,
        action_scope,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn issue_territorial_eligibility_pass_scoped_with_pepper(
    id_conn: &Connection,
    pub_conn: &Connection,
    kp: &HybridKeypair,
    nullifier_pepper: Option<&[u8]>,
    account: &CitizenAccount,
    territory_id: &str,
    ephemeral_pubkey_hex: &str,
    epoch_day: i64,
    action_scope: Option<&str>,
) -> StoreResult<TerritorialEligibilityPass> {
    let clean_ephem = ephemeral_pubkey_hex.trim().to_ascii_lowercase();
    let scope_opt = normalize_action_scope(action_scope)?;
    let pk_vec = hex::decode(&clean_ephem).map_err(|_| {
        StoreError::BadRequest(String::from("ephemeral_pubkey_hex inválido."))
    })?;
    let pk_arr: [u8; 32] = pk_vec.try_into().map_err(|_| {
        StoreError::BadRequest(String::from(
            "ephemeral_pubkey_hex deve representar 32 bytes Ed25519.",
        ))
    })?;
    if EdVerifyingKey::from_bytes(&pk_arr).is_err() {
        return Err(StoreError::BadRequest(String::from(
            "ephemeral_pubkey_hex não é uma chave pública Ed25519 válida.",
        )));
    }

    let elig = check_territory_eligibility(id_conn, pub_conn, account, territory_id)?;
    if !elig.allowed {
        return Err(StoreError::TerritoryNotEligible {
            detail: elig.reason,
            home_territory_id: account.home_territory_id.clone(),
            home_rpa_id: account.home_rpa_id.clone(),
            target_territory_id: String::from(territory_id),
        });
    }

    let updated = id_conn.execute(
        "INSERT INTO territorial_pass_daily_counters (account_id, epoch_day, issued_count)
         VALUES (?1, ?2, 1)
         ON CONFLICT(account_id, epoch_day) DO UPDATE
         SET issued_count = issued_count + 1
         WHERE issued_count < ?3",
        params![account.id, epoch_day, MAX_DAILY_ELIGIBILITY_PASSES],
    )?;
    if updated == 0 {
        return Err(StoreError::Auth {
            status: 429,
            message: format!(
                "Limite diário de {MAX_DAILY_ELIGIBILITY_PASSES} passes territoriais efêmeros atingido."
            ),
        });
    }

    let author_handle_sealed = kp.seal_account_handle_with_pepper(
        nullifier_pepper,
        &account.id,
        territory_id,
        &clean_ephem,
    );
    let (action_scope, action_nullifier, msg) = match scope_opt {
        Some(scope) => {
            let nullifier = kp.derive_action_nullifier_with_pepper(nullifier_pepper, &account.id, &scope);
            let m = scoped_eligibility_pass_message(
                territory_id,
                &clean_ephem,
                epoch_day,
                &scope,
                &nullifier,
                &author_handle_sealed,
            );
            (Some(scope), Some(nullifier), m)
        }
        None => (
            None,
            None,
            eligibility_pass_message(
                territory_id,
                &clean_ephem,
                epoch_day,
                &author_handle_sealed,
            ),
        ),
    };
    let actor_pep_declared = account.is_publicly_exposed();
    let msg = append_pass_pep_claim(msg, actor_pep_declared);
    let signature = kp.sign(msg.as_bytes())?;
    let issuer_key_fingerprint_sha256 = Some(kp.public_key_info().key_fingerprint_sha256);

    Ok(TerritorialEligibilityPass {
        territory_id: String::from(territory_id),
        ephemeral_pubkey_hex: clean_ephem,
        epoch_day,
        signature,
        issuer_key_fingerprint_sha256,
        action_scope,
        action_nullifier,
        author_handle_sealed: Some(author_handle_sealed),
        actor_pep_declared,
    })
}

pub fn verify_territorial_eligibility_pass(
    kp: &HybridKeypair,
    pass: &TerritorialEligibilityPass,
) -> bool {
    verify_territorial_eligibility_pass_with_public_key(&kp.public_key_info(), pass)
}

pub fn verify_territorial_eligibility_pass_with_public_key(
    pub_info: &HybridPublicKeyInfo,
    pass: &TerritorialEligibilityPass,
) -> bool {
    if let Some(expected_fp) = pass
        .issuer_key_fingerprint_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !pub_info.key_fingerprint_sha256.eq_ignore_ascii_case(expected_fp)
    {
        return false;
    }
    let clean_ephem = pass.ephemeral_pubkey_hex.trim().to_ascii_lowercase();
    let Ok(pk_vec) = hex::decode(&clean_ephem) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_vec.try_into() else {
        return false;
    };
    if EdVerifyingKey::from_bytes(&pk_arr).is_err() {
        return false;
    }
    let Some(sealed) = pass
        .author_handle_sealed
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let msg = match (
        pass.action_scope.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        pass.action_nullifier.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(scope), Some(nullifier)) => scoped_eligibility_pass_message(
            &pass.territory_id,
            &clean_ephem,
            pass.epoch_day,
            scope,
            nullifier,
            sealed,
        ),
        (None, None) => {
            eligibility_pass_message(&pass.territory_id, &clean_ephem, pass.epoch_day, sealed)
        }
        _ => return false,
    };
    let msg = append_pass_pep_claim(msg, pass.actor_pep_declared);
    verify_with_public_key(pub_info, msg.as_bytes(), &pass.signature)
}

/// Verifica um passe territorial contra a chave pública local e uma lista de chaves públicas confiáveis (IdP).
pub fn verify_territorial_eligibility_pass_against_trusted(
    local_pk: &HybridPublicKeyInfo,
    trusted_pks: &[HybridPublicKeyInfo],
    pass: &TerritorialEligibilityPass,
) -> bool {
    let mut candidates = std::iter::once(local_pk).chain(trusted_pks.iter());
    if let Some(expected_fp) = pass
        .issuer_key_fingerprint_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return candidates
            .filter(|pk| pk.key_fingerprint_sha256.eq_ignore_ascii_case(expected_fp))
            .any(|pk| verify_territorial_eligibility_pass_with_public_key(pk, pass));
    }
    candidates.any(|pk| verify_territorial_eligibility_pass_with_public_key(pk, pass))
}

pub fn build_citizen_profile_json(
    id_conn: &Connection,
    pub_conn: &Connection,
    account: &CitizenAccount,
) -> StoreResult<Value> {
    build_citizen_profile_json_with_policy(
        id_conn,
        pub_conn,
        account,
        ProfileUpdatePolicy::from_env(),
    )
}

pub(crate) fn build_profile_json_from_parts(
    account: &CitizenAccount,
    home_t: Option<(String, String, String)>,
    home_rpa: Option<(String, String, String)>,
    stays: &[TemporaryStayOut],
    anchor_names: &std::collections::HashMap<String, String>,
    quota: ProfileUpdateQuota,
) -> Value {
    let mut eligible_regions = Vec::new();
    let mut seen = Vec::new();

    if let Some((ref id, ref name, _)) = home_rpa {
        seen.push(id.clone());
        eligible_regions.push(json!({
            "territory_id": id,
            "name": name,
            "relation": "resident",
            "expires_at": Value::Null,
        }));
    } else if let Some((ref id, ref name, _)) = home_t {
        seen.push(id.clone());
        eligible_regions.push(json!({
            "territory_id": id,
            "name": name,
            "relation": "resident",
            "expires_at": Value::Null,
        }));
    }

    for st in stays {
        let anchor_id = st.rpa_id.as_deref().unwrap_or(&st.territory_id);
        if !seen.iter().any(|s| s == anchor_id) {
            seen.push(String::from(anchor_id));
            let anchor_name = anchor_names
                .get(anchor_id)
                .cloned()
                .or_else(|| st.territory_name.clone())
                .unwrap_or_else(|| String::from(anchor_id));
            eligible_regions.push(json!({
                "territory_id": anchor_id,
                "name": anchor_name,
                "relation": "temporary_stay",
                "stay_id": st.id,
                "stay_reason": st.stay_reason,
                "expires_at": st.expires_at,
            }));
        }
    }

    let stays_json: Vec<Value> = stays
        .iter()
        .map(|st| {
            json!({
                "id": st.id,
                "territory_id": st.territory_id,
                "territory_name": st.territory_name,
                "rpa_id": st.rpa_id,
                "stay_reason": st.stay_reason,
                "stay_reason_label": stay_reason_label(&st.stay_reason),
                "cep": st.cep,
                "starts_at": st.starts_at,
                "expires_at": st.expires_at,
            })
        })
        .collect();

    json!({
        "id": account.id,
        "cpf_masked": account.cpf_masked,
        "display_name": account.display_name,
        "email": account.email,
        "email_masked": account.email_masked,
        "email_verified": account.email_verified,
        "two_factor_email_enabled": account.two_factor_email_enabled,
        "govbr_linked": account.govbr_sub.is_some(),
        "govbr_level": account.govbr_level,
        "govbr_linked_at": account.govbr_linked_at,
        "housing_status": account.housing_status,
        "housing_status_label": housing_status_label(&account.housing_status),
        "cep": account.cep,
        "address_neighborhood": account.address_neighborhood,
        "address_city": account.address_city,
        "address_state": account.address_state,
        "reference_facility_id": account.reference_facility_id,
        "home_territory": home_t.map(|(id, name, level)| json!({"id": id, "name": name, "level": level})),
        "home_rpa": home_rpa.map(|(id, name, level)| json!({"id": id, "name": name, "level": level})),
        "public_exposure_status": account.public_exposure_status,
        "public_exposure_status_label": public_exposure_status_label(&account.public_exposure_status),
        "is_pep_or_public_agent": account.is_publicly_exposed(),
        "public_exposure_role": account.public_exposure_role,
        "public_exposure_org": account.public_exposure_org,
        "public_exposure_relationship": account.public_exposure_relationship,
        "public_exposure_relationship_label": account.public_exposure_relationship.as_deref().map(public_exposure_relationship_label),
        "eligible_regions": eligible_regions,
        "active_temporary_stays": stays_json,
        "profile_update_quota": quota,
        "created_at": account.created_at,
        "updated_at": account.updated_at,
    })
}

pub fn build_citizen_profile_json_with_policy(
    id_conn: &Connection,
    pub_conn: &Connection,
    account: &CitizenAccount,
    policy: ProfileUpdatePolicy,
) -> StoreResult<Value> {
    let home_t: Option<(String, String, String)> = pub_conn
        .query_row(
            "SELECT id, name, level FROM territories WHERE id = ?1",
            [&account.home_territory_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let home_rpa: Option<(String, String, String)> = match account.home_rpa_id.as_deref() {
        Some(rid) => pub_conn
            .query_row(
                "SELECT id, name, level FROM territories WHERE id = ?1",
                [rid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?,
        None => None,
    };

    let stays = list_active_temporary_stays(id_conn, pub_conn, &account.id)?;
    let quota = get_profile_update_quota(id_conn, &account.id, policy)?;
    let mut anchor_names = std::collections::HashMap::new();
    for st in &stays {
        let anchor_id = st.rpa_id.as_deref().unwrap_or(&st.territory_id);
        if !anchor_names.contains_key(anchor_id)
            && let Some(name) = pub_conn
                .query_row(
                    "SELECT name FROM territories WHERE id = ?1",
                    [anchor_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
        {
            anchor_names.insert(anchor_id.to_owned(), name);
        }
    }

    Ok(build_profile_json_from_parts(
        account,
        home_t,
        home_rpa,
        &stays,
        &anchor_names,
        quota,
    ))
}

// ---------------------------------------------------------------------------
// Verificação em 2 Fatores (2FA) via E-mail (OTP 6 dígitos)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct EmailOtpChallengeCreated {
    pub challenge_id: String,
    pub code: String,
    pub target_email: String,
    pub email_masked: String,
    pub purpose: String,
    pub expires_in_seconds: i64,
}

pub(crate) fn generate_six_digit_otp() -> String {
    let limit = (u32::MAX / 1_000_000) * 1_000_000;
    let code = loop {
        let candidate = rand::rngs::OsRng.next_u32();
        if candidate < limit {
            break candidate % 1_000_000;
        }
    };
    format!("{code:06}")
}

pub(crate) fn compute_otp_hash(challenge_id: &str, code: &str, secret_salt: &str) -> String {
    let msg = format!("otp:{challenge_id}:{code}");
    hmac_sha256_hex(secret_salt.as_bytes(), msg.as_bytes())
}

pub fn create_email_2fa_challenge(
    id_conn: &Connection,
    account_id: &str,
    purpose: &str,
    target_email: &str,
    secret_salt: &str,
) -> StoreResult<EmailOtpChallengeCreated> {
    if !matches!(purpose, "login_2fa" | "register_verify" | "verify_email") {
        return Err(StoreError::BadRequest(format!(
            "Finalidade de desafio 2FA inválida: {purpose}"
        )));
    }
    let email_norm = normalize_and_validate_email(target_email)?;
    let email_masked = mask_email(&email_norm);
    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let expires_at = (now + Duration::seconds(EMAIL_OTP_TTL_SECS))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();

    id_conn.execute(
        "UPDATE citizen_email_challenges
         SET consumed_at = ?1
         WHERE account_id = ?2 AND purpose = ?3 AND consumed_at IS NULL",
        params![now_str, account_id, purpose],
    )?;

    let challenge_id = Uuid::new_v4().to_string();
    let code = generate_six_digit_otp();
    let code_hash = compute_otp_hash(&challenge_id, &code, secret_salt);

    id_conn.execute(
        "INSERT INTO citizen_email_challenges (
            id, account_id, purpose, target_email, code_hash,
            attempts, max_attempts, expires_at, consumed_at, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, NULL, ?8)",
        params![
            challenge_id,
            account_id,
            purpose,
            email_norm,
            code_hash,
            EMAIL_OTP_MAX_ATTEMPTS,
            expires_at,
            now_str
        ],
    )?;

    Ok(EmailOtpChallengeCreated {
        challenge_id,
        code,
        target_email: email_norm,
        email_masked,
        purpose: String::from(purpose),
        expires_in_seconds: EMAIL_OTP_TTL_SECS,
    })
}

pub fn resend_email_2fa_challenge(
    id_conn: &Connection,
    challenge_id: &str,
    secret_salt: &str,
) -> StoreResult<(CitizenAccount, EmailOtpChallengeCreated)> {
    let row: Option<(String, String, String, Option<String>, String, String)> = id_conn
        .query_row(
            "SELECT account_id, purpose, target_email, consumed_at, expires_at, created_at
             FROM citizen_email_challenges WHERE id = ?1",
            [challenge_id.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((account_id, purpose, target_email, consumed_at, expires_at, created_at)) = row
    else {
        return Err(StoreError::Auth {
            status: 404,
            message: String::from("Desafio de verificação em 2 fatores não encontrado."),
        });
    };
    if consumed_at.is_some() {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Este desafio 2FA já foi utilizado. Inicie um novo login."),
        });
    }
    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    if expires_at <= now_str {
        return Err(StoreError::Auth {
            status: 410,
            message: String::from("Código expirado. Solicite um novo login ou verificação."),
        });
    }
    if let Ok(created_dt) = DateTime::parse_from_rfc3339(&created_at) {
        let elapsed = now
            .signed_duration_since(created_dt.with_timezone(&Utc))
            .num_seconds();
        if elapsed < EMAIL_OTP_RESEND_COOLDOWN_SECS {
            let wait = EMAIL_OTP_RESEND_COOLDOWN_SECS - elapsed;
            return Err(StoreError::Auth {
                status: 429,
                message: format!(
                    "Aguarde {wait}s antes de reenviar o código de verificação."
                ),
            });
        }
    }

    let account = id_conn.query_row(
        "SELECT * FROM citizen_accounts WHERE id = ?1",
        [&account_id],
        row_to_account,
    )?;
    let created =
        create_email_2fa_challenge(id_conn, &account_id, &purpose, &target_email, secret_salt)?;
    Ok((account, created))
}

pub fn verify_email_2fa_challenge(
    id_conn: &Connection,
    challenge_id: &str,
    raw_code: &str,
    secret_salt: &str,
) -> StoreResult<(CitizenAccount, String)> {
    let clean_code: String = raw_code.chars().filter(|c| c.is_ascii_digit()).collect();
    if clean_code.len() != 6 {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from("Informe o código de verificação com exatamente 6 dígitos."),
        });
    }

    struct EmailChallengeRow {
        account_id: String,
        purpose: String,
        target_email: String,
        stored_hash: String,
        attempts: i64,
        max_attempts: i64,
        expires_at: String,
        consumed_at: Option<String>,
    }

    let row: Option<EmailChallengeRow> = id_conn
        .query_row(
            "SELECT account_id, purpose, target_email, code_hash, attempts, max_attempts, expires_at, consumed_at
             FROM citizen_email_challenges WHERE id = ?1",
            [challenge_id.trim()],
            |r| {
                Ok(EmailChallengeRow {
                    account_id: r.get(0)?,
                    purpose: r.get(1)?,
                    target_email: r.get(2)?,
                    stored_hash: r.get(3)?,
                    attempts: r.get(4)?,
                    max_attempts: r.get(5)?,
                    expires_at: r.get(6)?,
                    consumed_at: r.get(7)?,
                })
            },
        )
        .optional()?;

    let Some(EmailChallengeRow {
        account_id,
        purpose,
        target_email,
        stored_hash,
        attempts,
        max_attempts,
        expires_at,
        consumed_at,
    }) = row
    else {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Código de verificação inválido ou inexistente."),
        });
    };

    if consumed_at.is_some() {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Este código já foi utilizado."),
        });
    }

    let now_str = utc_now_iso();
    if expires_at <= now_str {
        return Err(StoreError::Auth {
            status: 410,
            message: String::from("Código de verificação expirado. Solicite um novo código."),
        });
    }

    if attempts >= max_attempts {
        return Err(StoreError::Auth {
            status: 429,
            message: String::from(
                "Número máximo de tentativas excedido. Solicite um novo código.",
            ),
        });
    }

    let expected_hash = compute_otp_hash(challenge_id.trim(), &clean_code, secret_salt);
    if !ct_eq(expected_hash.as_bytes(), stored_hash.as_bytes()) {
        let next_attempts = attempts + 1;
        id_conn.execute(
            "UPDATE citizen_email_challenges SET attempts = ?1 WHERE id = ?2",
            params![next_attempts, challenge_id.trim()],
        )?;
        let remaining = (max_attempts - next_attempts).max(0);
        return Err(StoreError::Auth {
            status: 401,
            message: if remaining > 0 {
                format!("Código de verificação incorreto. Restam {remaining} tentativa(s).")
            } else {
                String::from(
                    "Código incorreto e limite de tentativas atingido. Solicite um novo código.",
                )
            },
        });
    }

    id_conn.execute(
        "UPDATE citizen_email_challenges SET consumed_at = ?1 WHERE id = ?2",
        params![now_str, challenge_id.trim()],
    )?;

    id_conn.execute(
        "UPDATE citizen_accounts
         SET email_verified = CASE WHEN email = ?1 THEN 1 ELSE email_verified END,
             updated_at = ?2
         WHERE id = ?3",
        params![target_email, now_str, account_id],
    )?;

    let account = id_conn.query_row(
        "SELECT * FROM citizen_accounts WHERE id = ?1",
        [&account_id],
        row_to_account,
    )?;
    Ok((account, purpose))
}

// ---------------------------------------------------------------------------
// Login Único Gov.br (OAuth2 / OIDC + PKCE S256)
// ---------------------------------------------------------------------------

pub(crate) fn base64url_encode_no_pad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        }
    }
    out
}

pub(crate) fn generate_random_b64url(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    base64url_encode_no_pad(&buf)
}

#[derive(Debug, Clone)]
pub struct GovBrOAuthState {
    pub state: String,
    pub nonce: String,
    pub pkce_verifier: String,
    pub pkce_challenge: String,
    pub return_to: String,
}

pub(crate) fn sanitize_return_to(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('/') && !trimmed.starts_with("//") && !trimmed.contains(['\r', '\n']) {
        String::from(trimmed)
    } else {
        String::from("/")
    }
}

pub fn create_govbr_oauth_state(
    id_conn: &Connection,
    return_to: &str,
) -> StoreResult<GovBrOAuthState> {
    let state = generate_random_b64url(24);
    let nonce = generate_random_b64url(24);
    let pkce_verifier = generate_random_b64url(32);
    let pkce_challenge = base64url_encode_no_pad(&sha256(pkce_verifier.as_bytes()));
    let clean_return = sanitize_return_to(return_to);

    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let expires_at = (now + Duration::seconds(GOVBR_STATE_TTL_SECS))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();

    id_conn.execute(
        "INSERT INTO govbr_oauth_states (
            state, nonce, pkce_verifier, return_to, expires_at, consumed_at, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)",
        params![state, nonce, pkce_verifier, clean_return, expires_at, now_str],
    )?;

    Ok(GovBrOAuthState {
        state,
        nonce,
        pkce_verifier,
        pkce_challenge,
        return_to: clean_return,
    })
}

pub fn consume_govbr_oauth_state(
    id_conn: &Connection,
    state: &str,
) -> StoreResult<(String, String, String)> {
    let clean_state = state.trim();
    if clean_state.is_empty() {
        return Err(StoreError::Auth {
            status: 400,
            message: String::from("Parâmetro state do Gov.br ausente."),
        });
    }
    let row: Option<(String, String, String, String, Option<String>)> = id_conn
        .query_row(
            "SELECT nonce, pkce_verifier, return_to, expires_at, consumed_at
             FROM govbr_oauth_states WHERE state = ?1",
            [clean_state],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((nonce, pkce_verifier, return_to, expires_at, consumed_at)) = row else {
        return Err(StoreError::Auth {
            status: 400,
            message: String::from("Estado OAuth do Gov.br inválido ou inexistente."),
        });
    };
    if consumed_at.is_some() {
        return Err(StoreError::Auth {
            status: 400,
            message: String::from("Estado OAuth do Gov.br já consumido."),
        });
    }
    let now_str = utc_now_iso();
    if expires_at <= now_str {
        return Err(StoreError::Auth {
            status: 400,
            message: String::from("Sessão de login Gov.br expirada. Tente novamente."),
        });
    }
    id_conn.execute(
        "UPDATE govbr_oauth_states SET consumed_at = ?1 WHERE state = ?2",
        params![now_str, clean_state],
    )?;
    Ok((nonce, pkce_verifier, return_to))
}

#[derive(Debug, Clone)]
pub struct GovBrClaimsInput {
    pub cpf_raw: String,
    pub govbr_sub: String,
    pub govbr_level: Option<String>,
    pub display_name: String,
    pub email: Option<String>,
    pub email_verified: bool,
}

#[derive(Debug, Clone)]
pub enum GovBrLoginOutcome {
    Authenticated(Box<CitizenAccount>),
    PendingRegistration {
        pending_token: String,
        cpf_masked: String,
        display_name: String,
        email: Option<String>,
        email_masked: Option<String>,
        email_verified: bool,
        govbr_level: Option<String>,
    },
}

pub fn resolve_or_prepare_govbr_login(
    id_conn: &Connection,
    claims: GovBrClaimsInput,
    secret_salt: &str,
) -> StoreResult<GovBrLoginOutcome> {
    let raw_cpf = RawCpf::parse(&claims.cpf_raw)?;
    let cpf_hash = derive_cpf_lookup_argon2id(&raw_cpf, secret_salt)?;
    let legacy_hmac = raw_cpf.to_hmac_hash(secret_salt);
    let cpf_masked = raw_cpf.to_masked().as_str().to_owned();

    let clean_sub = claims.govbr_sub.trim();
    if clean_sub.is_empty() {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Identificador 'sub' do Gov.br ausente."),
        });
    }
    let clean_name = claims.display_name.trim();
    let display_name = if clean_name.chars().count() >= 2 {
        clean_name.to_owned()
    } else {
        String::from("Cidadão Gov.br")
    };
    let clean_level = claims
        .govbr_level
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let (email_norm, email_hash_opt, email_masked_opt) = match claims
        .email
        .as_deref()
        .and_then(|raw| normalize_and_validate_email(raw).ok())
    {
        Some(norm) => {
            let eh = hash_email(&norm, secret_salt);
            let em = mask_email(&norm);
            (Some(norm), Some(eh), Some(em))
        }
        None => (None, None, None),
    };

    let existing: Option<CitizenAccount> = id_conn
        .query_row(
            "SELECT * FROM citizen_accounts
             WHERE govbr_sub = ?1 OR cpf_hash = ?2 OR cpf_hash = ?3
             LIMIT 1",
            params![clean_sub, cpf_hash, legacy_hmac.as_str()],
            row_to_account,
        )
        .optional()?;

    let now_str = utc_now_iso();
    if let Some(acc) = existing {
        let mut set_email = false;
        if acc.email.is_none()
            && let (Some(em_norm), Some(em_hash), Some(em_mask)) = (
                email_norm.as_deref(),
                email_hash_opt.as_deref(),
                email_masked_opt.as_deref(),
            )
            && ensure_email_available(id_conn, em_hash, Some(&acc.id)).is_ok()
        {
            id_conn.execute(
                "UPDATE citizen_accounts
                 SET email = ?1,
                     email_hash = ?2,
                     email_masked = ?3,
                     email_verified = ?4,
                     two_factor_email_enabled = 1
                 WHERE id = ?5",
                params![
                    em_norm,
                    em_hash,
                    em_mask,
                    i64::from(claims.email_verified),
                    acc.id
                ],
            )?;
            set_email = true;
        }
        let _ = set_email;

        id_conn.execute(
            "UPDATE citizen_accounts
             SET cpf_hash = ?1,
                 govbr_sub = ?2,
                 govbr_level = COALESCE(?3, govbr_level),
                 govbr_linked_at = COALESCE(govbr_linked_at, ?4),
                 updated_at = ?4
             WHERE id = ?5",
            params![cpf_hash, clean_sub, clean_level, now_str, acc.id],
        )?;

        let refreshed = id_conn.query_row(
            "SELECT * FROM citizen_accounts WHERE id = ?1",
            [&acc.id],
            row_to_account,
        )?;
        return Ok(GovBrLoginOutcome::Authenticated(Box::new(refreshed)));
    }

    let pending_token = generate_session_token();
    let token_hash = sha256_hex(pending_token.as_bytes());
    let expires_at = (Utc::now() + Duration::seconds(GOVBR_PENDING_TTL_SECS))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();

    id_conn.execute(
        "INSERT INTO govbr_pending_signups (
            token_hash, cpf_hash, cpf_masked, govbr_sub, govbr_level,
            display_name, email, email_hash, email_masked, email_verified,
            expires_at, consumed_at, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, ?12)",
        params![
            token_hash,
            cpf_hash,
            cpf_masked,
            clean_sub,
            clean_level,
            display_name,
            email_norm,
            email_hash_opt,
            email_masked_opt,
            i64::from(claims.email_verified),
            expires_at,
            now_str
        ],
    )?;

    Ok(GovBrLoginOutcome::PendingRegistration {
        pending_token,
        cpf_masked,
        display_name,
        email: email_norm,
        email_masked: email_masked_opt,
        email_verified: claims.email_verified,
        govbr_level: clean_level,
    })
}

struct GovBrPendingSignupRow {
    cpf_hash: String,
    cpf_masked: String,
    govbr_sub: String,
    govbr_level: Option<String>,
    display_name: String,
    email: Option<String>,
    email_masked: Option<String>,
    email_verified: bool,
    expires_at: String,
    consumed_at: Option<String>,
}

fn load_govbr_pending_row(
    id_conn: &Connection,
    token_hash: &str,
) -> StoreResult<Option<GovBrPendingSignupRow>> {
    let row = id_conn
        .query_row(
            "SELECT cpf_hash, cpf_masked, govbr_sub, govbr_level, display_name,
                    email, email_masked, email_verified, expires_at, consumed_at
             FROM govbr_pending_signups WHERE token_hash = ?1",
            [token_hash],
            |r| {
                Ok(GovBrPendingSignupRow {
                    cpf_hash: r.get(0)?,
                    cpf_masked: r.get(1)?,
                    govbr_sub: r.get(2)?,
                    govbr_level: r.get(3)?,
                    display_name: r.get(4)?,
                    email: r.get(5)?,
                    email_masked: r.get(6)?,
                    email_verified: r.get::<_, i64>(7)? != 0,
                    expires_at: r.get(8)?,
                    consumed_at: r.get(9)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

pub fn get_govbr_pending_signup_preview(
    id_conn: &Connection,
    pending_token: &str,
) -> StoreResult<Value> {
    let token_hash = sha256_hex(pending_token.trim().as_bytes());
    let Some(row) = load_govbr_pending_row(id_conn, &token_hash)? else {
        return Err(StoreError::Auth {
            status: 404,
            message: String::from("Token de pré-cadastro Gov.br não encontrado."),
        });
    };
    if row.consumed_at.is_some() || row.expires_at <= utc_now_iso() {
        return Err(StoreError::Auth {
            status: 410,
            message: String::from("Pré-cadastro Gov.br expirado ou já concluído. Entre novamente."),
        });
    }
    Ok(json!({
        "cpf_masked": row.cpf_masked,
        "govbr_level": row.govbr_level,
        "display_name": row.display_name,
        "email": row.email,
        "email_masked": row.email_masked,
        "email_verified": row.email_verified,
        "expires_at": row.expires_at,
    }))
}

#[derive(Debug, Clone, Default)]
pub struct CompleteGovBrRegistrationInput {
    pub pending_token: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub housing_status: String,
    pub cep: Option<String>,
    pub address_street: Option<String>,
    pub address_neighborhood: String,
    pub address_city: String,
    pub address_state: String,
    pub territory_id: Option<String>,
    pub reference_facility_id: Option<String>,
    pub public_exposure_status: String,
    pub public_exposure_role: Option<String>,
    pub public_exposure_org: Option<String>,
    pub public_exposure_relationship: Option<String>,
}

pub fn complete_govbr_registration(
    id_conn: &Connection,
    pub_conn: &Connection,
    input: CompleteGovBrRegistrationInput,
    secret_salt: &str,
) -> StoreResult<(CitizenAccount, String, String)> {
    let token_hash = sha256_hex(input.pending_token.trim().as_bytes());
    let Some(GovBrPendingSignupRow {
        cpf_hash,
        cpf_masked,
        govbr_sub,
        govbr_level,
        display_name: pending_name,
        email: pending_email,
        email_masked: _,
        email_verified: pending_email_verified,
        expires_at,
        consumed_at,
    }) = load_govbr_pending_row(id_conn, &token_hash)?
    else {
        return Err(StoreError::Auth {
            status: 404,
            message: String::from("Token de pré-cadastro Gov.br não encontrado."),
        });
    };

    let now_str = utc_now_iso();
    if consumed_at.is_some() || expires_at <= now_str {
        return Err(StoreError::Auth {
            status: 410,
            message: String::from("Pré-cadastro Gov.br expirado ou já concluído. Entre novamente."),
        });
    }

    if !matches!(
        input.housing_status.as_str(),
        "fixed_residence" | "unhoused_vulnerability" | "unhoused_nomadic_choice"
    ) {
        return Err(StoreError::Auth {
            status: 422,
            message: format!("Situação de moradia inválida: {}", input.housing_status),
        });
    }

    let exposure = normalize_and_validate_public_exposure(
        &input.public_exposure_status,
        input.public_exposure_role.as_deref(),
        input.public_exposure_org.as_deref(),
        input.public_exposure_relationship.as_deref(),
    )?;

    let final_name = input
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(pending_name.as_str())
        .to_owned();
    if final_name.chars().count() < 2 {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from("Informe um nome ou apelido com pelo menos 2 caracteres."),
        });
    }

    let chosen_email_raw = input
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(pending_email.as_deref());
    let (email_norm, email_hash_opt, email_masked_opt, email_verified_flag) =
        match chosen_email_raw {
            Some(raw_email) => {
                let norm = normalize_and_validate_email(raw_email)?;
                let eh = hash_email(&norm, secret_salt);
                ensure_email_available(id_conn, &eh, None)?;
                let verified = pending_email.as_deref() == Some(norm.as_str()) && pending_email_verified;
                let em = mask_email(&norm);
                (Some(norm), Some(eh), Some(em), verified)
            }
            None => (None, None, None, false),
        };

    let clean_street = input.address_street.as_deref().unwrap_or("").trim();
    let cep_norm = if input.housing_status == "fixed_residence" {
        let c = normalize_cep(input.cep.as_deref().unwrap_or(""))?;
        if clean_street.chars().count() < 3 {
            return Err(StoreError::Auth {
                status: 422,
                message: String::from(
                    "Informe o logradouro/rua do endereço (ou selecione outra situação de moradia).",
                ),
            });
        }
        Some(c)
    } else if let Some(ref c) = input.cep
        && !c.trim().is_empty()
    {
        Some(normalize_cep(c)?)
    } else {
        None
    };

    let mut resolved_terr_id = input.territory_id.clone();
    if let Some(ref fac_id) = input.reference_facility_id
        && !fac_id.trim().is_empty()
    {
        let ft = validate_reference_facility(pub_conn, fac_id)?;
        if resolved_terr_id.as_deref().unwrap_or("").is_empty() {
            resolved_terr_id = Some(ft);
        }
    }

    let (home_territory_id, home_rpa_id, canonical_nb) = resolve_address_to_territory(
        pub_conn,
        &input.address_neighborhood,
        resolved_terr_id.as_deref(),
    )?;

    let dup_cpf: Option<String> = id_conn
        .query_row(
            "SELECT id FROM citizen_accounts WHERE cpf_hash = ?1 OR govbr_sub = ?2",
            params![cpf_hash, govbr_sub],
            |r| r.get(0),
        )
        .optional()?;
    if dup_cpf.is_some() {
        return Err(StoreError::Auth {
            status: 409,
            message: String::from("Este CPF ou Gov.br já possui cadastro no Capiba."),
        });
    }

    let internal_pw = generate_random_b64url(32);
    let pw_hash = hash_password_argon2id(&internal_pw)?;
    let addr_hash = if cep_norm.is_some() || !clean_street.is_empty() {
        Some(hash_address(
            cep_norm.as_deref().unwrap_or(""),
            clean_street,
            &canonical_nb,
            secret_salt,
        ))
    } else {
        None
    };

    let (derived_city, derived_uf) =
        derive_city_and_uf_from_territory(pub_conn, &home_territory_id)?;
    let city_owned = if input.address_city.trim().is_empty() {
        derived_city
    } else {
        input.address_city.trim().to_owned()
    };
    let uf = if input.address_state.trim().is_empty() {
        derived_uf
    } else {
        input.address_state.trim().to_uppercase()
    };

    let account_id = Uuid::new_v4().to_string();
    id_conn.execute(
        "UPDATE govbr_pending_signups SET consumed_at = ?1 WHERE token_hash = ?2 AND consumed_at IS NULL",
        params![now_str, token_hash],
    )?;

    id_conn.execute(
        "INSERT INTO citizen_accounts (
            id, cpf_hash, cpf_masked, display_name,
            email, email_hash, email_masked, email_verified, two_factor_email_enabled,
            govbr_sub, govbr_level, govbr_linked_at,
            password_hash,
            housing_status, cep, address_neighborhood, address_city, address_state,
            address_hash, reference_facility_id, home_territory_id, home_rpa_id,
            public_exposure_status, public_exposure_role, public_exposure_org, public_exposure_relationship,
            created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)",
        params![
            account_id,
            cpf_hash,
            cpf_masked,
            final_name,
            email_norm.as_deref(),
            email_hash_opt,
            email_masked_opt,
            i64::from(email_verified_flag),
            i64::from(email_norm.is_some()),
            govbr_sub,
            govbr_level,
            now_str,
            pw_hash,
            input.housing_status,
            cep_norm,
            canonical_nb,
            city_owned,
            uf,
            addr_hash,
            input.reference_facility_id,
            home_territory_id,
            home_rpa_id,
            exposure.status,
            exposure.role,
            exposure.org,
            exposure.relationship,
            now_str,
            now_str
        ],
    )?;

    let (token, sess_expires_at) = create_session(id_conn, &account_id)?;
    let account = id_conn.query_row(
        "SELECT * FROM citizen_accounts WHERE id = ?1",
        [&account_id],
        row_to_account,
    )?;
    Ok((account, token, sess_expires_at))
}

/// Configuração plugável do Login Único Gov.br (OAuth2/OIDC — Portaria SGD/MGI 7.076/2024).
#[derive(Debug, Clone, Serialize)]
pub struct GovBrOidcStatus {
    pub enabled: bool,
    pub authorize_url: String,
    pub sovereign_cpf_login_always_enabled: bool,
    pub note: String,
}

pub fn govbr_oidc_status_from_env_source(env: &EnvSource) -> GovBrOidcStatus {
    let client_id = env.get("CAPIBA_GOVBR_CLIENT_ID");
    let redirect = env.get("CAPIBA_GOVBR_REDIRECT_URI");
    let authorize_url = env
        .get("CAPIBA_GOVBR_AUTHORIZE_URL")
        .unwrap_or_else(|| String::from("https://sso.acesso.gov.br/authorize"));
    let enabled = client_id.is_some() && redirect.is_some();
    GovBrOidcStatus {
        enabled,
        authorize_url,
        sovereign_cpf_login_always_enabled: true,
        note: if enabled {
            String::from("Integração Login Único Gov.br (OIDC) habilitada.")
        } else {
            String::from(
                "Modo independente ativo: login soberano por CPF único (Argon2id + HMAC) habilitado; configure CAPIBA_GOVBR_CLIENT_ID e CAPIBA_GOVBR_REDIRECT_URI mediante parceria institucional.",
            )
        },
    }
}

pub fn govbr_oidc_status_from_env() -> GovBrOidcStatus {
    let client_id = get_env_var("CAPIBA_GOVBR_CLIENT_ID");
    let redirect = get_env_var("CAPIBA_GOVBR_REDIRECT_URI");
    let authorize_url = get_env_var("CAPIBA_GOVBR_AUTHORIZE_URL")
        .unwrap_or_else(|| String::from("https://sso.acesso.gov.br/authorize"));
    let enabled = client_id.is_some() && redirect.is_some();
    GovBrOidcStatus {
        enabled,
        authorize_url,
        sovereign_cpf_login_always_enabled: true,
        note: if enabled {
            String::from("Integração Login Único Gov.br (OIDC) habilitada.")
        } else {
            String::from(
                "Modo independente ativo: login soberano por CPF único (Argon2id + HMAC) habilitado; configure CAPIBA_GOVBR_CLIENT_ID e CAPIBA_GOVBR_REDIRECT_URI mediante parceria institucional.",
            )
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{init_identity_schema, init_schema, open_connection, open_identity_connection};

    fn setup_dual_dbs_with_territories() -> (Connection, Connection) {
        let id_conn = open_identity_connection(std::path::Path::new(":memory:")).expect("id db");
        init_identity_schema(&id_conn).expect("id schema");
        let pub_conn = open_connection(std::path::Path::new(":memory:")).expect("pub db");
        init_schema(&pub_conn).expect("pub schema");
        pub_conn.execute(
            "INSERT INTO territories (
                id, parent_id, level, name, ibge_code, metadata_json, created_at
            ) VALUES
                ('br', NULL, 'country', 'Brasil', NULL, '{}', '2026-01-01T00:00:00+00:00'),
                ('br-pe', 'br', 'state', 'Pernambuco', '26', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00+00:00'),
                ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00+00:00'),
                ('br-pe-recife-rpa4', 'br-pe-recife', 'rpa_or_district', 'RPA 4 · Oeste', NULL, '{}', '2026-01-01T00:00:00+00:00'),
                ('br-pe-recife-varzea', 'br-pe-recife-rpa4', 'neighborhood', 'Várzea', NULL, '{}', '2026-01-01T00:00:00+00:00'),
                ('br-pe-recife-rpa6', 'br-pe-recife', 'rpa_or_district', 'RPA 6 · Sul', NULL, '{}', '2026-01-01T00:00:00+00:00'),
                ('br-pe-recife-bv', 'br-pe-recife-rpa6', 'neighborhood', 'Boa Viagem', NULL, '{}', '2026-01-01T00:00:00+00:00')",
            [],
        )
        .expect("seed territories");
        (id_conn, pub_conn)
    }

    #[test]
    fn policy_reads_from_env_source_and_clamps_window_days() {
        let env = EnvSource::parse(
            "CAPIBA_PROFILE_UPDATES_MAX=4\nCAPIBA_PROFILE_UPDATES_WINDOW_DAYS=15\n",
        );
        let policy = ProfileUpdatePolicy::from_env_source(&env);
        assert_eq!(
            policy,
            ProfileUpdatePolicy {
                max_updates: 4,
                window_days: 15
            }
        );

        let zero_win =
            EnvSource::parse("CAPIBA_PROFILE_UPDATES_MAX=0\nCAPIBA_PROFILE_UPDATES_WINDOW_DAYS=0\n");
        let p2 = ProfileUpdatePolicy::from_env_source(&zero_win);
        assert_eq!(p2.max_updates, 0);
        assert_eq!(p2.window_days, 1);
    }

    #[test]
    fn update_profile_enforces_quota_noop_and_window_expiration() {
        let (id_conn, pub_conn) = setup_dual_dbs_with_territories();
        let salt = "test-salt-quota";
        let (acc, _, _) = register_citizen(
            &id_conn,
            &pub_conn,
            RegisterCitizenInput {
                cpf_raw: String::from("52998224725"),
                password: String::from("senha-inicial"),
                display_name: String::from("Maria da Várzea"),
                housing_status: String::from("fixed_residence"),
                cep: Some(String::from("50740-000")),
                address_street: Some(String::from("Rua da Várzea, 100")),
                address_neighborhood: String::from("Várzea"),
                address_city: String::from("Recife"),
                address_state: String::from("PE"),
                territory_id: Some(String::from("br-pe-recife-varzea")),
                reference_facility_id: None,
                email: None,
                two_factor_email_enabled: None,
                ..Default::default()
            },
            salt,
        )
        .expect("register");

        let policy = ProfileUpdatePolicy {
            max_updates: 2,
            window_days: 30,
        };

        // 0. No-op não altera e não consome cota
        let err = update_citizen_profile(
            &id_conn,
            &pub_conn,
            &acc.id,
            UpdateCitizenProfileInput {
                display_name: Some(String::from("Maria da Várzea")),
                ..Default::default()
            },
            salt,
            policy,
        )
        .expect_err("noop should fail");
        assert!(matches!(err, StoreError::Auth { status: 422, .. }));
        assert_eq!(
            get_profile_update_quota(&id_conn, &acc.id, policy)
                .expect("quota")
                .used_in_window,
            0
        );

        // 1. Primeira atualização (nome)
        let (acc1, q1) = update_citizen_profile(
            &id_conn,
            &pub_conn,
            &acc.id,
            UpdateCitizenProfileInput {
                display_name: Some(String::from("Maria do Cordeiro")),
                ..Default::default()
            },
            salt,
            policy,
        )
        .expect("first update");
        assert_eq!(acc1.display_name, "Maria do Cordeiro");
        assert_eq!(q1.used_in_window, 1);
        assert_eq!(q1.remaining, Some(1));
        assert!(q1.allowed_now);

        // 2. Segunda atualização (território + CEP + senha)
        let (acc2, q2) = update_citizen_profile(
            &id_conn,
            &pub_conn,
            &acc.id,
            UpdateCitizenProfileInput {
                territory_id: Some(String::from("br-pe-recife-bv")),
                cep: Some(String::from("51020-000")),
                current_password: Some(String::from("senha-inicial")),
                new_password: Some(String::from("nova-senha-123")),
                ..Default::default()
            },
            salt,
            policy,
        )
        .expect("second update");
        assert_eq!(acc2.home_territory_id, "br-pe-recife-bv");
        assert_eq!(acc2.home_rpa_id.as_deref(), Some("br-pe-recife-rpa6"));
        assert_eq!(acc2.cep.as_deref(), Some("51020-000"));
        assert_eq!(q2.used_in_window, 2);
        assert_eq!(q2.remaining, Some(0));
        assert!(!q2.allowed_now);
        assert!(q2.next_available_at.is_some());

        authenticate_citizen(&id_conn, "52998224725", "nova-senha-123", salt).expect("new pw login");

        // 3. Terceira tentativa bloqueada com HTTP 429
        let blocked = update_citizen_profile(
            &id_conn,
            &pub_conn,
            &acc.id,
            UpdateCitizenProfileInput {
                display_name: Some(String::from("Tentativa Bloqueada")),
                ..Default::default()
            },
            salt,
            policy,
        )
        .expect_err("3rd update must fail with 429");
        assert!(matches!(blocked, StoreError::Auth { status: 429, .. }));

        // 4. Modo ilimitado (max_updates = 0) permite mesmo com 2 no histórico
        let (_, q_unlim) = update_citizen_profile(
            &id_conn,
            &pub_conn,
            &acc.id,
            UpdateCitizenProfileInput {
                display_name: Some(String::from("Modo Ilimitado")),
                ..Default::default()
            },
            salt,
            ProfileUpdatePolicy {
                max_updates: 0,
                window_days: 30,
            },
        )
        .expect("unlimited policy");
        assert_eq!(q_unlim.remaining, None);
        assert!(q_unlim.allowed_now);

        // 5. Envelhece os dois primeiros registros para >31 dias e verifica liberação na janela de 30 dias
        let old_ts = (Utc::now() - Duration::days(35))
            .format("%Y-%m-%dT%H:%M:%S+00:00")
            .to_string();
        id_conn.execute(
            "UPDATE citizen_profile_updates SET created_at = ?1 WHERE account_id = ?2",
            params![old_ts, acc.id],
        )
        .expect("age records");
        let q_fresh = get_profile_update_quota(&id_conn, &acc.id, policy).expect("fresh quota");
        assert_eq!(q_fresh.used_in_window, 0);
        assert_eq!(q_fresh.remaining, Some(2));
        assert!(q_fresh.allowed_now);
    }

    #[test]
    fn email_2fa_challenges_legacy_migration_and_govbr_flow() {
        let (id_conn, pub_conn) = setup_dual_dbs_with_territories();
        let salt = "test-salt-email-2fa";

        // 1. Cadastro com e-mail ativa 2FA automaticamente e marca email_verified=false
        let acc = register_citizen_account_only(
            &id_conn,
            &pub_conn,
            RegisterCitizenInput {
                cpf_raw: String::from("52998224725"),
                password: String::from("senha-forte-2fa"),
                display_name: String::from("Ana da Várzea"),
                email: Some(String::from("Ana.Silva@Capiba.ORG")),
                two_factor_email_enabled: None,
                housing_status: String::from("fixed_residence"),
                cep: Some(String::from("50740-000")),
                address_street: Some(String::from("Rua da Várzea, 50")),
                address_neighborhood: String::from("Várzea"),
                address_city: String::from("Recife"),
                address_state: String::from("PE"),
                territory_id: Some(String::from("br-pe-recife-varzea")),
                reference_facility_id: None,
                ..Default::default()
            },
            salt,
        )
        .expect("register with email");
        assert_eq!(acc.email.as_deref(), Some("ana.silva@capiba.org"));
        assert_eq!(acc.email_masked.as_deref(), Some("an***@capiba.org"));
        assert!(!acc.email_verified);
        assert!(acc.two_factor_email_enabled);

        // Login por e-mail funciona
        let verified_cred =
            verify_citizen_credentials(&id_conn, "ana.silva@capiba.org", "senha-forte-2fa", salt)
                .expect("verify by email");
        assert_eq!(verified_cred.id, acc.id);

        // 2. OTP de 6 dígitos: erro decrementa tentativas, acerto verifica e-mail e bloqueia replay
        let ch = create_email_2fa_challenge(
            &id_conn,
            &acc.id,
            "register_verify",
            "ana.silva@capiba.org",
            salt,
        )
        .expect("create otp");
        assert_eq!(ch.code.len(), 6);
        let wrong_code = if ch.code == "000000" { "111111" } else { "000000" };
        let err = verify_email_2fa_challenge(&id_conn, &ch.challenge_id, wrong_code, salt)
            .expect_err("wrong otp must fail");
        assert!(matches!(err, StoreError::Auth { status: 401, .. }));

        let (verified_acc, purpose) =
            verify_email_2fa_challenge(&id_conn, &ch.challenge_id, &ch.code, salt)
                .expect("valid otp");
        assert_eq!(purpose, "register_verify");
        assert!(verified_acc.email_verified);

        let replay = verify_email_2fa_challenge(&id_conn, &ch.challenge_id, &ch.code, salt)
            .expect_err("replay must fail");
        assert!(matches!(replay, StoreError::Auth { status: 401, .. }));

        // 3. Fluxo Gov.br PKCE + pré-cadastro para CPF novo
        let oauth = create_govbr_oauth_state(&id_conn, "/?tab=sinal").expect("oauth state");
        let (nonce, verifier, ret) =
            consume_govbr_oauth_state(&id_conn, &oauth.state).expect("consume state");
        assert_eq!(nonce, oauth.nonce);
        assert_eq!(verifier, oauth.pkce_verifier);
        assert_eq!(ret, "/?tab=sinal");
        assert!(consume_govbr_oauth_state(&id_conn, &oauth.state).is_err());

        let outcome = resolve_or_prepare_govbr_login(
            &id_conn,
            GovBrClaimsInput {
                cpf_raw: String::from("11144477735"),
                govbr_sub: String::from("govbr-sub-novo"),
                govbr_level: Some(String::from("prata")),
                display_name: String::from("Carlos GovBr"),
                email: Some(String::from("carlos@exemplo.com.br")),
                email_verified: true,
            },
            salt,
        )
        .expect("govbr pending");
        let pending_tok = match outcome {
            GovBrLoginOutcome::PendingRegistration { pending_token, .. } => pending_token,
            _ => panic!("expected pending registration"),
        };
        let (gov_acc, _, _) = complete_govbr_registration(
            &id_conn,
            &pub_conn,
            CompleteGovBrRegistrationInput {
                pending_token: pending_tok,
                display_name: None,
                email: None,
                housing_status: String::from("unhoused_nomadic_choice"),
                cep: None,
                address_street: None,
                address_neighborhood: String::from("Boa Viagem"),
                address_city: String::from("Recife"),
                address_state: String::from("PE"),
                territory_id: Some(String::from("br-pe-recife-bv")),
                reference_facility_id: None,
                ..Default::default()
            },
            salt,
        )
        .expect("complete govbr");
        assert_eq!(gov_acc.govbr_sub.as_deref(), Some("govbr-sub-novo"));
        assert_eq!(gov_acc.govbr_level.as_deref(), Some("prata"));
        assert!(gov_acc.email_verified);
        assert!(gov_acc.two_factor_email_enabled);
    }

    #[test]
    fn eligibility_pass_verifies_against_trusted_idp_keys_and_fingerprint() {
        let (id_conn, pub_conn) = setup_dual_dbs_with_territories();
        let salt = "test-salt-trusted-pass";
        let idp_kp = HybridKeypair::from_seed_material("idp-primary-seed").expect("idp kp");
        let local_kp = HybridKeypair::from_seed_material("regional-s1-seed").expect("local kp");
        let untrusted_kp = HybridKeypair::from_seed_material("untrusted-seed").expect("untrusted kp");

        let (acc, _, _) = register_citizen(
            &id_conn,
            &pub_conn,
            RegisterCitizenInput {
                cpf_raw: String::from("52998224725"),
                password: String::from("SenhaForte#123"),
                display_name: String::from("Joana Recife"),
                email: None,
                two_factor_email_enabled: None,
                housing_status: String::from("fixed_residence"),
                cep: Some(String::from("51020-000")),
                address_street: Some(String::from("Av Boa Viagem, 100")),
                address_neighborhood: String::from("Boa Viagem"),
                address_city: String::from("Recife"),
                address_state: String::from("PE"),
                territory_id: Some(String::from("br-pe-recife-bv")),
                reference_facility_id: None,
                ..Default::default()
            },
            salt,
        )
        .expect("register");

        let ephem_sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let ephem_pk_hex = hex::encode(ephem_sk.verifying_key().to_bytes());
        let epoch_day = current_epoch_day();

        let pass = issue_territorial_eligibility_pass(
            &id_conn,
            &pub_conn,
            &idp_kp,
            &acc,
            "br-pe-recife-bv",
            &ephem_pk_hex,
            epoch_day,
        )
        .expect("issue pass");

        let idp_pk = idp_kp.public_key_info();
        let local_pk = local_kp.public_key_info();
        let untrusted_pk = untrusted_kp.public_key_info();

        assert_eq!(
            pass.issuer_key_fingerprint_sha256.as_deref(),
            Some(idp_pk.key_fingerprint_sha256.as_str())
        );

        // Regional node accepts pass signed by trusted IdP key
        assert!(verify_territorial_eligibility_pass_against_trusted(
            &local_pk,
            std::slice::from_ref(&idp_pk),
            &pass,
        ));
        // Rejects when IdP key is NOT in trusted list
        assert!(!verify_territorial_eligibility_pass_against_trusted(
            &local_pk,
            &[untrusted_pk],
            &pass,
        ));

        // Tampered fingerprint hint must fail even when IdP key is in trusted list
        let mut bad_fp = pass.clone();
        bad_fp.issuer_key_fingerprint_sha256 = Some(local_pk.key_fingerprint_sha256.clone());
        assert!(!verify_territorial_eligibility_pass_against_trusted(
            &local_pk,
            std::slice::from_ref(&idp_pk),
            &bad_fp,
        ));

        // Legacy pass JSON without issuer_key_fingerprint_sha256 still verifies
        let mut legacy = pass.clone();
        legacy.issuer_key_fingerprint_sha256 = None;
        let legacy_json = serde_json::to_string(&legacy).expect("serialize legacy");
        assert!(!legacy_json.contains("issuer_key_fingerprint_sha256"));
        let decoded: TerritorialEligibilityPass =
            serde_json::from_str(&legacy_json).expect("deserialize legacy");
        assert!(verify_territorial_eligibility_pass_against_trusted(
            &local_pk,
            &[idp_pk],
            &decoded,
        ));
    }

    #[test]
    fn public_exposure_validation_pass_binding_and_zero_pii_profile_updates() {
        let (id_conn, pub_conn) = setup_dual_dbs_with_territories();
        let salt = "test-salt-pep";
        let kp = HybridKeypair::from_seed_material("pep-test-kp").expect("kp");

        // 1. Validation rules
        assert!(
            normalize_and_validate_public_exposure("none", Some("Cargo"), Some("Orgao"), Some("spouse_partner"))
                .expect("none clears details")
                == NormalizedPublicExposure {
                    status: String::from("none"),
                    role: None,
                    org: None,
                    relationship: None,
                }
        );
        assert!(matches!(
            normalize_and_validate_public_exposure("public_servant", None, Some("Prefeitura"), None),
            Err(StoreError::Auth { status: 422, .. })
        ));
        assert!(matches!(
            normalize_and_validate_public_exposure("politician_or_pep", Some("Vereador"), None, None),
            Err(StoreError::Auth { status: 422, .. })
        ));
        assert!(matches!(
            normalize_and_validate_public_exposure("related_to_pep", None, Some("Câmara"), None),
            Err(StoreError::Auth { status: 422, .. })
        ));
        let rel_ok = normalize_and_validate_public_exposure(
            "related_to_pep",
            None,
            Some("Câmara Municipal"),
            Some("spouse_partner"),
        )
        .expect("related_to_pep valid without role");
        assert_eq!(rel_ok.relationship.as_deref(), Some("spouse_partner"));
        assert_eq!(rel_ok.org.as_deref(), Some("Câmara Municipal"));
        assert!(rel_ok.role.is_none());

        // 2. Register PEP citizen + non-PEP citizen
        let (pep_acc, _, _) = register_citizen(
            &id_conn,
            &pub_conn,
            RegisterCitizenInput {
                cpf_raw: String::from("52998224725"),
                password: String::from("SenhaForte#123"),
                display_name: String::from("Vereador Exemplo"),
                housing_status: String::from("fixed_residence"),
                cep: Some(String::from("51020-000")),
                address_street: Some(String::from("Av Boa Viagem, 100")),
                address_neighborhood: String::from("Boa Viagem"),
                territory_id: Some(String::from("br-pe-recife-bv")),
                public_exposure_status: String::from("politician_or_pep"),
                public_exposure_role: Some(String::from("Vereador")),
                public_exposure_org: Some(String::from("Câmara Municipal do Recife")),
                ..Default::default()
            },
            salt,
        )
        .expect("register pep");
        assert!(pep_acc.is_publicly_exposed());

        let (plain_acc, _, _) = register_citizen(
            &id_conn,
            &pub_conn,
            RegisterCitizenInput {
                cpf_raw: String::from("11144477735"),
                password: String::from("SenhaForte#123"),
                display_name: String::from("Cidada Comum"),
                housing_status: String::from("fixed_residence"),
                cep: Some(String::from("51020-000")),
                address_street: Some(String::from("Rua Setúbal, 50")),
                address_neighborhood: String::from("Boa Viagem"),
                territory_id: Some(String::from("br-pe-recife-bv")),
                ..Default::default()
            },
            salt,
        )
        .expect("register plain");
        assert!(!plain_acc.is_publicly_exposed());

        // 3. Pass cryptographic binding: stripping or forging actor_pep_declared fails PQC verify
        let ephem_sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let ephem_pk = hex::encode(ephem_sk.verifying_key().to_bytes());
        let pep_pass = issue_territorial_eligibility_pass(
            &id_conn,
            &pub_conn,
            &kp,
            &pep_acc,
            "br-pe-recife-bv",
            &ephem_pk,
            current_epoch_day(),
        )
        .expect("pep pass");
        assert!(pep_pass.actor_pep_declared);
        assert!(verify_territorial_eligibility_pass(&kp, &pep_pass));

        let mut stripped = pep_pass.clone();
        stripped.actor_pep_declared = false;
        assert!(!verify_territorial_eligibility_pass(&kp, &stripped));

        let plain_pass = issue_territorial_eligibility_pass(
            &id_conn,
            &pub_conn,
            &kp,
            &plain_acc,
            "br-pe-recife-bv",
            &ephem_pk,
            current_epoch_day(),
        )
        .expect("plain pass");
        assert!(!plain_pass.actor_pep_declared);
        assert!(verify_territorial_eligibility_pass(&kp, &plain_pass));

        let mut forged = plain_pass.clone();
        forged.actor_pep_declared = true;
        assert!(!verify_territorial_eligibility_pass(&kp, &forged));

        // 4. Profile update clears details when reverting to none and logs zero PII in changed_fields_json
        let policy = ProfileUpdatePolicy::default();
        let (reverted, _) = update_citizen_profile(
            &id_conn,
            &pub_conn,
            &pep_acc.id,
            UpdateCitizenProfileInput {
                public_exposure_status: Some(String::from("none")),
                ..Default::default()
            },
            salt,
            policy,
        )
        .expect("revert to none");
        assert_eq!(reverted.public_exposure_status, "none");
        assert!(!reverted.is_publicly_exposed());
        assert!(reverted.public_exposure_role.is_none());
        assert!(reverted.public_exposure_org.is_none());
        assert!(reverted.public_exposure_relationship.is_none());

        let log_json: String = id_conn
            .query_row(
                "SELECT changed_fields_json FROM citizen_profile_updates WHERE account_id = ?1 LIMIT 1",
                [&pep_acc.id],
                |r| r.get(0),
            )
            .expect("log row");
        assert!(log_json.contains("public_exposure_status"));
        assert!(!log_json.contains("Vereador"));
        assert!(!log_json.contains("Câmara Municipal"));
    }
}
