//! Citizen accounts (unique CPF via HMAC + Argon2id), housing inclusion, temporary stays, and Gov.br OIDC.

#[cfg(feature = "sqlite")]
use capiba_core::cpf::{
    RawCpf, hash_address, hash_email, mask_email, normalize_and_validate_email, normalize_cep,
    normalize_pt_ascii,
};
use capiba_core::sha256::{ct_eq, hmac_sha256};
#[cfg(feature = "sqlite")]
use capiba_core::sha256::sha256_hex;
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(feature = "sqlite")]
use uuid::Uuid;
use zeroize::Zeroize;

use crate::env_file::{EnvSource, get_env_var};
use crate::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use crate::ledger_repo::utc_now_iso;
#[cfg(feature = "sqlite")]
use crate::pqc::{
    DUMMY_ARGON2ID_HASH,
    derive_cpf_lookup_argon2id, hash_password_argon2id, verify_password_argon2id,
};
#[cfg(feature = "sqlite")]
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
pub const DEFAULT_LGPD_CONSENT_VERSION: &str = "lgpd-v1-2026";
pub const IDENTITY_CHALLENGE_TTL_GRACE_SECS: i64 = 3600;
pub const IDENTITY_AT_REST_PREFIX: &str = "capiba_id_enc:v1:";

/// Derives a segregated 32-byte key for application-level authenticated encryption
/// of PII fields at rest in `capiba_identity.db` / PostgreSQL `identity` vault.
#[must_use]
pub fn derive_identity_at_rest_key(secret: &str) -> [u8; 32] {
    hmac_sha256(secret.trim().as_bytes(), b"capiba:identity-at-rest:v1")
}

/// Reads optional `CAPIBA_IDENTITY_AT_REST_KEY` from process/`EnvSource` configuration.
#[must_use]
pub fn identity_at_rest_key_from_env() -> Option<[u8; 32]> {
    get_env_var("CAPIBA_IDENTITY_AT_REST_KEY")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(|s| derive_identity_at_rest_key(&s))
}

/// Encrypts a single PII string using Encrypt-then-MAC (24-byte random nonce, HMAC-SHA256
/// keystream + domain-separated HMAC-SHA256 authentication tag bound to `aad_context`).
#[must_use]
pub fn encrypt_identity_pii_value(key: &[u8; 32], aad_context: &str, plaintext: &str) -> String {
    if plaintext.starts_with(IDENTITY_AT_REST_PREFIX) {
        return plaintext.to_owned();
    }
    let mut nonce = [0_u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let pt_bytes = plaintext.as_bytes();
    let mut ciphertext = Vec::with_capacity(pt_bytes.len());
    let mut counter: u32 = 0;
    for chunk in pt_bytes.chunks(32) {
        let mut ks_input = Vec::with_capacity(28 + 24 + 4);
        ks_input.extend_from_slice(b"capiba:id-at-rest-stream:v1");
        ks_input.extend_from_slice(&nonce);
        ks_input.extend_from_slice(&counter.to_le_bytes());
        let mut block = hmac_sha256(key, &ks_input);
        for (i, b) in chunk.iter().enumerate() {
            ciphertext.push(*b ^ block[i]);
        }
        block.zeroize();
        counter = counter.saturating_add(1);
    }

    let mut mac_input = Vec::with_capacity(25 + aad_context.len() + 1 + 24 + ciphertext.len());
    mac_input.extend_from_slice(b"capiba:id-at-rest-mac:v1");
    mac_input.extend_from_slice(aad_context.as_bytes());
    mac_input.push(0x00);
    mac_input.extend_from_slice(&nonce);
    mac_input.extend_from_slice(&ciphertext);
    let tag = hmac_sha256(key, &mac_input);

    let out = format!(
        "{IDENTITY_AT_REST_PREFIX}{}:{}:{}",
        hex::encode(nonce),
        hex::encode(&ciphertext),
        hex::encode(tag)
    );
    nonce.zeroize();
    ciphertext.zeroize();
    out
}

/// Decrypts and authenticates an at-rest PII string produced by [`encrypt_identity_pii_value`].
/// Legacy/dev plaintext strings without the `capiba_id_enc:v1:` prefix pass through unchanged.
pub fn decrypt_identity_pii_value(
    key: Option<&[u8; 32]>,
    aad_context: &str,
    stored: &str,
) -> StoreResult<String> {
    let Some(rest) = stored.strip_prefix(IDENTITY_AT_REST_PREFIX) else {
        return Ok(stored.to_owned());
    };
    let Some(k) = key else {
        return Err(StoreError::Auth {
            status: 500,
            message: String::from(
                "CAPIBA_IDENTITY_AT_REST_KEY obrigatória para decifrar dados pessoais protegidos em repouso.",
            ),
        });
    };
    let mut parts = rest.split(':');
    let (Some(nonce_hex), Some(ct_hex), Some(tag_hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(StoreError::Crypto(String::from(
            "Envelope cifrado de identidade malformado.",
        )));
    };
    let mut nonce = hex::decode(nonce_hex).map_err(|_| {
        StoreError::Crypto(String::from("Nonce hex inválido em registro de identidade."))
    })?;
    if nonce.len() != 24 {
        nonce.zeroize();
        return Err(StoreError::Crypto(String::from(
            "Tamanho de nonce inválido em registro de identidade.",
        )));
    }
    let mut ciphertext = hex::decode(ct_hex).map_err(|_| {
        StoreError::Crypto(String::from("Ciphertext hex inválido em registro de identidade."))
    })?;
    let tag = hex::decode(tag_hex).map_err(|_| {
        StoreError::Crypto(String::from("Tag hex inválida em registro de identidade."))
    })?;
    if tag.len() != 32 {
        nonce.zeroize();
        ciphertext.zeroize();
        return Err(StoreError::Crypto(String::from(
            "Tag HMAC inválida em registro de identidade.",
        )));
    }

    let mut mac_input = Vec::with_capacity(25 + aad_context.len() + 1 + 24 + ciphertext.len());
    mac_input.extend_from_slice(b"capiba:id-at-rest-mac:v1");
    mac_input.extend_from_slice(aad_context.as_bytes());
    mac_input.push(0x00);
    mac_input.extend_from_slice(&nonce);
    mac_input.extend_from_slice(&ciphertext);
    let expected_tag = hmac_sha256(k, &mac_input);
    if !ct_eq(&tag, &expected_tag) {
        nonce.zeroize();
        ciphertext.zeroize();
        return Err(StoreError::Crypto(String::from(
            "Falha de integridade/autenticação ao decifrar campo PII de identidade.",
        )));
    }

    let mut plaintext = Vec::with_capacity(ciphertext.len());
    let mut counter: u32 = 0;
    for chunk in ciphertext.chunks(32) {
        let mut ks_input = Vec::with_capacity(28 + 24 + 4);
        ks_input.extend_from_slice(b"capiba:id-at-rest-stream:v1");
        ks_input.extend_from_slice(&nonce);
        ks_input.extend_from_slice(&counter.to_le_bytes());
        let mut block = hmac_sha256(k, &ks_input);
        for (i, b) in chunk.iter().enumerate() {
            plaintext.push(*b ^ block[i]);
        }
        block.zeroize();
        counter = counter.saturating_add(1);
    }
    nonce.zeroize();
    ciphertext.zeroize();

    let s = String::from_utf8(plaintext).map_err(|_| {
        StoreError::Crypto(String::from("UTF-8 inválido após decifragem PII de identidade."))
    })?;
    Ok(s)
}

#[cfg(feature = "sqlite")]
pub(crate) fn maybe_encrypt_pii(
    key: Option<&[u8; 32]>,
    account_id: &str,
    col: &str,
    val: &str,
) -> String {
    match key {
        Some(k) => encrypt_identity_pii_value(k, &format!("citizen_accounts:{account_id}:{col}"), val),
        None => val.to_owned(),
    }
}

#[cfg(feature = "sqlite")]
pub(crate) fn maybe_encrypt_pii_opt(
    key: Option<&[u8; 32]>,
    account_id: &str,
    col: &str,
    val: Option<&str>,
) -> Option<String> {
    val.map(|v| maybe_encrypt_pii(key, account_id, col, v))
}

/// Decrypts encrypted PII fields on a [`CitizenAccount`] in place.
pub fn decrypt_citizen_account_pii(
    account: &mut CitizenAccount,
    key: Option<&[u8; 32]>,
) -> StoreResult<()> {
    let id = account.id.clone();
    account.display_name = decrypt_identity_pii_value(
        key,
        &format!("citizen_accounts:{id}:display_name"),
        &account.display_name,
    )?;
    if let Some(ref em) = account.email {
        account.email = Some(decrypt_identity_pii_value(
            key,
            &format!("citizen_accounts:{id}:email"),
            em,
        )?);
    }
    if let Some(ref c) = account.cep {
        account.cep = Some(decrypt_identity_pii_value(
            key,
            &format!("citizen_accounts:{id}:cep"),
            c,
        )?);
    }
    account.address_neighborhood = decrypt_identity_pii_value(
        key,
        &format!("citizen_accounts:{id}:address_neighborhood"),
        &account.address_neighborhood,
    )?;
    account.address_city = decrypt_identity_pii_value(
        key,
        &format!("citizen_accounts:{id}:address_city"),
        &account.address_city,
    )?;
    account.address_state = decrypt_identity_pii_value(
        key,
        &format!("citizen_accounts:{id}:address_state"),
        &account.address_state,
    )?;
    if let Some(ref role) = account.public_exposure_role {
        account.public_exposure_role = Some(decrypt_identity_pii_value(
            key,
            &format!("citizen_accounts:{id}:public_exposure_role"),
            role,
        )?);
    }
    if let Some(ref org) = account.public_exposure_org {
        account.public_exposure_org = Some(decrypt_identity_pii_value(
            key,
            &format!("citizen_accounts:{id}:public_exposure_org"),
            org,
        )?);
    }
    Ok(())
}

/// Decrypts encrypted PII (`cep`) on a [`TemporaryStayOut`] in place.
pub fn decrypt_temporary_stay_pii(
    stay: &mut TemporaryStayOut,
    account_id: &str,
    key: Option<&[u8; 32]>,
) -> StoreResult<()> {
    if let Some(ref c) = stay.cep {
        stay.cep = Some(decrypt_identity_pii_value(
            key,
            &format!("citizen_temporary_stays:{account_id}:{}:cep", stay.id),
            c,
        )?);
    }
    Ok(())
}

/// Idempotently encrypts any unencrypted PII columns for `account_id` in SQLite.
#[cfg(feature = "sqlite")]
pub fn encrypt_citizen_account_pii_in_sqlite(
    conn: &Connection,
    account_id: &str,
    key: &[u8; 32],
) -> StoreResult<()> {
    let acc_opt: Option<CitizenAccount> = conn
        .query_row(
            "SELECT * FROM citizen_accounts WHERE id = ?1",
            [account_id],
            row_to_account,
        )
        .optional()?;
    let Some(acc) = acc_opt else {
        return Ok(());
    };
    let enc_name = encrypt_identity_pii_value(
        key,
        &format!("citizen_accounts:{account_id}:display_name"),
        &acc.display_name,
    );
    let enc_email = acc.email.as_deref().map(|v| {
        encrypt_identity_pii_value(key, &format!("citizen_accounts:{account_id}:email"), v)
    });
    let enc_cep = acc.cep.as_deref().map(|v| {
        encrypt_identity_pii_value(key, &format!("citizen_accounts:{account_id}:cep"), v)
    });
    let enc_nb = encrypt_identity_pii_value(
        key,
        &format!("citizen_accounts:{account_id}:address_neighborhood"),
        &acc.address_neighborhood,
    );
    let enc_city = encrypt_identity_pii_value(
        key,
        &format!("citizen_accounts:{account_id}:address_city"),
        &acc.address_city,
    );
    let enc_state = encrypt_identity_pii_value(
        key,
        &format!("citizen_accounts:{account_id}:address_state"),
        &acc.address_state,
    );
    let enc_role = acc.public_exposure_role.as_deref().map(|v| {
        encrypt_identity_pii_value(
            key,
            &format!("citizen_accounts:{account_id}:public_exposure_role"),
            v,
        )
    });
    let enc_org = acc.public_exposure_org.as_deref().map(|v| {
        encrypt_identity_pii_value(
            key,
            &format!("citizen_accounts:{account_id}:public_exposure_org"),
            v,
        )
    });
    conn.execute(
        "UPDATE citizen_accounts
         SET display_name = ?1,
             email = ?2,
             cep = ?3,
             address_neighborhood = ?4,
             address_city = ?5,
             address_state = ?6,
             public_exposure_role = ?7,
             public_exposure_org = ?8
         WHERE id = ?9",
        params![
            enc_name,
            enc_email,
            enc_cep,
            enc_nb,
            enc_city,
            enc_state,
            enc_role,
            enc_org,
            account_id
        ],
    )?;
    Ok(())
}

pub(crate) fn normalize_lgpd_consent_version(raw: Option<&str>) -> StoreResult<String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(String::from(DEFAULT_LGPD_CONSENT_VERSION));
    };
    if trimmed.chars().count() > 64 || trimmed.chars().any(|c| c.is_control()) {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from(
                "Versão de consentimento LGPD inválida (máx. 64 caracteres, sem controle).",
            ),
        });
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn normalize_carcara_term_version(raw: Option<&str>) -> StoreResult<String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(String::from(capiba_core::DEFAULT_CARCARA_TERM_VERSION));
    };
    if trimmed.chars().count() > 64 || trimmed.chars().any(|c| c.is_control()) {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from(
                "Versão do Termo Carcará inválida (máx. 64 caracteres, sem controle).",
            ),
        });
    }
    Ok(trimmed.to_owned())
}

/// Configurable policy via `.env` controlling citizen profile update frequency.
///
/// `max_updates == 0` disables the rate limit.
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
    pub lgpd_consent_version: Option<String>,
    pub revoke_lgpd_consent: Option<bool>,
    pub carcara_enabled: Option<bool>,
    pub carcara_term_version: Option<String>,
    pub carcara_term_accepted: Option<bool>,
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
    pub lgpd_consent_version: String,
    pub lgpd_consent_accepted_at: Option<String>,
    pub lgpd_consent_revoked_at: Option<String>,
    pub carcara_enabled: bool,
    pub carcara_term_version: Option<String>,
    pub carcara_accepted_at: Option<String>,
    pub carcara_revoked_at: Option<String>,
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
    pub lgpd_consent_version: Option<String>,
    pub lgpd_consent_accepted: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct EligibilityResult {
    pub allowed: bool,
    pub relation: &'static str,
    pub matched_territory_id: Option<String>,
    pub reason: String,
}

#[cfg(feature = "sqlite")]
pub(super) fn derive_city_and_uf_from_territory(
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
pub(super) fn create_session(conn: &Connection, account_id: &str) -> StoreResult<(String, String)> {
    let _ = challenges::purge_expired_identity_records(conn);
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

#[cfg(feature = "sqlite")]
pub fn create_session_for_account(
    conn: &Connection,
    account_id: &str,
) -> StoreResult<(String, String)> {
    create_session(conn, account_id)
}

#[cfg(feature = "sqlite")]
pub(super) fn row_to_account(r: &rusqlite::Row<'_>) -> rusqlite::Result<CitizenAccount> {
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
        lgpd_consent_version: r
            .get::<_, Option<String>>("lgpd_consent_version")?
            .unwrap_or_else(|| String::from(DEFAULT_LGPD_CONSENT_VERSION)),
        lgpd_consent_accepted_at: r.get("lgpd_consent_accepted_at")?,
        lgpd_consent_revoked_at: r.get("lgpd_consent_revoked_at")?,
        carcara_enabled: r.get::<_, Option<i64>>("carcara_enabled")?.unwrap_or(0) != 0,
        carcara_term_version: r.get("carcara_term_version")?,
        carcara_accepted_at: r.get("carcara_accepted_at")?,
        carcara_revoked_at: r.get("carcara_revoked_at")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

#[cfg(feature = "sqlite")]
pub(super) fn ensure_email_available(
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

#[cfg(feature = "sqlite")]
pub fn register_citizen_account_only(
    id_conn: &Connection,
    pub_conn: &Connection,
    input: RegisterCitizenInput,
    secret_salt: &str,
) -> StoreResult<CitizenAccount> {
    let key = identity_at_rest_key_from_env();
    register_citizen_account_only_with_at_rest_key(
        id_conn,
        pub_conn,
        input,
        secret_salt,
        key.as_ref(),
    )
}

#[cfg(feature = "sqlite")]
pub fn register_citizen_account_only_with_at_rest_key(
    id_conn: &Connection,
    pub_conn: &Connection,
    input: RegisterCitizenInput,
    secret_salt: &str,
    at_rest_key: Option<&[u8; 32]>,
) -> StoreResult<CitizenAccount> {
    // RawCpf is opaque: validates mod-11 check digits and must never be logged or serialized!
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
    if input.lgpd_consent_accepted == Some(false) {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from(
                "É necessário aceitar o termo de consentimento LGPD para criar a conta.",
            ),
        });
    }
    let consent_version = normalize_lgpd_consent_version(input.lgpd_consent_version.as_deref())?;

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

    // Derive city and UF automatically from territorial ancestry if omitted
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

    let stored_name = maybe_encrypt_pii(at_rest_key, &account_id, "display_name", clean_name);
    let stored_email = maybe_encrypt_pii_opt(at_rest_key, &account_id, "email", email_norm.as_deref());
    let stored_cep = maybe_encrypt_pii_opt(at_rest_key, &account_id, "cep", cep_norm.as_deref());
    let stored_nb = maybe_encrypt_pii(at_rest_key, &account_id, "address_neighborhood", &canonical_nb);
    let stored_city = maybe_encrypt_pii(at_rest_key, &account_id, "address_city", city);
    let stored_uf = maybe_encrypt_pii(at_rest_key, &account_id, "address_state", &uf);
    let stored_role = maybe_encrypt_pii_opt(
        at_rest_key,
        &account_id,
        "public_exposure_role",
        exposure.role.as_deref(),
    );
    let stored_org = maybe_encrypt_pii_opt(
        at_rest_key,
        &account_id,
        "public_exposure_org",
        exposure.org.as_deref(),
    );

    id_conn.execute(
        "INSERT INTO citizen_accounts (
            id, cpf_hash, cpf_masked, display_name,
            email, email_hash, email_masked, email_verified, two_factor_email_enabled,
            password_hash,
            housing_status, cep, address_neighborhood, address_city, address_state,
            address_hash, reference_facility_id, home_territory_id, home_rpa_id,
            public_exposure_status, public_exposure_role, public_exposure_org, public_exposure_relationship,
            lgpd_consent_version, lgpd_consent_accepted_at, lgpd_consent_revoked_at,
            created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, NULL, ?25, ?26)",
        params![
            account_id,
            cpf_hash,
            cpf_masked.as_str(),
            stored_name,
            stored_email,
            email_hash_opt,
            email_masked_opt,
            i64::from(two_fa_enabled),
            pw_hash,
            input.housing_status,
            stored_cep,
            stored_nb,
            stored_city,
            stored_uf,
            addr_hash,
            input.reference_facility_id,
            home_territory_id,
            home_rpa_id,
            exposure.status,
            stored_role,
            stored_org,
            exposure.relationship,
            consent_version,
            now_str,
            now_str,
            now_str
        ],
    )?;

    let mut account = id_conn.query_row(
        "SELECT * FROM citizen_accounts WHERE id = ?1",
        [&account_id],
        row_to_account,
    )?;
    decrypt_citizen_account_pii(&mut account, at_rest_key)?;
    Ok(account)
}

#[cfg(feature = "sqlite")]
pub fn register_citizen(
    id_conn: &Connection,
    pub_conn: &Connection,
    input: RegisterCitizenInput,
    secret_salt: &str,
) -> StoreResult<(CitizenAccount, String, String)> {
    let key = identity_at_rest_key_from_env();
    register_citizen_with_at_rest_key(id_conn, pub_conn, input, secret_salt, key.as_ref())
}

#[cfg(feature = "sqlite")]
pub fn register_citizen_with_at_rest_key(
    id_conn: &Connection,
    pub_conn: &Connection,
    input: RegisterCitizenInput,
    secret_salt: &str,
    at_rest_key: Option<&[u8; 32]>,
) -> StoreResult<(CitizenAccount, String, String)> {
    let account = register_citizen_account_only_with_at_rest_key(
        id_conn,
        pub_conn,
        input,
        secret_salt,
        at_rest_key,
    )?;
    let (token, expires_at) = create_session(id_conn, &account.id)?;
    Ok((account, token, expires_at))
}

#[cfg(feature = "sqlite")]
pub fn verify_citizen_credentials(
    id_conn: &Connection,
    identifier_raw: &str,
    password: &str,
    secret_salt: &str,
) -> StoreResult<CitizenAccount> {
    let key = identity_at_rest_key_from_env();
    verify_citizen_credentials_with_at_rest_key(
        id_conn,
        identifier_raw,
        password,
        secret_salt,
        key.as_ref(),
    )
}

#[cfg(feature = "sqlite")]
pub fn verify_citizen_credentials_with_at_rest_key(
    id_conn: &Connection,
    identifier_raw: &str,
    password: &str,
    secret_salt: &str,
    at_rest_key: Option<&[u8; 32]>,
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
        let Some((mut account, stored_pw)) = row else {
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
        decrypt_citizen_account_pii(&mut account, at_rest_key)?;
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

    let Some((mut account, stored_pw)) = row else {
        // Mitigate timing oracle by running a dummy Argon2id verification when CPF does not exist.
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

    decrypt_citizen_account_pii(&mut account, at_rest_key)?;
    Ok(account)
}

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
pub fn get_citizen_by_token(
    id_conn: &Connection,
    raw_token: &str,
) -> StoreResult<Option<CitizenAccount>> {
    let key = identity_at_rest_key_from_env();
    get_citizen_by_token_with_at_rest_key(id_conn, raw_token, key.as_ref())
}

#[cfg(feature = "sqlite")]
pub fn get_citizen_by_token_with_at_rest_key(
    id_conn: &Connection,
    raw_token: &str,
    at_rest_key: Option<&[u8; 32]>,
) -> StoreResult<Option<CitizenAccount>> {
    if raw_token.is_empty() {
        return Ok(None);
    }
    let now_str = utc_now_iso();
    let token_hash = sha256_hex(raw_token.as_bytes());
    let mut acc = id_conn
        .query_row(
            "SELECT ca.*
             FROM citizen_sessions cs
             JOIN citizen_accounts ca ON ca.id = cs.account_id
             WHERE cs.token_hash = ?1 AND cs.expires_at > ?2",
            params![token_hash, now_str],
            row_to_account,
        )
        .optional()?;
    if let Some(ref mut account) = acc {
        decrypt_citizen_account_pii(account, at_rest_key)?;
    }
    Ok(acc)
}

#[cfg(feature = "sqlite")]
pub fn revoke_session(id_conn: &Connection, raw_token: &str) -> StoreResult<bool> {
    let token_hash = sha256_hex(raw_token.as_bytes());
    let rows = id_conn.execute(
        "DELETE FROM citizen_sessions WHERE token_hash = ?1",
        [token_hash],
    )?;
    Ok(rows > 0)
}

#[cfg(feature = "sqlite")]
pub fn create_temporary_stay(
    id_conn: &Connection,
    pub_conn: &Connection,
    account_id: &str,
    territory_id: &str,
    stay_reason: &str,
    cep: Option<&str>,
    duration_days: i64,
) -> StoreResult<TemporaryStayOut> {
    let key = identity_at_rest_key_from_env();
    create_temporary_stay_with_at_rest_key(
        id_conn,
        pub_conn,
        account_id,
        territory_id,
        stay_reason,
        cep,
        duration_days,
        key.as_ref(),
    )
}

#[cfg(feature = "sqlite")]
#[allow(clippy::too_many_arguments)]
pub fn create_temporary_stay_with_at_rest_key(
    id_conn: &Connection,
    pub_conn: &Connection,
    account_id: &str,
    territory_id: &str,
    stay_reason: &str,
    cep: Option<&str>,
    duration_days: i64,
    at_rest_key: Option<&[u8; 32]>,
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
    let stored_cep = cep_norm.as_deref().map(|c| match at_rest_key {
        Some(k) => encrypt_identity_pii_value(
            k,
            &format!("citizen_temporary_stays:{account_id}:{stay_id}:cep"),
            c,
        ),
        None => c.to_owned(),
    });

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
            stored_cep,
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

#[cfg(feature = "sqlite")]
pub fn list_active_temporary_stays(
    id_conn: &Connection,
    pub_conn: &Connection,
    account_id: &str,
) -> StoreResult<Vec<TemporaryStayOut>> {
    let key = identity_at_rest_key_from_env();
    list_active_temporary_stays_with_at_rest_key(id_conn, pub_conn, account_id, key.as_ref())
}

#[cfg(feature = "sqlite")]
pub fn list_active_temporary_stays_with_at_rest_key(
    id_conn: &Connection,
    pub_conn: &Connection,
    account_id: &str,
    at_rest_key: Option<&[u8; 32]>,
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
        decrypt_temporary_stay_pii(row, account_id, at_rest_key)?;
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
pub(super) fn validate_reference_facility(conn: &Connection, fac_id: &str) -> StoreResult<String> {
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

#[cfg(feature = "sqlite")]
pub fn update_citizen_profile(
    id_conn: &Connection,
    pub_conn: &Connection,
    account_id: &str,
    input: UpdateCitizenProfileInput,
    secret_salt: &str,
    policy: ProfileUpdatePolicy,
) -> StoreResult<(CitizenAccount, ProfileUpdateQuota)> {
    let key = identity_at_rest_key_from_env();
    update_citizen_profile_with_at_rest_key(
        id_conn,
        pub_conn,
        account_id,
        input,
        secret_salt,
        policy,
        key.as_ref(),
    )
}

#[cfg(feature = "sqlite")]
pub fn update_citizen_profile_with_at_rest_key(
    id_conn: &Connection,
    pub_conn: &Connection,
    account_id: &str,
    input: UpdateCitizenProfileInput,
    secret_salt: &str,
    policy: ProfileUpdatePolicy,
    at_rest_key: Option<&[u8; 32]>,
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
    let Some((mut current, current_pw_hash, current_addr_hash)) = row else {
        return Err(StoreError::Auth {
            status: 404,
            message: String::from("Conta cidadã não encontrada."),
        });
    };
    decrypt_citizen_account_pii(&mut current, at_rest_key)?;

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

    let now_str = utc_now_iso();
    let (next_consent_version, next_consent_accepted_at, next_consent_revoked_at) =
        if input.revoke_lgpd_consent == Some(true) {
            if current.lgpd_consent_revoked_at.is_none() {
                changed_fields.push("lgpd_consent_revoked");
            }
            (
                current.lgpd_consent_version.clone(),
                current.lgpd_consent_accepted_at.clone(),
                Some(now_str.clone()),
            )
        } else if let Some(ref raw_ver) = input.lgpd_consent_version {
            let ver = normalize_lgpd_consent_version(Some(raw_ver))?;
            if ver != current.lgpd_consent_version || current.lgpd_consent_revoked_at.is_some() {
                changed_fields.push("lgpd_consent_version");
            }
            (ver, Some(now_str.clone()), None)
        } else {
            (
                current.lgpd_consent_version.clone(),
                current.lgpd_consent_accepted_at.clone(),
                current.lgpd_consent_revoked_at.clone(),
            )
        };

    let (
        next_carcara_enabled,
        next_carcara_term_version,
        next_carcara_accepted_at,
        next_carcara_revoked_at,
    ) = if input.revoke_lgpd_consent == Some(true) || input.carcara_enabled == Some(false) {
        if current.carcara_enabled {
            changed_fields.push("carcara_enabled");
            (
                false,
                current.carcara_term_version.clone(),
                current.carcara_accepted_at.clone(),
                Some(now_str.clone()),
            )
        } else {
            (
                false,
                current.carcara_term_version.clone(),
                current.carcara_accepted_at.clone(),
                current.carcara_revoked_at.clone(),
            )
        }
    } else if input.carcara_enabled == Some(true) {
        let ver = normalize_carcara_term_version(input.carcara_term_version.as_deref())?;
        let already_same =
            current.carcara_enabled && current.carcara_term_version.as_deref() == Some(ver.as_str());
        if !already_same && input.carcara_term_accepted != Some(true) {
            return Err(StoreError::Auth {
                status: 422,
                message: String::from(
                    "Para ativar o modo Carcará (Coletor Comunitário), aceite explicitamente o Termo Carcará (consentimento verbal + LGPD/ECA).",
                ),
            });
        }
        if !already_same {
            changed_fields.push("carcara_enabled");
            (true, Some(ver), Some(now_str.clone()), None)
        } else {
            (
                current.carcara_enabled,
                current.carcara_term_version.clone(),
                current.carcara_accepted_at.clone(),
                current.carcara_revoked_at.clone(),
            )
        }
    } else {
        (
            current.carcara_enabled,
            current.carcara_term_version.clone(),
            current.carcara_accepted_at.clone(),
            current.carcara_revoked_at.clone(),
        )
    };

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

    let stored_name = maybe_encrypt_pii(at_rest_key, account_id, "display_name", &next_name);
    let stored_email =
        maybe_encrypt_pii_opt(at_rest_key, account_id, "email", next_email.as_deref());
    let stored_cep = maybe_encrypt_pii_opt(at_rest_key, account_id, "cep", next_cep.as_deref());
    let stored_nb =
        maybe_encrypt_pii(at_rest_key, account_id, "address_neighborhood", &next_nb);
    let stored_city = maybe_encrypt_pii(at_rest_key, account_id, "address_city", &next_city);
    let stored_uf = maybe_encrypt_pii(at_rest_key, account_id, "address_state", &next_uf);
    let stored_role = maybe_encrypt_pii_opt(
        at_rest_key,
        account_id,
        "public_exposure_role",
        next_exposure.role.as_deref(),
    );
    let stored_org = maybe_encrypt_pii_opt(
        at_rest_key,
        account_id,
        "public_exposure_org",
        next_exposure.org.as_deref(),
    );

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
             lgpd_consent_version = ?21,
             lgpd_consent_accepted_at = ?22,
             lgpd_consent_revoked_at = ?23,
             carcara_enabled = ?24,
             carcara_term_version = ?25,
             carcara_accepted_at = ?26,
             carcara_revoked_at = ?27,
             updated_at = ?28
         WHERE id = ?29",
        params![
            stored_name,
            stored_email,
            next_email_hash,
            next_email_masked,
            i64::from(next_email_verified),
            i64::from(next_two_factor),
            next_pw_hash,
            next_housing,
            stored_cep,
            stored_nb,
            stored_city,
            stored_uf,
            next_addr_hash,
            next_ref_fac,
            next_home_terr,
            next_home_rpa,
            next_exposure.status,
            stored_role,
            stored_org,
            next_exposure.relationship,
            next_consent_version,
            next_consent_accepted_at,
            next_consent_revoked_at,
            i64::from(next_carcara_enabled),
            next_carcara_term_version,
            next_carcara_accepted_at,
            next_carcara_revoked_at,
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

    let mut updated_account = id_conn.query_row(
        "SELECT * FROM citizen_accounts WHERE id = ?1",
        [account_id],
        row_to_account,
    )?;
    decrypt_citizen_account_pii(&mut updated_account, at_rest_key)?;
    let updated_quota = get_profile_update_quota(id_conn, account_id, policy)?;
    Ok((updated_account, updated_quota))
}

#[cfg(feature = "sqlite")]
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


mod challenges;
mod govbr;
#[cfg(test)]
#[cfg(all(test, feature = "sqlite"))]
mod tests;

pub use challenges::{
    EmailOtpChallengeCreated, TerritorialEligibilityPass, current_epoch_day,
    normalize_action_scope, verify_territorial_eligibility_pass,
    verify_territorial_eligibility_pass_against_trusted,
    verify_territorial_eligibility_pass_with_public_key,
};
#[cfg(feature = "sqlite")]
pub use challenges::{
    create_email_2fa_challenge, issue_territorial_eligibility_pass,
    issue_territorial_eligibility_pass_scoped,
    issue_territorial_eligibility_pass_scoped_with_pepper, purge_expired_identity_records,
    resend_email_2fa_challenge, verify_email_2fa_challenge,
};
#[cfg(feature = "postgres")]
pub(crate) use challenges::{
    append_pass_carcara_claim, append_pass_pep_claim, compute_otp_hash, eligibility_pass_message,
    generate_six_digit_otp, scoped_eligibility_pass_message,
};
pub use govbr::{
    CompleteGovBrRegistrationInput, GovBrClaimsInput, GovBrLoginOutcome, GovBrOAuthState,
    GovBrOidcStatus, govbr_oidc_status_from_env, govbr_oidc_status_from_env_source,
};
#[cfg(feature = "sqlite")]
pub use govbr::{
    complete_govbr_registration, consume_govbr_oauth_state, create_govbr_oauth_state,
    get_govbr_pending_signup_preview, resolve_or_prepare_govbr_login,
};
#[cfg(feature = "postgres")]
pub(crate) use govbr::{base64url_encode_no_pad, generate_random_b64url, sanitize_return_to};

#[cfg(feature = "sqlite")]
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
        "lgpd_consent": {
            "version": account.lgpd_consent_version,
            "accepted_at": account.lgpd_consent_accepted_at,
            "revoked_at": account.lgpd_consent_revoked_at,
        },
        "carcara_enabled": account.carcara_enabled,
        "carcara": {
            "enabled": account.carcara_enabled,
            "term_version": account.carcara_term_version,
            "accepted_at": account.carcara_accepted_at,
            "revoked_at": account.carcara_revoked_at,
        },
        "created_at": account.created_at,
        "updated_at": account.updated_at,
    })
}

pub(crate) fn build_citizen_export_json_from_parts(
    profile_json: Value,
    all_stays: &[TemporaryStayOut],
    profile_updates: Vec<Value>,
    pass_daily_counters: Vec<Value>,
    sessions_meta: Vec<Value>,
    email_challenges_meta: Vec<Value>,
    exported_at: &str,
) -> Value {
    let stays_export: Vec<Value> = all_stays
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
                "active": st.active,
            })
        })
        .collect();
    json!({
        "schema_version": "capiba-lgpd-export-v1",
        "legal_basis": "LGPD Art. 18, V (Portabilidade de dados)",
        "exported_at": exported_at,
        "citizen": profile_json,
        "temporary_stays_history": stays_export,
        "profile_update_history": profile_updates,
        "territorial_pass_daily_counters": pass_daily_counters,
        "sessions_metadata": sessions_meta,
        "email_challenges_metadata": email_challenges_meta,
        "privacy_notice": "Segredos criptográficos e hashes unidirecionais (password_hash, cpf_hash, email_hash, address_hash, token_hash, code_hash) não são exportados por segurança (LGPD Art. 46). Sinais públicos no ledger usam chaves efêmeras desvinculadas da conta.",
    })
}

#[cfg(feature = "sqlite")]
pub fn export_citizen_data(
    id_conn: &Connection,
    pub_conn: &Connection,
    account_id: &str,
    policy: ProfileUpdatePolicy,
) -> StoreResult<Value> {
    let key = identity_at_rest_key_from_env();
    export_citizen_data_with_at_rest_key(id_conn, pub_conn, account_id, policy, key.as_ref())
}

#[cfg(feature = "sqlite")]
pub fn export_citizen_data_with_at_rest_key(
    id_conn: &Connection,
    pub_conn: &Connection,
    account_id: &str,
    policy: ProfileUpdatePolicy,
    at_rest_key: Option<&[u8; 32]>,
) -> StoreResult<Value> {
    let mut account: CitizenAccount = id_conn
        .query_row(
            "SELECT * FROM citizen_accounts WHERE id = ?1",
            [account_id],
            row_to_account,
        )
        .optional()?
        .ok_or_else(|| StoreError::Auth {
            status: 404,
            message: String::from("Conta cidadã não encontrada."),
        })?;
    decrypt_citizen_account_pii(&mut account, at_rest_key)?;

    let profile_json = build_citizen_profile_json_with_policy_and_key(
        id_conn,
        pub_conn,
        &account,
        policy,
        at_rest_key,
    )?;

    let mut stay_stmt = id_conn.prepare(
        "SELECT id, territory_id, rpa_id, stay_reason, cep, starts_at, expires_at, active
         FROM citizen_temporary_stays
         WHERE account_id = ?1
         ORDER BY created_at DESC",
    )?;
    let mut all_stays = stay_stmt
        .query_map([account_id], |r| {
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
    for stay in &mut all_stays {
        decrypt_temporary_stay_pii(stay, account_id, at_rest_key)?;
        stay.territory_name = pub_conn
            .query_row(
                "SELECT name FROM territories WHERE id = ?1",
                [&stay.territory_id],
                |r| r.get(0),
            )
            .optional()?;
    }

    let mut upd_stmt = id_conn.prepare(
        "SELECT id, changed_fields_json, created_at
         FROM citizen_profile_updates
         WHERE account_id = ?1
         ORDER BY created_at DESC",
    )?;
    let profile_updates = upd_stmt
        .query_map([account_id], |r| {
            let id: String = r.get(0)?;
            let fields_raw: String = r.get(1)?;
            let created_at: String = r.get(2)?;
            let fields_val = serde_json::from_str::<Value>(&fields_raw)
                .unwrap_or(Value::String(fields_raw));
            Ok(json!({
                "id": id,
                "changed_fields": fields_val,
                "created_at": created_at,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut pass_stmt = id_conn.prepare(
        "SELECT epoch_day, issued_count
         FROM territorial_pass_daily_counters
         WHERE account_id = ?1
         ORDER BY epoch_day DESC",
    )?;
    let pass_daily_counters = pass_stmt
        .query_map([account_id], |r| {
            Ok(json!({
                "epoch_day": r.get::<_, i64>(0)?,
                "issued_count": r.get::<_, i64>(1)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut sess_stmt = id_conn.prepare(
        "SELECT created_at, expires_at
         FROM citizen_sessions
         WHERE account_id = ?1
         ORDER BY created_at DESC",
    )?;
    let sessions_meta = sess_stmt
        .query_map([account_id], |r| {
            Ok(json!({
                "created_at": r.get::<_, String>(0)?,
                "expires_at": r.get::<_, String>(1)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut ch_stmt = id_conn.prepare(
        "SELECT purpose, attempts, expires_at, consumed_at, created_at
         FROM citizen_email_challenges
         WHERE account_id = ?1
         ORDER BY created_at DESC",
    )?;
    let email_challenges_meta = ch_stmt
        .query_map([account_id], |r| {
            Ok(json!({
                "purpose": r.get::<_, String>(0)?,
                "attempts": r.get::<_, i64>(1)?,
                "expires_at": r.get::<_, String>(2)?,
                "consumed_at": r.get::<_, Option<String>>(3)?,
                "created_at": r.get::<_, String>(4)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let now_str = utc_now_iso();
    Ok(build_citizen_export_json_from_parts(
        profile_json,
        &all_stays,
        profile_updates,
        pass_daily_counters,
        sessions_meta,
        email_challenges_meta,
        &now_str,
    ))
}

#[cfg(feature = "sqlite")]
pub fn delete_citizen_account(id_conn: &Connection, account_id: &str) -> StoreResult<Value> {
    let exists: Option<String> = id_conn
        .query_row(
            "SELECT id FROM citizen_accounts WHERE id = ?1",
            [account_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(StoreError::Auth {
            status: 404,
            message: String::from("Conta cidadã não encontrada."),
        });
    }

    let now_str = utc_now_iso();
    let anon_cpf_hash = format!("deleted:{account_id}:{now_str}");
    let tx = id_conn.unchecked_transaction()?;
    tx.execute("DELETE FROM citizen_sessions WHERE account_id = ?1", [account_id])?;
    tx.execute(
        "DELETE FROM citizen_temporary_stays WHERE account_id = ?1",
        [account_id],
    )?;
    tx.execute(
        "DELETE FROM citizen_profile_updates WHERE account_id = ?1",
        [account_id],
    )?;
    tx.execute(
        "DELETE FROM territorial_pass_daily_counters WHERE account_id = ?1",
        [account_id],
    )?;
    tx.execute(
        "DELETE FROM citizen_email_challenges WHERE account_id = ?1",
        [account_id],
    )?;
    tx.execute(
        "UPDATE citizen_accounts
         SET cpf_hash = ?1,
             cpf_masked = '***.***.***-**',
             display_name = 'Conta Eliminada',
             email = NULL,
             email_hash = NULL,
             email_masked = NULL,
             email_verified = 0,
             two_factor_email_enabled = 0,
             govbr_sub = NULL,
             govbr_level = NULL,
             govbr_linked_at = NULL,
             password_hash = '[deleted]',
             cep = NULL,
             address_neighborhood = 'Anonimizado',
             address_hash = NULL,
             reference_facility_id = NULL,
             public_exposure_status = 'none',
             public_exposure_role = NULL,
             public_exposure_org = NULL,
             public_exposure_relationship = NULL,
             lgpd_consent_revoked_at = ?2,
             carcara_enabled = 0,
             carcara_revoked_at = ?2,
             updated_at = ?2
         WHERE id = ?3",
        params![anon_cpf_hash, now_str, account_id],
    )?;
    tx.execute("DELETE FROM citizen_accounts WHERE id = ?1", [account_id])?;
    tx.commit()?;

    Ok(json!({
        "deleted": true,
        "anonymized": true,
        "account_id": account_id,
        "legal_basis": "LGPD Art. 18, VI / IX",
        "deleted_at": now_str,
    }))
}

#[cfg(feature = "sqlite")]
pub fn build_citizen_profile_json_with_policy(
    id_conn: &Connection,
    pub_conn: &Connection,
    account: &CitizenAccount,
    policy: ProfileUpdatePolicy,
) -> StoreResult<Value> {
    let key = identity_at_rest_key_from_env();
    build_citizen_profile_json_with_policy_and_key(
        id_conn,
        pub_conn,
        account,
        policy,
        key.as_ref(),
    )
}

#[cfg(feature = "sqlite")]
pub fn build_citizen_profile_json_with_policy_and_key(
    id_conn: &Connection,
    pub_conn: &Connection,
    account: &CitizenAccount,
    policy: ProfileUpdatePolicy,
    at_rest_key: Option<&[u8; 32]>,
) -> StoreResult<Value> {
    let mut decrypted_acc = account.clone();
    decrypt_citizen_account_pii(&mut decrypted_acc, at_rest_key)?;
    let account = &decrypted_acc;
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

    let stays =
        list_active_temporary_stays_with_at_rest_key(id_conn, pub_conn, &account.id, at_rest_key)?;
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

#[cfg(test)]
mod at_rest_encryption_tests {
    use super::*;

    #[test]
    fn identity_at_rest_key_encrypts_authenticates_and_detects_tampering() {
        let key = derive_identity_at_rest_key("strong-identity-at-rest-secret-2026");
        let aad = "citizen_accounts:acct-123:email";
        let sealed = encrypt_identity_pii_value(&key, aad, "maria@example.org");
        assert!(sealed.starts_with(IDENTITY_AT_REST_PREFIX));
        assert!(!sealed.contains("maria@example.org"));

        let opened = decrypt_identity_pii_value(Some(&key), aad, &sealed).expect("decrypt ok");
        assert_eq!(opened, "maria@example.org");

        // Wrong AAD context fails MAC authentication
        assert!(
            decrypt_identity_pii_value(Some(&key), "citizen_accounts:acct-999:email", &sealed)
                .is_err()
        );
        // Wrong key fails MAC authentication
        let wrong_key = derive_identity_at_rest_key("wrong-secret-key-2026");
        assert!(decrypt_identity_pii_value(Some(&wrong_key), aad, &sealed).is_err());
        // Missing key fails closed
        assert!(decrypt_identity_pii_value(None, aad, &sealed).is_err());
        // Legacy plaintext passes through cleanly
        assert_eq!(
            decrypt_identity_pii_value(None, aad, "legacy-plain@example.org").unwrap(),
            "legacy-plain@example.org"
        );
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_identity_db_persists_encrypted_pii_and_roundtrips_with_key() {
        let conn = crate::db::open_connection(std::path::Path::new(":memory:")).expect("mem civic");
        crate::db::init_schema(&conn).expect("init civic");
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at)
             VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z')",
            [],
        )
        .expect("seed territory");

        let id_conn =
            crate::db::open_identity_connection(std::path::Path::new(":memory:")).expect("mem id");
        crate::db::init_identity_schema(&id_conn).expect("init id");

        let key = derive_identity_at_rest_key("prod-identity-at-rest-key-0123456789");
        let (acc, tok, _) = register_citizen_with_at_rest_key(
            &id_conn,
            &conn,
            RegisterCitizenInput {
                cpf_raw: String::from("52998224725"),
                password: String::from("SenhaForte!123"),
                display_name: String::from("Maria da Silva"),
                email: Some(String::from("maria.silva@example.org")),
                two_factor_email_enabled: Some(false),
                housing_status: String::from("fixed_residence"),
                cep: Some(String::from("50030-230")),
                address_street: Some(String::from("Rua do Bom Jesus, 100")),
                address_neighborhood: String::from("Recife"),
                address_city: String::from("Recife"),
                address_state: String::from("PE"),
                reference_facility_id: None,
                territory_id: Some(String::from("br-pe-recife")),
                public_exposure_status: String::from("none"),
                public_exposure_role: None,
                public_exposure_org: None,
                public_exposure_relationship: None,
                lgpd_consent_accepted: Some(true),
                lgpd_consent_version: None,
            },
            "salt-test-key",
            Some(&key),
        )
        .expect("register with at-rest key");

        assert_eq!(acc.display_name, "Maria da Silva");
        assert_eq!(acc.email.as_deref(), Some("maria.silva@example.org"));
        assert_eq!(acc.cep.as_deref(), Some("50030-230"));

        // Raw DB columns must store ciphertext, never plaintext PII
        let (raw_name, raw_email, raw_cep): (String, Option<String>, Option<String>) = id_conn
            .query_row(
                "SELECT display_name, email, cep FROM citizen_accounts WHERE id = ?1",
                [&acc.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("raw row");
        assert!(raw_name.starts_with(IDENTITY_AT_REST_PREFIX));
        assert!(!raw_name.contains("Maria"));
        assert!(raw_email.as_deref().is_some_and(|s| s.starts_with(IDENTITY_AT_REST_PREFIX)));
        assert!(raw_cep.as_deref().is_some_and(|s| s.starts_with(IDENTITY_AT_REST_PREFIX)));

        // Authenticating via token and credentials with key recovers plaintext
        let by_tok = get_citizen_by_token_with_at_rest_key(&id_conn, &tok, Some(&key))
            .expect("by tok")
            .expect("some acc");
        assert_eq!(by_tok.display_name, "Maria da Silva");
        assert_eq!(by_tok.email.as_deref(), Some("maria.silva@example.org"));

        // Authenticating without key fails closed
        assert!(get_citizen_by_token_with_at_rest_key(&id_conn, &tok, None).is_err());

        // Profile update preserves encryption on disk
        let (updated, _) = update_citizen_profile_with_at_rest_key(
            &id_conn,
            &conn,
            &acc.id,
            UpdateCitizenProfileInput {
                display_name: Some(String::from("Maria Recife")),
                ..Default::default()
            },
            "salt-test-key",
            ProfileUpdatePolicy::default(),
            Some(&key),
        )
        .expect("update profile");
        assert_eq!(updated.display_name, "Maria Recife");
        let raw_name2: String = id_conn
            .query_row(
                "SELECT display_name FROM citizen_accounts WHERE id = ?1",
                [&acc.id],
                |r| r.get(0),
            )
            .expect("raw name 2");
        assert!(raw_name2.starts_with(IDENTITY_AT_REST_PREFIX));
        assert!(!raw_name2.contains("Maria"));
    }
}

