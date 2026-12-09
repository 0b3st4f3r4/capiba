//! Login Unico Gov.br (OAuth2 / OIDC + PKCE S256) state and pending registration lifecycle.

#[cfg(feature = "sqlite")]
use capiba_core::cpf::{
    RawCpf, hash_address, hash_email, mask_email, normalize_and_validate_email, normalize_cep,
};
#[cfg(feature = "sqlite")]
use capiba_core::sha256::{sha256, sha256_hex};
#[cfg(feature = "sqlite")]
use chrono::{Duration, Utc};
use rand::RngCore;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
#[cfg(feature = "sqlite")]
use serde_json::{Value, json};
#[cfg(feature = "sqlite")]
use uuid::Uuid;

use super::CitizenAccount;
#[cfg(feature = "sqlite")]
use super::{
    GOVBR_PENDING_TTL_SECS, GOVBR_STATE_TTL_SECS, create_session,
    derive_city_and_uf_from_territory, ensure_email_available, generate_session_token,
    normalize_and_validate_public_exposure, normalize_lgpd_consent_version,
    purge_expired_identity_records, resolve_address_to_territory, row_to_account,
    validate_reference_facility,
};
use crate::env_file::{EnvSource, get_env_var};
#[cfg(feature = "sqlite")]
use crate::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use crate::ledger_repo::utc_now_iso;
#[cfg(feature = "sqlite")]
use crate::pqc::{derive_cpf_lookup_argon2id, hash_password_argon2id};

// ---------------------------------------------------------------------------
// Gov.br Single Sign-On (OAuth2 / OIDC + PKCE S256)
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

#[cfg(feature = "sqlite")]
pub fn create_govbr_oauth_state(
    id_conn: &Connection,
    return_to: &str,
) -> StoreResult<GovBrOAuthState> {
    let _ = purge_expired_identity_records(id_conn);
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
pub fn resolve_or_prepare_govbr_login(
    id_conn: &Connection,
    claims: GovBrClaimsInput,
    secret_salt: &str,
) -> StoreResult<GovBrLoginOutcome> {
    let raw_cpf = RawCpf::parse(&claims.cpf_raw)?;
    let _ = purge_expired_identity_records(id_conn);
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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
    pub lgpd_consent_version: Option<String>,
    pub lgpd_consent_accepted: Option<bool>,
}

#[cfg(feature = "sqlite")]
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
    if input.lgpd_consent_accepted == Some(false) {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from(
                "É necessário aceitar o termo de consentimento LGPD para concluir o cadastro.",
            ),
        });
    }
    let consent_version = normalize_lgpd_consent_version(input.lgpd_consent_version.as_deref())?;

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
            lgpd_consent_version, lgpd_consent_accepted_at, lgpd_consent_revoked_at,
            created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, NULL, ?29, ?30)",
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
            consent_version,
            now_str,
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

/// Pluggable Gov.br Single Sign-On configuration (OAuth2/OIDC — Portaria SGD/MGI 7.076/2024).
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

