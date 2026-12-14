//! Unlinkable ephemeral territorial eligibility passes (PQC-signed) and Email 2FA OTP challenges.

#[cfg(feature = "sqlite")]
use capiba_core::cpf::{mask_email, normalize_and_validate_email};
use capiba_core::sha256::hmac_sha256_hex;
#[cfg(feature = "sqlite")]
use capiba_core::sha256::ct_eq;
use chrono::Utc;
#[cfg(feature = "sqlite")]
use chrono::{DateTime, Duration};
use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use rand::RngCore;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
#[cfg(feature = "sqlite")]
use uuid::Uuid;

#[cfg(feature = "sqlite")]
use super::{
    CitizenAccount, EMAIL_OTP_MAX_ATTEMPTS, EMAIL_OTP_RESEND_COOLDOWN_SECS, EMAIL_OTP_TTL_SECS,
    IDENTITY_CHALLENGE_TTL_GRACE_SECS, MAX_DAILY_ELIGIBILITY_PASSES, check_territory_eligibility,
    row_to_account,
};
use crate::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use crate::ledger_repo::utc_now_iso;
use crate::pqc::{HybridKeypair, HybridPublicKeyInfo, HybridSignatureEnvelope, verify_with_public_key};

/// Unlinkable ephemeral territorial eligibility pass (zero PII, zero account_id).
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub actor_carcara_enabled: bool,
}

pub(crate) fn append_pass_pep_claim(base_msg: String, actor_pep_declared: bool) -> String {
    if actor_pep_declared {
        format!("{base_msg}|pep=1")
    } else {
        base_msg
    }
}

pub(crate) fn append_pass_carcara_claim(base_msg: String, actor_carcara_enabled: bool) -> String {
    if actor_carcara_enabled {
        format!("{base_msg}|carcara=1")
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

/// Issues a PQC-signed ephemeral pass attesting territorial eligibility without linking
/// `ephemeral_pubkey_hex` to `account_id` in any table (daily quota blinded solely by `(account_id, epoch_day)`).
#[cfg(feature = "sqlite")]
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
#[cfg(feature = "sqlite")]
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
#[cfg(feature = "sqlite")]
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
    let actor_carcara_enabled = account.carcara_enabled;
    let msg = append_pass_pep_claim(msg, actor_pep_declared);
    let msg = append_pass_carcara_claim(msg, actor_carcara_enabled);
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
        actor_carcara_enabled,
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
    let msg = append_pass_carcara_claim(msg, pass.actor_carcara_enabled);
    verify_with_public_key(pub_info, msg.as_bytes(), &pass.signature)
}

/// Verifies a territorial pass against the local public key and a list of trusted public keys (IdP).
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


// ---------------------------------------------------------------------------
// Two-Factor Authentication (2FA) via Email (6-digit OTP)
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

#[cfg(feature = "sqlite")]
pub fn purge_expired_identity_records(id_conn: &Connection) -> StoreResult<usize> {
    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let grace_cutoff = (now - Duration::seconds(IDENTITY_CHALLENGE_TTL_GRACE_SECS))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();

    id_conn.execute(
        "UPDATE citizen_email_challenges
         SET target_email = '[redacted]'
         WHERE consumed_at IS NOT NULL AND target_email != '[redacted]'",
        [],
    )?;
    let mut removed = 0usize;
    removed += id_conn.execute(
        "DELETE FROM citizen_email_challenges
         WHERE expires_at <= ?1 OR (consumed_at IS NOT NULL AND consumed_at <= ?1)",
        [&grace_cutoff],
    )?;
    removed += id_conn.execute(
        "DELETE FROM govbr_oauth_states
         WHERE expires_at <= ?1 OR (consumed_at IS NOT NULL AND consumed_at <= ?1)",
        [&grace_cutoff],
    )?;
    removed += id_conn.execute(
        "DELETE FROM govbr_pending_signups
         WHERE expires_at <= ?1 OR (consumed_at IS NOT NULL AND consumed_at <= ?1)",
        [&grace_cutoff],
    )?;
    removed += id_conn.execute(
        "DELETE FROM citizen_sessions WHERE expires_at <= ?1",
        [&now_str],
    )?;
    Ok(removed)
}

#[cfg(feature = "sqlite")]
pub fn create_email_2fa_challenge(
    id_conn: &Connection,
    account_id: &str,
    purpose: &str,
    target_email: &str,
    secret_salt: &str,
) -> StoreResult<EmailOtpChallengeCreated> {
    let _ = purge_expired_identity_records(id_conn);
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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
        "UPDATE citizen_email_challenges
         SET consumed_at = ?1,
             target_email = '[redacted]'
         WHERE id = ?2",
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

