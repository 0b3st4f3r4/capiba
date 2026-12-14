#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::Arc;

use capiba_core::cpf::{
    RawCpf, hash_address, hash_email, mask_email, normalize_and_validate_email, normalize_cep,
    normalize_pt_ascii,
};
use capiba_core::sha256::{ct_eq, sha256, sha256_hex};
use chrono::{DateTime, Duration, Utc};
use deadpool_postgres::{GenericClient, Pool};
use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use serde_json::{Value, json};
use tokio_postgres::Row;
use uuid::Uuid;

use crate::auth_repo::{
    CitizenAccount, CompleteGovBrRegistrationInput, DEFAULT_LGPD_CONSENT_VERSION,
    EMAIL_OTP_MAX_ATTEMPTS, EMAIL_OTP_RESEND_COOLDOWN_SECS, EMAIL_OTP_TTL_SECS,
    EligibilityResult, EmailOtpChallengeCreated, GOVBR_PENDING_TTL_SECS, GOVBR_STATE_TTL_SECS,
    GovBrClaimsInput, GovBrLoginOutcome, GovBrOAuthState, IDENTITY_CHALLENGE_TTL_GRACE_SECS,
    MAX_DAILY_ELIGIBILITY_PASSES, MAX_TEMP_STAY_DAYS, ProfileUpdatePolicy, ProfileUpdateQuota,
    RegisterCitizenInput, SESSION_TTL_DAYS, TemporaryStayOut, TerritorialEligibilityPass,
    UpdateCitizenProfileInput, append_pass_carcara_claim, append_pass_pep_claim,
    base64url_encode_no_pad, build_citizen_export_json_from_parts, build_profile_json_from_parts,
    compute_otp_hash, compute_profile_update_quota_from_timestamps, decrypt_citizen_account_pii,
    decrypt_temporary_stay_pii, eligibility_pass_message, encrypt_identity_pii_value,
    generate_random_b64url, generate_session_token, generate_six_digit_otp,
    normalize_action_scope, normalize_and_validate_public_exposure,
    normalize_carcara_term_version, normalize_lgpd_consent_version, sanitize_return_to,
    scoped_eligibility_pass_message, stay_reason_label,
};
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::utc_now_iso;
use crate::ports::{BoxFuture, IdentityVaultStore};
use crate::pqc::{
    DUMMY_ARGON2ID_HASH, HybridKeypair, derive_cpf_lookup_argon2id, hash_password_argon2id,
    verify_password_argon2id,
};

use super::territory::pg_get_territory_ancestry;
use super::{POSTGRES_IDENTITY_SCHEMA_SQL, PostgresCivicStore, build_pg_pool, pg_err};

const CITIZEN_ACCOUNT_COLS: &str = "
    id, cpf_masked, display_name, email, email_masked,
    email_verified, two_factor_email_enabled,
    govbr_sub, govbr_level, govbr_linked_at,
    housing_status, cep, address_neighborhood, address_city, address_state,
    reference_facility_id, home_territory_id, home_rpa_id,
    public_exposure_status, public_exposure_role, public_exposure_org, public_exposure_relationship,
    lgpd_consent_version, lgpd_consent_accepted_at, lgpd_consent_revoked_at,
    carcara_enabled, carcara_term_version, carcara_accepted_at, carcara_revoked_at,
    created_at, updated_at";

const CITIZEN_ACCOUNT_COLS_CA: &str = "
    ca.id, ca.cpf_masked, ca.display_name, ca.email, ca.email_masked,
    ca.email_verified, ca.two_factor_email_enabled,
    ca.govbr_sub, ca.govbr_level, ca.govbr_linked_at,
    ca.housing_status, ca.cep, ca.address_neighborhood, ca.address_city, ca.address_state,
    ca.reference_facility_id, ca.home_territory_id, ca.home_rpa_id,
    ca.public_exposure_status, ca.public_exposure_role, ca.public_exposure_org, ca.public_exposure_relationship,
    ca.lgpd_consent_version, ca.lgpd_consent_accepted_at, ca.lgpd_consent_revoked_at,
    ca.carcara_enabled, ca.carcara_term_version, ca.carcara_accepted_at, ca.carcara_revoked_at,
    ca.created_at, ca.updated_at";

fn row_to_pg_account(r: &Row) -> CitizenAccount {
    CitizenAccount {
        id: r.get(0),
        cpf_masked: r.get(1),
        display_name: r.get(2),
        email: r.get(3),
        email_masked: r.get(4),
        email_verified: r.get::<_, i32>(5) != 0,
        two_factor_email_enabled: r.get::<_, i32>(6) != 0,
        govbr_sub: r.get(7),
        govbr_level: r.get(8),
        govbr_linked_at: r.get(9),
        housing_status: r.get(10),
        cep: r.get(11),
        address_neighborhood: r.get(12),
        address_city: r.get(13),
        address_state: r.get(14),
        reference_facility_id: r.get(15),
        home_territory_id: r.get(16),
        home_rpa_id: r.get(17),
        public_exposure_status: r
            .get::<_, Option<String>>(18)
            .unwrap_or_else(|| String::from("none")),
        public_exposure_role: r.get(19),
        public_exposure_org: r.get(20),
        public_exposure_relationship: r.get(21),
        lgpd_consent_version: r
            .get::<_, Option<String>>(22)
            .unwrap_or_else(|| String::from(DEFAULT_LGPD_CONSENT_VERSION)),
        lgpd_consent_accepted_at: r.get(23),
        lgpd_consent_revoked_at: r.get(24),
        carcara_enabled: r.get::<_, Option<i32>>(25).unwrap_or(0) != 0,
        carcara_term_version: r.get(26),
        carcara_accepted_at: r.get(27),
        carcara_revoked_at: r.get(28),
        created_at: r.get(29),
        updated_at: r.get(30),
    }
}

async fn derive_cpf_lookup_argon2id_async(
    raw_cpf: RawCpf,
    secret_salt: String,
) -> StoreResult<String> {
    tokio::task::spawn_blocking(move || derive_cpf_lookup_argon2id(&raw_cpf, &secret_salt))
        .await
        .map_err(|e| StoreError::Crypto(format!("Falha na tarefa Argon2id (CPF): {e}")))?
}

async fn hash_password_argon2id_async(password: String) -> StoreResult<String> {
    tokio::task::spawn_blocking(move || hash_password_argon2id(&password))
        .await
        .map_err(|e| StoreError::Crypto(format!("Falha na tarefa Argon2id (hash): {e}")))?
}

async fn verify_password_argon2id_async(
    password: String,
    stored_hash: String,
) -> StoreResult<bool> {
    tokio::task::spawn_blocking(move || verify_password_argon2id(&password, &stored_hash))
        .await
        .map_err(|e| StoreError::Crypto(format!("Falha na tarefa Argon2id (verify): {e}")))
}

#[derive(Clone)]
pub struct PostgresIdentityStore {
    pub(crate) identity_pool: Pool,
    civic_store: PostgresCivicStore,
    identity_at_rest_key: Option<[u8; 32]>,
}

impl PostgresIdentityStore {
    pub fn connect(
        identity_database_url: &str,
        civic_store: PostgresCivicStore,
    ) -> StoreResult<Self> {
        Self::connect_with_at_rest_key(identity_database_url, civic_store, None)
    }

    pub fn connect_with_at_rest_key(
        identity_database_url: &str,
        civic_store: PostgresCivicStore,
        identity_at_rest_key: Option<[u8; 32]>,
    ) -> StoreResult<Self> {
        let identity_pool = build_pg_pool(identity_database_url)?;
        Ok(Self {
            identity_pool,
            civic_store,
            identity_at_rest_key,
        })
    }

    pub(crate) async fn id_client(&self) -> StoreResult<deadpool_postgres::Object> {
        self.identity_pool
            .get()
            .await
            .map_err(|e| pg_err("id_pool_get", e))
    }

    pub(crate) async fn pub_client(&self) -> StoreResult<deadpool_postgres::Object> {
        self.civic_store.client().await
    }

    pub async fn init_identity_schema(&self) -> StoreResult<()> {
        let client = self.id_client().await?;
        crate::migrations::run_pg_serialized_migration(
            &client,
            crate::migrations::PG_IDENTITY_MIGRATION_LOCK_KEY,
            "0001_identity_baseline",
            "Identity vault PostgreSQL baseline schema + schema_migrations",
            POSTGRES_IDENTITY_SCHEMA_SQL,
        )
        .await?;
        crate::migrations::run_pg_serialized_migration(
            &client,
            crate::migrations::PG_IDENTITY_MIGRATION_LOCK_KEY,
            crate::migrations::MIGRATION_0005_IDENTITY_VERSION,
            crate::migrations::MIGRATION_0005_IDENTITY_DESCRIPTION,
            POSTGRES_IDENTITY_SCHEMA_SQL,
        )
        .await
    }
}

async fn pg_derive_city_and_uf<C: GenericClient + Sync>(
    pub_client: &C,
    territory_id: &str,
) -> StoreResult<(String, String)> {
    let ancestry = pg_get_territory_ancestry(pub_client, territory_id).await?;
    let mut city = String::from("Brasil");
    let mut uf = String::from("BR");
    for tid in ancestry {
        if let Some(r) = pub_client
            .query_opt(
                "SELECT level, name, metadata_json FROM territories WHERE id = $1",
                &[&tid],
            )
            .await
            .map_err(|e| pg_err("derive_city_uf", e))?
        {
            let lvl: String = r.get(0);
            let name: String = r.get(1);
            let meta_raw: Option<String> = r.get(2);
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
                    uf = tid.strip_prefix("br-").unwrap_or(&name).to_uppercase();
                }
            }
        }
    }
    Ok((city, uf))
}

async fn pg_find_rpa_for_territory<C: GenericClient + Sync>(
    pub_client: &C,
    territory_id: &str,
) -> StoreResult<Option<String>> {
    let ancestry = pg_get_territory_ancestry(pub_client, territory_id).await?;
    for tid in ancestry {
        let lvl: Option<String> = pub_client
            .query_opt("SELECT level FROM territories WHERE id = $1", &[&tid])
            .await
            .map_err(|e| pg_err("find_rpa", e))?
            .map(|r| r.get(0));
        if lvl.as_deref() == Some("rpa_or_district") {
            return Ok(Some(tid));
        }
    }
    Ok(None)
}

async fn pg_resolve_address_to_territory<C: GenericClient + Sync>(
    pub_client: &C,
    address_neighborhood: &str,
    territory_id: Option<&str>,
) -> StoreResult<(String, Option<String>, String)> {
    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        let name: Option<String> = pub_client
            .query_opt("SELECT name FROM territories WHERE id = $1", &[&tid])
            .await
            .map_err(|e| pg_err("resolve_addr_tid", e))?
            .map(|r| r.get(0));
        let Some(name) = name else {
            return Err(StoreError::Auth {
                status: 422,
                message: format!("Território informado não encontrado: {tid}"),
            });
        };
        let rpa = pg_find_rpa_for_territory(pub_client, tid).await?;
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

    let rows = pub_client
        .query(
            "SELECT id, name FROM territories
             WHERE level IN ('neighborhood', 'rpa_or_district', 'municipality')
             ORDER BY CASE level WHEN 'neighborhood' THEN 0 WHEN 'rpa_or_district' THEN 1 ELSE 2 END",
            &[],
        )
        .await
        .map_err(|e| pg_err("resolve_addr_candidates", e))?;
    let candidates: Vec<(String, String)> =
        rows.into_iter().map(|r| (r.get(0), r.get(1))).collect();

    for (id, name) in &candidates {
        if normalize_pt_ascii(name) == target_norm {
            let rpa = pg_find_rpa_for_territory(pub_client, id).await?;
            return Ok((id.clone(), rpa, name.clone()));
        }
    }
    for (id, name) in &candidates {
        let norm = normalize_pt_ascii(name);
        if norm.contains(&target_norm) || target_norm.contains(&norm) {
            let rpa = pg_find_rpa_for_territory(pub_client, id).await?;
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

async fn pg_ensure_email_available<C: GenericClient + Sync>(
    id_client: &C,
    email_hash_val: &str,
    exclude_account_id: Option<&str>,
) -> StoreResult<()> {
    let existing = match exclude_account_id {
        Some(acc_id) => id_client
            .query_opt(
                "SELECT id FROM citizen_accounts WHERE email_hash = $1 AND id != $2",
                &[&email_hash_val, &acc_id],
            )
            .await
            .map_err(|e| pg_err("ensure_email_excl", e))?,
        None => id_client
            .query_opt(
                "SELECT id FROM citizen_accounts WHERE email_hash = $1",
                &[&email_hash_val],
            )
            .await
            .map_err(|e| pg_err("ensure_email", e))?,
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

async fn pg_purge_expired_identity_records<C: GenericClient + Sync>(
    id_client: &C,
) -> StoreResult<usize> {
    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let grace_cutoff = (now - Duration::seconds(IDENTITY_CHALLENGE_TTL_GRACE_SECS))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();

    id_client
        .execute(
            "UPDATE citizen_email_challenges
             SET target_email = '[redacted]'
             WHERE consumed_at IS NOT NULL AND target_email != '[redacted]'",
            &[],
        )
        .await
        .map_err(|e| pg_err("purge_redact_challenges", e))?;

    let mut removed = 0u64;
    removed += id_client
        .execute(
            "DELETE FROM citizen_email_challenges
             WHERE expires_at <= $1 OR (consumed_at IS NOT NULL AND consumed_at <= $1)",
            &[&grace_cutoff],
        )
        .await
        .map_err(|e| pg_err("purge_email_challenges", e))?;
    removed += id_client
        .execute(
            "DELETE FROM govbr_oauth_states
             WHERE expires_at <= $1 OR (consumed_at IS NOT NULL AND consumed_at <= $1)",
            &[&grace_cutoff],
        )
        .await
        .map_err(|e| pg_err("purge_govbr_states", e))?;
    removed += id_client
        .execute(
            "DELETE FROM govbr_pending_signups
             WHERE expires_at <= $1 OR (consumed_at IS NOT NULL AND consumed_at <= $1)",
            &[&grace_cutoff],
        )
        .await
        .map_err(|e| pg_err("purge_govbr_pending", e))?;
    removed += id_client
        .execute(
            "DELETE FROM citizen_sessions WHERE expires_at <= $1",
            &[&now_str],
        )
        .await
        .map_err(|e| pg_err("purge_sessions", e))?;

    Ok(usize::try_from(removed).unwrap_or(usize::MAX))
}

async fn pg_create_session<C: GenericClient + Sync>(
    id_client: &C,
    account_id: &str,
) -> StoreResult<(String, String)> {
    let _ = pg_purge_expired_identity_records(id_client).await;
    let raw_token = generate_session_token();
    let token_hash = sha256_hex(raw_token.as_bytes());
    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let expires_at = (now + Duration::days(SESSION_TTL_DAYS))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    id_client
        .execute(
            "INSERT INTO citizen_sessions (token_hash, account_id, created_at, expires_at)
             VALUES ($1, $2, $3, $4)",
            &[&token_hash, &account_id, &now_str, &expires_at],
        )
        .await
        .map_err(|e| pg_err("create_session", e))?;
    Ok((raw_token, expires_at))
}

async fn pg_validate_reference_facility<C: GenericClient + Sync>(
    pub_client: &C,
    fac_id: &str,
) -> StoreResult<String> {
    let row = pub_client
        .query_opt(
            "SELECT territory_id FROM public_facilities WHERE id = $1",
            &[&fac_id],
        )
        .await
        .map_err(|e| pg_err("validate_ref_fac", e))?;
    row.map(|r| r.get(0)).ok_or_else(|| StoreError::Auth {
        status: 422,
        message: format!("Equipamento de referência não encontrado: {fac_id}"),
    })
}

async fn pg_list_active_temporary_stays<CI: GenericClient + Sync, CP: GenericClient + Sync>(
    id_client: &CI,
    pub_client: &CP,
    account_id: &str,
    at_rest_key: Option<&[u8; 32]>,
) -> StoreResult<Vec<TemporaryStayOut>> {
    let now_str = utc_now_iso();
    let rows = id_client
        .query(
            "SELECT id, territory_id, rpa_id, stay_reason,
                    cep, starts_at, expires_at, active
             FROM citizen_temporary_stays
             WHERE account_id = $1 AND active = 1 AND expires_at > $2
             ORDER BY expires_at DESC",
            &[&account_id, &now_str],
        )
        .await
        .map_err(|e| pg_err("list_temp_stays", e))?;

    let mut out: Vec<TemporaryStayOut> = rows
        .into_iter()
        .map(|r| TemporaryStayOut {
            id: r.get(0),
            territory_id: r.get(1),
            territory_name: None,
            rpa_id: r.get(2),
            stay_reason: r.get(3),
            cep: r.get(4),
            starts_at: r.get(5),
            expires_at: r.get(6),
            active: r.get::<_, i32>(7) != 0,
        })
        .collect();

    for stay in &mut out {
        decrypt_temporary_stay_pii(stay, account_id, at_rest_key)?;
        stay.territory_name = pub_client
            .query_opt(
                "SELECT name FROM territories WHERE id = $1",
                &[&stay.territory_id],
            )
            .await
            .map_err(|e| pg_err("temp_stay_terr_name", e))?
            .map(|r| r.get(0));
    }
    Ok(out)
}

async fn pg_get_profile_update_quota<C: GenericClient + Sync>(
    id_client: &C,
    account_id: &str,
    policy: ProfileUpdatePolicy,
) -> StoreResult<ProfileUpdateQuota> {
    let window_days = policy.window_days.max(1);
    let cutoff = (Utc::now() - Duration::days(i64::from(window_days)))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let timestamps: Vec<String> = id_client
        .query(
            "SELECT created_at
             FROM citizen_profile_updates
             WHERE account_id = $1 AND created_at >= $2
             ORDER BY created_at ASC",
            &[&account_id, &cutoff],
        )
        .await
        .map_err(|e| pg_err("profile_quota_ts", e))?
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    let last_updated_at: Option<String> = id_client
        .query_opt(
            "SELECT created_at
             FROM citizen_profile_updates
             WHERE account_id = $1
             ORDER BY created_at DESC
             LIMIT 1",
            &[&account_id],
        )
        .await
        .map_err(|e| pg_err("profile_quota_last", e))?
        .map(|r| r.get(0));

    Ok(compute_profile_update_quota_from_timestamps(
        &timestamps,
        last_updated_at,
        policy,
    ))
}

async fn pg_check_territory_eligibility<CI: GenericClient + Sync, CP: GenericClient + Sync>(
    id_client: &CI,
    pub_client: &CP,
    account: &CitizenAccount,
    target_territory_id: &str,
) -> StoreResult<EligibilityResult> {
    let target_anc = pg_get_territory_ancestry(pub_client, target_territory_id).await?;
    let home_anc = pg_get_territory_ancestry(pub_client, &account.home_territory_id).await?;
    let home_anchor = account
        .home_rpa_id
        .as_deref()
        .unwrap_or(&account.home_territory_id);

    if home_anc.iter().any(|t| t == target_territory_id)
        || target_anc
            .iter()
            .any(|t| t == home_anchor || t == &account.home_territory_id)
    {
        return Ok(EligibilityResult {
            allowed: true,
            relation: "resident",
            matched_territory_id: Some(String::from(home_anchor)),
            reason: String::from("Território coberto pelo seu vínculo residencial/base."),
        });
    }

    let stays = pg_list_active_temporary_stays(id_client, pub_client, &account.id, None).await?;
    for stay in stays {
        let stay_anchor = stay.rpa_id.as_deref().unwrap_or(&stay.territory_id);
        let stay_anc = pg_get_territory_ancestry(pub_client, &stay.territory_id).await?;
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

async fn pg_register_citizen_account_only(
    store: &PostgresIdentityStore,
    input: RegisterCitizenInput,
    secret_salt: &str,
) -> StoreResult<CitizenAccount> {
    let raw_cpf = RawCpf::parse(&input.cpf_raw)?;
    let legacy_hmac = raw_cpf.to_hmac_hash(secret_salt);
    let cpf_masked = raw_cpf.to_masked();
    let cpf_hash = derive_cpf_lookup_argon2id_async(raw_cpf, secret_salt.to_owned()).await?;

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

    let id_client = store.id_client().await?;
    let pub_client = store.pub_client().await?;

    if let Some(ref eh) = email_hash_opt {
        pg_ensure_email_available(&id_client, eh, None).await?;
    }

    let mut resolved_terr_id = input.territory_id.clone();
    if let Some(ref fac_id) = input.reference_facility_id
        && !fac_id.trim().is_empty()
    {
        let ft = pg_validate_reference_facility(&pub_client, fac_id).await?;
        if resolved_terr_id.as_deref().unwrap_or("").is_empty() {
            resolved_terr_id = Some(ft);
        }
    }

    let (home_territory_id, home_rpa_id, canonical_nb) = pg_resolve_address_to_territory(
        &pub_client,
        &input.address_neighborhood,
        resolved_terr_id.as_deref(),
    )
    .await?;

    let legacy_str = legacy_hmac.as_str();
    let dup = id_client
        .query_opt(
            "SELECT id FROM citizen_accounts WHERE cpf_hash = $1 OR cpf_hash = $2",
            &[&cpf_hash, &legacy_str],
        )
        .await
        .map_err(|e| pg_err("register_dup_cpf", e))?;
    if dup.is_some() {
        return Err(StoreError::Auth {
            status: 409,
            message: String::from(
                "Este CPF já possui cadastro no Capiba. Faça login para continuar.",
            ),
        });
    }

    let (derived_city, derived_uf) = pg_derive_city_and_uf(&pub_client, &home_territory_id).await?;
    drop(pub_client);
    drop(id_client);

    let pw_hash = hash_password_argon2id_async(input.password.clone()).await?;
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
    let cpf_masked_str = cpf_masked.as_str();
    let two_fa_i32 = i32::from(two_fa_enabled);
    let key_opt = store.identity_at_rest_key.as_ref();
    let enc_str = |col: &str, val: &str| match key_opt {
        Some(k) => encrypt_identity_pii_value(k, &format!("citizen_accounts:{account_id}:{col}"), val),
        None => val.to_owned(),
    };
    let stored_name = enc_str("display_name", clean_name);
    let stored_email = email_norm.as_deref().map(|v| enc_str("email", v));
    let stored_cep = cep_norm.as_deref().map(|v| enc_str("cep", v));
    let stored_nb = enc_str("address_neighborhood", &canonical_nb);
    let stored_city = enc_str("address_city", city);
    let stored_uf = enc_str("address_state", &uf);
    let stored_role = exposure.role.as_deref().map(|v| enc_str("public_exposure_role", v));
    let stored_org = exposure.org.as_deref().map(|v| enc_str("public_exposure_org", v));

    let id_client = store.id_client().await?;
    id_client
        .execute(
            "INSERT INTO citizen_accounts (
                id, cpf_hash, cpf_masked, display_name,
                email, email_hash, email_masked, email_verified, two_factor_email_enabled,
                password_hash,
                housing_status, cep, address_neighborhood, address_city, address_state,
                address_hash, reference_facility_id, home_territory_id, home_rpa_id,
                public_exposure_status, public_exposure_role, public_exposure_org, public_exposure_relationship,
                lgpd_consent_version, lgpd_consent_accepted_at, lgpd_consent_revoked_at,
                created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, NULL, $25, $26)",
            &[
                &account_id,
                &cpf_hash,
                &cpf_masked_str,
                &stored_name,
                &stored_email,
                &email_hash_opt,
                &email_masked_opt,
                &two_fa_i32,
                &pw_hash,
                &input.housing_status,
                &stored_cep,
                &stored_nb,
                &stored_city,
                &stored_uf,
                &addr_hash,
                &input.reference_facility_id,
                &home_territory_id,
                &home_rpa_id,
                &exposure.status,
                &stored_role,
                &stored_org,
                &exposure.relationship,
                &consent_version,
                &now_str,
                &now_str,
                &now_str,
            ],
        )
        .await
        .map_err(|e| pg_err("register_insert", e))?;

    let select_sql = format!("SELECT {CITIZEN_ACCOUNT_COLS} FROM citizen_accounts WHERE id = $1");
    let row = id_client
        .query_one(&select_sql, &[&account_id])
        .await
        .map_err(|e| pg_err("register_select", e))?;
    let mut acc = row_to_pg_account(&row);
    decrypt_citizen_account_pii(&mut acc, key_opt)?;
    Ok(acc)
}

async fn pg_create_email_2fa_challenge<C: GenericClient + Sync>(
    id_client: &C,
    account_id: &str,
    purpose: &str,
    target_email: &str,
    secret_salt: &str,
) -> StoreResult<EmailOtpChallengeCreated> {
    let _ = pg_purge_expired_identity_records(id_client).await;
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

    id_client
        .execute(
            "UPDATE citizen_email_challenges
             SET consumed_at = $1
             WHERE account_id = $2 AND purpose = $3 AND consumed_at IS NULL",
            &[&now_str, &account_id, &purpose],
        )
        .await
        .map_err(|e| pg_err("email_2fa_expire_prev", e))?;

    let challenge_id = Uuid::new_v4().to_string();
    let code = generate_six_digit_otp();
    let code_hash = compute_otp_hash(&challenge_id, &code, secret_salt);
    let max_att_i32 = i32::try_from(EMAIL_OTP_MAX_ATTEMPTS).unwrap_or(5);

    id_client
        .execute(
            "INSERT INTO citizen_email_challenges (
                id, account_id, purpose, target_email, code_hash,
                attempts, max_attempts, expires_at, consumed_at, created_at
            ) VALUES ($1, $2, $3, $4, $5, 0, $6, $7, NULL, $8)",
            &[
                &challenge_id,
                &account_id,
                &purpose,
                &email_norm,
                &code_hash,
                &max_att_i32,
                &expires_at,
                &now_str,
            ],
        )
        .await
        .map_err(|e| pg_err("email_2fa_insert", e))?;

    Ok(EmailOtpChallengeCreated {
        challenge_id,
        code,
        target_email: email_norm,
        email_masked,
        purpose: String::from(purpose),
        expires_in_seconds: EMAIL_OTP_TTL_SECS,
    })
}

impl IdentityVaultStore for PostgresIdentityStore {
    fn authenticate_token<'a>(
        &'a self,
        raw_token: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<CitizenAccount>>> {
        Box::pin(async move {
            if raw_token.is_empty() {
                return Ok(None);
            }
            let id_client = self.id_client().await?;
            let now_str = utc_now_iso();
            let token_hash = sha256_hex(raw_token.as_bytes());
            let sql = format!(
                "SELECT {CITIZEN_ACCOUNT_COLS_CA}
                 FROM citizen_sessions cs
                 JOIN citizen_accounts ca ON ca.id = cs.account_id
                 WHERE cs.token_hash = $1 AND cs.expires_at > $2"
            );
            let row = id_client
                .query_opt(&sql, &[&token_hash, &now_str])
                .await
                .map_err(|e| pg_err("authenticate_token", e))?;
            let mut acc_opt = row.as_ref().map(row_to_pg_account);
            if let Some(ref mut acc) = acc_opt {
                decrypt_citizen_account_pii(acc, self.identity_at_rest_key.as_ref())?;
            }
            Ok(acc_opt)
        })
    }

    fn check_territory_eligibility<'a>(
        &'a self,
        account: &'a CitizenAccount,
        target_territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<EligibilityResult>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            let pub_client = self.pub_client().await?;
            pg_check_territory_eligibility(&id_client, &pub_client, account, target_territory_id)
                .await
        })
    }

    fn register_citizen_account_only<'a>(
        &'a self,
        input: RegisterCitizenInput,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<CitizenAccount>> {
        Box::pin(async move { pg_register_citizen_account_only(self, input, secret_salt).await })
    }

    fn register_citizen<'a>(
        &'a self,
        input: RegisterCitizenInput,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, String, String)>> {
        Box::pin(async move {
            let account = pg_register_citizen_account_only(self, input, secret_salt).await?;
            let id_client = self.id_client().await?;
            let (token, expires_at) = pg_create_session(&id_client, &account.id).await?;
            Ok((account, token, expires_at))
        })
    }

    fn verify_citizen_credentials<'a>(
        &'a self,
        identifier_raw: &'a str,
        password: &'a str,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<CitizenAccount>> {
        Box::pin(async move {
            let trimmed_id = identifier_raw.trim();
            if trimmed_id.contains('@') {
                let email_norm = normalize_and_validate_email(trimmed_id)?;
                let eh = hash_email(&email_norm, secret_salt);
                let sql = format!(
                    "SELECT {CITIZEN_ACCOUNT_COLS}, password_hash FROM citizen_accounts WHERE email_hash = $1"
                );
                let id_client = self.id_client().await?;
                let row = id_client
                    .query_opt(&sql, &[&eh])
                    .await
                    .map_err(|e| pg_err("verify_creds_email", e))?;
                drop(id_client);
                let Some(r) = row else {
                    let _ = verify_password_argon2id_async(
                        password.to_owned(),
                        DUMMY_ARGON2ID_HASH.to_owned(),
                    )
                    .await;
                    return Err(StoreError::Auth {
                        status: 401,
                        message: String::from("CPF/e-mail ou senha inválidos."),
                    });
                };
                let mut account = row_to_pg_account(&r);
                let stored_pw: String = r.get("password_hash");
                if !verify_password_argon2id_async(password.to_owned(), stored_pw).await? {
                    return Err(StoreError::Auth {
                        status: 401,
                        message: String::from("CPF/e-mail ou senha inválidos."),
                    });
                }
                decrypt_citizen_account_pii(&mut account, self.identity_at_rest_key.as_ref())?;
                return Ok(account);
            }

            let raw_cpf = RawCpf::parse(trimmed_id)?;
            let legacy_hmac = raw_cpf.to_hmac_hash(secret_salt);
            let cpf_hash =
                derive_cpf_lookup_argon2id_async(raw_cpf, secret_salt.to_owned()).await?;
            let sql = format!(
                "SELECT {CITIZEN_ACCOUNT_COLS}, password_hash FROM citizen_accounts WHERE cpf_hash = $1"
            );

            let id_client = self.id_client().await?;
            let mut matched_legacy = false;
            let mut row = id_client
                .query_opt(&sql, &[&cpf_hash])
                .await
                .map_err(|e| pg_err("verify_creds_cpf", e))?;
            if row.is_none() {
                let leg_str = legacy_hmac.as_str();
                row = id_client
                    .query_opt(&sql, &[&leg_str])
                    .await
                    .map_err(|e| pg_err("verify_creds_legacy_cpf", e))?;
                matched_legacy = row.is_some();
            }
            drop(id_client);

            let Some(r) = row else {
                let _ = verify_password_argon2id_async(
                    password.to_owned(),
                    DUMMY_ARGON2ID_HASH.to_owned(),
                )
                .await;
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("CPF/e-mail ou senha inválidos."),
                });
            };
            let mut account = row_to_pg_account(&r);
            let stored_pw: String = r.get("password_hash");
            if !verify_password_argon2id_async(password.to_owned(), stored_pw).await? {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("CPF/e-mail ou senha inválidos."),
                });
            }

            if matched_legacy {
                let now_str = utc_now_iso();
                let id_client = self.id_client().await?;
                id_client
                    .execute(
                        "UPDATE citizen_accounts SET cpf_hash = $1, updated_at = $2 WHERE id = $3",
                        &[&cpf_hash, &now_str, &account.id],
                    )
                    .await
                    .map_err(|e| pg_err("verify_creds_upgrade_hash", e))?;
            }
            decrypt_citizen_account_pii(&mut account, self.identity_at_rest_key.as_ref())?;
            Ok(account)
        })
    }

    fn create_session_for_account<'a>(
        &'a self,
        account_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<(String, String)>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            pg_create_session(&id_client, account_id).await
        })
    }

    fn revoke_session<'a>(&'a self, raw_token: &'a str) -> BoxFuture<'a, StoreResult<bool>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            let token_hash = sha256_hex(raw_token.as_bytes());
            let rows = id_client
                .execute(
                    "DELETE FROM citizen_sessions WHERE token_hash = $1",
                    &[&token_hash],
                )
                .await
                .map_err(|e| pg_err("revoke_session", e))?;
            Ok(rows > 0)
        })
    }

    fn create_email_2fa_challenge<'a>(
        &'a self,
        account_id: &'a str,
        purpose: &'a str,
        target_email: &'a str,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<EmailOtpChallengeCreated>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            pg_create_email_2fa_challenge(&id_client, account_id, purpose, target_email, secret_salt)
                .await
        })
    }

    fn resend_email_2fa_challenge<'a>(
        &'a self,
        challenge_id: &'a str,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, EmailOtpChallengeCreated)>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            let cid = challenge_id.trim();
            let row = id_client
                .query_opt(
                    "SELECT account_id, purpose, target_email, consumed_at, expires_at, created_at
                     FROM citizen_email_challenges WHERE id = $1",
                    &[&cid],
                )
                .await
                .map_err(|e| pg_err("resend_2fa_select", e))?;
            let Some(r) = row else {
                return Err(StoreError::Auth {
                    status: 404,
                    message: String::from("Desafio de verificação em 2 fatores não encontrado."),
                });
            };
            let account_id: String = r.get(0);
            let purpose: String = r.get(1);
            let target_email: String = r.get(2);
            let consumed_at: Option<String> = r.get(3);
            let expires_at: String = r.get(4);
            let created_at: String = r.get(5);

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

            let acc_sql =
                format!("SELECT {CITIZEN_ACCOUNT_COLS} FROM citizen_accounts WHERE id = $1");
            let acc_row = id_client
                .query_one(&acc_sql, &[&account_id])
                .await
                .map_err(|e| pg_err("resend_2fa_account", e))?;
            let mut account = row_to_pg_account(&acc_row);
            decrypt_citizen_account_pii(&mut account, self.identity_at_rest_key.as_ref())?;
            let created = pg_create_email_2fa_challenge(
                &id_client,
                &account_id,
                &purpose,
                &target_email,
                secret_salt,
            )
            .await?;
            Ok((account, created))
        })
    }

    fn verify_email_2fa_challenge<'a>(
        &'a self,
        challenge_id: &'a str,
        raw_code: &'a str,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, String)>> {
        Box::pin(async move {
            let clean_code: String = raw_code.chars().filter(|c| c.is_ascii_digit()).collect();
            if clean_code.len() != 6 {
                return Err(StoreError::Auth {
                    status: 422,
                    message: String::from("Informe o código de verificação com exatamente 6 dígitos."),
                });
            }

            let id_client = self.id_client().await?;
            let cid = challenge_id.trim();
            let row = id_client
                .query_opt(
                    "SELECT account_id, purpose, target_email, code_hash, attempts::BIGINT, max_attempts::BIGINT, expires_at, consumed_at
                     FROM citizen_email_challenges WHERE id = $1",
                    &[&cid],
                )
                .await
                .map_err(|e| pg_err("verify_2fa_select", e))?;
            let Some(r) = row else {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("Código de verificação inválido ou inexistente."),
                });
            };
            let account_id: String = r.get(0);
            let purpose: String = r.get(1);
            let target_email: String = r.get(2);
            let stored_hash: String = r.get(3);
            let attempts: i64 = r.get(4);
            let max_attempts: i64 = r.get(5);
            let expires_at: String = r.get(6);
            let consumed_at: Option<String> = r.get(7);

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

            let expected_hash = compute_otp_hash(cid, &clean_code, secret_salt);
            if !ct_eq(expected_hash.as_bytes(), stored_hash.as_bytes()) {
                let next_attempts = i32::try_from(attempts + 1).unwrap_or(i32::MAX);
                id_client
                    .execute(
                        "UPDATE citizen_email_challenges SET attempts = $1 WHERE id = $2",
                        &[&next_attempts, &cid],
                    )
                    .await
                    .map_err(|e| pg_err("verify_2fa_inc_attempts", e))?;
                let remaining = (max_attempts - (attempts + 1)).max(0);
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

            id_client
                .execute(
                    "UPDATE citizen_email_challenges
                     SET consumed_at = $1,
                         target_email = '[redacted]'
                     WHERE id = $2",
                    &[&now_str, &cid],
                )
                .await
                .map_err(|e| pg_err("verify_2fa_consume", e))?;

            let target_email_hash = hash_email(&target_email, secret_salt);
            id_client
                .execute(
                    "UPDATE citizen_accounts
                     SET email_verified = CASE WHEN email = $1 OR email_hash = $2 THEN 1 ELSE email_verified END,
                         updated_at = $3
                     WHERE id = $4",
                    &[&target_email, &target_email_hash, &now_str, &account_id],
                )
                .await
                .map_err(|e| pg_err("verify_2fa_mark_verified", e))?;

            let acc_sql =
                format!("SELECT {CITIZEN_ACCOUNT_COLS} FROM citizen_accounts WHERE id = $1");
            let acc_row = id_client
                .query_one(&acc_sql, &[&account_id])
                .await
                .map_err(|e| pg_err("verify_2fa_account", e))?;
            let mut acc = row_to_pg_account(&acc_row);
            decrypt_citizen_account_pii(&mut acc, self.identity_at_rest_key.as_ref())?;
            Ok((acc, purpose))
        })
    }

    fn build_citizen_profile_json<'a>(
        &'a self,
        account: &'a CitizenAccount,
        policy: ProfileUpdatePolicy,
    ) -> BoxFuture<'a, StoreResult<Value>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            let pub_client = self.pub_client().await?;

            let home_t: Option<(String, String, String)> = pub_client
                .query_opt(
                    "SELECT id, name, level FROM territories WHERE id = $1",
                    &[&account.home_territory_id],
                )
                .await
                .map_err(|e| pg_err("profile_home_t", e))?
                .map(|r| (r.get(0), r.get(1), r.get(2)));

            let home_rpa: Option<(String, String, String)> = match account.home_rpa_id.as_deref() {
                Some(rid) => pub_client
                    .query_opt(
                        "SELECT id, name, level FROM territories WHERE id = $1",
                        &[&rid],
                    )
                    .await
                    .map_err(|e| pg_err("profile_home_rpa", e))?
                    .map(|r| (r.get(0), r.get(1), r.get(2))),
                None => None,
            };

            let mut dec_account = account.clone();
            decrypt_citizen_account_pii(&mut dec_account, self.identity_at_rest_key.as_ref())?;
            let stays = pg_list_active_temporary_stays(
                &id_client,
                &pub_client,
                &dec_account.id,
                self.identity_at_rest_key.as_ref(),
            )
            .await?;
            let quota = pg_get_profile_update_quota(&id_client, &dec_account.id, policy).await?;
            let mut anchor_names = HashMap::new();
            for st in &stays {
                let anchor_id = st.rpa_id.as_deref().unwrap_or(&st.territory_id);
                if !anchor_names.contains_key(anchor_id)
                    && let Some(r) = pub_client
                        .query_opt("SELECT name FROM territories WHERE id = $1", &[&anchor_id])
                        .await
                        .map_err(|e| pg_err("profile_anchor_name", e))?
                {
                    anchor_names.insert(anchor_id.to_owned(), r.get::<_, String>(0));
                }
            }

            Ok(build_profile_json_from_parts(
                &dec_account,
                home_t,
                home_rpa,
                &stays,
                &anchor_names,
                quota,
            ))
        })
    }

    fn export_citizen_data<'a>(
        &'a self,
        account_id: &'a str,
        policy: ProfileUpdatePolicy,
    ) -> BoxFuture<'a, StoreResult<Value>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            let pub_client = self.pub_client().await?;
            let acc_sql =
                format!("SELECT {CITIZEN_ACCOUNT_COLS} FROM citizen_accounts WHERE id = $1");
            let acc_row = id_client
                .query_opt(&acc_sql, &[&account_id])
                .await
                .map_err(|e| pg_err("export_select_account", e))?
                .ok_or_else(|| StoreError::Auth {
                    status: 404,
                    message: String::from("Conta cidadã não encontrada."),
                })?;
            let mut account = row_to_pg_account(&acc_row);
            decrypt_citizen_account_pii(&mut account, self.identity_at_rest_key.as_ref())?;

            let home_t: Option<(String, String, String)> = pub_client
                .query_opt(
                    "SELECT id, name, level FROM territories WHERE id = $1",
                    &[&account.home_territory_id],
                )
                .await
                .map_err(|e| pg_err("export_home_t", e))?
                .map(|r| (r.get(0), r.get(1), r.get(2)));

            let home_rpa: Option<(String, String, String)> = match account.home_rpa_id.as_deref() {
                Some(rid) => pub_client
                    .query_opt(
                        "SELECT id, name, level FROM territories WHERE id = $1",
                        &[&rid],
                    )
                    .await
                    .map_err(|e| pg_err("export_home_rpa", e))?
                    .map(|r| (r.get(0), r.get(1), r.get(2))),
                None => None,
            };

            let active_stays = pg_list_active_temporary_stays(
                &id_client,
                &pub_client,
                &account.id,
                self.identity_at_rest_key.as_ref(),
            )
            .await?;
            let quota = pg_get_profile_update_quota(&id_client, &account.id, policy).await?;
            let mut anchor_names = HashMap::new();
            for st in &active_stays {
                let anchor_id = st.rpa_id.as_deref().unwrap_or(&st.territory_id);
                if !anchor_names.contains_key(anchor_id)
                    && let Some(r) = pub_client
                        .query_opt("SELECT name FROM territories WHERE id = $1", &[&anchor_id])
                        .await
                        .map_err(|e| pg_err("export_anchor_name", e))?
                {
                    anchor_names.insert(anchor_id.to_owned(), r.get::<_, String>(0));
                }
            }
            let profile_json = build_profile_json_from_parts(
                &account,
                home_t,
                home_rpa,
                &active_stays,
                &anchor_names,
                quota,
            );

            let stay_rows = id_client
                .query(
                    "SELECT id, territory_id, rpa_id, stay_reason, cep, starts_at, expires_at, active
                     FROM citizen_temporary_stays
                     WHERE account_id = $1
                     ORDER BY created_at DESC",
                    &[&account_id],
                )
                .await
                .map_err(|e| pg_err("export_stays", e))?;
            let mut all_stays: Vec<TemporaryStayOut> = stay_rows
                .into_iter()
                .map(|r| TemporaryStayOut {
                    id: r.get(0),
                    territory_id: r.get(1),
                    territory_name: None,
                    rpa_id: r.get(2),
                    stay_reason: r.get(3),
                    cep: r.get(4),
                    starts_at: r.get(5),
                    expires_at: r.get(6),
                    active: r.get::<_, i32>(7) != 0,
                })
                .collect();
            for stay in &mut all_stays {
                decrypt_temporary_stay_pii(stay, account_id, self.identity_at_rest_key.as_ref())?;
                stay.territory_name = pub_client
                    .query_opt(
                        "SELECT name FROM territories WHERE id = $1",
                        &[&stay.territory_id],
                    )
                    .await
                    .map_err(|e| pg_err("export_stay_terr_name", e))?
                    .map(|r| r.get(0));
            }

            let upd_rows = id_client
                .query(
                    "SELECT id, changed_fields_json, created_at
                     FROM citizen_profile_updates
                     WHERE account_id = $1
                     ORDER BY created_at DESC",
                    &[&account_id],
                )
                .await
                .map_err(|e| pg_err("export_updates", e))?;
            let profile_updates: Vec<Value> = upd_rows
                .into_iter()
                .map(|r| {
                    let id: String = r.get(0);
                    let fields_raw: String = r.get(1);
                    let created_at: String = r.get(2);
                    let fields_val = serde_json::from_str::<Value>(&fields_raw)
                        .unwrap_or(Value::String(fields_raw));
                    json!({
                        "id": id,
                        "changed_fields": fields_val,
                        "created_at": created_at,
                    })
                })
                .collect();

            let pass_rows = id_client
                .query(
                    "SELECT epoch_day, issued_count
                     FROM territorial_pass_daily_counters
                     WHERE account_id = $1
                     ORDER BY epoch_day DESC",
                    &[&account_id],
                )
                .await
                .map_err(|e| pg_err("export_passes", e))?;
            let pass_daily_counters: Vec<Value> = pass_rows
                .into_iter()
                .map(|r| {
                    json!({
                        "epoch_day": r.get::<_, i64>(0),
                        "issued_count": r.get::<_, i64>(1),
                    })
                })
                .collect();

            let sess_rows = id_client
                .query(
                    "SELECT created_at, expires_at
                     FROM citizen_sessions
                     WHERE account_id = $1
                     ORDER BY created_at DESC",
                    &[&account_id],
                )
                .await
                .map_err(|e| pg_err("export_sessions", e))?;
            let sessions_meta: Vec<Value> = sess_rows
                .into_iter()
                .map(|r| {
                    json!({
                        "created_at": r.get::<_, String>(0),
                        "expires_at": r.get::<_, String>(1),
                    })
                })
                .collect();

            let ch_rows = id_client
                .query(
                    "SELECT purpose, attempts::BIGINT, expires_at, consumed_at, created_at
                     FROM citizen_email_challenges
                     WHERE account_id = $1
                     ORDER BY created_at DESC",
                    &[&account_id],
                )
                .await
                .map_err(|e| pg_err("export_challenges", e))?;
            let email_challenges_meta: Vec<Value> = ch_rows
                .into_iter()
                .map(|r| {
                    json!({
                        "purpose": r.get::<_, String>(0),
                        "attempts": r.get::<_, i64>(1),
                        "expires_at": r.get::<_, String>(2),
                        "consumed_at": r.get::<_, Option<String>>(3),
                        "created_at": r.get::<_, String>(4),
                    })
                })
                .collect();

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
        })
    }

    fn delete_citizen_account<'a>(
        &'a self,
        account_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Value>> {
        Box::pin(async move {
            let mut id_client = self.id_client().await?;
            let exists = id_client
                .query_opt(
                    "SELECT id FROM citizen_accounts WHERE id = $1",
                    &[&account_id],
                )
                .await
                .map_err(|e| pg_err("delete_check_account", e))?;
            if exists.is_none() {
                return Err(StoreError::Auth {
                    status: 404,
                    message: String::from("Conta cidadã não encontrada."),
                });
            }

            let now_str = utc_now_iso();
            let anon_cpf_hash = format!("deleted:{account_id}:{now_str}");
            let tx = id_client
                .transaction()
                .await
                .map_err(|e| pg_err("delete_tx_begin", e))?;
            tx.execute(
                "DELETE FROM citizen_sessions WHERE account_id = $1",
                &[&account_id],
            )
            .await
            .map_err(|e| pg_err("delete_sessions", e))?;
            tx.execute(
                "DELETE FROM citizen_temporary_stays WHERE account_id = $1",
                &[&account_id],
            )
            .await
            .map_err(|e| pg_err("delete_stays", e))?;
            tx.execute(
                "DELETE FROM citizen_profile_updates WHERE account_id = $1",
                &[&account_id],
            )
            .await
            .map_err(|e| pg_err("delete_updates", e))?;
            tx.execute(
                "DELETE FROM territorial_pass_daily_counters WHERE account_id = $1",
                &[&account_id],
            )
            .await
            .map_err(|e| pg_err("delete_passes", e))?;
            tx.execute(
                "DELETE FROM citizen_email_challenges WHERE account_id = $1",
                &[&account_id],
            )
            .await
            .map_err(|e| pg_err("delete_challenges", e))?;
            tx.execute(
                "UPDATE citizen_accounts
                 SET cpf_hash = $1,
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
                     lgpd_consent_revoked_at = $2,
                     carcara_enabled = 0,
                     carcara_revoked_at = $2,
                     updated_at = $2
                 WHERE id = $3",
                &[&anon_cpf_hash, &now_str, &account_id],
            )
            .await
            .map_err(|e| pg_err("delete_anonymize", e))?;
            tx.execute("DELETE FROM citizen_accounts WHERE id = $1", &[&account_id])
                .await
                .map_err(|e| pg_err("delete_account", e))?;
            tx.commit()
                .await
                .map_err(|e| pg_err("delete_tx_commit", e))?;

            Ok(json!({
                "deleted": true,
                "anonymized": true,
                "account_id": account_id,
                "legal_basis": "LGPD Art. 18, VI / IX",
                "deleted_at": now_str,
            }))
        })
    }

    fn purge_expired_identity_records<'a>(&'a self) -> BoxFuture<'a, StoreResult<usize>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            pg_purge_expired_identity_records(&id_client).await
        })
    }

    fn update_citizen_profile<'a>(
        &'a self,
        account_id: &'a str,
        input: UpdateCitizenProfileInput,
        secret_salt: &'a str,
        policy: ProfileUpdatePolicy,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, ProfileUpdateQuota)>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            let pub_client = self.pub_client().await?;

            let sel_sql = format!(
                "SELECT {CITIZEN_ACCOUNT_COLS}, password_hash, address_hash
                 FROM citizen_accounts WHERE id = $1"
            );
            let row = id_client
                .query_opt(&sel_sql, &[&account_id])
                .await
                .map_err(|e| pg_err("update_profile_select", e))?;
            let Some(r) = row else {
                return Err(StoreError::Auth {
                    status: 404,
                    message: String::from("Conta cidadã não encontrada."),
                });
            };
            let mut current = row_to_pg_account(&r);
            decrypt_citizen_account_pii(&mut current, self.identity_at_rest_key.as_ref())?;
            let current_pw_hash: String = r.get("password_hash");
            let current_addr_hash: Option<String> = r.get("address_hash");

            let mut changed_fields: Vec<&'static str> = Vec::new();
            let next_name = match input.display_name {
                Some(raw) => {
                    let trimmed = raw.trim().to_owned();
                    if trimmed.chars().count() < 2 {
                        return Err(StoreError::Auth {
                            status: 422,
                            message: String::from(
                                "Informe um nome ou apelido com pelo menos 2 caracteres.",
                            ),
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
                            pg_ensure_email_available(&id_client, &eh, Some(account_id)).await?;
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
                fac_fallback_territory =
                    Some(pg_validate_reference_facility(&pub_client, fac_id).await?);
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
                if explicit_terr.is_some() || nb_input.is_some() || fac_fallback_territory.is_some()
                {
                    let terr_target = explicit_terr.or(fac_fallback_territory);
                    let nb_query = nb_input.unwrap_or_else(|| current.address_neighborhood.clone());
                    let (home_terr, home_rpa, canonical_nb) = pg_resolve_address_to_territory(
                        &pub_client,
                        &nb_query,
                        terr_target.as_deref(),
                    )
                    .await?;
                    let (derived_city, derived_uf) =
                        pg_derive_city_and_uf(&pub_client, &home_terr).await?;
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
            drop(pub_client);

            if next_home_terr != current.home_territory_id
                || next_nb != current.address_neighborhood
            {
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

            let (next_pw_hash, id_client) = if let Some(ref new_pw) = input.new_password
                && !new_pw.is_empty()
            {
                drop(id_client);
                let curr_pw = input.current_password.as_deref().unwrap_or("");
                if curr_pw.is_empty()
                    || !verify_password_argon2id_async(curr_pw.to_owned(), current_pw_hash).await?
                {
                    return Err(StoreError::Auth {
                        status: 401,
                        message: String::from(
                            "Senha atual inválida ou não informada para alteração de senha.",
                        ),
                    });
                }
                changed_fields.push("password");
                let hashed = hash_password_argon2id_async(new_pw.clone()).await?;
                (hashed, self.id_client().await?)
            } else {
                (current_pw_hash, id_client)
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
                    if ver != current.lgpd_consent_version
                        || current.lgpd_consent_revoked_at.is_some()
                    {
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
                let already_same = current.carcara_enabled
                    && current.carcara_term_version.as_deref() == Some(ver.as_str());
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

            let quota = pg_get_profile_update_quota(&id_client, account_id, policy).await?;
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

            let ev_i32 = i32::from(next_email_verified);
            let two_fa_i32 = i32::from(next_two_factor);
            let carcara_i32 = i32::from(next_carcara_enabled);
            let key_opt = self.identity_at_rest_key.as_ref();
            let enc_str = |col: &str, val: &str| match key_opt {
                Some(k) => encrypt_identity_pii_value(
                    k,
                    &format!("citizen_accounts:{account_id}:{col}"),
                    val,
                ),
                None => val.to_owned(),
            };
            let stored_name = enc_str("display_name", &next_name);
            let stored_email = next_email.as_deref().map(|v| enc_str("email", v));
            let stored_cep = next_cep.as_deref().map(|v| enc_str("cep", v));
            let stored_nb = enc_str("address_neighborhood", &next_nb);
            let stored_city = enc_str("address_city", &next_city);
            let stored_uf = enc_str("address_state", &next_uf);
            let stored_role = next_exposure
                .role
                .as_deref()
                .map(|v| enc_str("public_exposure_role", v));
            let stored_org = next_exposure
                .org
                .as_deref()
                .map(|v| enc_str("public_exposure_org", v));

            id_client
                .execute(
                    "UPDATE citizen_accounts
                     SET display_name = $1,
                         email = $2,
                         email_hash = $3,
                         email_masked = $4,
                         email_verified = $5,
                         two_factor_email_enabled = $6,
                         password_hash = $7,
                         housing_status = $8,
                         cep = $9,
                         address_neighborhood = $10,
                         address_city = $11,
                         address_state = $12,
                         address_hash = $13,
                         reference_facility_id = $14,
                         home_territory_id = $15,
                         home_rpa_id = $16,
                         public_exposure_status = $17,
                         public_exposure_role = $18,
                         public_exposure_org = $19,
                         public_exposure_relationship = $20,
                         lgpd_consent_version = $21,
                         lgpd_consent_accepted_at = $22,
                         lgpd_consent_revoked_at = $23,
                         carcara_enabled = $24,
                         carcara_term_version = $25,
                         carcara_accepted_at = $26,
                         carcara_revoked_at = $27,
                         updated_at = $28
                     WHERE id = $29",
                    &[
                        &stored_name,
                        &stored_email,
                        &next_email_hash,
                        &next_email_masked,
                        &ev_i32,
                        &two_fa_i32,
                        &next_pw_hash,
                        &next_housing,
                        &stored_cep,
                        &stored_nb,
                        &stored_city,
                        &stored_uf,
                        &next_addr_hash,
                        &next_ref_fac,
                        &next_home_terr,
                        &next_home_rpa,
                        &next_exposure.status,
                        &stored_role,
                        &stored_org,
                        &next_exposure.relationship,
                        &next_consent_version,
                        &next_consent_accepted_at,
                        &next_consent_revoked_at,
                        &carcara_i32,
                        &next_carcara_term_version,
                        &next_carcara_accepted_at,
                        &next_carcara_revoked_at,
                        &now_str,
                        &account_id,
                    ],
                )
                .await
                .map_err(|e| pg_err("update_profile_update", e))?;

            let update_id = Uuid::new_v4().to_string();
            let fields_json = json!(changed_fields).to_string();
            id_client
                .execute(
                    "INSERT INTO citizen_profile_updates (id, account_id, changed_fields_json, created_at)
                     VALUES ($1, $2, $3, $4)",
                    &[&update_id, &account_id, &fields_json, &now_str],
                )
                .await
                .map_err(|e| pg_err("update_profile_log", e))?;

            let acc_sql =
                format!("SELECT {CITIZEN_ACCOUNT_COLS} FROM citizen_accounts WHERE id = $1");
            let acc_row = id_client
                .query_one(&acc_sql, &[&account_id])
                .await
                .map_err(|e| pg_err("update_profile_reload", e))?;
            let mut updated_account = row_to_pg_account(&acc_row);
            decrypt_citizen_account_pii(&mut updated_account, key_opt)?;
            let updated_quota =
                pg_get_profile_update_quota(&id_client, account_id, policy).await?;
            Ok((updated_account, updated_quota))
        })
    }

    fn issue_territorial_eligibility_pass<'a>(
        &'a self,
        kp: Arc<HybridKeypair>,
        account: &'a CitizenAccount,
        territory_id: &'a str,
        ephemeral_pubkey_hex: &'a str,
        epoch_day: i64,
        action_scope: Option<&'a str>,
        nullifier_pepper: Option<&'a [u8]>,
    ) -> BoxFuture<'a, StoreResult<TerritorialEligibilityPass>> {
        Box::pin(async move {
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

            let id_client = self.id_client().await?;
            let pub_client = self.pub_client().await?;
            let elig =
                pg_check_territory_eligibility(&id_client, &pub_client, account, territory_id)
                    .await?;
            if !elig.allowed {
                return Err(StoreError::TerritoryNotEligible {
                    detail: elig.reason,
                    home_territory_id: account.home_territory_id.clone(),
                    home_rpa_id: account.home_rpa_id.clone(),
                    target_territory_id: String::from(territory_id),
                });
            }

            let updated = id_client
                .execute(
                    "INSERT INTO territorial_pass_daily_counters (account_id, epoch_day, issued_count)
                     VALUES ($1, $2, 1)
                     ON CONFLICT(account_id, epoch_day) DO UPDATE
                     SET issued_count = territorial_pass_daily_counters.issued_count + 1
                     WHERE territorial_pass_daily_counters.issued_count < $3",
                    &[&account.id, &epoch_day, &MAX_DAILY_ELIGIBILITY_PASSES],
                )
                .await
                .map_err(|e| pg_err("issue_pass_counter", e))?;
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
                    let nullifier = kp.derive_action_nullifier_with_pepper(
                        nullifier_pepper,
                        &account.id,
                        &scope,
                    );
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
        })
    }

    fn create_temporary_stay<'a>(
        &'a self,
        account_id: &'a str,
        territory_id: &'a str,
        stay_reason: &'a str,
        cep: Option<&'a str>,
        duration_days: i64,
    ) -> BoxFuture<'a, StoreResult<TemporaryStayOut>> {
        Box::pin(async move {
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

            let id_client = self.id_client().await?;
            let pub_client = self.pub_client().await?;

            let terr_name: Option<String> = pub_client
                .query_opt("SELECT name FROM territories WHERE id = $1", &[&territory_id])
                .await
                .map_err(|e| pg_err("temp_stay_terr", e))?
                .map(|r| r.get(0));
            let Some(terr_name) = terr_name else {
                return Err(StoreError::NotFound(format!(
                    "Território de estadia inexistente: {territory_id}"
                )));
            };

            let cep_norm = match cep.filter(|c| !c.trim().is_empty()) {
                Some(c) => Some(normalize_cep(c)?),
                None => None,
            };
            let rpa_id = pg_find_rpa_for_territory(&pub_client, territory_id).await?;

            let now = Utc::now();
            let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
            let expires_at = (now + Duration::days(duration_days))
                .format("%Y-%m-%dT%H:%M:%S+00:00")
                .to_string();
            let stay_id = Uuid::new_v4().to_string();
            let stored_cep = cep_norm.as_deref().map(|c| match self.identity_at_rest_key {
                Some(ref k) => encrypt_identity_pii_value(
                    k,
                    &format!("citizen_temporary_stays:{account_id}:{stay_id}:cep"),
                    c,
                ),
                None => c.to_owned(),
            });

            id_client
                .execute(
                    "INSERT INTO citizen_temporary_stays (
                        id, account_id, territory_id, rpa_id, stay_reason,
                        cep, starts_at, expires_at, active, created_at
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9)",
                    &[
                        &stay_id,
                        &account_id,
                        &territory_id,
                        &rpa_id,
                        &stay_reason,
                        &stored_cep,
                        &now_str,
                        &expires_at,
                        &now_str,
                    ],
                )
                .await
                .map_err(|e| pg_err("temp_stay_insert", e))?;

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
        })
    }

    fn cancel_temporary_stay<'a>(
        &'a self,
        account_id: &'a str,
        stay_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<bool>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            let rows = id_client
                .execute(
                    "UPDATE citizen_temporary_stays SET active = 0
                     WHERE id = $1 AND account_id = $2 AND active = 1",
                    &[&stay_id, &account_id],
                )
                .await
                .map_err(|e| pg_err("cancel_temp_stay", e))?;
            Ok(rows > 0)
        })
    }

    fn create_govbr_oauth_state<'a>(
        &'a self,
        return_to: &'a str,
    ) -> BoxFuture<'a, StoreResult<GovBrOAuthState>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            let _ = pg_purge_expired_identity_records(&id_client).await;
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

            id_client
                .execute(
                    "INSERT INTO govbr_oauth_states (
                        state, nonce, pkce_verifier, return_to, expires_at, consumed_at, created_at
                    ) VALUES ($1, $2, $3, $4, $5, NULL, $6)",
                    &[&state, &nonce, &pkce_verifier, &clean_return, &expires_at, &now_str],
                )
                .await
                .map_err(|e| pg_err("create_govbr_state", e))?;

            Ok(GovBrOAuthState {
                state,
                nonce,
                pkce_verifier,
                pkce_challenge,
                return_to: clean_return,
            })
        })
    }

    fn consume_govbr_oauth_state<'a>(
        &'a self,
        state: &'a str,
    ) -> BoxFuture<'a, StoreResult<(String, String, String)>> {
        Box::pin(async move {
            let clean_state = state.trim();
            if clean_state.is_empty() {
                return Err(StoreError::Auth {
                    status: 400,
                    message: String::from("Parâmetro state do Gov.br ausente."),
                });
            }
            let id_client = self.id_client().await?;
            let row = id_client
                .query_opt(
                    "SELECT nonce, pkce_verifier, return_to, expires_at, consumed_at
                     FROM govbr_oauth_states WHERE state = $1",
                    &[&clean_state],
                )
                .await
                .map_err(|e| pg_err("consume_govbr_state_select", e))?;
            let Some(r) = row else {
                return Err(StoreError::Auth {
                    status: 400,
                    message: String::from("Estado OAuth do Gov.br inválido ou inexistente."),
                });
            };
            let nonce: String = r.get(0);
            let pkce_verifier: String = r.get(1);
            let return_to: String = r.get(2);
            let expires_at: String = r.get(3);
            let consumed_at: Option<String> = r.get(4);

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
            id_client
                .execute(
                    "UPDATE govbr_oauth_states SET consumed_at = $1 WHERE state = $2",
                    &[&now_str, &clean_state],
                )
                .await
                .map_err(|e| pg_err("consume_govbr_state_upd", e))?;
            Ok((nonce, pkce_verifier, return_to))
        })
    }

    fn resolve_or_prepare_govbr_login<'a>(
        &'a self,
        claims: GovBrClaimsInput,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<GovBrLoginOutcome>> {
        Box::pin(async move {
            let raw_cpf = RawCpf::parse(&claims.cpf_raw)?;
            let legacy_hmac = raw_cpf.to_hmac_hash(secret_salt);
            let cpf_masked = raw_cpf.to_masked().as_str().to_owned();
            let cpf_hash =
                derive_cpf_lookup_argon2id_async(raw_cpf, secret_salt.to_owned()).await?;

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

            let id_client = self.id_client().await?;
            let _ = pg_purge_expired_identity_records(&id_client).await;
            let leg_str = legacy_hmac.as_str();
            let sql = format!(
                "SELECT {CITIZEN_ACCOUNT_COLS} FROM citizen_accounts
                 WHERE govbr_sub = $1 OR cpf_hash = $2 OR cpf_hash = $3
                 LIMIT 1"
            );
            let existing = id_client
                .query_opt(&sql, &[&clean_sub, &cpf_hash, &leg_str])
                .await
                .map_err(|e| pg_err("govbr_login_lookup", e))?
                .as_ref()
                .map(row_to_pg_account);

            let now_str = utc_now_iso();
            if let Some(acc) = existing {
                if acc.email.is_none()
                    && let (Some(em_norm), Some(em_hash), Some(em_mask)) = (
                        email_norm.as_deref(),
                        email_hash_opt.as_deref(),
                        email_masked_opt.as_deref(),
                    )
                    && pg_ensure_email_available(&id_client, em_hash, Some(&acc.id))
                        .await
                        .is_ok()
                {
                    let ev_i32 = i32::from(claims.email_verified);
                    let stored_em = match self.identity_at_rest_key {
                        Some(ref k) => encrypt_identity_pii_value(
                            k,
                            &format!("citizen_accounts:{}:email", acc.id),
                            em_norm,
                        ),
                        None => em_norm.to_owned(),
                    };
                    id_client
                        .execute(
                            "UPDATE citizen_accounts
                             SET email = $1,
                                 email_hash = $2,
                                 email_masked = $3,
                                 email_verified = $4,
                                 two_factor_email_enabled = 1
                             WHERE id = $5",
                            &[&stored_em, &em_hash, &em_mask, &ev_i32, &acc.id],
                        )
                        .await
                        .map_err(|e| pg_err("govbr_login_set_email", e))?;
                }

                id_client
                    .execute(
                        "UPDATE citizen_accounts
                         SET cpf_hash = $1,
                             govbr_sub = $2,
                             govbr_level = COALESCE($3, govbr_level),
                             govbr_linked_at = COALESCE(govbr_linked_at, $4),
                             updated_at = $4
                         WHERE id = $5",
                        &[&cpf_hash, &clean_sub, &clean_level, &now_str, &acc.id],
                    )
                    .await
                    .map_err(|e| pg_err("govbr_login_link", e))?;

                let ref_sql = format!(
                    "SELECT {CITIZEN_ACCOUNT_COLS} FROM citizen_accounts WHERE id = $1"
                );
                let refreshed = id_client
                    .query_one(&ref_sql, &[&acc.id])
                    .await
                    .map_err(|e| pg_err("govbr_login_refresh", e))?;
                let mut refreshed_acc = row_to_pg_account(&refreshed);
                decrypt_citizen_account_pii(&mut refreshed_acc, self.identity_at_rest_key.as_ref())?;
                return Ok(GovBrLoginOutcome::Authenticated(Box::new(refreshed_acc)));
            }

            let pending_token = generate_session_token();
            let token_hash = sha256_hex(pending_token.as_bytes());
            let expires_at = (Utc::now() + Duration::seconds(GOVBR_PENDING_TTL_SECS))
                .format("%Y-%m-%dT%H:%M:%S+00:00")
                .to_string();
            let ev_i32 = i32::from(claims.email_verified);

            id_client
                .execute(
                    "INSERT INTO govbr_pending_signups (
                        token_hash, cpf_hash, cpf_masked, govbr_sub, govbr_level,
                        display_name, email, email_hash, email_masked, email_verified,
                        expires_at, consumed_at, created_at
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NULL, $12)",
                    &[
                        &token_hash,
                        &cpf_hash,
                        &cpf_masked,
                        &clean_sub,
                        &clean_level,
                        &display_name,
                        &email_norm,
                        &email_hash_opt,
                        &email_masked_opt,
                        &ev_i32,
                        &expires_at,
                        &now_str,
                    ],
                )
                .await
                .map_err(|e| pg_err("govbr_login_pending_insert", e))?;

            Ok(GovBrLoginOutcome::PendingRegistration {
                pending_token,
                cpf_masked,
                display_name,
                email: email_norm,
                email_masked: email_masked_opt,
                email_verified: claims.email_verified,
                govbr_level: clean_level,
            })
        })
    }

    fn get_govbr_pending_signup_preview<'a>(
        &'a self,
        pending_token: &'a str,
    ) -> BoxFuture<'a, StoreResult<Value>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            let token_hash = sha256_hex(pending_token.trim().as_bytes());
            let row = id_client
                .query_opt(
                    "SELECT cpf_masked, govbr_level, display_name,
                            email, email_masked, email_verified, expires_at, consumed_at
                     FROM govbr_pending_signups WHERE token_hash = $1",
                    &[&token_hash],
                )
                .await
                .map_err(|e| pg_err("govbr_preview_select", e))?;
            let Some(r) = row else {
                return Err(StoreError::Auth {
                    status: 404,
                    message: String::from("Token de pré-cadastro Gov.br não encontrado."),
                });
            };
            let cpf_masked: String = r.get(0);
            let govbr_level: Option<String> = r.get(1);
            let display_name: String = r.get(2);
            let email: Option<String> = r.get(3);
            let email_masked: Option<String> = r.get(4);
            let email_verified: bool = r.get::<_, i32>(5) != 0;
            let expires_at: String = r.get(6);
            let consumed_at: Option<String> = r.get(7);

            if consumed_at.is_some() || expires_at <= utc_now_iso() {
                return Err(StoreError::Auth {
                    status: 410,
                    message: String::from(
                        "Pré-cadastro Gov.br expirado ou já concluído. Entre novamente.",
                    ),
                });
            }
            Ok(json!({
                "cpf_masked": cpf_masked,
                "govbr_level": govbr_level,
                "display_name": display_name,
                "email": email,
                "email_masked": email_masked,
                "email_verified": email_verified,
                "expires_at": expires_at,
            }))
        })
    }

    fn complete_govbr_registration<'a>(
        &'a self,
        input: CompleteGovBrRegistrationInput,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, String, String)>> {
        Box::pin(async move {
            let id_client = self.id_client().await?;
            let pub_client = self.pub_client().await?;
            let token_hash = sha256_hex(input.pending_token.trim().as_bytes());
            let row = id_client
                .query_opt(
                    "SELECT cpf_hash, cpf_masked, govbr_sub, govbr_level, display_name,
                            email, email_masked, email_verified, expires_at, consumed_at
                     FROM govbr_pending_signups WHERE token_hash = $1",
                    &[&token_hash],
                )
                .await
                .map_err(|e| pg_err("complete_govbr_select", e))?;
            let Some(r) = row else {
                return Err(StoreError::Auth {
                    status: 404,
                    message: String::from("Token de pré-cadastro Gov.br não encontrado."),
                });
            };
            let cpf_hash: String = r.get(0);
            let cpf_masked: String = r.get(1);
            let govbr_sub: String = r.get(2);
            let govbr_level: Option<String> = r.get(3);
            let pending_name: String = r.get(4);
            let pending_email: Option<String> = r.get(5);
            let pending_email_verified: bool = r.get::<_, i32>(7) != 0;
            let expires_at: String = r.get(8);
            let consumed_at: Option<String> = r.get(9);

            let now_str = utc_now_iso();
            if consumed_at.is_some() || expires_at <= now_str {
                return Err(StoreError::Auth {
                    status: 410,
                    message: String::from(
                        "Pré-cadastro Gov.br expirado ou já concluído. Entre novamente.",
                    ),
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
            let consent_version =
                normalize_lgpd_consent_version(input.lgpd_consent_version.as_deref())?;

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
                    message: String::from(
                        "Informe um nome ou apelido com pelo menos 2 caracteres.",
                    ),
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
                        pg_ensure_email_available(&id_client, &eh, None).await?;
                        let verified = pending_email.as_deref() == Some(norm.as_str())
                            && pending_email_verified;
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
                let ft = pg_validate_reference_facility(&pub_client, fac_id).await?;
                if resolved_terr_id.as_deref().unwrap_or("").is_empty() {
                    resolved_terr_id = Some(ft);
                }
            }

            let (home_territory_id, home_rpa_id, canonical_nb) = pg_resolve_address_to_territory(
                &pub_client,
                &input.address_neighborhood,
                resolved_terr_id.as_deref(),
            )
            .await?;

            let dup_cpf = id_client
                .query_opt(
                    "SELECT id FROM citizen_accounts WHERE cpf_hash = $1 OR govbr_sub = $2",
                    &[&cpf_hash, &govbr_sub],
                )
                .await
                .map_err(|e| pg_err("complete_govbr_dup", e))?;
            if dup_cpf.is_some() {
                return Err(StoreError::Auth {
                    status: 409,
                    message: String::from("Este CPF ou Gov.br já possui cadastro no Capiba."),
                });
            }

            let (derived_city, derived_uf) =
                pg_derive_city_and_uf(&pub_client, &home_territory_id).await?;
            drop(pub_client);
            drop(id_client);

            let internal_pw = generate_random_b64url(32);
            let pw_hash = hash_password_argon2id_async(internal_pw).await?;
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
            let id_client = self.id_client().await?;
            id_client
                .execute(
                    "UPDATE govbr_pending_signups SET consumed_at = $1 WHERE token_hash = $2 AND consumed_at IS NULL",
                    &[&now_str, &token_hash],
                )
                .await
                .map_err(|e| pg_err("complete_govbr_consume", e))?;

            let ev_i32 = i32::from(email_verified_flag);
            let two_fa_i32 = i32::from(email_norm.is_some());
            let key_opt = self.identity_at_rest_key.as_ref();
            let enc_str = |col: &str, val: &str| match key_opt {
                Some(k) => encrypt_identity_pii_value(
                    k,
                    &format!("citizen_accounts:{account_id}:{col}"),
                    val,
                ),
                None => val.to_owned(),
            };
            let stored_name = enc_str("display_name", &final_name);
            let stored_email = email_norm.as_deref().map(|v| enc_str("email", v));
            let stored_cep = cep_norm.as_deref().map(|v| enc_str("cep", v));
            let stored_nb = enc_str("address_neighborhood", &canonical_nb);
            let stored_city = enc_str("address_city", &city_owned);
            let stored_uf = enc_str("address_state", &uf);
            let stored_role = exposure
                .role
                .as_deref()
                .map(|v| enc_str("public_exposure_role", v));
            let stored_org = exposure
                .org
                .as_deref()
                .map(|v| enc_str("public_exposure_org", v));
            id_client
                .execute(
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
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, NULL, $29, $30)",
                    &[
                        &account_id,
                        &cpf_hash,
                        &cpf_masked,
                        &stored_name,
                        &stored_email,
                        &email_hash_opt,
                        &email_masked_opt,
                        &ev_i32,
                        &two_fa_i32,
                        &govbr_sub,
                        &govbr_level,
                        &now_str,
                        &pw_hash,
                        &input.housing_status,
                        &stored_cep,
                        &stored_nb,
                        &stored_city,
                        &stored_uf,
                        &addr_hash,
                        &input.reference_facility_id,
                        &home_territory_id,
                        &home_rpa_id,
                        &exposure.status,
                        &stored_role,
                        &stored_org,
                        &exposure.relationship,
                        &consent_version,
                        &now_str,
                        &now_str,
                        &now_str,
                    ],
                )
                .await
                .map_err(|e| pg_err("complete_govbr_insert", e))?;

            let (token, sess_expires_at) = pg_create_session(&id_client, &account_id).await?;
            let acc_sql =
                format!("SELECT {CITIZEN_ACCOUNT_COLS} FROM citizen_accounts WHERE id = $1");
            let acc_row = id_client
                .query_one(&acc_sql, &[&account_id])
                .await
                .map_err(|e| pg_err("complete_govbr_reload", e))?;
            let mut acc = row_to_pg_account(&acc_row);
            decrypt_citizen_account_pii(&mut acc, key_opt)?;
            Ok((acc, token, sess_expires_at))
        })
    }
}
