//! Contas cidadãs (CPF único via HMAC + Argon2id), inclusão habitacional, estadias temporárias e Gov.br OIDC.

use capiba_core::cpf::{RawCpf, hash_address, normalize_cep, normalize_pt_ascii};
use capiba_core::sha256::sha256_hex;
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::env_file::{EnvSource, get_env_var};
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::utc_now_iso;
use crate::pqc::{hash_password_argon2id, verify_password_argon2id};
use crate::routing_repo::get_territory_ancestry;

pub const SESSION_TTL_DAYS: i64 = 14;
pub const MAX_TEMP_STAY_DAYS: i64 = 90;
pub const DEFAULT_PROFILE_UPDATES_MAX: u32 = 2;
pub const DEFAULT_PROFILE_UPDATES_WINDOW_DAYS: u32 = 30;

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
    pub housing_status: Option<String>,
    pub cep: Option<String>,
    pub address_street: Option<String>,
    pub address_neighborhood: Option<String>,
    pub address_city: Option<String>,
    pub address_state: Option<String>,
    pub territory_id: Option<String>,
    pub reference_facility_id: Option<String>,
    pub clear_reference_facility: bool,
    pub current_password: Option<String>,
    pub new_password: Option<String>,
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
    pub housing_status: String,
    pub cep: Option<String>,
    pub address_neighborhood: String,
    pub address_city: String,
    pub address_state: String,
    pub reference_facility_id: Option<String>,
    pub home_territory_id: String,
    pub home_rpa_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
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

#[derive(Debug, Clone)]
pub struct RegisterCitizenInput {
    pub cpf_raw: String,
    pub password: String,
    pub display_name: String,
    pub housing_status: String,
    pub cep: Option<String>,
    pub address_street: Option<String>,
    pub address_neighborhood: String,
    pub address_city: String,
    pub address_state: String,
    pub territory_id: Option<String>,
    pub reference_facility_id: Option<String>,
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

fn generate_session_token() -> String {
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

fn row_to_account(r: &rusqlite::Row<'_>) -> rusqlite::Result<CitizenAccount> {
    Ok(CitizenAccount {
        id: r.get("id")?,
        cpf_masked: r.get("cpf_masked")?,
        display_name: r.get("display_name")?,
        housing_status: r.get("housing_status")?,
        cep: r.get("cep")?,
        address_neighborhood: r.get("address_neighborhood")?,
        address_city: r.get("address_city")?,
        address_state: r.get("address_state")?,
        reference_facility_id: r.get("reference_facility_id")?,
        home_territory_id: r.get("home_territory_id")?,
        home_rpa_id: r.get("home_rpa_id")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

pub fn register_citizen(
    conn: &Connection,
    input: RegisterCitizenInput,
    secret_salt: &str,
) -> StoreResult<(CitizenAccount, String, String)> {
    // RawCpf é opaco: valida módulo 11 e jamais pode ser logado ou serializado!
    let raw_cpf = RawCpf::parse(&input.cpf_raw)?;
    let cpf_hash = raw_cpf.to_hmac_hash(secret_salt);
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

    let clean_name = input.display_name.trim();
    if clean_name.chars().count() < 2 {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from("Informe um nome ou apelido com pelo menos 2 caracteres."),
        });
    }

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
        let fac_terr: Option<String> = conn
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
        conn,
        &input.address_neighborhood,
        resolved_terr_id.as_deref(),
    )?;

    let dup: Option<String> = conn
        .query_row(
            "SELECT id FROM citizen_accounts WHERE cpf_hash = ?1",
            [cpf_hash.as_str()],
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
    let (derived_city, derived_uf) = derive_city_and_uf_from_territory(conn, &home_territory_id)?;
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

    conn.execute(
        "INSERT INTO citizen_accounts (
            id, cpf_hash, cpf_masked, display_name, password_hash,
            housing_status, cep, address_neighborhood, address_city, address_state,
            address_hash, reference_facility_id, home_territory_id, home_rpa_id,
            created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            account_id,
            cpf_hash.as_str(),
            cpf_masked.as_str(),
            clean_name,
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
            now_str,
            now_str
        ],
    )?;

    let (token, expires_at) = create_session(conn, &account_id)?;
    let account = conn.query_row(
        "SELECT * FROM citizen_accounts WHERE id = ?1",
        [&account_id],
        row_to_account,
    )?;
    Ok((account, token, expires_at))
}

pub fn authenticate_citizen(
    conn: &Connection,
    cpf_raw: &str,
    password: &str,
    secret_salt: &str,
) -> StoreResult<(CitizenAccount, String, String)> {
    let raw_cpf = RawCpf::parse(cpf_raw)?;
    let cpf_hash = raw_cpf.to_hmac_hash(secret_salt);

    let row: Option<(CitizenAccount, String)> = conn
        .query_row(
            "SELECT * FROM citizen_accounts WHERE cpf_hash = ?1",
            [cpf_hash.as_str()],
            |r| Ok((row_to_account(r)?, r.get::<_, String>("password_hash")?)),
        )
        .optional()?;

    let Some((account, stored_pw)) = row else {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("CPF ou senha inválidos."),
        });
    };

    if !verify_password_argon2id(password, &stored_pw) {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("CPF ou senha inválidos."),
        });
    }

    let (token, expires_at) = create_session(conn, &account.id)?;
    Ok((account, token, expires_at))
}

pub fn get_citizen_by_token(
    conn: &Connection,
    raw_token: &str,
) -> StoreResult<Option<CitizenAccount>> {
    if raw_token.is_empty() {
        return Ok(None);
    }
    let now_str = utc_now_iso();
    let token_hash = sha256_hex(raw_token.as_bytes());
    let acc = conn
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

pub fn revoke_session(conn: &Connection, raw_token: &str) -> StoreResult<bool> {
    let token_hash = sha256_hex(raw_token.as_bytes());
    let rows = conn.execute(
        "DELETE FROM citizen_sessions WHERE token_hash = ?1",
        [token_hash],
    )?;
    Ok(rows > 0)
}

pub fn create_temporary_stay(
    conn: &Connection,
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

    let terr_name: Option<String> = conn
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
    let rpa_id = find_rpa_for_territory(conn, territory_id)?;

    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let expires_at = (now + Duration::days(duration_days))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let stay_id = Uuid::new_v4().to_string();

    conn.execute(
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
    conn: &Connection,
    account_id: &str,
) -> StoreResult<Vec<TemporaryStayOut>> {
    let now_str = utc_now_iso();
    let mut stmt = conn.prepare(
        "SELECT s.id, s.territory_id, t.name, s.rpa_id, s.stay_reason,
                s.cep, s.starts_at, s.expires_at, s.active
         FROM citizen_temporary_stays s
         LEFT JOIN territories t ON t.id = s.territory_id
         WHERE s.account_id = ?1 AND s.active = 1 AND s.expires_at > ?2
         ORDER BY s.expires_at DESC",
    )?;
    let rows = stmt
        .query_map(params![account_id, now_str], |r| {
            Ok(TemporaryStayOut {
                id: r.get(0)?,
                territory_id: r.get(1)?,
                territory_name: r.get(2)?,
                rpa_id: r.get(3)?,
                stay_reason: r.get(4)?,
                cep: r.get(5)?,
                starts_at: r.get(6)?,
                expires_at: r.get(7)?,
                active: r.get::<_, i64>(8)? != 0,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn cancel_temporary_stay(
    conn: &Connection,
    account_id: &str,
    stay_id: &str,
) -> StoreResult<bool> {
    let rows = conn.execute(
        "UPDATE citizen_temporary_stays SET active = 0
         WHERE id = ?1 AND account_id = ?2 AND active = 1",
        params![stay_id, account_id],
    )?;
    Ok(rows > 0)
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

    let used_in_window = u32::try_from(timestamps.len()).unwrap_or(u32::MAX);
    if policy.max_updates == 0 {
        return Ok(ProfileUpdateQuota {
            max_updates: 0,
            window_days,
            used_in_window,
            remaining: None,
            allowed_now: true,
            next_available_at: None,
            last_updated_at,
        });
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

    Ok(ProfileUpdateQuota {
        max_updates: policy.max_updates,
        window_days,
        used_in_window,
        remaining: Some(remaining),
        allowed_now,
        next_available_at,
        last_updated_at,
    })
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
    conn: &Connection,
    account_id: &str,
    input: UpdateCitizenProfileInput,
    secret_salt: &str,
    policy: ProfileUpdatePolicy,
) -> StoreResult<(CitizenAccount, ProfileUpdateQuota)> {
    let row: Option<(CitizenAccount, String, Option<String>)> = conn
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
        fac_fallback_territory = Some(validate_reference_facility(conn, fac_id)?);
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
                resolve_address_to_territory(conn, &nb_query, terr_target.as_deref())?;
            let (derived_city, derived_uf) = derive_city_and_uf_from_territory(conn, &home_terr)?;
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

    if changed_fields.is_empty() {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from("Nenhuma alteração detectada no cadastro."),
        });
    }

    let quota = get_profile_update_quota(conn, account_id, policy)?;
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
    conn.execute(
        "UPDATE citizen_accounts
         SET display_name = ?1,
             password_hash = ?2,
             housing_status = ?3,
             cep = ?4,
             address_neighborhood = ?5,
             address_city = ?6,
             address_state = ?7,
             address_hash = ?8,
             reference_facility_id = ?9,
             home_territory_id = ?10,
             home_rpa_id = ?11,
             updated_at = ?12
         WHERE id = ?13",
        params![
            next_name,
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
            now_str,
            account_id
        ],
    )?;

    let update_id = Uuid::new_v4().to_string();
    let fields_json = json!(changed_fields).to_string();
    conn.execute(
        "INSERT INTO citizen_profile_updates (id, account_id, changed_fields_json, created_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![update_id, account_id, fields_json, now_str],
    )?;

    let updated_account = conn.query_row(
        "SELECT * FROM citizen_accounts WHERE id = ?1",
        [account_id],
        row_to_account,
    )?;
    let updated_quota = get_profile_update_quota(conn, account_id, policy)?;
    Ok((updated_account, updated_quota))
}

pub fn check_territory_eligibility(
    conn: &Connection,
    account: &CitizenAccount,
    target_territory_id: &str,
) -> StoreResult<EligibilityResult> {
    let target_anc = get_territory_ancestry(conn, target_territory_id)?;
    let home_anc = get_territory_ancestry(conn, &account.home_territory_id)?;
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

    let stays = list_active_temporary_stays(conn, &account.id)?;
    for stay in stays {
        let stay_anchor = stay.rpa_id.as_deref().unwrap_or(&stay.territory_id);
        let stay_anc = get_territory_ancestry(conn, &stay.territory_id)?;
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

pub fn build_citizen_profile_json(conn: &Connection, account: &CitizenAccount) -> StoreResult<Value> {
    build_citizen_profile_json_with_policy(conn, account, ProfileUpdatePolicy::from_env())
}

pub fn build_citizen_profile_json_with_policy(
    conn: &Connection,
    account: &CitizenAccount,
    policy: ProfileUpdatePolicy,
) -> StoreResult<Value> {
    let home_t: Option<(String, String, String)> = conn
        .query_row(
            "SELECT id, name, level FROM territories WHERE id = ?1",
            [&account.home_territory_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let home_rpa: Option<(String, String, String)> = match account.home_rpa_id.as_deref() {
        Some(rid) => conn
            .query_row(
                "SELECT id, name, level FROM territories WHERE id = ?1",
                [rid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?,
        None => None,
    };

    let stays = list_active_temporary_stays(conn, &account.id)?;
    let quota = get_profile_update_quota(conn, &account.id, policy)?;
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

    for st in &stays {
        let anchor_id = st.rpa_id.as_deref().unwrap_or(&st.territory_id);
        if !seen.iter().any(|s| s == anchor_id) {
            seen.push(String::from(anchor_id));
            let anchor_name: Option<String> = conn
                .query_row(
                    "SELECT name FROM territories WHERE id = ?1",
                    [anchor_id],
                    |r| r.get(0),
                )
                .optional()?;
            eligible_regions.push(json!({
                "territory_id": anchor_id,
                "name": anchor_name.or_else(|| st.territory_name.clone()).unwrap_or_else(|| String::from(anchor_id)),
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

    Ok(json!({
        "id": account.id,
        "cpf_masked": account.cpf_masked,
        "display_name": account.display_name,
        "housing_status": account.housing_status,
        "housing_status_label": housing_status_label(&account.housing_status),
        "cep": account.cep,
        "address_neighborhood": account.address_neighborhood,
        "address_city": account.address_city,
        "address_state": account.address_state,
        "reference_facility_id": account.reference_facility_id,
        "home_territory": home_t.map(|(id, name, level)| json!({"id": id, "name": name, "level": level})),
        "home_rpa": home_rpa.map(|(id, name, level)| json!({"id": id, "name": name, "level": level})),
        "eligible_regions": eligible_regions,
        "active_temporary_stays": stays_json,
        "profile_update_quota": quota,
        "created_at": account.created_at,
        "updated_at": account.updated_at,
    }))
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
    use crate::db::{init_schema, open_connection};

    fn setup_db_with_territories() -> Connection {
        let conn = open_connection(std::path::Path::new(":memory:")).expect("mem db");
        init_schema(&conn).expect("schema");
        conn.execute(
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
        conn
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
        let conn = setup_db_with_territories();
        let salt = "test-salt-quota";
        let (acc, _, _) = register_citizen(
            &conn,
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
            &conn,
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
            get_profile_update_quota(&conn, &acc.id, policy)
                .expect("quota")
                .used_in_window,
            0
        );

        // 1. Primeira atualização (nome)
        let (acc1, q1) = update_citizen_profile(
            &conn,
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
            &conn,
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

        authenticate_citizen(&conn, "52998224725", "nova-senha-123", salt).expect("new pw login");

        // 3. Terceira tentativa bloqueada com HTTP 429
        let blocked = update_citizen_profile(
            &conn,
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
            &conn,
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
        conn.execute(
            "UPDATE citizen_profile_updates SET created_at = ?1 WHERE account_id = ?2",
            params![old_ts, acc.id],
        )
        .expect("age records");
        let q_fresh = get_profile_update_quota(&conn, &acc.id, policy).expect("fresh quota");
        assert_eq!(q_fresh.used_in_window, 0);
        assert_eq!(q_fresh.remaining, Some(2));
        assert!(q_fresh.allowed_now);
    }
}
