//! Institutional-mediated algedonic signal submission and entity profile queries.

#[cfg(feature = "sqlite")]
use capiba_core::algedonia::{
    AlgedoniaConfig, InstitutionalSourceClaim, MEDIATED_RATE_LIMIT_MAX_SIGNALS,
    MEDIATED_RATE_LIMIT_WINDOW_MINUTES, MediatedEntityKind, classify_institutional_kind,
    compute_algedonic_score_x100, evaluate_qualified_collective_mediation,
};
#[cfg(feature = "sqlite")]
use capiba_core::privacy::sanitize_signal_text;
#[cfg(feature = "sqlite")]
use capiba_core::sha256::sha256_hex;
#[cfg(feature = "sqlite")]
use chrono::{Duration, Utc};
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
#[cfg(feature = "sqlite")]
use serde_json::{Value, json};
#[cfg(feature = "sqlite")]
use uuid::Uuid;

use super::SubmitSignalInput;
#[cfg(feature = "sqlite")]
use super::{
    ContractSubjectTargetInput, SignalReceiptOut, extract_entity_pubkeys_hex,
    generate_protocol_code, resolve_municipality_id_sqlite, select_primary_authority,
};
#[cfg(feature = "sqlite")]
use crate::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use crate::ledger_repo::append_event;
#[cfg(feature = "sqlite")]
use crate::routing_repo::{
    infer_dimensions_from_facility, initial_target_status,
    resolve_matrix_targets,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediatedEntityProfileOut {
    pub entity_id: String,
    pub name: String,
    pub territory_id: String,
    pub municipality_id: String,
    pub entity_kind: String,
    pub is_community_org: bool,
    pub verified_active: bool,
    pub pubkeys_hex: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct MediatedSignalInput {
    pub submit: SubmitSignalInput,
    pub mediated_entity_id: String,
    pub mediated_entity_kind: String,
    pub mediated_municipality_id: String,
    pub actor_pubkey_hex: String,
    pub is_community_org: bool,
}


#[cfg(feature = "sqlite")]
pub fn get_mediated_entity_profile(
    conn: &Connection,
    entity_id: &str,
) -> StoreResult<Option<MediatedEntityProfileOut>> {
    let clean_id = entity_id.trim();
    if clean_id.is_empty() {
        return Ok(None);
    }
    if let Some((id, name, tid, org_type, ver_status, pem_opt, contact_raw)) = conn
        .query_row(
            "SELECT id, name, territory_id, org_type, verification_status, public_key_pem, contact_public_json
             FROM community_orgs WHERE id = ?1",
            [clean_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                ))
            },
        )
        .optional()?
    {
        let rehab_phase: Option<String> = conn
            .query_row(
                "SELECT phase FROM community_org_rehab_states WHERE org_id = ?1",
                [&id],
                |r| r.get(0),
            )
            .optional()?;
        let verified_active =
            ver_status == "verified" && rehab_phase.as_deref() != Some("quarantined");
        let contact_json: Value = serde_json::from_str(&contact_raw).unwrap_or_else(|_| json!({}));
        let pubkeys_hex = extract_entity_pubkeys_hex(pem_opt.as_deref(), &contact_json);
        let kind = classify_institutional_kind(Some(&org_type), &id, &name);
        if kind == MediatedEntityKind::RegulatoryBody {
            return Ok(None);
        }
        let municipality_id = resolve_municipality_id_sqlite(conn, &tid)?;
        return Ok(Some(MediatedEntityProfileOut {
            entity_id: id,
            name,
            territory_id: tid,
            municipality_id,
            entity_kind: String::from(kind.as_str()),
            is_community_org: true,
            verified_active,
            pubkeys_hex,
        }));
    }

    if let Some((id, name, unit_kind, active_i, channels_raw)) = conn
        .query_row(
            "SELECT id, name, unit_kind, active, official_channels_json
             FROM authority_units WHERE id = ?1",
            [clean_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                ))
            },
        )
        .optional()?
    {
        let hint = if unit_kind == "rights_or_policy_council" {
            "policy_council"
        } else {
            unit_kind.as_str()
        };
        let kind = classify_institutional_kind(Some(hint), &id, &name);
        if !matches!(
            kind,
            MediatedEntityKind::Suas
                | MediatedEntityKind::ConselhoTutelar
                | MediatedEntityKind::ExternalGuarantor
                | MediatedEntityKind::PolicyCouncil
        ) {
            return Ok(None);
        }
        let tid: Option<String> = conn
            .query_row(
                "SELECT territory_id FROM authority_territories WHERE authority_unit_id = ?1 LIMIT 1",
                [&id],
                |r| r.get(0),
            )
            .optional()?;
        let territory_id = tid.unwrap_or_default();
        let municipality_id = if territory_id.is_empty() {
            String::new()
        } else {
            resolve_municipality_id_sqlite(conn, &territory_id)?
        };
        let channels_json: Value = serde_json::from_str(&channels_raw).unwrap_or_else(|_| json!({}));
        let pubkeys_hex = extract_entity_pubkeys_hex(None, &channels_json);
        return Ok(Some(MediatedEntityProfileOut {
            entity_id: id,
            name,
            territory_id,
            municipality_id,
            entity_kind: String::from(kind.as_str()),
            is_community_org: false,
            verified_active: active_i != 0,
            pubkeys_hex,
        }));
    }

    Ok(None)
}

#[cfg(feature = "sqlite")]
pub(crate) fn entity_covers_signal_territory_sqlite(
    conn: &Connection,
    profile: &MediatedEntityProfileOut,
    signal_territory_id: &str,
) -> StoreResult<bool> {
    if profile.territory_id == signal_territory_id {
        return Ok(true);
    }
    let sig_mun = resolve_municipality_id_sqlite(conn, signal_territory_id)?;
    if !profile.municipality_id.is_empty() && profile.municipality_id == sig_mun {
        return Ok(true);
    }
    let sig_ancestry = crate::routing_repo::get_territory_ancestry(conn, signal_territory_id)?;
    Ok(sig_ancestry.iter().any(|a| a == &profile.territory_id))
}

#[cfg(feature = "sqlite")]
pub(crate) fn load_signal_institutional_claims_sqlite(
    conn: &Connection,
    signal_id: &str,
) -> StoreResult<Vec<InstitutionalSourceClaim>> {
    let mut claims = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT event_type, payload_json
         FROM audit_ledger
         WHERE entity_id = ?1
           AND event_type IN ('mediated_signal_created', 'signal_corroborated')
         ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map([signal_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (_ev_type, raw_json) = row?;
        let Ok(val) = serde_json::from_str::<Value>(&raw_json) else {
            continue;
        };
        if let Some(eid) = val.get("mediated_entity_id").and_then(Value::as_str)
            && !eid.trim().is_empty()
        {
            let kind = val
                .get("mediated_entity_kind")
                .and_then(Value::as_str)
                .and_then(MediatedEntityKind::parse)
                .unwrap_or(MediatedEntityKind::Osc);
            let mun = val
                .get("mediated_municipality_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            claims.push(InstitutionalSourceClaim {
                entity_id: eid.to_owned(),
                kind,
                municipality_id: mun,
            });
        } else if let Some(oid) = val.get("community_org_id").and_then(Value::as_str)
            && !oid.trim().is_empty()
            && let Some(prof) = get_mediated_entity_profile(conn, oid)?
        {
            let kind = MediatedEntityKind::parse(&prof.entity_kind)
                .unwrap_or(MediatedEntityKind::Osc);
            claims.push(InstitutionalSourceClaim {
                entity_id: prof.entity_id,
                kind,
                municipality_id: prof.municipality_id,
            });
        }
    }
    Ok(claims)
}

#[cfg(feature = "sqlite")]
pub fn submit_mediated_signal(
    conn: &mut Connection,
    input: &MediatedSignalInput,
    cfg: Option<AlgedoniaConfig>,
) -> StoreResult<SignalReceiptOut> {
    let cfg = cfg.unwrap_or_default();
    let clean_summary = sanitize_signal_text(&input.submit.summary)?;

    if !(1..=5).contains(&input.submit.severity) {
        return Err(StoreError::BadRequest(String::from(
            "severity deve estar entre 1 e 5.",
        )));
    }
    if !matches!(
        input.submit.location_verification_status.as_str(),
        "not_provided" | "gps_matched" | "gps_outside_target"
    ) {
        return Err(StoreError::BadRequest(String::from(
            "location_verification_status inválido.",
        )));
    }
    let Some(entity_kind) = MediatedEntityKind::parse(&input.mediated_entity_kind) else {
        return Err(StoreError::BadRequest(String::from(
            "mediated_entity_kind inválido: esperado 'osc', 'suas', 'conselho_tutelar', 'policy_council' ou 'external_guarantor'.",
        )));
    };
    if entity_kind == MediatedEntityKind::RegulatoryBody {
        return Err(StoreError::BadRequest(String::from(
            "Entidade reguladora (regulatory_body) não é elegível para mediação institucional nem como garantidor externo.",
        )));
    }

    let tx = conn.transaction()?;
    let Some(profile) = get_mediated_entity_profile(&tx, &input.mediated_entity_id)? else {
        return Err(StoreError::NotFound(format!(
            "Entidade mediadora inexistente ou não elegível: {}",
            input.mediated_entity_id
        )));
    };
    if !profile.verified_active {
        return Err(StoreError::Auth {
            status: 403,
            message: format!(
                "Entidade mediadora '{}' não está ativa/verificada.",
                input.mediated_entity_id
            ),
        });
    }
    if !entity_covers_signal_territory_sqlite(&tx, &profile, &input.submit.territory_id)? {
        return Err(StoreError::Auth {
            status: 403,
            message: format!(
                "Entidade mediadora '{}' não cobre o território '{}'.",
                input.mediated_entity_id, input.submit.territory_id
            ),
        });
    }

    let now = Utc::now();
    let window_start = (now - Duration::minutes(MEDIATED_RATE_LIMIT_WINDOW_MINUTES))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let recent_count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM audit_ledger
         WHERE event_type = 'mediated_signal_created'
           AND created_at >= ?1
           AND json_extract(payload_json, '$.mediated_entity_id') = ?2",
        params![window_start, profile.entity_id],
        |r| r.get(0),
    )?;
    if recent_count >= MEDIATED_RATE_LIMIT_MAX_SIGNALS {
        return Err(StoreError::Auth {
            status: 429,
            message: format!(
                "Rate-limit excedido para entidade mediadora '{}': máximo de {} relatos em {} minutos.",
                profile.entity_id,
                MEDIATED_RATE_LIMIT_MAX_SIGNALS,
                MEDIATED_RATE_LIMIT_WINDOW_MINUTES
            ),
        });
    }

    let subj = super::normalize_target_subject_fields(
        &ContractSubjectTargetInput::default(),
        input.submit.facility_id.as_deref(),
    )?;
    let (domain_code, sphere, managing_auth_id) = infer_dimensions_from_facility(
        &tx,
        input.submit.facility_id.as_deref(),
        input.submit.policy_domain_code.as_deref(),
        input.submit.federative_sphere.as_deref(),
    )?;
    let targets = resolve_matrix_targets(
        &tx,
        &input.submit.territory_id,
        &domain_code,
        &input.submit.demand_nature,
        &sphere,
        managing_auth_id.as_deref(),
    )?;
    let primary_auth_id = select_primary_authority(&targets);

    let sla_days: i64 = tx
        .query_row(
            "SELECT sla_days FROM authority_units WHERE id = ?1",
            [&primary_auth_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(15);

    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let sla_due = (now + Duration::days(sla_days))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let eff_mun = if !input.mediated_municipality_id.trim().is_empty() {
        input.mediated_municipality_id.clone()
    } else {
        profile.municipality_id.clone()
    };
    let score_x100 =
        compute_algedonic_score_x100(input.submit.severity, 0, 1, 0, cfg.citizen_score_cap);
    let score = (score_x100 as f64) / 100.0;
    let initial_claims = [InstitutionalSourceClaim {
        entity_id: profile.entity_id.clone(),
        kind: entity_kind,
        municipality_id: eff_mun.clone(),
    }];
    let (trust_tier, suppress_vitrine) =
        evaluate_qualified_collective_mediation(&initial_claims, 0, score_x100, cfg);
    let (embargo_status, protective_embargo_until): (&str, Option<String>) =
        if input.submit.protective_mode || (trust_tier != "mediated_institutional" && suppress_vitrine) {
            (
                "embargoed_pending_guarantor",
                Some(
                    (now + Duration::hours(168))
                        .format("%Y-%m-%dT%H:%M:%S+00:00")
                        .to_string(),
                ),
            )
        } else {
            ("none", None)
        };

    let signal_id = input
        .submit
        .preassigned_signal_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let protocol_code = generate_protocol_code(now);
    let ext_code = input
        .submit
        .external_protocol_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let mut ext_channel = input
        .submit
        .external_protocol_channel
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    if ext_code.is_some() && ext_channel.is_none() {
        ext_channel = Some(String::from("outro"));
    }

    let reporter_hash = if input.submit.reporter_pseudonym_hash.trim().is_empty() {
        sha256_hex(
            format!("mediated:{}:{}", profile.entity_id, input.submit.territory_id).as_bytes(),
        )
    } else {
        input.submit.reporter_pseudonym_hash.clone()
    };

    tx.execute(
        "INSERT INTO algedonic_signals (
            id, protocol_code, territory_id, facility_id,
            policy_domain_code, demand_nature, federative_sphere,
            primary_authority_unit_id, current_escalation_stage,
            severity, summary, external_protocol_channel, external_protocol_code,
            location_verification_status, reporter_pseudonym_hash, reporter_pep_declared,
            author_corroborate_nullifier, author_attest_nullifier, trust_tier,
            algedonic_score_x100, embargo_status, protective_embargo_until,
            target_subject_kind, contract_id, contractor_id, contractor_cnpj,
            cnpj_root_8, concession_id,
            created_at, updated_at, sla_due_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, ?11, ?12, ?13, ?14, 0, NULL, NULL, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)",
        params![
            signal_id,
            protocol_code,
            input.submit.territory_id,
            input.submit.facility_id,
            domain_code,
            input.submit.demand_nature,
            sphere,
            primary_auth_id,
            input.submit.severity,
            clean_summary.as_str(),
            ext_channel,
            ext_code,
            input.submit.location_verification_status,
            reporter_hash,
            trust_tier,
            score_x100,
            embargo_status,
            protective_embargo_until,
            subj.target_subject_kind,
            subj.contract_id,
            subj.contractor_id,
            subj.contractor_cnpj,
            subj.cnpj_root_8,
            subj.concession_id,
            now_str,
            now_str,
            sla_due
        ],
    )?;

    for t in &targets {
        let st = initial_target_status(
            &t.raci_role,
            t.can_receive_direct_dispatch,
            t.activation_stage,
            1,
        );
        tx.execute(
            "INSERT INTO signal_authority_targets (
                id, signal_id, authority_unit_id, mandate_id, raci_role,
                activation_stage, assignment_origin, added_by_org_id,
                justification, status, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9, ?10, ?11)",
            params![
                Uuid::new_v4().to_string(),
                signal_id,
                t.authority_unit_id,
                t.mandate_id,
                t.raci_role,
                t.activation_stage,
                t.assignment_origin,
                t.justification,
                st,
                now_str,
                now_str
            ],
        )?;
    }

    let intake_auth_unit_id = if profile.is_community_org {
        primary_auth_id.clone()
    } else {
        profile.entity_id.clone()
    };
    let intake_org_id = profile.is_community_org.then_some(profile.entity_id.as_str());
    let intake_summary = format!(
        "Relato mediado ({}) por '{}' ({})",
        entity_kind.as_str(),
        profile.name,
        profile.entity_id
    );
    let summary_sha = sha256_hex(clean_summary.as_str().as_bytes());
    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES (?1, ?2, ?3, ?4, 'mediated_intake', 1, ?5, ?6, 0, ?7)",
        params![
            Uuid::new_v4().to_string(),
            signal_id,
            intake_auth_unit_id,
            intake_org_id,
            intake_summary,
            summary_sha,
            now_str
        ],
    )?;

    let entry = append_event(
        &tx,
        "mediated_signal_created",
        &signal_id,
        &json!({
            "protocol_code": protocol_code,
            "territory_id": input.submit.territory_id,
            "policy_domain_code": domain_code,
            "demand_nature": input.submit.demand_nature,
            "federative_sphere": sphere,
            "primary_authority_unit_id": primary_auth_id,
            "severity": input.submit.severity,
            "summary_hash": summary_sha,
            "trust_tier": trust_tier,
            "embargo_status": embargo_status,
            "protective_embargo_until": protective_embargo_until,
            "mediated_entity_id": profile.entity_id,
            "mediated_entity_kind": entity_kind.as_str(),
            "mediated_municipality_id": eff_mun,
            "actor_pubkey_hex": input.actor_pubkey_hex,
            "algedonic_score": score,
            "algedonic_score_x100": score_x100,
        }),
        Some(&now_str),
    )?;
    tx.commit()?;

    Ok(SignalReceiptOut {
        signal_id,
        protocol_code,
        trust_tier: String::from(trust_tier),
        algedonic_score: score,
        algedonic_score_x100: score_x100,
        primary_authority_unit_id: primary_auth_id,
        current_escalation_stage: 1,
        resolved_targets: targets,
        ledger_seq: entry.seq,
        entry_hash: entry.entry_hash,
        created_at: entry.created_at,
        reporter_pep_declared: false,
        carcara_collected: false,
        carcara_verbal_consent: false,
        burst_review_kind: None,
    })
}

