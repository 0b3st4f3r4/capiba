#![forbid(unsafe_code)]

//! Signal submission, routing preview, corroboration, me-too, and co-responsibility handlers.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_core::algedonia::SignalTargetSubjectKind;
use capiba_core::cpf::pseudonymize_actor;
use capiba_core::sha256::sha256_hex;
use capiba_store::algedonia_repo::{
    ContractSubjectTargetInput, MediatedSignalInput, SignalReceiptOut, SubmitSignalInput,
    SubmitSignalWithTargetInput,
};
use capiba_store::auth_repo::{
    TerritorialEligibilityPass, verify_territorial_eligibility_pass_against_trusted,
    verify_territorial_eligibility_pass_with_public_key,
};
use capiba_store::error::StoreError;
use capiba_store::geo_repo::parse_device_coords;
use capiba_store::sql_db::SqlParam;
use uuid::Uuid;

use crate::dto::{
    AddAuthorityReq, CorroborateReq, LedgerEventApiOut, MeTooReq, PreviewRoutingReq,
    PreviewRoutingResp, SubmitSignalReq,
};
use crate::error::{ApiError, ApiResult};
use crate::security::{
    header_str, require_scoped_pass_nullifier, verify_and_consume_ephemeral_pass_async,
};
use crate::state::{AppState, extract_session_token, require_citizen_async};

use super::{MediatedAuthChallenge, unix_now_secs_u64, verify_mediated_entity_ed25519};

pub(super) fn contract_subject_nullifier_scope(
    target_subject_kind: Option<&str>,
    concession_id: Option<&str>,
    contract_id: Option<&str>,
    contractor_id: Option<&str>,
    cnpj_root_8: Option<&str>,
    contractor_cnpj: Option<&str>,
    facility_id: Option<&str>,
) -> Option<String> {
    let clean = |opt: Option<&str>| {
        opt.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    if let Some(conc_id) = clean(concession_id) {
        return Some(format!("sumula227:concession:{conc_id}"));
    }
    if let Some(cid) = clean(contract_id) {
        return Some(format!("sumula227:contract:{cid}"));
    }
    if let Some(ctid) = clean(contractor_id) {
        return Some(format!("sumula227:contractor:{ctid}"));
    }
    if let Some(r8) = clean(cnpj_root_8) {
        let digits: String = r8.bytes().filter(u8::is_ascii_digit).map(char::from).collect();
        if !digits.is_empty() {
            return Some(format!("sumula227:cnpj_root:{digits}"));
        }
    }
    if let Some(cnpj) = clean(contractor_cnpj) {
        let digits: String = cnpj.bytes().filter(u8::is_ascii_digit).map(char::from).collect();
        if !digits.is_empty() {
            return Some(format!("sumula227:cnpj:{digits}"));
        }
    }
    if target_subject_kind
        .and_then(SignalTargetSubjectKind::parse)
        .is_some_and(|k| k.is_contract_or_concession())
        && let Some(fid) = clean(facility_id)
    {
        return Some(format!("sumula227:facility:{fid}"));
    }
    None
}

async fn load_signal_subject_nullifier_scope(
    state: &AppState,
    signal_id: &str,
) -> Result<Option<String>, StoreError> {
    let db = state.civic_sql_db()?;
    let sid = signal_id.to_owned();
    tokio::task::spawn_blocking(move || {
        let Some(row) = db.query_opt(
            "SELECT target_subject_kind, concession_id, contract_id, contractor_id,
                    cnpj_root_8, contractor_cnpj, facility_id
             FROM algedonic_signals WHERE id = ?1",
            &[SqlParam::from(sid.as_str())],
        )?
        else {
            return Ok(None);
        };
        Ok(contract_subject_nullifier_scope(
            row.get_opt_string(0)?.as_deref(),
            row.get_opt_string(1)?.as_deref(),
            row.get_opt_string(2)?.as_deref(),
            row.get_opt_string(3)?.as_deref(),
            row.get_opt_string(4)?.as_deref(),
            row.get_opt_string(5)?.as_deref(),
            row.get_opt_string(6)?.as_deref(),
        ))
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro ao consultar alvo contratual do sinal: {e}")))?
}

pub async fn preview_routing_handler(
    State(state): State<AppState>,
    Json(body): Json<PreviewRoutingReq>,
) -> ApiResult<Json<PreviewRoutingResp>> {
    let preview = state
        .oltp
        .preview_routing(
            &body.territory_id,
            body.facility_id.as_deref(),
            body.policy_domain_code.as_deref(),
            &body.demand_nature,
            body.federative_sphere.as_deref(),
        )
        .await?;
    Ok(Json(PreviewRoutingResp {
        territory_id: body.territory_id,
        facility_id: body.facility_id,
        policy_domain_code: preview.policy_domain_code,
        demand_nature: body.demand_nature,
        federative_sphere: preview.federative_sphere,
        managing_authority_id: preview.managing_authority_id,
        targets: preview.targets,
    }))
}

pub async fn create_signal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SubmitSignalReq>,
) -> ApiResult<(StatusCode, Json<SignalReceiptOut>)> {
    let token = extract_session_token(&headers);
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let sig_hex = body
        .signature_hex
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-signature"));
    let coords = match (body.device_lat, body.device_lon) {
        (Some(lat), Some(lon)) => Some(parse_device_coords(lat, lon, body.device_accuracy_m)?),
        _ => None,
    };

    let loc_ver = state
        .oltp
        .verify_device_in_territory(&body.territory_id, coords, body.facility_id.as_deref())
        .await?;

    if let Some(ref raw_med_id) = body.mediated_entity_id
        && !raw_med_id.trim().is_empty()
    {
        let med_id = raw_med_id.trim().to_owned();
        let nonce_str = nonce.as_deref().unwrap_or("");
        let msg = format!(
            "capiba:mediated-signal:v1|{}|{}|{}|{}",
            body.territory_id,
            med_id,
            nonce_str,
            sha256_hex(body.summary.as_bytes())
        );
        let (profile, pk_norm) = verify_mediated_entity_ed25519(
            &state,
            &headers,
            MediatedAuthChallenge {
                entity_id: &med_id,
                body_pk: body.actor_pubkey_hex.as_deref(),
                nonce: nonce.as_deref(),
                sig_hex: sig_hex.as_deref(),
                cap_prefix: "mediated-sig",
                canonical_msg: msg.as_bytes(),
            },
        )
        .await?;

        if let Some(claimed_kind) = body
            .mediated_entity_kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let norm_claimed = claimed_kind.to_ascii_lowercase().replace('-', "_");
            if norm_claimed != profile.entity_kind {
                return Err(StoreError::Auth {
                    status: 403,
                    message: format!(
                        "mediated_entity_kind '{norm_claimed}' não corresponde ao tipo registrado '{}'.",
                        profile.entity_kind
                    ),
                }
                .into());
            }
        }

        let signal_id = Uuid::new_v4().to_string();
        let pseudonym =
            sha256_hex(format!("mediated:{}:{}", profile.entity_id, body.territory_id).as_bytes());
        let outbox_ctx = state.outbox_ctx();
        let receipt = state
            .oltp
            .submit_mediated_signal(
                &MediatedSignalInput {
                    submit: SubmitSignalInput {
                        territory_id: body.territory_id.clone(),
                        summary: body.summary.clone(),
                        severity: body.severity,
                        reporter_pseudonym_hash: pseudonym,
                        reporter_pep_declared: false,
                        policy_domain_code: body.policy_domain_code,
                        demand_nature: body.demand_nature,
                        federative_sphere: body.federative_sphere,
                        facility_id: body.facility_id,
                        external_protocol_channel: body.external_protocol_channel,
                        external_protocol_code: body.external_protocol_code,
                        location_verification_status: String::from(loc_ver.status.as_code()),
                        preassigned_signal_id: Some(signal_id),
                        author_corroborate_nullifier: None,
                        author_attest_nullifier: None,
                        protective_mode: body.protective_mode,
                        carcara_collected: false,
                        carcara_verbal_consent: false,
                    },
                    mediated_entity_id: profile.entity_id.clone(),
                    mediated_entity_kind: profile.entity_kind.clone(),
                    mediated_municipality_id: profile.municipality_id.clone(),
                    actor_pubkey_hex: pk_norm,
                    is_community_org: profile.is_community_org,
                },
                Some(&outbox_ctx),
            )
            .await?;

        let now_ts = unix_now_secs_u64();
        let custody_payload = format!(
            "capiba:mediated-signal-custody:v1|signal_id={}|entity_id={}|kind={}|ledger_seq={}",
            receipt.signal_id, profile.entity_id, profile.entity_kind, receipt.ledger_seq
        );
        let custody = Arc::clone(&state.custody_ledger);
        tokio::task::spawn_blocking(move || {
            custody.append_control(now_ts, now_ts, custody_payload.as_bytes())
        })
        .await
        .map_err(|e| ApiError(StoreError::Crypto(format!("Falha de tarefa Custódia: {e}"))))?
        .map_err(|e| {
            ApiError(StoreError::Crypto(format!(
                "Falha ao registrar custódia imutável de relato mediado: {e}"
            )))
        })?;

        return Ok((StatusCode::CREATED, Json(receipt)));
    }

    if body.carcara_collected && !body.carcara_verbal_consent {
        return Err(StoreError::BadRequest(String::from(
            "Coleta Carcará exige confirmação explícita de consentimento verbal da pessoa relatante, sem dados pessoais identificáveis (LGPD/ECA).",
        ))
        .into());
    }

    let (pseudonym, author_account_id, reporter_pep_declared, actor_carcara_enabled) =
        if let Some(ref pass) = body.eligibility_pass {
            if body.carcara_collected && !pass.actor_carcara_enabled {
                return Err(StoreError::Auth {
                    status: 403,
                    message: String::from(
                        "Ative o modo Carcará (Coletor Comunitário) no seu cadastro aceitando o Termo Carcará (consentimento verbal + LGPD/ECA) antes de coletar relatos de pessoas não cadastradas.",
                    ),
                }
                .into());
            }
            let nonce_str = nonce.as_deref().unwrap_or("");
            let msg = if body.carcara_collected {
                format!(
                    "capiba:signal:v1|{}|{}|{}|carcara=1|consent={}",
                    body.territory_id,
                    nonce_str,
                    sha256_hex(body.summary.as_bytes()),
                    if body.carcara_verbal_consent { "1" } else { "0" }
                )
            } else {
                format!(
                    "capiba:signal:v1|{}|{}|{}",
                    body.territory_id,
                    nonce_str,
                    sha256_hex(body.summary.as_bytes())
                )
            };
            let ephem_pk = verify_and_consume_ephemeral_pass_async(
                &state,
                pass,
                &body.territory_id,
                nonce.as_deref(),
                sig_hex.as_deref(),
                "signal",
                msg.as_bytes(),
            )
            .await?;
            let sealed = pass
                .author_handle_sealed
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| StoreError::Auth {
                    status: 401,
                    message: String::from("Passe territorial sem selo criptográfico de autoria."),
                })?;
            let acc_id = state.keypair.unseal_account_handle_with_pepper(
                state.nullifier_pepper(),
                sealed,
                &body.territory_id,
                &ephem_pk,
            );
            let must_unseal = verify_territorial_eligibility_pass_with_public_key(
                &state.keypair.public_key_info(),
                pass,
            ) || state.nullifier_pepper().is_some();
            if must_unseal && acc_id.is_none() {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from(
                        "Selo criptográfico de autoria do passe territorial inválido.",
                    ),
                }
                .into());
            }
            (
                sha256_hex(format!("{}:{}", ephem_pk, body.territory_id).as_bytes()),
                acc_id,
                pass.actor_pep_declared,
                pass.actor_carcara_enabled,
            )
        } else {
            let citizen = require_citizen_async(&state, token.as_deref()).await?;
            let pep_declared = citizen.is_publicly_exposed();
            let carcara_enabled = citizen.carcara_enabled;
            let id_store = state.require_identity_store()?;
            let elig = id_store
                .check_territory_eligibility(&citizen, &body.territory_id)
                .await?;
            if !elig.allowed {
                let detail = if loc_ver.status.as_code() == "gps_outside_target" {
                    format!("{} ({})", elig.reason, loc_ver.detail)
                } else {
                    elig.reason
                };
                return Err(StoreError::TerritoryNotEligible {
                    detail,
                    home_territory_id: citizen.home_territory_id,
                    home_rpa_id: citizen.home_rpa_id,
                    target_territory_id: body.territory_id,
                }
                .into());
            }
            (
                pseudonymize_actor(
                    &format!("acct:{}", citizen.id),
                    &body.territory_id,
                    &state.salt,
                ),
                Some(citizen.id),
                pep_declared,
                carcara_enabled,
            )
        };

    if body.carcara_collected {
        if !actor_carcara_enabled {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Ative o modo Carcará (Coletor Comunitário) no seu cadastro aceitando o Termo Carcará (consentimento verbal + LGPD/ECA) antes de coletar relatos de pessoas não cadastradas.",
                ),
            }
            .into());
        }
        if !body.carcara_verbal_consent {
            return Err(StoreError::BadRequest(String::from(
                "Coleta Carcará exige confirmação explícita de consentimento verbal da pessoa relatante, sem dados pessoais identificáveis (LGPD/ECA).",
            ))
            .into());
        }
    }

    let signal_id = Uuid::new_v4().to_string();
    let subject_scope = contract_subject_nullifier_scope(
        body.target_subject_kind.as_deref(),
        body.concession_id.as_deref(),
        body.contract_id.as_deref(),
        body.contractor_id.as_deref(),
        body.cnpj_root_8.as_deref(),
        body.contractor_cnpj.as_deref(),
        body.facility_id.as_deref(),
    );
    let corr_scope = subject_scope.unwrap_or_else(|| format!("corroborate:{signal_id}"));
    let author_corroborate_nullifier = author_account_id.as_deref().map(|acc_id| {
        state.keypair.derive_action_nullifier_with_pepper(
            state.nullifier_pepper(),
            acc_id,
            &corr_scope,
        )
    });
    let author_attest_nullifier = author_account_id.as_deref().map(|acc_id| {
        state.keypair.derive_action_nullifier_with_pepper(
            state.nullifier_pepper(),
            acc_id,
            &format!("attest:{signal_id}"),
        )
    });

    let outbox_ctx = state.outbox_ctx();
    let base_input = SubmitSignalInput {
        territory_id: body.territory_id,
        summary: body.summary,
        severity: body.severity,
        reporter_pseudonym_hash: pseudonym,
        reporter_pep_declared,
        policy_domain_code: body.policy_domain_code,
        demand_nature: body.demand_nature,
        federative_sphere: body.federative_sphere,
        facility_id: body.facility_id,
        external_protocol_channel: body.external_protocol_channel,
        external_protocol_code: body.external_protocol_code,
        location_verification_status: String::from(loc_ver.status.as_code()),
        preassigned_signal_id: Some(signal_id),
        author_corroborate_nullifier,
        author_attest_nullifier,
        protective_mode: body.protective_mode,
        carcara_collected: body.carcara_collected,
        carcara_verbal_consent: body.carcara_collected && body.carcara_verbal_consent,
    };
    let subject_input = ContractSubjectTargetInput {
        target_subject_kind: body.target_subject_kind,
        contract_id: body.contract_id,
        contractor_id: body.contractor_id,
        contractor_cnpj: body.contractor_cnpj,
        cnpj_root_8: body.cnpj_root_8,
        concession_id: body.concession_id,
    };
    let has_subject_target = [
        &subject_input.target_subject_kind,
        &subject_input.contract_id,
        &subject_input.contractor_id,
        &subject_input.contractor_cnpj,
        &subject_input.cnpj_root_8,
        &subject_input.concession_id,
    ]
    .into_iter()
    .any(|opt| opt.as_deref().is_some_and(|s| !s.trim().is_empty()));

    let receipt = if has_subject_target {
        state
            .oltp
            .submit_signal_with_target(
                &SubmitSignalWithTargetInput {
                    base: base_input,
                    subject: subject_input,
                },
                Some(&outbox_ctx),
            )
            .await?
    } else {
        state
            .oltp
            .submit_signal(&base_input, Some(&outbox_ctx))
            .await?
    };

    Ok((StatusCode::CREATED, Json(receipt)))
}

#[allow(clippy::too_many_arguments)]
async fn resolve_citizen_corroborate_actor(
    state: &AppState,
    eligibility_pass: Option<&TerritorialEligibilityPass>,
    token: Option<&str>,
    nonce: Option<&str>,
    sig_hex: Option<&str>,
    signal_id: &str,
    sig_territory: &str,
    reporter_hash: &str,
) -> ApiResult<(String, Option<String>, bool)> {
    let corr_scope = format!("corroborate:{signal_id}");
    let subject_scope = load_signal_subject_nullifier_scope(state, signal_id).await?;
    if let Some(pass) = eligibility_pass {
        let local_pk = state.keypair.public_key_info();
        if !verify_territorial_eligibility_pass_against_trusted(
            &local_pk,
            &state.trusted_idp_pubkeys,
            pass,
        ) {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("Passe territorial efêmero com assinatura PQC inválida."),
            }
            .into());
        }
        let clean_ephem = pass.ephemeral_pubkey_hex.trim().to_ascii_lowercase();
        let ah = sha256_hex(format!("{clean_ephem}:{sig_territory}").as_bytes());
        if ah == reporter_hash {
            return Err(StoreError::Conflict(String::from(
                "Auto-corroboração do autor original não é permitida.",
            ))
            .into());
        }
        let pass_nullifier = require_scoped_pass_nullifier(pass, &corr_scope)?;
        let nonce_str = nonce.unwrap_or("");
        let msg = format!("capiba:corroborate:v1|{}|{}", signal_id, nonce_str);
        let ephem_pk = verify_and_consume_ephemeral_pass_async(
            state,
            pass,
            sig_territory,
            nonce,
            sig_hex,
            "corroborate",
            msg.as_bytes(),
        )
        .await?;
        let eff_nullifier = if let Some(ref subj) = subject_scope
            && let Some(sealed) = pass
                .author_handle_sealed
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && let Some(acc_id) = state.keypair.unseal_account_handle_with_pepper(
                state.nullifier_pepper(),
                sealed,
                sig_territory,
                &ephem_pk,
            )
        {
            state.keypair.derive_action_nullifier_with_pepper(
                state.nullifier_pepper(),
                &acc_id,
                subj,
            )
        } else {
            pass_nullifier
        };
        Ok((ah, Some(eff_nullifier), pass.actor_pep_declared))
    } else {
        let citizen = require_citizen_async(state, token).await?;
        let pep_declared = citizen.is_publicly_exposed();
        let id_store = state.require_identity_store()?;
        let elig = id_store
            .check_territory_eligibility(&citizen, sig_territory)
            .await?;
        if !elig.allowed {
            return Err(StoreError::TerritoryNotEligible {
                detail: elig.reason,
                home_territory_id: citizen.home_territory_id,
                home_rpa_id: citizen.home_rpa_id,
                target_territory_id: sig_territory.to_owned(),
            }
            .into());
        }
        let eff_scope = subject_scope.as_deref().unwrap_or(&corr_scope);
        let nullifier = state.keypair.derive_action_nullifier_with_pepper(
            state.nullifier_pepper(),
            &citizen.id,
            eff_scope,
        );
        Ok((
            pseudonymize_actor(&format!("acct:{}", citizen.id), sig_territory, &state.salt),
            Some(nullifier),
            pep_declared,
        ))
    }
}

pub async fn corroborate_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<CorroborateReq>,
) -> ApiResult<Json<SignalReceiptOut>> {
    let token = extract_session_token(&headers);
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let sig_hex = body
        .signature_hex
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-signature"));
    let coords = match (body.device_lat, body.device_lon) {
        (Some(lat), Some(lon)) => Some(parse_device_coords(lat, lon, body.device_accuracy_m)?),
        _ => None,
    };

    let sig_ctx = state.oltp.get_signal_routing_context(&signal_id).await?;
    let sig_territory = sig_ctx.territory_id;
    let reporter_hash = sig_ctx.reporter_pseudonym_hash;

    let (actor_hash, action_nullifier, actor_pep_declared, eff_corr_type, eff_org_id) =
        if body.corroborator_type == "citizen" {
            let _ = state
                .oltp
                .verify_device_in_territory(&sig_territory, coords, None)
                .await?;
            let (ah, nul, pep) = resolve_citizen_corroborate_actor(
                &state,
                body.eligibility_pass.as_ref(),
                token.as_deref(),
                nonce.as_deref(),
                sig_hex.as_deref(),
                &signal_id,
                &sig_territory,
                &reporter_hash,
            )
            .await?;
            (ah, nul, pep, String::from("citizen"), None)
        } else if body.corroborator_type == "mediated_institutional"
            || body
                .mediated_entity_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
        {
            let entity_id = body
                .mediated_entity_id
                .as_deref()
                .or(body.community_org_id.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StoreError::BadRequest(String::from(
                        "mediated_entity_id (ou community_org_id) obrigatório para corroboração institucional mediada.",
                    ))
                })?
                .to_owned();
            let nonce_str = nonce.as_deref().unwrap_or("");
            let msg = format!(
                "capiba:corroborate-mediated:v1|{}|{}|{}",
                signal_id, entity_id, nonce_str
            );
            let (profile, _pk_norm) = verify_mediated_entity_ed25519(
                &state,
                &headers,
                MediatedAuthChallenge {
                    entity_id: &entity_id,
                    body_pk: body.actor_pubkey_hex.as_deref(),
                    nonce: nonce.as_deref(),
                    sig_hex: sig_hex.as_deref(),
                    cap_prefix: "mediated-corr",
                    canonical_msg: msg.as_bytes(),
                },
            )
            .await?;
            let ah = sha256_hex(
                format!("mediated:{}:{}", profile.entity_id, sig_territory).as_bytes(),
            );
            (
                ah,
                None,
                false,
                String::from("mediated_institutional"),
                Some(profile.entity_id),
            )
        } else {
            let org_id = body
                .community_org_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StoreError::BadRequest(String::from(
                        "community_org_id obrigatório para corroboração por OSC.",
                    ))
                })?;
            let op_msg = format!(
                "capiba:corroborate-org:v1|{}|{}|{}",
                signal_id,
                org_id,
                nonce.as_deref().unwrap_or("")
            );
            let (profile, _pk_norm) = verify_mediated_entity_ed25519(
                &state,
                &headers,
                MediatedAuthChallenge {
                    entity_id: org_id,
                    body_pk: body.actor_pubkey_hex.as_deref(),
                    nonce: nonce.as_deref(),
                    sig_hex: sig_hex.as_deref(),
                    cap_prefix: "corroborate-org",
                    canonical_msg: op_msg.as_bytes(),
                },
            )
            .await?;
            (
                pseudonymize_actor(
                    &format!("org:{}", profile.entity_id),
                    &sig_territory,
                    &state.salt,
                ),
                None,
                false,
                body.corroborator_type.clone(),
                Some(profile.entity_id),
            )
        };

    let outbox_ctx = state.outbox_ctx();
    let receipt = state
        .oltp
        .corroborate_signal(
            &signal_id,
            &eff_corr_type,
            &actor_hash,
            eff_org_id.as_deref(),
            body.note.as_deref(),
            action_nullifier.as_deref(),
            actor_pep_declared,
            Some(&outbox_ctx),
        )
        .await?;

    Ok(Json(receipt))
}

pub async fn me_too_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    body: Option<Json<MeTooReq>>,
) -> ApiResult<Json<SignalReceiptOut>> {
    let body = body.map(|j| j.0).unwrap_or_default();
    let token = extract_session_token(&headers);
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let sig_hex = body
        .signature_hex
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-signature"));
    let coords = match (body.device_lat, body.device_lon) {
        (Some(lat), Some(lon)) => Some(parse_device_coords(lat, lon, body.device_accuracy_m)?),
        _ => None,
    };

    let sig_ctx = state.oltp.get_signal_routing_context(&signal_id).await?;
    let sig_territory = sig_ctx.territory_id;
    let reporter_hash = sig_ctx.reporter_pseudonym_hash;
    let _ = state
        .oltp
        .verify_device_in_territory(&sig_territory, coords, None)
        .await?;

    let (actor_hash, action_nullifier, actor_pep_declared) = resolve_citizen_corroborate_actor(
        &state,
        body.eligibility_pass.as_ref(),
        token.as_deref(),
        nonce.as_deref(),
        sig_hex.as_deref(),
        &signal_id,
        &sig_territory,
        &reporter_hash,
    )
    .await?;

    let outbox_ctx = state.outbox_ctx();
    let receipt = state
        .oltp
        .corroborate_signal(
            &signal_id,
            "citizen",
            &actor_hash,
            None,
            body.note.as_deref(),
            action_nullifier.as_deref(),
            actor_pep_declared,
            Some(&outbox_ctx),
        )
        .await?;

    Ok(Json(receipt))
}

pub async fn add_authority_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<AddAuthorityReq>,
) -> ApiResult<(StatusCode, Json<LedgerEventApiOut>)> {
    let nonce = header_str(&headers, "x-capiba-nonce");
    let msg = format!(
        "capiba:add-authority:v1|{}|{}|{}",
        signal_id,
        body.authority_unit_id,
        nonce.as_deref().unwrap_or("")
    );
    let (profile, _pk_norm) = verify_mediated_entity_ed25519(
        &state,
        &headers,
        MediatedAuthChallenge {
            entity_id: &body.added_by_org_id,
            body_pk: None,
            nonce: nonce.as_deref(),
            sig_hex: None,
            cap_prefix: "add-authority",
            canonical_msg: msg.as_bytes(),
        },
    )
    .await?;

    let outbox_ctx = state.outbox_ctx();
    let entry = state
        .oltp
        .add_co_responsible_authority(
            &signal_id,
            &body.authority_unit_id,
            &body.raci_role,
            body.activation_stage,
            &profile.entity_id,
            &body.justification,
            Some(&outbox_ctx),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(entry.into())))
}
