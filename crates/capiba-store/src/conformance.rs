#![forbid(unsafe_code)]

//! Backend-agnostic conformance suite to validate SQLite <-> PostgreSQL parity
//! over the [`CivicOltpStore`] contract.

use std::sync::Arc;

use capiba_core::sha256::sha256_hex;
use capiba_stoch::disclosure::Level1Cue;
use ed25519_dalek::{Signer, SigningKey};

use crate::algedonia_repo::SubmitSignalInput;
use crate::error::StoreError;
use crate::federation_sync_repo::FederationPeerRow;
use crate::ports::{CivicOltpStore, IdentityVaultStore, OutboxSignerContext};
use crate::pqc::HybridKeypair;
use crate::vault_repo::{SealVaultInput, temporal_vault_sealing_message};

#[derive(Clone, Debug)]
pub struct ConformanceFixtureIds {
    pub checkpoint_id: i64,
    pub total_ledger_entries: usize,
    pub codd_unknown_territory_id: String,
    pub codd_unknown_territory_name: String,
    pub osc_org_id: String,
    pub voter_org_id: String,
}

/// Runs the mandatory invariant suite against any [`CivicOltpStore`] implementation.
pub async fn run_oltp_conformance_suite(
    store: &dyn CivicOltpStore,
    fixture: &ConformanceFixtureIds,
) -> Result<(), String> {
    let health = store
        .health_check()
        .await
        .map_err(|e| format!("health_check falhou: {e}"))?;
    if !health.ledger_valid {
        return Err(format!("ledger_valid deve ser true, erro={:?}", health.ledger_error));
    }
    if health.ledger_verify_mode != "incremental" {
        return Err(format!(
            "após checkpoint, health_check deve usar modo 'incremental', obteve '{}'",
            health.ledger_verify_mode
        ));
    }
    if health.ledger_entries != fixture.total_ledger_entries {
        return Err(format!(
            "esperado {} entradas no ledger, obteve {}",
            fixture.total_ledger_entries, health.ledger_entries
        ));
    }

    let proof = store
        .get_checkpoint_proof(fixture.checkpoint_id)
        .await
        .map_err(|e| format!("get_checkpoint_proof falhou: {e}"))?;
    if !proof.merkle_root_matches || !proof.chain_valid || proof.leaf_hashes.is_empty() {
        return Err(String::from("prova Merkle/chain do checkpoint inválida"));
    }
    if proof.entries.len() != proof.leaf_hashes.len() {
        return Err(String::from("entries.len() difere de leaf_hashes.len()"));
    }

    let cdc = store
        .export_public_cdc_since(0, 2)
        .await
        .map_err(|e| format!("export_public_cdc_since falhou: {e}"))?;
    if cdc.entries.len() != 2 || !cdc.has_more {
        return Err(format!(
            "CDC paginado incorreto: len={}, has_more={}",
            cdc.entries.len(),
            cdc.has_more
        ));
    }

    store
        .refresh_territory_snapshot(&fixture.codd_unknown_territory_id)
        .await
        .map_err(|e| format!("refresh_territory_snapshot falhou: {e}"))?;
    let rankings = store
        .list_reputation_rankings(
            "territory",
            Some(&fixture.codd_unknown_territory_name),
            None,
            10,
            None,
            None,
        )
        .await
        .map_err(|e| format!("list_reputation_rankings falhou: {e}"))?;
    let hit = rankings
        .iter()
        .find(|item| item.entity_id == fixture.codd_unknown_territory_id)
        .ok_or_else(|| String::from("território materializado ausente no ranking"))?;
    if Level1Cue::unpack(hit.disclosure_level1_packed_byte).is_err() {
        return Err(String::from("disclosure_level1_packed_byte inválido"));
    }

    let profile = store
        .get_reputation_profile("territory", &fixture.codd_unknown_territory_id, None)
        .await
        .map_err(|e| format!("get_reputation_profile falhou: {e}"))?;
    if profile.structural_load.v_struct_ppm.is_some()
        || profile.structural_load.v_op_ppm.is_some()
    {
        return Err(String::from(
            "violação Codd: território sem Eixo B nem LOA retornou carga estrutural sintética",
        ));
    }

    let rehab = store
        .get_osc_rehab_state(&fixture.osc_org_id)
        .await
        .map_err(|e| format!("get_osc_rehab_state falhou: {e}"))?;
    if !rehab.has_witness_power || rehab.phase != "active" {
        return Err(format!("estado inicial de RehabLattice inesperado: {:?}", rehab));
    }

    let self_vote = store
        .vote_osc_quarantine(
            &fixture.osc_org_id,
            &fixture.osc_org_id,
            &"ab".repeat(32),
            None,
        )
        .await;
    if !matches!(self_vote, Err(StoreError::Conflict(_))) {
        return Err(String::from("auto-voto no RehabLattice deveria retornar Conflict"));
    }

    let voted = store
        .vote_osc_quarantine(
            &fixture.osc_org_id,
            &fixture.voter_org_id,
            &"cd".repeat(32),
            None,
        )
        .await
        .map_err(|e| format!("vote_osc_quarantine falhou: {e}"))?;
    if voted.attested_fraud_count == 0 {
        return Err(String::from("voto de quarentena deveria registrar digest"));
    }

    // ── Territories, Domains, Provenance, Authorities, Capital & Notifications ──
    let domains = store
        .list_policy_domains()
        .await
        .map_err(|e| format!("list_policy_domains falhou: {e}"))?;
    if !domains.iter().any(|d| d.code == "educacao") {
        return Err(String::from("domínio 'educacao' ausente em list_policy_domains"));
    }

    let terr = store
        .get_territory_by_id(&fixture.codd_unknown_territory_id)
        .await
        .map_err(|e| format!("get_territory_by_id falhou: {e}"))?
        .ok_or_else(|| String::from("território de conformidade não encontrado"))?;
    if terr.name != fixture.codd_unknown_territory_name {
        return Err(format!("nome divergente em get_territory_by_id: {}", terr.name));
    }

    let ancestry = store
        .get_territory_ancestry(&fixture.codd_unknown_territory_id)
        .await
        .map_err(|e| format!("get_territory_ancestry falhou: {e}"))?;
    if !ancestry.contains(&fixture.codd_unknown_territory_id) {
        return Err(String::from("ancestry deveria conter o próprio território"));
    }

    let resolved_name = store
        .resolve_territory_by_name(
            None,
            None,
            Some(&fixture.codd_unknown_territory_name),
            None,
        )
        .await
        .map_err(|e| format!("resolve_territory_by_name falhou: {e}"))?;
    if resolved_name.as_deref() != Some(fixture.codd_unknown_territory_id.as_str()) {
        return Err(format!("resolve_territory_by_name inesperado: {resolved_name:?}"));
    }

    let muni_info = store
        .resolve_municipality_info(&fixture.codd_unknown_territory_id)
        .await
        .map_err(|e| format!("resolve_municipality_info falhou: {e}"))?
        .ok_or_else(|| String::from("resolve_municipality_info retornou None"))?;
    if muni_info.municipality_id != fixture.codd_unknown_territory_id {
        return Err(String::from("municipality_id divergente em resolve_municipality_info"));
    }

    let dossier = store
        .get_territory_dossier(&fixture.codd_unknown_territory_id)
        .await
        .map_err(|e| format!("get_territory_dossier falhou: {e}"))?;
    if dossier.territory.id != fixture.codd_unknown_territory_id {
        return Err(String::from("dossier territory.id divergente"));
    }
    let _ = store
        .get_provenance(&fixture.codd_unknown_territory_id)
        .await
        .map_err(|e| format!("get_provenance falhou: {e}"))?;
    let auths = store
        .list_authorities(None, None, None, Some(&fixture.codd_unknown_territory_id))
        .await
        .map_err(|e| format!("list_authorities falhou: {e}"))?;
    if auths.is_empty() {
        return Err(String::from("list_authorities deveria listar sec-salvador"));
    }
    let orgs = store
        .list_community_orgs(Some(&fixture.codd_unknown_territory_id), true)
        .await
        .map_err(|e| format!("list_community_orgs falhou: {e}"))?;
    if orgs.len() < 2 {
        return Err(String::from("list_community_orgs deveria listar org-a e org-b"));
    }

    let _fiscal = store
        .get_territory_fiscal_summary(&fixture.codd_unknown_territory_id)
        .await
        .map_err(|e| format!("get_territory_fiscal_summary falhou: {e}"))?;
    let _contracts = store
        .list_contracts_with_audit_scoped(
            None,
            None,
            None,
            Some(&fixture.codd_unknown_territory_id),
            false,
        )
        .await
        .map_err(|e| format!("list_contracts_with_audit_scoped falhou: {e}"))?;
    let _loa = store
        .get_loa_execution(Some(&fixture.codd_unknown_territory_id), None, None)
        .await
        .map_err(|e| format!("get_loa_execution falhou: {e}"))?;
    let _amendments = store
        .list_parliamentary_amendments(Some(&fixture.codd_unknown_territory_id), None, None, 10)
        .await
        .map_err(|e| format!("list_parliamentary_amendments falhou: {e}"))?;
    let _qsa = store
        .evaluate_qsa_risk_alerts(Some(&fixture.codd_unknown_territory_id))
        .await
        .map_err(|e| format!("evaluate_qsa_risk_alerts falhou: {e}"))?;
    let _notifs = store
        .list_algedonic_notifications(
            Some(&fixture.codd_unknown_territory_id),
            None,
            None,
            None,
            20,
        )
        .await
        .map_err(|e| format!("list_algedonic_notifications falhou: {e}"))?;

    // ── SignalStorePort: Preview, Submit, RoutingCtx, Similar, Detail, Corroborate, DispatchCtx, Survival ──
    let preview = store
        .preview_routing(
            &fixture.codd_unknown_territory_id,
            None,
            Some("educacao"),
            "service_or_infrastructure_gap",
            Some("municipal"),
        )
        .await
        .map_err(|e| format!("preview_routing falhou: {e}"))?;
    if preview.targets.is_empty() {
        return Err(String::from("preview_routing deveria retornar targets"));
    }

    let outbox_ctx = OutboxSignerContext {
        origin_node_id: String::from("conf-node-1"),
        ed_signing_seed_bytes: [9u8; 32],
    };
    let receipt = store
        .submit_signal(
            &SubmitSignalInput {
                territory_id: fixture.codd_unknown_territory_id.clone(),
                summary: String::from("Escola estadual sem merenda e sem reforma elétrica na conformidade."),
                severity: 4,
                reporter_pseudonym_hash: String::from("conf-author-hash-1"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                facility_id: None,
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            Some(&outbox_ctx),
        )
        .await
        .map_err(|e| format!("submit_signal falhou: {e}"))?;

    let routing_ctx = store
        .get_signal_routing_context(&receipt.signal_id)
        .await
        .map_err(|e| format!("get_signal_routing_context falhou: {e}"))?;
    if routing_ctx.territory_id != fixture.codd_unknown_territory_id {
        return Err(String::from("territory_id divergente em get_signal_routing_context"));
    }

    let (page, total_count) = store
        .list_signals_page(
            Some(&fixture.codd_unknown_territory_id),
            None,
            None,
            None,
            20,
            0,
        )
        .await
        .map_err(|e| format!("list_signals_page falhou: {e}"))?;
    if total_count < 1 || !page.iter().any(|s| s.id == receipt.signal_id) {
        return Err(String::from("list_signals_page inconsistente"));
    }

    let list = store
        .list_signals(Some(&fixture.codd_unknown_territory_id), None, None, None, 20)
        .await
        .map_err(|e| format!("list_signals falhou: {e}"))?;
    if !list.iter().any(|s| s.id == receipt.signal_id) {
        return Err(String::from("sinal recém-criado ausente em list_signals"));
    }

    let similar = store
        .find_similar_open_signals(&fixture.codd_unknown_territory_id, Some("educacao"), None, 5)
        .await
        .map_err(|e| format!("find_similar_open_signals falhou: {e}"))?;
    if !similar.iter().any(|s| s.id == receipt.signal_id) {
        return Err(String::from("sinal aberto ausente em find_similar_open_signals"));
    }

    let corr = store
        .corroborate_signal(
            &receipt.signal_id,
            "citizen",
            "conf-corr-hash-1",
            None,
            Some("Corroborado via conformance"),
            None,
            false,
            Some(&outbox_ctx),
        )
        .await
        .map_err(|e| format!("corroborate_signal falhou: {e}"))?;
    if corr.signal_id != receipt.signal_id {
        return Err(String::from("signal_id divergente em corroborate_signal"));
    }

    let detail = store
        .get_signal_detail(&receipt.signal_id)
        .await
        .map_err(|e| format!("get_signal_detail falhou: {e}"))?;
    if detail.signal.id != receipt.signal_id || detail.corroborations.citizens == 0 {
        return Err(String::from("corroborate_signal / get_signal_detail inconsistente"));
    }

    let dispatch_ctx = store
        .get_signal_dispatch_context(&receipt.signal_id)
        .await
        .map_err(|e| format!("get_signal_dispatch_context falhou: {e}"))?;
    if dispatch_ctx.detail.signal.id != receipt.signal_id {
        return Err(String::from("dispatch_ctx divergente"));
    }

    let survival_inputs = store
        .get_survival_clock_inputs(Some(&fixture.codd_unknown_territory_id))
        .await
        .map_err(|e| format!("get_survival_clock_inputs falhou: {e}"))?;
    if survival_inputs.open_signals.is_empty() {
        return Err(String::from("survival_inputs deveria enxergar sinal aberto"));
    }

    // ── Anti-replay (consume_capability) + VaultStorePort + FederationStorePort ──
    let cap_id = sha256_hex(b"conf-capability-unique-1");
    let first_use = store
        .consume_capability(&cap_id, "2099-01-01T00:00:00Z", Some(&outbox_ctx))
        .await
        .map_err(|e| format!("consume_capability (1) falhou: {e}"))?;
    if !first_use {
        return Err(String::from("primeira execução de consume_capability deve ser true"));
    }
    let replay_use = store
        .consume_capability(&cap_id, "2099-01-01T00:00:00Z", Some(&outbox_ctx))
        .await
        .map_err(|e| format!("consume_capability (replay) falhou: {e}"))?;
    if replay_use {
        return Err(String::from("replay de consume_capability deve ser false"));
    }

    let vault_kp = Arc::new(
        HybridKeypair::from_seed_material("conf-vault-server-seed")
            .map_err(|e| format!("kp cofre falhou: {e}"))?,
    );
    let signer = SigningKey::from_bytes(&[7u8; 32]);
    let ev_sha = sha256_hex(b"evidencia-conformidade-oltp");
    let v_msg = temporal_vault_sealing_message(
        &ev_sha,
        Some(&fixture.codd_unknown_territory_id),
        "educacao",
        "conf-vault-nonce-1",
    );
    let v_sig = hex::encode(signer.sign(v_msg.as_bytes()).to_bytes());
    let seal = store
        .seal_temporal_vault_evidence(
            Arc::clone(&vault_kp),
            &SealVaultInput {
                evidence_sha256: ev_sha.clone(),
                territory_id: Some(fixture.codd_unknown_territory_id.clone()),
                category: String::from("educacao"),
                sealing_pubkey_hex: hex::encode(signer.verifying_key().to_bytes()),
                sealing_signature_hex: v_sig,
                nonce: String::from("conf-vault-nonce-1"),
                protective_mode: false,
            },
        )
        .await
        .map_err(|e| format!("seal_temporal_vault_evidence falhou: {e}"))?;
    let verified_seal = store
        .verify_temporal_vault_seal(vault_kp, &seal.seal_id)
        .await
        .map_err(|e| format!("verify_temporal_vault_seal falhou: {e}"))?;
    if !verified_seal.valid || !verified_seal.pqc_signature_valid || !verified_seal.ledger_present
    {
        return Err(format!("selo do cofre inválido: {:?}", verified_seal));
    }

    let outbox_events = store
        .fetch_outbox_since(0, 50)
        .await
        .map_err(|e| format!("fetch_outbox_since falhou: {e}"))?;
    if outbox_events.is_empty() {
        return Err(String::from("outbox deveria conter eventos emitidos durante a conformidade"));
    }
    store
        .upsert_federation_peer(&FederationPeerRow {
            node_id: String::from("conf-peer-1"),
            base_url: String::from("https://peer1.capiba.test"),
            role: String::from("regional_s1"),
            ed25519_pubkey_hex: hex::encode(signer.verifying_key().to_bytes()),
            mtls_fingerprint: None,
            status: String::from("active"),
            last_seen_at: String::from("2026-01-01T00:00:00Z"),
        })
        .await
        .map_err(|e| format!("upsert_federation_peer falhou: {e}"))?;

    Ok(())
}

/// Runs the mandatory invariant suite against any [`IdentityVaultStore`] implementation.
pub async fn run_identity_conformance_suite(
    store: &dyn IdentityVaultStore,
    home_territory_id: &str,
) -> Result<(), String> {
    use crate::auth_repo::{ProfileUpdatePolicy, RegisterCitizenInput};

    let (acc, tok, _) = store
        .register_citizen(
            RegisterCitizenInput {
                cpf_raw: String::from("52998224725"),
                password: String::from("CapibaConf#2026"),
                display_name: String::from("Cidadao Conformidade"),
                email: Some(String::from("conformidade@example.org")),
                two_factor_email_enabled: Some(true),
                housing_status: String::from("fixed_residence"),
                cep: Some(String::from("50030-230")),
                address_street: Some(String::from("Rua do Bom Jesus, 10")),
                address_neighborhood: String::from("Recife"),
                address_city: String::new(),
                address_state: String::new(),
                territory_id: Some(home_territory_id.to_owned()),
                reference_facility_id: None,
                ..Default::default()
            },
            "conf-salt-secret",
        )
        .await
        .map_err(|e| format!("register_citizen falhou: {e}"))?;

    let authed = store
        .authenticate_token(&tok)
        .await
        .map_err(|e| format!("authenticate_token falhou: {e}"))?
        .ok_or_else(|| String::from("token recém-criado não encontrado"))?;
    if authed.id != acc.id {
        return Err(String::from("account_id divergente na autenticação por token"));
    }

    let elig = store
        .check_territory_eligibility(&acc, home_territory_id)
        .await
        .map_err(|e| format!("check_territory_eligibility falhou: {e}"))?;
    if !elig.allowed || elig.relation != "resident" {
        return Err(format!("elegibilidade inesperada: {:?}", elig.relation));
    }

    let profile = store
        .build_citizen_profile_json(&acc, ProfileUpdatePolicy::default())
        .await
        .map_err(|e| format!("build_citizen_profile_json falhou: {e}"))?;
    if profile
        .get("home_territory")
        .and_then(|v| v.get("id"))
        .and_then(|v| v.as_str())
        != Some(home_territory_id)
    {
        return Err(format!("home_territory.id divergente no perfil: {profile}"));
    }

    let revoked = store
        .revoke_session(&tok)
        .await
        .map_err(|e| format!("revoke_session falhou: {e}"))?;
    if !revoked {
        return Err(String::from("revoke_session deveria retornar true"));
    }
    if store
        .authenticate_token(&tok)
        .await
        .map_err(|e| format!("authenticate_token pós-revogação falhou: {e}"))?
        .is_some()
    {
        return Err(String::from("sessão revogada não pode autenticar"));
    }

    // ── 2FA flow, credentials, profile, ephemeral pass, temporary stay, and Gov.br OIDC ──
    use crate::auth_repo::{
        CompleteGovBrRegistrationInput, GovBrClaimsInput, GovBrLoginOutcome,
        UpdateCitizenProfileInput, current_epoch_day,
    };

    let acc2 = store
        .register_citizen_account_only(
            RegisterCitizenInput {
                cpf_raw: String::from("11144477735"),
                password: String::from("Capiba2FA#2026"),
                display_name: String::from("Cidadao 2FA"),
                email: Some(String::from("2fa@example.org")),
                two_factor_email_enabled: Some(true),
                housing_status: String::from("fixed_residence"),
                cep: Some(String::from("50030-230")),
                address_street: Some(String::from("Rua da Aurora, 20")),
                address_neighborhood: String::from("Boa Vista"),
                address_city: String::new(),
                address_state: String::new(),
                territory_id: Some(home_territory_id.to_owned()),
                reference_facility_id: None,
                ..Default::default()
            },
            "conf-salt-secret",
        )
        .await
        .map_err(|e| format!("register_citizen_account_only falhou: {e}"))?;

    let ch1 = store
        .create_email_2fa_challenge(&acc2.id, "register_verify", "2fa@example.org", "conf-salt-secret")
        .await
        .map_err(|e| format!("create_email_2fa_challenge falhou: {e}"))?;
    let resend_early = store
        .resend_email_2fa_challenge(&ch1.challenge_id, "conf-salt-secret")
        .await;
    if !matches!(resend_early, Err(StoreError::Auth { status: 429, .. })) {
        return Err(format!(
            "reenvio imediato de 2FA deveria retornar cooldown 429, obteve: {resend_early:?}"
        ));
    }
    let (acc_v, purpose) = store
        .verify_email_2fa_challenge(&ch1.challenge_id, &ch1.code, "conf-salt-secret")
        .await
        .map_err(|e| format!("verify_email_2fa_challenge falhou: {e}"))?;
    if purpose != "register_verify" || acc_v.id != acc2.id {
        return Err(String::from("resultado inesperado em verify_email_2fa_challenge"));
    }

    let authed_cred = store
        .verify_citizen_credentials("11144477735", "Capiba2FA#2026", "conf-salt-secret")
        .await
        .map_err(|e| format!("verify_citizen_credentials falhou: {e}"))?;
    let (tok2, _) = store
        .create_session_for_account(&authed_cred.id)
        .await
        .map_err(|e| format!("create_session_for_account falhou: {e}"))?;
    if store
        .authenticate_token(&tok2)
        .await
        .map_err(|e| format!("authenticate_token(tok2) falhou: {e}"))?
        .is_none()
    {
        return Err(String::from("sessão criada por create_session_for_account deveria autenticar"));
    }

    let (updated, _quota) = store
        .update_citizen_profile(
            &acc2.id,
            UpdateCitizenProfileInput {
                display_name: Some(String::from("Cidadao Atualizado")),
                email: None,
                two_factor_email_enabled: None,
                housing_status: None,
                cep: None,
                address_street: None,
                address_neighborhood: None,
                address_city: None,
                address_state: None,
                territory_id: None,
                reference_facility_id: None,
                clear_reference_facility: false,
                ..Default::default()
            },
            "conf-salt-secret",
            ProfileUpdatePolicy::default(),
        )
        .await
        .map_err(|e| format!("update_citizen_profile falhou: {e}"))?;
    if updated.display_name != "Cidadao Atualizado" {
        return Err(String::from("update_citizen_profile não persistiu display_name"));
    }

    let pass_kp = Arc::new(
        HybridKeypair::from_seed_material("conf-identity-pass-kp")
            .map_err(|e| format!("kp passe falhou: {e}"))?,
    );
    let ephem_signer = SigningKey::from_bytes(&[11u8; 32]);
    let ephem_hex = hex::encode(ephem_signer.verifying_key().to_bytes());
    let pass = store
        .issue_territorial_eligibility_pass(
            pass_kp,
            &updated,
            home_territory_id,
            &ephem_hex,
            current_epoch_day(),
            None,
            None,
        )
        .await
        .map_err(|e| format!("issue_territorial_eligibility_pass falhou: {e}"))?;
    if pass.territory_id != home_territory_id || pass.ephemeral_pubkey_hex != ephem_hex {
        return Err(String::from("campos inválidos no passe territorial emitido"));
    }

    let stay = store
        .create_temporary_stay(&acc2.id, home_territory_id, "temporary_residence", None, 10)
        .await
        .map_err(|e| format!("create_temporary_stay falhou: {e}"))?;
    let cancelled = store
        .cancel_temporary_stay(&acc2.id, &stay.id)
        .await
        .map_err(|e| format!("cancel_temporary_stay falhou: {e}"))?;
    if !cancelled {
        return Err(String::from("cancel_temporary_stay deveria retornar true"));
    }

    let oauth = store
        .create_govbr_oauth_state("/retorno")
        .await
        .map_err(|e| format!("create_govbr_oauth_state falhou: {e}"))?;
    let (nonce, verifier, return_to) = store
        .consume_govbr_oauth_state(&oauth.state)
        .await
        .map_err(|e| format!("consume_govbr_oauth_state falhou: {e}"))?;
    if nonce != oauth.nonce || verifier.is_empty() || return_to != "/retorno" {
        return Err(String::from("consume_govbr_oauth_state retornou campos divergentes"));
    }

    let outcome = store
        .resolve_or_prepare_govbr_login(
            GovBrClaimsInput {
                cpf_raw: String::from("39053344705"),
                govbr_sub: String::from("govbr-sub-conf-1"),
                govbr_level: Some(String::from("ouro")),
                display_name: String::from("Maria GovBR"),
                email: Some(String::from("govbr@example.org")),
                email_verified: true,
            },
            "conf-salt-secret",
        )
        .await
        .map_err(|e| format!("resolve_or_prepare_govbr_login falhou: {e}"))?;
    let pending_tok = match outcome {
        GovBrLoginOutcome::PendingRegistration { pending_token, .. } => pending_token,
        GovBrLoginOutcome::Authenticated(_) => {
            return Err(String::from("esperava PendingRegistration no primeiro login Gov.br"));
        }
    };
    let preview = store
        .get_govbr_pending_signup_preview(&pending_tok)
        .await
        .map_err(|e| format!("get_govbr_pending_signup_preview falhou: {e}"))?;
    if preview.get("display_name").and_then(|v| v.as_str()) != Some("Maria GovBR") {
        return Err(String::from("preview pendente Gov.br divergente"));
    }
    let (gov_acc, gov_tok, _) = store
        .complete_govbr_registration(
            CompleteGovBrRegistrationInput {
                pending_token: pending_tok,
                display_name: None,
                email: None,
                housing_status: String::from("fixed_residence"),
                cep: Some(String::from("50030-230")),
                address_street: Some(String::from("Rua do Sol, 30")),
                address_neighborhood: String::from("Santo Antonio"),
                address_city: String::new(),
                address_state: String::new(),
                territory_id: Some(home_territory_id.to_owned()),
                reference_facility_id: None,
                ..Default::default()
            },
            "conf-salt-secret",
        )
        .await
        .map_err(|e| format!("complete_govbr_registration falhou: {e}"))?;
    if store
        .authenticate_token(&gov_tok)
        .await
        .map_err(|e| format!("authenticate_token Gov.br falhou: {e}"))?
        .map(|a| a.id)
        != Some(gov_acc.id)
    {
        return Err(String::from("token criado em complete_govbr_registration inválido"));
    }

    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use crate::db::{init_identity_schema, init_schema, open_connection, open_identity_connection};
    use crate::ledger_repo::{append_event, create_signed_checkpoint};
    use crate::pqc::HybridKeypair;
    use crate::sqlite_adapter::{SqliteCivicStore, SqliteIdentityStore};
    use serde_json::json;

    #[tokio::test]
    async fn sqlite_civic_store_passes_oltp_conformance_suite() {
        let dir = std::env::temp_dir().join(format!(
            "capiba_store_conf_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("civic.db");

        let conn = open_connection(&db_path).expect("open");
        init_schema(&conn).expect("schema");
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                ('br-ba-salvador', NULL, 'municipality', 'Salvador', '2026-01-01T00:00:00Z');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('br-ba-salvador', 'populacao_total', 24180050000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00Z');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at) VALUES
                ('sec-salvador', 'Secretaria Municipal Salvador', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, 1, '2026-01-01T00:00:00Z');
             INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                ('sec-salvador', 'br-ba-salvador', 'primary');
             INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                ('r-conf-edu', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'sec-salvador', 'primary_executor', 1, 0, 'Conf');
             INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, created_at) VALUES
                ('org-a', 'Coletivo A', 'br-ba-salvador', 'movimento_popular', 'verified', '2026-01-01T00:00:00Z'),
                ('org-b', 'Coletivo B', 'br-ba-salvador', 'movimento_popular', 'verified', '2026-01-01T00:00:00Z');",
        )
        .expect("seed");

        let kp = HybridKeypair::from_seed_material("conformance-seed").expect("kp");
        append_event(&conn, "ev_1", "e1", &json!({"n": 1}), None).expect("ev1");
        append_event(&conn, "ev_2", "e2", &json!({"n": 2}), None).expect("ev2");
        let cp = create_signed_checkpoint(&conn, Some("conf-1"), Some(&kp), None).expect("cp");
        append_event(&conn, "ev_3", "e3", &json!({"n": 3}), None).expect("ev3");
        drop(conn);

        let store = SqliteCivicStore::new(db_path.clone(), false);
        run_oltp_conformance_suite(
            &store,
            &ConformanceFixtureIds {
                checkpoint_id: cp.id,
                total_ledger_entries: 3,
                codd_unknown_territory_id: String::from("br-ba-salvador"),
                codd_unknown_territory_name: String::from("Salvador"),
                osc_org_id: String::from("org-a"),
                voter_org_id: String::from("org-b"),
            },
        )
        .await
        .expect("conformance suite");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sqlite_identity_store_passes_identity_conformance_suite() {
        let dir = std::env::temp_dir().join(format!(
            "capiba_store_id_conf_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("civic.db");
        let id_path = dir.join("identity.db");

        let conn = open_connection(&db_path).expect("open civic");
        init_schema(&conn).expect("schema");
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                ('br-ba-salvador', NULL, 'municipality', 'Salvador', '2026-01-01T00:00:00Z')",
            [],
        )
        .expect("seed terr");
        drop(conn);

        let id_conn = open_identity_connection(&id_path).expect("open id");
        init_identity_schema(&id_conn).expect("id schema");
        drop(id_conn);

        let id_store = SqliteIdentityStore::new(id_path, db_path);
        run_identity_conformance_suite(&id_store, "br-ba-salvador")
            .await
            .expect("identity conformance suite");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
