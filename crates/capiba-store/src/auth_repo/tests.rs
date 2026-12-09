    use super::*;
    use crate::db::{init_identity_schema, init_schema, open_connection, open_identity_connection};
    use crate::pqc::HybridKeypair;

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

        // 0. No-op does not change anything or consume quota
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

        // 1. First update (name)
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

        // 2. Second update (territory + CEP + password)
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

        // 3. Third attempt blocked with HTTP 429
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

        // 4. Unlimited mode (max_updates = 0) allows update even with 2 entries in history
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

        // 5. Age the first two records past 31 days and verify quota release in the 30-day window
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

        // 1. Registration with email enables 2FA automatically and sets email_verified=false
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

        // 2. 6-digit OTP: wrong code decrements attempts, right code verifies email and blocks replay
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

        // 3. Gov.br PKCE flow + pending signup for new CPF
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

    #[test]
    fn lgpd_consent_export_delete_and_email_challenge_ttl_redaction() {
        let (id_conn, pub_conn) = setup_dual_dbs_with_territories();
        let salt = "test-salt-lgpd-art18";

        // 1. Recusa explícita de consentimento LGPD deve falhar com 422
        let denied = register_citizen(
            &id_conn,
            &pub_conn,
            RegisterCitizenInput {
                cpf_raw: String::from("52998224725"),
                password: String::from("SenhaLgpd#2026"),
                display_name: String::from("Recusou LGPD"),
                housing_status: String::from("fixed_residence"),
                cep: Some(String::from("50740-000")),
                address_street: Some(String::from("Rua da Várzea, 10")),
                address_neighborhood: String::from("Várzea"),
                territory_id: Some(String::from("br-pe-recife-varzea")),
                lgpd_consent_accepted: Some(false),
                ..Default::default()
            },
            salt,
        )
        .expect_err("explicitly declined LGPD consent must fail");
        assert!(matches!(denied, StoreError::Auth { status: 422, .. }));

        // 2. Registro com versão de consentimento explícita + e-mail + estadia
        let acc = register_citizen_account_only(
            &id_conn,
            &pub_conn,
            RegisterCitizenInput {
                cpf_raw: String::from("52998224725"),
                password: String::from("SenhaLgpd#2026"),
                display_name: String::from("Titular LGPD"),
                email: Some(String::from("titular.lgpd@exemplo.org")),
                two_factor_email_enabled: Some(true),
                housing_status: String::from("fixed_residence"),
                cep: Some(String::from("50740-000")),
                address_street: Some(String::from("Rua da Várzea, 100")),
                address_neighborhood: String::from("Várzea"),
                territory_id: Some(String::from("br-pe-recife-varzea")),
                lgpd_consent_version: Some(String::from("lgpd-v2-2026")),
                lgpd_consent_accepted: Some(true),
                ..Default::default()
            },
            salt,
        )
        .expect("register lgpd");
        assert_eq!(acc.lgpd_consent_version, "lgpd-v2-2026");
        assert!(acc.lgpd_consent_accepted_at.is_some());
        assert!(acc.lgpd_consent_revoked_at.is_none());

        let (token, _) = create_session(&id_conn, &acc.id).expect("session");
        create_temporary_stay(
            &id_conn,
            &pub_conn,
            &acc.id,
            "br-pe-recife-bv",
            "work_or_study",
            None,
            10,
        )
        .expect("stay");

        // 3. Consumo de OTP redige target_email e criação subsequente expurga desafios expirados
        let ch = create_email_2fa_challenge(
            &id_conn,
            &acc.id,
            "verify_email",
            "titular.lgpd@exemplo.org",
            salt,
        )
        .expect("otp 1");
        verify_email_2fa_challenge(&id_conn, &ch.challenge_id, &ch.code, salt).expect("verify otp");
        let stored_email_after_consume: String = id_conn
            .query_row(
                "SELECT target_email FROM citizen_email_challenges WHERE id = ?1",
                [&ch.challenge_id],
                |r| r.get(0),
            )
            .expect("consumed challenge row");
        assert_eq!(stored_email_after_consume, "[redacted]");

        // Insere desafio vencido há 2 horas e verifica expurgo automático na criação de novo desafio
        let expired_ts = (Utc::now() - Duration::hours(2))
            .format("%Y-%m-%dT%H:%M:%S+00:00")
            .to_string();
        id_conn
            .execute(
                "INSERT INTO citizen_email_challenges (
                    id, account_id, purpose, target_email, code_hash,
                    attempts, max_attempts, expires_at, consumed_at, created_at
                ) VALUES ('expired-ch-1', ?1, 'login_2fa', 'old@exemplo.org', 'hash', 0, 5, ?2, NULL, ?2)",
                params![acc.id, expired_ts],
            )
            .expect("insert expired challenge");
        let _ch2 = create_email_2fa_challenge(
            &id_conn,
            &acc.id,
            "login_2fa",
            "titular.lgpd@exemplo.org",
            salt,
        )
        .expect("otp 2 triggers ttl purge");
        let expired_left: i64 = id_conn
            .query_row(
                "SELECT COUNT(*) FROM citizen_email_challenges WHERE id = 'expired-ch-1'",
                [],
                |r| r.get(0),
            )
            .expect("count expired");
        assert_eq!(expired_left, 0, "expired email challenge must be purged by TTL");

        // 4. Atualização e revogação de consentimento + exportação (portabilidade JSON Art. 18, V)
        let policy = ProfileUpdatePolicy::default();
        let (revoked_acc, _) = update_citizen_profile(
            &id_conn,
            &pub_conn,
            &acc.id,
            UpdateCitizenProfileInput {
                revoke_lgpd_consent: Some(true),
                ..Default::default()
            },
            salt,
            policy,
        )
        .expect("revoke consent");
        assert!(revoked_acc.lgpd_consent_revoked_at.is_some());

        let exported =
            export_citizen_data(&id_conn, &pub_conn, &acc.id, policy).expect("export lgpd");
        assert_eq!(exported["schema_version"], "capiba-lgpd-export-v1");
        assert_eq!(exported["citizen"]["display_name"], "Titular LGPD");
        assert_eq!(exported["citizen"]["lgpd_consent"]["version"], "lgpd-v2-2026");
        assert!(exported["citizen"]["lgpd_consent"]["revoked_at"].is_string());
        assert_eq!(exported["temporary_stays_history"].as_array().unwrap().len(), 1);
        assert_eq!(exported["profile_update_history"].as_array().unwrap().len(), 1);
        fn assert_no_secret_keys(v: &serde_json::Value) {
            match v {
                serde_json::Value::Object(map) => {
                    for (k, val) in map {
                        assert!(
                            !matches!(
                                k.as_str(),
                                "password_hash"
                                    | "cpf_hash"
                                    | "email_hash"
                                    | "address_hash"
                                    | "token_hash"
                                    | "code_hash"
                                    | "pkce_verifier"
                            ),
                            "export must never expose secret key {k}"
                        );
                        assert_no_secret_keys(val);
                    }
                }
                serde_json::Value::Array(arr) => {
                    for item in arr {
                        assert_no_secret_keys(item);
                    }
                }
                _ => {}
            }
        }
        assert_no_secret_keys(&exported);

        // 5. Eliminação / anonimização completa (LGPD Art. 18, VI)
        let del = delete_citizen_account(&id_conn, &acc.id).expect("delete account");
        assert_eq!(del["deleted"], true);
        assert_eq!(del["anonymized"], true);
        assert!(get_citizen_by_token(&id_conn, &token).expect("lookup").is_none());

        for tbl in [
            "citizen_accounts",
            "citizen_sessions",
            "citizen_temporary_stays",
            "citizen_profile_updates",
            "citizen_email_challenges",
        ] {
            let col = if tbl == "citizen_accounts" { "id" } else { "account_id" };
            let cnt: i64 = id_conn
                .query_row(
                    &format!("SELECT COUNT(*) FROM {tbl} WHERE {col} = ?1"),
                    [&acc.id],
                    |r| r.get(0),
                )
                .expect("count after delete");
            assert_eq!(cnt, 0, "{tbl} must have zero rows after DELETE /api/auth/me");
        }
    }
