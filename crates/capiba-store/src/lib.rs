#![forbid(unsafe_code)]

//! Camada de persistência SQLite (`bundled`, WAL), criptografia PQC híbrida (`ed25519+ml-dsa-65`)
//! + Argon2id, e repositórios de domínio do Capiba.

pub mod algedonia_repo;
pub mod auth_repo;
pub mod capital_repo;
pub mod comparison_repo;
pub mod conformance;
pub mod db;
pub mod env_file;
pub mod error;
pub mod federation_sync_repo;
pub mod geo_repo;
pub mod ledger_repo;
pub mod notifications_repo;
pub mod official_index;
pub mod ports;
#[cfg(feature = "postgres")]
pub mod postgres_adapter;
pub mod pqc;
pub mod reputation_repo;
pub mod routing_repo;
pub mod sql_db;
pub mod sqlite_adapter;
pub mod territory_repo;
pub mod vault_repo;

#[cfg(test)]
mod tests {
    use std::path::Path;

    use rusqlite::params;
    use serde_json::json;

    use crate::algedonia_repo::{
        SubmitSignalInput, confirm_community_resolution, contest_authority_response,
        corroborate_signal, generate_verifiable_dossier, record_authority_response, submit_signal,
    };
    use crate::auth_repo::{
        RegisterCitizenInput, authenticate_citizen, check_territory_eligibility,
        create_temporary_stay, register_citizen,
    };
    use crate::capital_repo::{
        RecordFieldAuditInput, get_silent_high_value_audit_queue, list_contracts_with_audit,
        record_s3star_field_audit,
    };
    use crate::db::{init_identity_schema, init_schema, open_connection, open_identity_connection};
    use crate::error::StoreError;
    use crate::geo_repo::{parse_device_coords, verify_device_in_territory};
    use crate::ledger_repo::{append_event, create_signed_checkpoint, verify_chain};
    use crate::pqc::{HybridKeypair, HybridSignatureEnvelope, verify_with_public_key};
    use crate::reputation_repo::{
        compare_municipalities, get_entity_reputation_profile, get_reputation_rankings,
        get_states_overview,
    };

    fn setup_mini_recife() -> rusqlite::Connection {
        let conn = open_connection(Path::new(":memory:")).expect("open mem");
        init_schema(&conn).expect("init schema");

        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, centroid_lat, centroid_lon, created_at) VALUES
                ('recife', NULL, 'municipality', 'Recife', -8.0476, -34.8770, '2026-01-01T00:00:00+00:00'),
                ('recife-rpa1', 'recife', 'rpa_or_district', 'RPA 1 - Centro', -8.0631, -34.8711, '2026-01-01T00:00:00+00:00'),
                ('recife-rpa6', 'recife', 'rpa_or_district', 'RPA 6 - Sul', -8.1300, -34.9100, '2026-01-01T00:00:00+00:00'),
                ('recife-bairro-coelhos', 'recife-rpa1', 'neighborhood', 'Coelhos', -8.0712, -34.8920, '2026-01-01T00:00:00+00:00'),
                ('recife-bairro-ibura', 'recife-rpa6', 'neighborhood', 'Ibura', -8.1220, -34.9380, '2026-01-01T00:00:00+00:00');

             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at) VALUES
                ('sec-educ-recife', 'Secretaria de Educação do Recife', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, 1, '2026-01-01T00:00:00+00:00'),
                ('cgm-recife', 'Controladoria-Geral do Município', 'audit_and_control', 'comptroller_or_ombudsman', 'municipal', 1, 15, 1, '2026-01-01T00:00:00+00:00'),
                ('mppe-educ-recife', 'MPPE Educação', 'public_prosecutor', 'prosecutor_office', 'state', 1, 20, 1, '2026-01-01T00:00:00+00:00'),
                ('vara-fazenda-recife', 'Vara da Fazenda Pública', 'judiciary', 'judicial_court_or_vara', 'state', 0, 30, 1, '2026-01-01T00:00:00+00:00');

             INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                ('sec-educ-recife', 'recife', 'primary'),
                ('cgm-recife', 'recife', 'primary'),
                ('mppe-educ-recife', 'recife', 'primary'),
                ('vara-fazenda-recife', 'recife', 'primary');

             INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                ('r1', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'sec-educ-recife', 'primary_executor', 1, 0, 'Gestão educacional'),
                ('r2', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'comptroller_or_ombudsman', 'municipal', 'cgm-recife', 'audit_control', 2, 0, 'Controle interno'),
                ('r3', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'prosecutor_office', 'state', 'mppe-educ-recife', 'legal_guarantor', 3, 0, 'MPPE'),
                ('r4', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'judicial_court_or_vara', 'state', 'vara-fazenda-recife', 'judicial_forum_ref', 3, 0, 'Inércia judicial');

             INSERT INTO public_facilities (id, territory_id, facility_type, managing_sphere, policy_domain_code, managing_authority_id, name, lat, lon, source_name, updated_at) VALUES
                ('creche-ibura-1', 'recife-bairro-ibura', 'daycare', 'municipal', 'educacao', 'sec-educ-recife', 'Creche Municipal Ibura', -8.1225, -34.9385, 'Teste', '2026-01-01T00:00:00+00:00'),
                ('cras-coelhos', 'recife-bairro-coelhos', 'cras', 'municipal', 'assistencia_social', 'sec-educ-recife', 'CRAS Coelhos', -8.0710, -34.8921, 'Teste', '2026-01-01T00:00:00+00:00');

             INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, created_at) VALUES
                ('org-ibura', 'Coletivo Mães do Ibura', 'recife-rpa6', 'movimento_popular', 'verified', '2026-01-01T00:00:00+00:00');

             INSERT INTO contractors (id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at) VALUES
                ('cnpj-teste', '11.222.333/0001-81', 'Construtora Exemplo LTDA', 'Exemplo Obras', 'empresa_privada', 'Portal Transparência', '2026-01-01T00:00:00+00:00');

             INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, amendments_value_cents, paid_value_cents, start_date, status, source_name, updated_at) VALUES
                ('ctr-silencio', 'CT-001/2026', 'cnpj-teste', 'sec-educ-recife', 'recife-rpa6', 'educacao', 'Manutenção de creches', 100000000, 20000000, 100000000, '2026-01-01', 'active', 'Portal', '2026-01-01T00:00:00+00:00');

             INSERT INTO contract_facilities (contract_id, facility_id) VALUES ('ctr-silencio', 'creche-ibura-1');",
        )
        .expect("seed");
        conn
    }

    #[test]
    fn ledger_append_only_and_pqc_checkpoint_work() {
        let conn = setup_mini_recife();
        let kp = HybridKeypair::from_seed_material("seed-unit-test").expect("kp");

        append_event(&conn, "test_ev", "e1", &json!({"k": "v"}), None).expect("append");
        let verify = verify_chain(&conn).expect("verify");
        assert!(verify.valid);
        assert_eq!(verify.checked_entries, 1);

        // SQLite trigger bloqueia UPDATE/DELETE em audit_ledger
        assert!(conn
            .execute("UPDATE audit_ledger SET event_type = 'tampered' WHERE seq = 1", [])
            .is_err());
        assert!(conn
            .execute("DELETE FROM audit_ledger WHERE seq = 1", [])
            .is_err());

        let cp = create_signed_checkpoint(&conn, Some("anchor-1"), Some(&kp), None)
            .expect("checkpoint");
        assert_eq!(cp.signature_scheme.as_deref(), Some("ed25519+ml-dsa-65"));
        assert!(cp.signature_hex.as_ref().is_some_and(|h| h.len() > 200));
    }

    #[test]
    fn unhoused_inclusion_stays_gps_and_anti_capture_dossier_pqc() {
        let mut conn = setup_mini_recife();
        conn.execute(
            "INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                ('r-saude', 'saude', 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'sec-educ-recife', 'primary_executor', 1, 0, 'Saúde teste')",
            [],
        )
        .expect("seed saude rule");
        let id_conn = open_identity_connection(Path::new(":memory:")).expect("open id mem");
        init_identity_schema(&id_conn).expect("init id schema");
        let kp = HybridKeypair::from_seed_material("seed-dossier-pqc").expect("kp");
        let salt = "salt-test-capiba";

        // 1. Pessoa em situação de rua sem CEP obrigatório (em banco PII separado)
        let (acc, _tok, _exp) = register_citizen(
            &id_conn,
            &conn,
            RegisterCitizenInput {
                cpf_raw: String::from("52998224725"),
                password: String::from("senha-forte-123"),
                display_name: String::from("Maria da Silva"),
                housing_status: String::from("unhoused_vulnerability"),
                cep: None,
                address_street: None,
                address_neighborhood: String::from("Coelhos"),
                address_city: String::from("Recife"),
                address_state: String::from("PE"),
                territory_id: Some(String::from("recife-bairro-coelhos")),
                reference_facility_id: Some(String::from("cras-coelhos")),
                email: None,
                two_factor_email_enabled: None,
                ..Default::default()
            },
            salt,
        )
        .expect("register unhoused");

        // Login com Argon2id
        let (acc2, _, _) =
            authenticate_citizen(&id_conn, "529.982.247-25", "senha-forte-123", salt).expect("login");
        assert_eq!(acc.id, acc2.id);

        // Não elegível na RPA 6 antes de estadia temporária
        let elig_before = check_territory_eligibility(&id_conn, &conn, &acc, "recife-bairro-ibura")
            .expect("elig");
        assert!(!elig_before.allowed);

        // Estadia temporária libera RPA 6
        create_temporary_stay(&id_conn, &conn, &acc.id, "recife-rpa6", "unhoused_mobility", None, 15)
            .expect("stay");
        let elig_after = check_territory_eligibility(&id_conn, &conn, &acc, "recife-bairro-ibura")
            .expect("elig after");
        assert!(elig_after.allowed);

        // GPS em memória (nunca salvo) próximo à creche do Ibura
        let coords = parse_device_coords(-8.1224, -34.9384, Some(25.0)).expect("coords");
        let loc = verify_device_in_territory(
            &conn,
            "recife-bairro-ibura",
            Some(&coords),
            Some("creche-ibura-1"),
        )
        .expect("verify gps");
        assert!(loc.matched);

        // Fila S3* antes de sinais detecta contrato de alto valor em silêncio
        let silent_before = get_silent_high_value_audit_queue(&conn, None, 10).expect("queue");
        assert_eq!(silent_before.len(), 1);
        assert_eq!(silent_before[0].id, "ctr-silencio");

        // Submeter sinal na creche (com trava anti-captura e foro judicial reference_only)
        let receipt = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("recife-bairro-ibura"),
                summary: String::from(
                    "Creche sem merenda e com infiltração no refeitório há duas semanas.",
                ),
                severity: 4,
                reporter_pseudonym_hash: String::from("pseudo-maria"),
                policy_domain_code: None,
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: None,
                facility_id: Some(String::from("creche-ibura-1")),
                external_protocol_channel: Some(String::from("conecta_recife_156")),
                external_protocol_code: Some(String::from("156-2026-999")),
                location_verification_status: String::from(loc.status.as_code()),
                ..Default::default()
            },
            None,
        )
        .expect("submit");

        // Trigger anti-captura impede DELETE de targets da matrix_rule
        assert!(conn
            .execute(
                "DELETE FROM signal_authority_targets WHERE signal_id = ?1 AND assignment_origin = 'matrix_rule'",
                params![receipt.signal_id],
            )
            .is_err());

        // Corroboração por organização verificada promove para alert_ready
        let corr = corroborate_signal(
            &mut conn,
            &receipt.signal_id,
            "community_org",
            "org-ibura-hash",
            Some("org-ibura"),
            Some("Conferido presencialmente"),
            None,
        )
        .expect("corroborate");
        assert_eq!(corr.trust_tier, "alert_ready");

        // Registrar vistoria S3* irregular dispara Divergência Financeira e EquivocationCertificate (>80% pago)
        record_s3star_field_audit(
            &mut conn,
            &RecordFieldAuditInput {
                community_org_id: Some(String::from("org-ibura")),
                actor_pubkey_hex: None,
                actor_signature_hex: None,
                quorum_witnesses: Vec::new(),
                territory_id: String::from("recife-bairro-ibura"),
                finding_status: String::from("irregularity_found"),
                summary: String::from("Obra paga não executada no telhado da creche."),
                contract_id: Some(String::from("ctr-silencio")),
                facility_id: Some(String::from("creche-ibura-1")),
                evidence_hash: None,
                action_nullifier: None,
                actor_pep_declared: false,
            },
        )
        .expect("s3star");

        let contracts = list_contracts_with_audit(&conn, None, None, None, true).expect("div");
        assert_eq!(contracts.len(), 1);
        assert!(contracts[0].capital_divergence_alert);

        // Gerar dossiê assinado com PQC híbrido e verificar assinatura publicamente
        let dossier =
            generate_verifiable_dossier(&conn, &receipt.signal_id, Some(&kp)).expect("dossier");
        let ver = &dossier["verification"];
        let env = HybridSignatureEnvelope {
            signature_scheme: ver["signature_scheme"].as_str().unwrap().to_owned(),
            ed25519_signature_hex: ver["ed25519_signature_hex"].as_str().unwrap().to_owned(),
            ml_dsa_65_signature_hex: ver["ml_dsa_65_signature_hex"].as_str().unwrap().to_owned(),
            combined_signature_hex: ver["combined_signature_hex"].as_str().unwrap().to_owned(),
        };
        let signed_msg = ver["signed_message"].as_str().unwrap();
        assert!(verify_with_public_key(
            &kp.public_key_info(),
            signed_msg.as_bytes(),
            &env
        ));
        assert!(dossier["capital_context"]["financial_oversight_triggered"]
            .as_bool()
            .unwrap());

        // Anti-maquiagem: resposta oficial -> contestação -> nova resposta -> confirmação comunitária
        let ev_educ_1 = capiba_core::sha256::sha256_hex(b"oficio-educ-1");
        let ev_educ_2 = capiba_core::sha256::sha256_hex(b"oficio-educ-2");
        record_authority_response(
            &mut conn,
            &receipt.signal_id,
            "sec-educ-recife",
            "Equipe enviada para vistoria.",
            Some(&ev_educ_1),
            true,
        )
        .expect("respond");
        contest_authority_response(
            &mut conn,
            &receipt.signal_id,
            "org-ibura",
            "sec-educ-recife",
            "Infiltração continua sem reparo efetivo.",
            None,
        )
        .expect("contest");
        record_authority_response(
            &mut conn,
            &receipt.signal_id,
            "sec-educ-recife",
            "Reparo definitivo concluído no telhado e refeitório.",
            Some(&ev_educ_2),
            true,
        )
        .expect("respond after escalation");
        confirm_community_resolution(
            &mut conn,
            &receipt.signal_id,
            "org-ibura",
            "Telhado reformado e merenda normalizada.",
            None,
        )
        .expect("confirm");

        // Perfil de reputação da contratada CNPJ
        let prof = get_entity_reputation_profile(&conn, "contractor", "cnpj-teste", Some(1))
            .expect("contractor profile");
        assert_eq!(prof.reputation.confirmed_resolutions, 1);

        // Privacidade ECA/LGPD rejeita PII
        let err = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("recife-bairro-ibura"),
                summary: String::from("CPF 529.982.247-25 sofrendo agressão infantil."),
                severity: 5,
                reporter_pseudonym_hash: String::from("p"),
                policy_domain_code: Some(String::from("infancia_juventude")),
                demand_nature: String::from("rights_omission_or_denial"),
                federative_sphere: Some(String::from("municipal")),
                facility_id: None,
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .unwrap_err();
        assert!(matches!(err, StoreError::Privacy(_)));
    }

    #[test]
    fn dual_db_isolation_permissions_and_idempotent_migrations() {
        use capiba_core::cpf::RawCpf;
        use ed25519_dalek::SigningKey;

        use crate::auth_repo::{
            MAX_DAILY_ELIGIBILITY_PASSES, current_epoch_day, issue_territorial_eligibility_pass,
            verify_territorial_eligibility_pass,
        };
        use crate::pqc::derive_cpf_lookup_argon2id;
        use crate::territory_repo::{get_territory_provenance, upsert_data_provenance};

        // 1. Fresh public DB has 0 citizen_* tables and has new security tables
        let pub_conn = setup_mini_recife();
        let citizen_tables: i64 = pub_conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name LIKE 'citizen_%'",
                [],
                |r| r.get(0),
            )
            .expect("query tables");
        assert_eq!(citizen_tables, 0);

        for new_tbl in [
            "consumed_capabilities",
            "signal_community_attestations",
            "equivocation_certificates",
            "community_org_rehab_states",
        ] {
            let exists: i64 = pub_conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [new_tbl],
                    |r| r.get(0),
                )
                .expect("table check");
            assert_eq!(exists, 1, "missing table {new_tbl}");
        }

        // 2. Identity DB on disk gets 0o600 permissions, legacy HMAC migrates on login,
        //    and eligibility passes never store ephemeral_pubkey_hex next to account_id
        let tmp_dir = std::env::temp_dir().join(format!("capiba_id_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).expect("mkdir");
        let id_path = tmp_dir.join("identity.db");
        let id_conn = open_identity_connection(&id_path).expect("open id file");
        init_identity_schema(&id_conn).expect("init id schema");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&id_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let salt = "pepper-dual-db";
        let (acc, _, _) = register_citizen(
            &id_conn,
            &pub_conn,
            RegisterCitizenInput {
                cpf_raw: String::from("52998224725"),
                password: String::from("senha-forte-123"),
                display_name: String::from("João do Recife"),
                housing_status: String::from("unhoused_vulnerability"),
                cep: None,
                address_street: None,
                address_neighborhood: String::from("Coelhos"),
                address_city: String::from("Recife"),
                address_state: String::from("PE"),
                territory_id: Some(String::from("recife-bairro-coelhos")),
                reference_facility_id: None,
                email: None,
                two_factor_email_enabled: None,
                ..Default::default()
            },
            salt,
        )
        .expect("register");

        // Simula linha legada HMAC-SHA256 e confirma migração transparente no login
        let raw_cpf = RawCpf::parse("52998224725").expect("cpf");
        let legacy_hmac = raw_cpf.to_hmac_hash(salt);
        let argon_hash = derive_cpf_lookup_argon2id(&raw_cpf, salt).expect("argon");
        id_conn
            .execute(
                "UPDATE citizen_accounts SET cpf_hash = ?1 WHERE id = ?2",
                params![legacy_hmac.as_str(), acc.id],
            )
            .expect("downgrade to legacy hmac");
        authenticate_citizen(&id_conn, "529.982.247-25", "senha-forte-123", salt)
            .expect("legacy login should succeed and migrate");
        let migrated_hash: String = id_conn
            .query_row(
                "SELECT cpf_hash FROM citizen_accounts WHERE id = ?1",
                [&acc.id],
                |r| r.get(0),
            )
            .expect("fetch migrated hash");
        assert_eq!(migrated_hash, argon_hash);

        // Passe efêmero não-vinculável de elegibilidade territorial + teto diário
        let kp = HybridKeypair::from_seed_material("seed-elig-pass").expect("kp");
        let eph_sk = SigningKey::from_bytes(&[9u8; 32]);
        let eph_pk_hex = hex::encode(eph_sk.verifying_key().to_bytes());
        let day = current_epoch_day();

        let denied = issue_territorial_eligibility_pass(
            &id_conn,
            &pub_conn,
            &kp,
            &acc,
            "recife-bairro-ibura",
            &eph_pk_hex,
            day,
        )
        .unwrap_err();
        assert!(matches!(denied, StoreError::TerritoryNotEligible { .. }));

        let pass = issue_territorial_eligibility_pass(
            &id_conn,
            &pub_conn,
            &kp,
            &acc,
            "recife-bairro-coelhos",
            &eph_pk_hex,
            day,
        )
        .expect("issue pass");
        assert!(verify_territorial_eligibility_pass(&kp, &pass));

        let mut tampered = pass.clone();
        tampered.territory_id = String::from("recife-bairro-ibura");
        assert!(!verify_territorial_eligibility_pass(&kp, &tampered));

        // Confirma que ephemeral_pubkey_hex não foi armazenado em nenhuma tabela de identidade
        let cnt_eph: i64 = id_conn
            .query_row(
                "SELECT COUNT(*) FROM territorial_pass_daily_counters WHERE account_id = ?1 AND epoch_day = ?2 AND issued_count = 1",
                params![acc.id, day],
                |r| r.get(0),
            )
            .expect("counter");
        assert_eq!(cnt_eph, 1);

        for _ in 1..MAX_DAILY_ELIGIBILITY_PASSES {
            issue_territorial_eligibility_pass(
                &id_conn,
                &pub_conn,
                &kp,
                &acc,
                "recife-bairro-coelhos",
                &eph_pk_hex,
                day,
            )
            .expect("within cap");
        }
        let capped = issue_territorial_eligibility_pass(
            &id_conn,
            &pub_conn,
            &kp,
            &acc,
            "recife-bairro-coelhos",
            &eph_pk_hex,
            day,
        )
        .unwrap_err();
        assert!(matches!(capped, StoreError::Auth { status: 429, .. }));

        // 3. Migração idempotente de tabelas legadas (4-status provenance & NOT NULL community_org_id)
        let legacy_path = tmp_dir.join("legacy_public.db");
        let legacy_conn = open_connection(&legacy_path).expect("open legacy");
        legacy_conn
            .execute_batch(
                "PRAGMA foreign_keys = ON;
                 CREATE TABLE territories (
                     id TEXT PRIMARY KEY, parent_id TEXT, level TEXT NOT NULL, name TEXT NOT NULL,
                     ibge_code TEXT, geometry_ref TEXT, centroid_lat REAL, centroid_lon REAL,
                     metadata_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
                 );
                 CREATE TABLE public_contracts (
                     id TEXT PRIMARY KEY, contract_number TEXT NOT NULL, contractor_id TEXT NOT NULL,
                     authority_unit_id TEXT NOT NULL, territory_id TEXT NOT NULL, policy_domain_code TEXT NOT NULL,
                     object_summary TEXT NOT NULL, initial_value_cents INTEGER NOT NULL,
                     amendments_value_cents INTEGER NOT NULL DEFAULT 0, paid_value_cents INTEGER NOT NULL DEFAULT 0,
                     start_date TEXT NOT NULL, end_date TEXT, status TEXT NOT NULL DEFAULT 'active',
                     source_name TEXT NOT NULL, source_url TEXT, updated_at TEXT NOT NULL
                 );
                 CREATE TABLE public_facilities (
                     id TEXT PRIMARY KEY, territory_id TEXT NOT NULL, facility_type TEXT NOT NULL,
                     managing_sphere TEXT NOT NULL DEFAULT 'municipal', policy_domain_code TEXT,
                     managing_authority_id TEXT, name TEXT NOT NULL, address TEXT, lat REAL, lon REAL,
                     source_name TEXT NOT NULL, external_id TEXT, metadata_json TEXT NOT NULL DEFAULT '{}',
                     updated_at TEXT NOT NULL
                 );
                 CREATE TABLE community_orgs (
                     id TEXT PRIMARY KEY, name TEXT NOT NULL, territory_id TEXT NOT NULL,
                     org_type TEXT NOT NULL DEFAULT 'associacao_comunitaria',
                     verification_status TEXT NOT NULL DEFAULT 'pending',
                     public_key_pem TEXT, contact_public_json TEXT NOT NULL DEFAULT '{}',
                     created_at TEXT NOT NULL
                 );
                 CREATE TABLE audit_ledger (
                     seq INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL,
                     entity_id TEXT NOT NULL, payload_json TEXT NOT NULL, payload_hash TEXT NOT NULL,
                     prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL
                 );
                 CREATE TRIGGER trg_audit_ledger_no_update BEFORE UPDATE ON audit_ledger BEGIN
                     SELECT RAISE(ABORT, 'immutable');
                 END;
                 CREATE TRIGGER trg_audit_ledger_no_delete BEFORE DELETE ON audit_ledger BEGIN
                     SELECT RAISE(ABORT, 'immutable');
                 END;
                 CREATE TABLE field_audits_s3star (
                     id TEXT PRIMARY KEY,
                     contract_id TEXT REFERENCES public_contracts(id) ON DELETE SET NULL,
                     facility_id TEXT REFERENCES public_facilities(id) ON DELETE SET NULL,
                     territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
                     community_org_id TEXT NOT NULL REFERENCES community_orgs(id) ON DELETE RESTRICT,
                     finding_status TEXT NOT NULL CHECK (finding_status IN ('regular_verified', 'irregularity_found', 'access_denied')),
                     summary TEXT NOT NULL, evidence_hash TEXT, created_at TEXT NOT NULL
                 );
                 CREATE TABLE territory_data_provenance (
                     territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
                     axis_code TEXT NOT NULL CHECK (axis_code IN ('A', 'B', 'C', 'D', 'E', 'F')),
                     source_code TEXT NOT NULL, source_label TEXT NOT NULL,
                     status TEXT NOT NULL CHECK (status IN ('ingested', 'entity_omission_verified', 'connector_pending', 'source_unavailable')),
                     reference_year INTEGER, records_count INTEGER NOT NULL DEFAULT 0,
                     source_url TEXT, payload_sha256 TEXT, detail TEXT NOT NULL DEFAULT '',
                     checked_at TEXT NOT NULL, PRIMARY KEY (territory_id, source_code)
                 );
                 INSERT INTO territories (id, parent_id, level, name, created_at) VALUES ('t1', NULL, 'municipality', 'Teste', '2026-01-01T00:00:00+00:00');
                 INSERT INTO community_orgs (id, name, territory_id, verification_status, created_at) VALUES ('org1', 'OSC Real', 't1', 'verified', '2026-01-01T00:00:00+00:00');
                 INSERT INTO field_audits_s3star (id, territory_id, community_org_id, finding_status, summary, created_at)
                     VALUES ('aud-old', 't1', 'org1', 'regular_verified', 'Tudo certo', '2026-01-01T00:00:00+00:00');
                 INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, records_count, checked_at)
                     VALUES ('t1', 'A', 'siconfi', 'SICONFI', 'ingested', 2, '2026-01-01T00:00:00+00:00');",
            )
            .expect("seed legacy");
        append_event(&legacy_conn, "legacy_ev", "t1", &json!({"ok": true}), None).expect("ledger");

        init_schema(&legacy_conn).expect("migrate legacy");
        // Idempotent second call
        init_schema(&legacy_conn).expect("migrate legacy idempotent");

        assert!(verify_chain(&legacy_conn).expect("verify ledger").valid);
        upsert_data_provenance(
            &legacy_conn,
            "t1",
            "A",
            "emendas",
            "Emendas",
            "measured_zero",
            Some(2025),
            0,
            None,
            None,
            "Zero real",
            "2026-01-02T00:00:00+00:00",
        )
        .expect("measured_zero after migration");
        upsert_data_provenance(
            &legacy_conn,
            "t1",
            "A",
            "siconfi_mun",
            "SICONFI Mun",
            "inapplicable",
            Some(2025),
            0,
            None,
            None,
            "DF inaplicável",
            "2026-01-02T00:00:00+00:00",
        )
        .expect("inapplicable after migration");
        let prov = get_territory_provenance(&legacy_conn, "t1").expect("prov");
        assert_eq!(prov.ingested_sources, 1);
        assert_eq!(prov.measured_zero_sources, 1);
        assert_eq!(prov.inapplicable_sources, 1);
        assert_eq!(prov.entity_omissions_verified, 0);

        // field_audits_s3star agora aceita community_org_id NULL
        legacy_conn
            .execute(
                "INSERT INTO field_audits_s3star (id, territory_id, community_org_id, actor_pubkey_hex, quorum_count, finding_status, summary, created_at)
                 VALUES ('aud-new', 't1', NULL, 'abcd', 3, 'regular_verified', 'Quórum cidadão', '2026-01-02T00:00:00+00:00')",
                [],
            )
            .expect("nullable community_org_id");
        let old_aud: String = legacy_conn
            .query_row("SELECT summary FROM field_audits_s3star WHERE id = 'aud-old'", [], |r| r.get(0))
            .expect("preserved old row");
        assert_eq!(old_aud, "Tudo certo");

        drop(id_conn);
        drop(legacy_conn);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn state_machine_guards_community_quorum_rehab_and_equivocation() {
        use capiba_core::sha256::sha256_hex;
        use ed25519_dalek::{Signer, SigningKey};

        use crate::algedonia_repo::{
            CommunityAttestationInput, SignalTransitionAction, community_attestation_message,
            ensure_valid_transition, escalate_overdue_signal, submit_community_attestation,
        };
        use crate::capital_repo::{
            CitizenAuditWitness, list_equivocation_certificates, s3star_audit_message,
        };
        use crate::territory_repo::{
            endorse_real_osc, get_osc_rehab_state, vote_osc_quarantine, vote_osc_rehab_advance,
        };

        let mut conn = setup_mini_recife();
        conn.execute(
            "INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                ('r-saude', 'saude', 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'sec-educ-recife', 'primary_executor', 1, 0, 'Saúde teste')",
            [],
        )
        .expect("seed saude rule");

        // 1. State transition guard checks
        assert!(ensure_valid_transition("logged", SignalTransitionAction::AuthorityResponse, false, false).is_err());
        assert!(ensure_valid_transition("flagged_anomaly", SignalTransitionAction::AuthorityResponse, false, false).is_err());
        assert!(ensure_valid_transition("resolved_confirmed", SignalTransitionAction::AuthorityResponse, false, false).is_err());
        assert!(ensure_valid_transition("corroborated", SignalTransitionAction::ContestResponse, false, false).is_err());
        assert!(ensure_valid_transition("response_under_review", SignalTransitionAction::ContestResponse, false, false).is_ok());
        assert!(ensure_valid_transition("corroborated", SignalTransitionAction::EscalateOverdue, false, false).is_err());
        assert!(ensure_valid_transition("corroborated", SignalTransitionAction::EscalateOverdue, true, false).is_ok());
        assert!(ensure_valid_transition("corroborated", SignalTransitionAction::EscalateOverdue, false, true).is_ok());

        // 2. Submit signal, try premature escalate & response on logged -> rejected
        let sig = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("recife-bairro-ibura"),
                summary: String::from("Posto de saúde sem insumos básicos de emergência."),
                severity: 5,
                reporter_pseudonym_hash: String::from("reporter-alpha"),
                policy_domain_code: Some(String::from("saude")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                facility_id: None,
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .expect("submit vital signal");

        assert!(
            record_authority_response(&mut conn, &sig.signal_id, "sec-educ-recife", "Resposta prematura", None, true)
                .is_err()
        );
        assert!(escalate_overdue_signal(&mut conn, &sig.signal_id, "Escalonar sem corroboração").is_err());

        // Corroborate via real OSC
        corroborate_signal(
            &mut conn,
            &sig.signal_id,
            "community_org",
            "org-ibura-corr",
            Some("org-ibura"),
            None,
            None,
        )
        .expect("corroborate");

        // Vital halt allows escalation even before sla_due_at on severity 5 saude
        let esc = escalate_overdue_signal(&mut conn, &sig.signal_id, "Parada vital: risco iminente")
            .expect("vital halt escalation");
        assert!(esc.payload_json.contains("\"vital_halt\":true"));

        // Non-vital severity 3 signal rejects escalation while SLA is not overdue
        let sig_edu = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("recife-bairro-ibura"),
                summary: String::from("Falta de ventiladores na sala de aula."),
                severity: 3,
                reporter_pseudonym_hash: String::from("reporter-beta"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                facility_id: Some(String::from("creche-ibura-1")),
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .expect("submit edu");
        corroborate_signal(
            &mut conn,
            &sig_edu.signal_id,
            "community_org",
            "org-ibura-corr-2",
            Some("org-ibura"),
            None,
            None,
        )
        .expect("corroborate edu");
        assert!(escalate_overdue_signal(&mut conn, &sig_edu.signal_id, "Ainda no prazo").is_err());

        // Contest requires response_under_review
        assert!(
            contest_authority_response(&mut conn, &sig_edu.signal_id, "org-ibura", "sec-educ-recife", "Sem resposta ainda", None)
                .is_err()
        );

        let ev_resp_1 = capiba_core::sha256::sha256_hex(b"ev-resp-1");
        record_authority_response(
            &mut conn,
            &sig_edu.signal_id,
            "sec-educ-recife",
            "Ventiladores serão instalados na próxima semana.",
            Some(&ev_resp_1),
            true,
        )
        .expect("authority response");

        // 3. Community Quorum (3 distinct Ed25519 citizen keys) + Equivocation detection
        let w1 = SigningKey::from_bytes(&[11u8; 32]);
        let w2 = SigningKey::from_bytes(&[12u8; 32]);
        let w3 = SigningKey::from_bytes(&[13u8; 32]);
        let w_equiv = SigningKey::from_bytes(&[14u8; 32]);

        let sum_contest = "Ventiladores ainda não chegaram.";
        let sum_sha = sha256_hex(sum_contest.as_bytes());
        let msg_c = community_attestation_message(
            &sig_edu.signal_id,
            "contest",
            Some("sec-educ-recife"),
            &sum_sha,
            Some("ev-hash-1"),
        );

        let r1 = submit_community_attestation(
            &mut conn,
            &CommunityAttestationInput {
                signal_id: sig_edu.signal_id.clone(),
                action_kind: String::from("contest"),
                contested_authority_id: Some(String::from("sec-educ-recife")),
                actor_pubkey_hex: hex::encode(w1.verifying_key().to_bytes()),
                actor_signature_hex: hex::encode(w1.sign(msg_c.as_bytes()).to_bytes()),
                summary: String::from(sum_contest),
                evidence_hash: Some(String::from("ev-hash-1")),
                action_nullifier: None,
                actor_pep_declared: false,
            },
        )
        .expect("w1");
        assert!(!r1.transitioned);
        assert_eq!(r1.quorum_count, 1);

        // Equivocator signs BOTH confirm_resolution AND contest -> rejected from quorum + certificate stored!
        let sum_conf = "Tudo resolvido sim.";
        let msg_conf = community_attestation_message(
            &sig_edu.signal_id,
            "confirm_resolution",
            None,
            &sha256_hex(sum_conf.as_bytes()),
            None,
        );
        submit_community_attestation(
            &mut conn,
            &CommunityAttestationInput {
                signal_id: sig_edu.signal_id.clone(),
                action_kind: String::from("confirm_resolution"),
                contested_authority_id: None,
                actor_pubkey_hex: hex::encode(w_equiv.verifying_key().to_bytes()),
                actor_signature_hex: hex::encode(w_equiv.sign(msg_conf.as_bytes()).to_bytes()),
                summary: String::from(sum_conf),
                evidence_hash: None,
                action_nullifier: None,
                actor_pep_declared: false,
            },
        )
        .expect("equiv first");
        let r_eq = submit_community_attestation(
            &mut conn,
            &CommunityAttestationInput {
                signal_id: sig_edu.signal_id.clone(),
                action_kind: String::from("contest"),
                contested_authority_id: Some(String::from("sec-educ-recife")),
                actor_pubkey_hex: hex::encode(w_equiv.verifying_key().to_bytes()),
                actor_signature_hex: hex::encode(w_equiv.sign(msg_c.as_bytes()).to_bytes()),
                summary: String::from(sum_contest),
                evidence_hash: Some(String::from("ev-hash-1")),
                action_nullifier: None,
                actor_pep_declared: false,
            },
        )
        .expect("equiv second");
        assert!(r_eq.equivocation_detected);
        assert!(!r_eq.transitioned);
        assert_eq!(r_eq.quorum_count, 1);

        let r2 = submit_community_attestation(
            &mut conn,
            &CommunityAttestationInput {
                signal_id: sig_edu.signal_id.clone(),
                action_kind: String::from("contest"),
                contested_authority_id: Some(String::from("sec-educ-recife")),
                actor_pubkey_hex: hex::encode(w2.verifying_key().to_bytes()),
                actor_signature_hex: hex::encode(w2.sign(msg_c.as_bytes()).to_bytes()),
                summary: String::from(sum_contest),
                evidence_hash: Some(String::from("ev-hash-1")),
                action_nullifier: None,
                actor_pep_declared: false,
            },
        )
        .expect("w2");
        assert!(!r2.transitioned);
        assert_eq!(r2.quorum_count, 2);

        let r3 = submit_community_attestation(
            &mut conn,
            &CommunityAttestationInput {
                signal_id: sig_edu.signal_id.clone(),
                action_kind: String::from("contest"),
                contested_authority_id: Some(String::from("sec-educ-recife")),
                actor_pubkey_hex: hex::encode(w3.verifying_key().to_bytes()),
                actor_signature_hex: hex::encode(w3.sign(msg_c.as_bytes()).to_bytes()),
                summary: String::from(sum_contest),
                evidence_hash: Some(String::from("ev-hash-1")),
                action_nullifier: None,
                actor_pep_declared: false,
            },
        )
        .expect("w3 triggers quorum");
        assert!(r3.transitioned);
        assert_eq!(r3.quorum_count, 3);
        assert_eq!(r3.new_trust_tier, "escalated");
        let ledger_ev = r3.ledger_entry.expect("ledger entry");
        assert!(ledger_ev.payload_json.contains("\"delta_status_zero\":true"));

        // 4. Citizen-quorum S3* audit (community_org_id: None) + EquivocationCertificate on >=80%-paid contract
        let s3_sum = "Fiscalização presencial encontrou telhado sem reforma apesar de 83% pago.";
        let s3_ev = "sha256-foto-campo-01";
        let s3_msg = s3star_audit_message(
            "recife-bairro-ibura",
            Some("ctr-silencio"),
            Some("creche-ibura-1"),
            "irregularity_found",
            s3_ev,
            &sha256_hex(s3_sum.as_bytes()),
        );
        let witnesses: Vec<CitizenAuditWitness> = [&w1, &w2]
            .iter()
            .map(|sk| CitizenAuditWitness {
                actor_pubkey_hex: hex::encode(sk.verifying_key().to_bytes()),
                actor_signature_hex: hex::encode(sk.sign(s3_msg.as_bytes()).to_bytes()),
            })
            .collect();

        // Menos de 2 testemunhas falha
        assert!(
            record_s3star_field_audit(
                &mut conn,
                &RecordFieldAuditInput {
                    community_org_id: None,
                    actor_pubkey_hex: Some(witnesses[0].actor_pubkey_hex.clone()),
                    actor_signature_hex: Some(witnesses[0].actor_signature_hex.clone()),
                    quorum_witnesses: Vec::new(),
                    territory_id: String::from("recife-bairro-ibura"),
                    finding_status: String::from("irregularity_found"),
                    summary: String::from(s3_sum),
                    contract_id: Some(String::from("ctr-silencio")),
                    facility_id: Some(String::from("creche-ibura-1")),
                    evidence_hash: Some(String::from(s3_ev)),
                    action_nullifier: None,
                    actor_pep_declared: false,
                },
            )
            .is_err()
        );

        let (aud_id, _) = record_s3star_field_audit(
            &mut conn,
            &RecordFieldAuditInput {
                community_org_id: None,
                actor_pubkey_hex: Some(witnesses[0].actor_pubkey_hex.clone()),
                actor_signature_hex: Some(witnesses[0].actor_signature_hex.clone()),
                quorum_witnesses: witnesses,
                territory_id: String::from("recife-bairro-ibura"),
                finding_status: String::from("irregularity_found"),
                summary: String::from(s3_sum),
                contract_id: Some(String::from("ctr-silencio")),
                facility_id: Some(String::from("creche-ibura-1")),
                evidence_hash: Some(String::from(s3_ev)),
                action_nullifier: None,
                actor_pep_declared: false,
            },
        )
        .expect("citizen-quorum s3star audit");
        let stored_q: i64 = conn
            .query_row(
                "SELECT quorum_count FROM field_audits_s3star WHERE id = ?1",
                [&aud_id],
                |r| r.get(0),
            )
            .expect("quorum_count");
        assert_eq!(stored_q, 2);

        let certs = list_equivocation_certificates(&conn, Some("contract"), Some("ctr-silencio"), None)
            .expect("certs");
        assert!(!certs.is_empty());

        // 5. RehabLattice OSC endorsement & quarantine + synthetic rejection
        conn.execute_batch(
            "INSERT INTO community_orgs (id, name, territory_id, verification_status, created_at) VALUES
                ('org-synthetic-forum-cidadao', 'Fórum Sintético', 'recife', 'verified', '2026-01-01T00:00:00+00:00'),
                ('org-ipea-2', 'Associação Real 2', 'recife', 'pending', '2026-01-01T00:00:00+00:00'),
                ('org-ipea-3', 'Associação Real 3', 'recife', 'verified', '2026-01-01T00:00:00+00:00'),
                ('org-ipea-4', 'Associação Real 4', 'recife', 'verified', '2026-01-01T00:00:00+00:00');",
        )
        .expect("seed oscs");

        assert!(endorse_real_osc(&mut conn, "org-synthetic-forum-cidadao", "admin").is_err());
        assert!(
            corroborate_signal(
                &mut conn,
                &sig_edu.signal_id,
                "community_org",
                "synth-hash",
                Some("org-synthetic-forum-cidadao"),
                None,
                None,
            )
            .is_err()
        );

        let st_endorsed = endorse_real_osc(&mut conn, "org-ipea-2", "ipea-sync").expect("endorse");
        assert_eq!(st_endorsed.phase, "active");
        assert!(st_endorsed.has_witness_power);

        let fraud_hex = sha256_hex(b"relatorio-falso");
        vote_osc_quarantine(&mut conn, "org-ipea-2", "org-ibura", &fraud_hex, None).expect("v1");
        let st_q = vote_osc_quarantine(&mut conn, "org-ipea-2", "org-ipea-3", &fraud_hex, None)
            .expect("v2 quarantines");
        assert_eq!(st_q.phase, "quarantined");
        assert!(!st_q.has_witness_power);
        assert_eq!(st_q.generation, 1);

        // Quarantined OSC cannot corroborate
        assert!(
            corroborate_signal(
                &mut conn,
                &sig_edu.signal_id,
                "community_org",
                "ipea2-hash",
                Some("org-ipea-2"),
                None,
                None,
            )
            .is_err()
        );

        // Rehabilitate through Canary -> Pharmacovigilance -> Active (q_rehab = 3, vigil_ticks >= 1)
        for voter in ["org-ibura", "org-ipea-3", "org-ipea-4"] {
            vote_osc_rehab_advance(&mut conn, "org-ipea-2", voter, 0, None).expect("to canary");
        }
        assert_eq!(get_osc_rehab_state(&conn, "org-ipea-2").expect("st").phase, "canary");

        for voter in ["org-ibura", "org-ipea-3", "org-ipea-4"] {
            vote_osc_rehab_advance(&mut conn, "org-ipea-2", voter, 0, None).expect("to pharma");
        }
        assert_eq!(
            get_osc_rehab_state(&conn, "org-ipea-2").expect("st").phase,
            "pharmacovigilance"
        );

        // Fails before vigil window elapses
        assert!(vote_osc_rehab_advance(&mut conn, "org-ipea-2", "org-ibura", 0, None).is_err());

        for voter in ["org-ibura", "org-ipea-3", "org-ipea-4"] {
            vote_osc_rehab_advance(&mut conn, "org-ipea-2", voter, 1, None).expect("to active");
        }
        let st_active = get_osc_rehab_state(&conn, "org-ipea-2").expect("active");
        assert_eq!(st_active.phase, "active");
        assert!(st_active.has_witness_power);
    }

    #[test]
    fn geo_bbox_authority_filter_structural_load_and_epistemic_blind_spot() {
        use crate::geo_repo::resolve_device_location;
        use crate::reputation_repo::evaluate_structural_load;
        use crate::territory_repo::upsert_data_provenance;

        let mut conn = setup_mini_recife();
        conn.execute(
            "INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                ('r-saude', 'saude', 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'sec-educ-recife', 'primary_executor', 1, 0, 'Saúde teste')",
            [],
        )
        .expect("seed saude rule");

        // 1. Geo bounding-box uses idx_territories_level_coords and finds Recife, not distant city
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, centroid_lat, centroid_lon, created_at) VALUES
                ('sp', NULL, 'municipality', 'São Paulo', -23.5505, -46.6333, '2026-01-01T00:00:00+00:00')",
            [],
        )
        .expect("insert sp");
        let plan_detail: String = conn
            .query_row(
                "EXPLAIN QUERY PLAN
                 SELECT id, parent_id, name, centroid_lat, centroid_lon
                 FROM territories
                 WHERE level = 'municipality'
                   AND centroid_lat BETWEEN -8.5 AND -7.5
                   AND centroid_lon BETWEEN -35.5 AND -34.2",
                [],
                |r| r.get(3),
            )
            .expect("explain");
        assert!(
            plan_detail.contains("idx_territories_level_coords"),
            "unexpected query plan: {plan_detail}"
        );

        let coords = parse_device_coords(-8.0631, -34.8711, Some(20.0)).expect("coords");
        let res = resolve_device_location(&conn, &coords).expect("resolve");
        assert!(res.within_supported_area);
        assert_eq!(
            res.nearest_municipality.as_ref().map(|m| m.id.as_str()),
            Some("recife")
        );

        // 2. authority_filter isolates Authority B from Authority A's contested response
        conn.execute_batch(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at) VALUES
                ('sec-saude-recife', 'Secretaria de Saúde', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, 1, '2026-01-01T00:00:00+00:00');
             INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                ('sec-saude-recife', 'recife', 'primary');",
        )
        .expect("insert auth B");

        let s1 = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("recife-bairro-ibura"),
                summary: String::from("Falta de acessibilidade e goteira na escola."),
                severity: 4,
                reporter_pseudonym_hash: String::from("rep-iso"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                facility_id: Some(String::from("creche-ibura-1")),
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .expect("submit");
        corroborate_signal(
            &mut conn,
            &s1.signal_id,
            "community_org",
            "org-iso",
            Some("org-ibura"),
            None,
            None,
        )
        .expect("corr");
        // Adiciona sec-saude-recife como co-target em s1
        conn.execute(
            "INSERT INTO signal_authority_targets (
                id, signal_id, authority_unit_id, raci_role, activation_stage,
                assignment_origin, justification, status, created_at, updated_at
             ) VALUES ('t-saude', ?1, 'sec-saude-recife', 'articulator_requester', 1, 'community_org_addition', 'apoio', 'active', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
            [&s1.signal_id],
        )
        .expect("co-target");

        // sec-saude-recife responde limpo; sec-educ-recife responde e é contestada
        let ev_saude_b = capiba_core::sha256::sha256_hex(b"oficio-saude-b");
        let ev_educ_a = capiba_core::sha256::sha256_hex(b"oficio-educ-a");
        record_authority_response(
            &mut conn,
            &s1.signal_id,
            "sec-saude-recife",
            "Atendimento médico e insumos normalizados na unidade.",
            Some(&ev_saude_b),
            true,
        )
        .expect("resp B");
        record_authority_response(
            &mut conn,
            &s1.signal_id,
            "sec-educ-recife",
            "Equipe técnica afirmou que o telhado já foi reparado.",
            Some(&ev_educ_a),
            true,
        )
        .expect("resp A");
        contest_authority_response(
            &mut conn,
            &s1.signal_id,
            "org-ibura",
            "sec-educ-recife",
            "Vistoria comunitária constatou que o telhado continua com goteiras.",
            None,
        )
        .expect("contest A");

        let prof_a = get_entity_reputation_profile(&conn, "authority", "sec-educ-recife", Some(1))
            .expect("prof A");
        let prof_b = get_entity_reputation_profile(&conn, "authority", "sec-saude-recife", Some(1))
            .expect("prof B");
        assert_eq!(prof_a.reputation.responses_total, 1);
        assert_eq!(prof_a.reputation.contested_responses, 1);
        assert_eq!(prof_a.reputation.response_integrity_ppm, Some(0));
        assert_eq!(prof_b.reputation.responses_total, 1);
        assert_eq!(prof_b.reputation.contested_responses, 0);
        assert_eq!(prof_b.reputation.response_integrity_ppm, Some(1_000_000));

        // 3. Dynamic national structural load + Meng/Chao2 blind-spot warning + measured_zero/inapplicable
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                ('br-ma-caxias', NULL, 'municipality', 'Caxias', '2103000', '2026-01-01T00:00:00+00:00');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('br-ma-caxias', 'populacao_total', 1600000000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('br-ma-caxias', 'taxa_mortalidade_infantil', 295000, 'obitos_por_1000_nv', 2022, 'SIM', '2026-01-01T00:00:00+00:00'),
                ('br-ma-caxias', 'saneamento_adequado_pct', 350000, '%', 2022, 'IBGE', '2026-01-01T00:00:00+00:00');
             INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, paid_cents, source_name, updated_at) VALUES
                ('br-ma-caxias', 'saude', 2025, '10', 2000000000, 1600000000, 'SICONFI', '2026-01-01T00:00:00+00:00');",
        )
        .expect("seed caxias");

        upsert_data_provenance(
            &conn,
            "br-ma-caxias",
            "A",
            "transferegov_emendas",
            "Emendas",
            "measured_zero",
            Some(2025),
            0,
            None,
            None,
            "Zero emendas",
            "2026-01-01T00:00:00+00:00",
        )
        .expect("measured_zero");
        upsert_data_provenance(
            &conn,
            "br-ma-caxias",
            "A",
            "rfb_qsa",
            "QSA",
            "inapplicable",
            Some(2025),
            0,
            None,
            None,
            "Sem QSA",
            "2026-01-01T00:00:00+00:00",
        )
        .expect("inapplicable");

        // Sem Eixo B ingerido ainda -> public_facilities_per_100k NÃO é sintetizado como 0.0 (Codd P0-7),
        // enquanto LOA per capita R$ 125/hab (< R$ 500/hab) já sustenta structural_scarcity = 750_000 ppm.
        let dyn_load_no_axis_b =
            evaluate_structural_load(&conn, Some("br-ma-caxias")).expect("dyn load no axis b");
        assert_eq!(dyn_load_no_axis_b.level, "severe_underfunding");
        assert_eq!(dyn_load_no_axis_b.framing, "structural_scarcity");
        assert_eq!(dyn_load_no_axis_b.v_struct_ppm, Some(750_000));
        assert_eq!(
            dyn_load_no_axis_b.indicators.get("public_facilities_per_100k"),
            None
        );

        // Após carimbo oficial de Eixo B (`measured_zero`), 0 equipamentos é dado medido real.
        upsert_data_provenance(
            &conn,
            "br-ma-caxias",
            "B",
            "cnes_datasus",
            "CNES DataSUS",
            "measured_zero",
            Some(2025),
            0,
            None,
            None,
            "Sem unidades CNES registradas",
            "2026-01-01T00:00:00+00:00",
        )
        .expect("axis b measured_zero");

        let dyn_load = evaluate_structural_load(&conn, Some("br-ma-caxias")).expect("dyn load");
        assert_eq!(dyn_load.level, "severe_underfunding");
        assert_eq!(dyn_load.framing, "structural_scarcity");
        assert!(dyn_load.v_struct_ppm.unwrap_or(0) >= 700_000);
        assert_eq!(dyn_load.indicators.get("public_facilities_per_100k"), Some(&0.0));

        let caxias_prof =
            get_entity_reputation_profile(&conn, "territory", "br-ma-caxias", Some(1))
                .expect("caxias profile");
        let idx = caxias_prof.official_outcome_index.expect("official idx");
        assert_eq!(idx.opacity_penalty_ppm, 0);
        assert!(!idx.opacity_alert);
        assert_eq!(idx.measured_zero_sources, 2);
        assert_eq!(idx.inapplicable_sources, 1);
        assert!(idx.critical_vital_alert);
        assert_eq!(idx.binding_axis.as_deref(), Some("vital"));
        assert_eq!(idx.verdict_code, "critical_outcomes");
        let blind = idx.epistemic_blind_spot.expect("blind spot");
        assert!(blind.warning);
        assert_eq!(blind.signals_count, 0);
        assert_eq!(blind.meng_abs_bias_ppm, None);
        assert_eq!(blind.debiased_level_ppm, idx.final_score_ppm);
        assert!(blind.unobserved_lower_bound >= 1);
    }

    #[test]
    fn official_outcome_index_comparison_and_states_overview_work() {
        let conn = setup_mini_recife();

        // Adiciona estados BR-PE e BR-BA, vincula Recife a BR-PE e cria Salvador + município inativo
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', '76', '{}', '2026-01-01T00:00:00+00:00'),
                ('br-pe', 'br', 'state', 'Pernambuco', '26', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00+00:00'),
                ('br-ba', 'br', 'state', 'Bahia', '29', '{\"uf\":\"BA\"}', '2026-01-01T00:00:00+00:00'),
                ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00+00:00'),
                ('br-ba-salvador', 'br-ba', 'municipality', 'Salvador', '2927408', '{\"uf\":\"BA\"}', '2026-01-01T00:00:00+00:00');
             UPDATE territories SET parent_id = 'br-pe', ibge_code = '2611606', metadata_json = '{\"uf\":\"PE\"}' WHERE id = 'recife';

             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at) VALUES
                ('sec-educ-salvador', 'Secretaria de Educação de Salvador', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, 1, '2026-01-01T00:00:00+00:00');
             INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                ('sec-educ-salvador', 'br-ba-salvador', 'primary');

             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('recife', 'ideb_anos_iniciais', 55000, 'nota_0_10', 2023, 'INEP', '2026-01-01T00:00:00+00:00'),
                ('recife', 'ideb_anos_finais', 49000, 'nota_0_10', 2023, 'INEP', '2026-01-01T00:00:00+00:00'),
                ('recife', 'taxa_mortalidade_infantil', 109300, 'obitos_por_1000_nv', 2022, 'SIM', '2026-01-01T00:00:00+00:00'),
                ('recife', 'saneamento_adequado_pct', 794000, '%', 2022, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('recife', 'taxa_alfabetizacao_pct', 945000, '%', 2022, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('recife', 'renda_domiciliar_per_capita_brl', 22847700, 'BRL', 2022, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('recife', 'pib_per_capita_brl', 369195800, 'BRL', 2021, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('br-pe-olinda', 'renda_domiciliar_per_capita_brl', 14152300, 'BRL', 2022, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('br-ba-salvador', 'ideb_anos_iniciais', 58000, 'nota_0_10', 2023, 'INEP', '2026-01-01T00:00:00+00:00'),
                ('br-ba-salvador', 'saneamento_adequado_pct', 880000, '%', 2022, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('br-ba-salvador', 'renda_domiciliar_per_capita_brl', 19500000, 'BRL', 2022, 'IBGE', '2026-01-01T00:00:00+00:00');

             INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, paid_cents, source_name, updated_at) VALUES
                ('recife', 'educacao', 2025, '12', 100000000, 80000000, 'SICONFI', '2026-01-01T00:00:00+00:00'),
                ('br-ba-salvador', 'educacao', 2025, '12', 200000000, 180000000, 'SICONFI', '2026-01-01T00:00:00+00:00');

             INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, records_count, checked_at) VALUES
                ('recife', 'A', 'siconfi_loa', 'SICONFI LOA', 'ingested', 5, '2026-01-01T00:00:00+00:00'),
                ('recife', 'A', 'pncp', 'PNCP', 'connector_pending', 0, '2026-01-01T00:00:00+00:00'),
                ('recife', 'B', 'cnes', 'CNES', 'source_unavailable', 0, '2026-01-01T00:00:00+00:00'),
                ('br-ba-salvador', 'A', 'siconfi_loa', 'SICONFI LOA', 'ingested', 4, '2026-01-01T00:00:00+00:00'),
                ('br-ba-salvador', 'A', 'rfb_qsa', 'QSA', 'entity_omission_verified', 0, '2026-01-01T00:00:00+00:00');",
        )
        .expect("seed phase 5a");

        // 1. Perfil e ranking de Recife (com connector_pending + source_unavailable): ZERO penalidade
        let recife_prof = get_entity_reputation_profile(&conn, "territory", "recife", Some(1))
            .expect("recife profile");
        let recife_idx = recife_prof
            .official_outcome_index
            .as_ref()
            .expect("territory has official_outcome_index");
        assert_eq!(recife_idx.opacity_penalty_ppm, 0);
        assert!(!recife_idx.opacity_alert);
        assert_eq!(recife_idx.audited_metrics_count, 6);
        assert_eq!(recife_idx.not_audited_sources_count, 2);
        assert_eq!(recife_idx.final_score_ppm, recife_idx.base_outcome_ppm);
        // DEC-041: com meta nacional PNE Meta 7 (5.5 anos finais), IDEB 4.9 -> 890_909 ppm;
        // o piso limitante real de Recife passa a ser vital (mortalidade infantil 10.93 -> 726_750 ppm).
        assert_eq!(recife_idx.s_epi_ppm, Some(890_909));
        assert_eq!(recife_idx.binding_axis.as_deref(), Some("vital"));
        assert_eq!(recife_idx.verdict_code, "moderate_outcomes");
        assert_eq!(
            recife_idx.indicators.ideb_anchor_basis.as_deref(),
            Some("pne_meta_7_national")
        );

        // Autoridade vinculada a Salvador herda penalidade explícita de entity_omission_verified (eixo governance)
        let salv_auth_prof =
            get_entity_reputation_profile(&conn, "authority", "sec-educ-salvador", Some(1))
                .expect("salvador auth profile");
        let salv_idx = salv_auth_prof
            .official_outcome_index
            .as_ref()
            .expect("authority has official_outcome_index");
        assert_eq!(salv_idx.opacity_penalty_ppm, 120_000);
        assert!(salv_idx.opacity_alert);
        assert_eq!(salv_idx.s_gov_ppm, Some(780_000));
        assert_eq!(salv_idx.s_epi_ppm, Some(966_666));
        assert_eq!(salv_idx.s_vital_ppm, Some(880_000));
        assert_eq!(salv_idx.binding_axis.as_deref(), Some("governance"));
        assert_eq!(salv_idx.verdict_code, "opacity_penalized");
        assert_eq!(salv_idx.final_score_ppm, Some(780_000));

        // Ranking de territórios inclui official_outcome_index
        let terr_ranks =
            get_reputation_rankings(&conn, "territory", None, 20, Some(1)).expect("ranks");
        let recife_rank = terr_ranks
            .iter()
            .find(|r| r.entity_id == "recife")
            .expect("recife in ranks");
        assert!(recife_rank.official_outcome_index.is_some());

        // 2. Comparação entre municípios (Recife vs Salvador)
        let cmp = compare_municipalities(
            &conn,
            &[
                String::from("recife"),
                String::from("br-ba-salvador"),
                String::from("recife"), // duplicata ignorada
            ],
        )
        .expect("compare");
        assert_eq!(cmp.len(), 2);
        assert_eq!(cmp[0].id, "recife");
        assert_eq!(cmp[0].uf, "PE");
        assert_eq!(cmp[0].ibge_code.as_deref(), Some("2611606"));
        assert_eq!(cmp[0].ideb_anos_iniciais, Some(5.5));
        assert_eq!(cmp[0].loa_authorized_brl, Some(1_000_000.0));
        assert_eq!(cmp[0].loa_paid_brl, Some(800_000.0));
        assert_eq!(cmp[0].pncp_contracts_count, 1);
        assert_eq!(cmp[0].facilities_count, 2);
        assert_eq!(cmp[0].ingested_sources, 1);
        assert_eq!(cmp[0].entity_omissions_verified, 0);
        assert_eq!(cmp[0].pending_connectors, 1);

        assert_eq!(cmp[1].id, "br-ba-salvador");
        assert_eq!(cmp[1].uf, "BA");
        assert_eq!(cmp[1].entity_omissions_verified, 1);
        assert!(cmp[1].official_outcome_index.opacity_alert);

        // 3. Visão geral dos estados (GROUP BY)
        let states = get_states_overview(&conn).expect("states overview");
        assert_eq!(states.len(), 2);
        let ba = states.iter().find(|s| s.uf == "BA").expect("BA");
        assert_eq!(ba.state_id, "br-ba");
        assert_eq!(ba.total_municipalities, 1);
        assert_eq!(ba.active_municipalities, 1);
        assert_eq!(ba.avg_ideb_iniciais, Some(5.8));
        assert_eq!(ba.avg_renda_per_capita_brl, Some(1950.0));
        assert_eq!(ba.ingested_sources, 1);
        assert_eq!(ba.entity_omissions_verified, 1);

        let pe = states.iter().find(|s| s.uf == "PE").expect("PE");
        assert_eq!(pe.state_id, "br-pe");
        assert_eq!(pe.total_municipalities, 2);
        assert_eq!(pe.active_municipalities, 1);
        assert_eq!(pe.facilities_count, 2);
        assert_eq!(pe.avg_ideb_iniciais, Some(5.5));
        assert_eq!(pe.avg_renda_per_capita_brl, Some(1850.0));
        assert_eq!(pe.ingested_sources, 1);
        assert_eq!(pe.entity_omissions_verified, 0);
    }

    #[test]
    fn temporal_vault_seal_verify_tamper_detection_and_nonce_replay() {
        use capiba_core::sha256::sha256_hex;
        use ed25519_dalek::{Signer, SigningKey};

        use crate::vault_repo::{
            SealVaultInput, seal_temporal_vault_evidence, temporal_vault_sealing_message,
            verify_temporal_vault_seal,
        };

        let mut conn = setup_mini_recife();
        let kp = HybridKeypair::from_seed_material("vault-test-pqc-seed").expect("kp");
        let sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());

        let evidence_sha256 = sha256_hex(b"gravacao-ameaca-ouvidoria-sem-upload");
        let nonce = "nonce-vault-001";
        let msg = temporal_vault_sealing_message(
            &evidence_sha256,
            Some("recife-bairro-ibura"),
            "retaliacao_ameaca",
            nonce,
        );
        let sig_hex = hex::encode(sk.sign(msg.as_bytes()).to_bytes());

        // 1. Rejeita evidence_sha256 inválido (não-64-hex)
        let bad_sha_err = seal_temporal_vault_evidence(
            &mut conn,
            &kp,
            &SealVaultInput {
                evidence_sha256: String::from("not-64-hex"),
                territory_id: Some(String::from("recife-bairro-ibura")),
                category: String::from("retaliacao_ameaca"),
                sealing_pubkey_hex: pk_hex.clone(),
                sealing_signature_hex: sig_hex.clone(),
                nonce: String::from(nonce),
            },
        )
        .unwrap_err();
        assert!(matches!(bad_sha_err, StoreError::BadRequest(_)));

        // 2. Rejeita assinatura Ed25519 inválida
        let bad_sig_err = seal_temporal_vault_evidence(
            &mut conn,
            &kp,
            &SealVaultInput {
                evidence_sha256: evidence_sha256.clone(),
                territory_id: Some(String::from("recife-bairro-ibura")),
                category: String::from("retaliacao_ameaca"),
                sealing_pubkey_hex: pk_hex.clone(),
                sealing_signature_hex: hex::encode([0x11u8; 64]),
                nonce: String::from(nonce),
            },
        )
        .unwrap_err();
        assert!(matches!(bad_sig_err, StoreError::Auth { status: 401, .. }));

        // 3. Selagem válida -> grava em temporal_vault_seals + audit_ledger + recibo PQC
        let receipt = seal_temporal_vault_evidence(
            &mut conn,
            &kp,
            &SealVaultInput {
                evidence_sha256: evidence_sha256.clone(),
                territory_id: Some(String::from("recife-bairro-ibura")),
                category: String::from("retaliacao_ameaca"),
                sealing_pubkey_hex: pk_hex.clone(),
                sealing_signature_hex: sig_hex.clone(),
                nonce: String::from(nonce),
            },
        )
        .expect("seal vault");
        assert_eq!(receipt.evidence_sha256, evidence_sha256);
        assert_eq!(receipt.territory_id.as_deref(), Some("recife-bairro-ibura"));
        assert!(verify_chain(&conn).expect("chain").valid);

        let verified = verify_temporal_vault_seal(&conn, &kp, &receipt.seal_id).expect("verify");
        assert!(verified.valid);
        assert!(verified.receipt_hash_valid);
        assert!(verified.pqc_signature_valid);
        assert!(verified.ledger_present);
        assert!(verified.fields_consistent);

        // 4. Rejeita replay do mesmo nonce
        let replay_err = seal_temporal_vault_evidence(
            &mut conn,
            &kp,
            &SealVaultInput {
                evidence_sha256: evidence_sha256.clone(),
                territory_id: Some(String::from("recife-bairro-ibura")),
                category: String::from("retaliacao_ameaca"),
                sealing_pubkey_hex: pk_hex.clone(),
                sealing_signature_hex: sig_hex.clone(),
                nonce: String::from(nonce),
            },
        )
        .unwrap_err();
        assert!(matches!(replay_err, StoreError::Auth { status: 401, .. }));

        // 5. Detecção de adulteração (tamper detection)
        let saved_receipt_sha = receipt.receipt_sha256.clone();
        conn.execute(
            "UPDATE temporal_vault_seals SET receipt_sha256 = ?1 WHERE id = ?2",
            params![sha256_hex(b"tampered"), receipt.seal_id],
        )
        .expect("tamper sha");
        let tampered_hash =
            verify_temporal_vault_seal(&conn, &kp, &receipt.seal_id).expect("verify tampered hash");
        assert!(!tampered_hash.valid);
        assert!(!tampered_hash.receipt_hash_valid);

        conn.execute(
            "UPDATE temporal_vault_seals SET receipt_sha256 = ?1, ledger_seq = 999999 WHERE id = ?2",
            params![saved_receipt_sha, receipt.seal_id],
        )
        .expect("tamper ledger seq");
        let tampered_seq =
            verify_temporal_vault_seal(&conn, &kp, &receipt.seal_id).expect("verify tampered seq");
        assert!(!tampered_seq.valid);
        assert!(!tampered_seq.ledger_present);
        assert!(!tampered_seq.fields_consistent);

        // Chave PQC errada falha na verificação da assinatura híbrida
        conn.execute(
            "UPDATE temporal_vault_seals SET ledger_seq = ?1 WHERE id = ?2",
            params![receipt.ledger_seq, receipt.seal_id],
        )
        .expect("restore seq");
        let wrong_kp = HybridKeypair::from_seed_material("different-seed").expect("wrong kp");
        let wrong_sig = verify_temporal_vault_seal(&conn, &wrong_kp, &receipt.seal_id)
            .expect("verify wrong key");
        assert!(!wrong_sig.valid);
        assert!(!wrong_sig.pqc_signature_valid);
    }

    #[test]
    fn real_to_integer_migration_is_idempotent_exact_and_preserves_fk_and_ledger() {
        let conn = open_connection(Path::new(":memory:")).expect("mem");
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE territories (
                 id TEXT PRIMARY KEY, parent_id TEXT REFERENCES territories(id) ON DELETE RESTRICT,
                 level TEXT NOT NULL, name TEXT NOT NULL,
                 ibge_code TEXT, geometry_ref TEXT, centroid_lat REAL, centroid_lon REAL,
                 metadata_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
             );
             CREATE TABLE policy_domains (
                 code TEXT PRIMARY KEY, popular_label TEXT NOT NULL,
                 loa_function_code TEXT NOT NULL, loa_subfunction_codes TEXT NOT NULL DEFAULT '',
                 pilot_priority INTEGER NOT NULL DEFAULT 0, description TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE authority_units (
                 id TEXT PRIMARY KEY, parent_unit_id TEXT, name TEXT NOT NULL,
                 branch TEXT NOT NULL, unit_kind TEXT NOT NULL, scope_level TEXT NOT NULL,
                 can_receive_direct_dispatch INTEGER NOT NULL DEFAULT 1,
                 escalation_target_id TEXT, sla_days INTEGER NOT NULL DEFAULT 15,
                 official_channels_json TEXT NOT NULL DEFAULT '{}',
                 active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
             );
             CREATE TABLE public_facilities (
                 id TEXT PRIMARY KEY, territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
                 facility_type TEXT NOT NULL, managing_sphere TEXT NOT NULL DEFAULT 'municipal',
                 policy_domain_code TEXT, managing_authority_id TEXT,
                 name TEXT NOT NULL, address TEXT, lat REAL, lon REAL,
                 source_name TEXT NOT NULL, external_id TEXT, metadata_json TEXT NOT NULL DEFAULT '{}',
                 updated_at TEXT NOT NULL
             );
             CREATE TABLE mandates (
                 id TEXT PRIMARY KEY, authority_unit_id TEXT NOT NULL REFERENCES authority_units(id) ON DELETE CASCADE,
                 legislative_house_id TEXT, holder_name TEXT NOT NULL, role_title TEXT NOT NULL,
                 tse_candidate_sq TEXT, party_acronym TEXT, term_start TEXT NOT NULL, term_end TEXT,
                 status TEXT NOT NULL DEFAULT 'active', public_source_url TEXT, created_at TEXT NOT NULL
             );
             CREATE TABLE mandate_territory_votes (
                 mandate_id TEXT NOT NULL REFERENCES mandates(id) ON DELETE CASCADE,
                 territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
                 election_year INTEGER NOT NULL,
                 nominal_votes INTEGER NOT NULL,
                 vote_share REAL,
                 source_name TEXT NOT NULL DEFAULT 'TSE Dados Abertos',
                 PRIMARY KEY (mandate_id, territory_id, election_year)
             );
             CREATE TABLE territory_indicators (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
                 metric_key TEXT NOT NULL,
                 metric_value REAL NOT NULL,
                 unit TEXT NOT NULL DEFAULT 'count',
                 reference_year INTEGER NOT NULL,
                 source_name TEXT NOT NULL,
                 source_url TEXT,
                 updated_at TEXT NOT NULL,
                 UNIQUE (territory_id, metric_key, reference_year, source_name)
             );
             CREATE TABLE algedonic_signals (
                 id TEXT PRIMARY KEY, protocol_code TEXT NOT NULL UNIQUE,
                 territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
                 facility_id TEXT REFERENCES public_facilities(id) ON DELETE SET NULL,
                 policy_domain_code TEXT NOT NULL REFERENCES policy_domains(code) ON DELETE RESTRICT,
                 demand_nature TEXT NOT NULL, federative_sphere TEXT NOT NULL,
                 primary_authority_unit_id TEXT NOT NULL REFERENCES authority_units(id) ON DELETE RESTRICT,
                 current_escalation_stage INTEGER NOT NULL DEFAULT 1,
                 severity INTEGER NOT NULL, summary TEXT NOT NULL,
                 reporter_pseudonym_hash TEXT NOT NULL, trust_tier TEXT NOT NULL DEFAULT 'logged',
                 algedonic_score REAL NOT NULL DEFAULT 0.0,
                 created_at TEXT NOT NULL, updated_at TEXT NOT NULL, sla_due_at TEXT
             );
             CREATE INDEX idx_signals_score ON algedonic_signals(algedonic_score DESC);
             CREATE TABLE signal_corroborations (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 signal_id TEXT NOT NULL REFERENCES algedonic_signals(id) ON DELETE CASCADE,
                 corroborator_type TEXT NOT NULL, corroborator_ref_hash TEXT NOT NULL,
                 community_org_id TEXT, note TEXT, created_at TEXT NOT NULL,
                 UNIQUE (signal_id, corroborator_ref_hash)
             );
             CREATE TABLE audit_ledger (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL,
                 entity_id TEXT NOT NULL, payload_json TEXT NOT NULL, payload_hash TEXT NOT NULL,
                 prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL
             );
             CREATE TRIGGER trg_audit_ledger_no_update BEFORE UPDATE ON audit_ledger BEGIN
                 SELECT RAISE(ABORT, 'immutable');
             END;
             CREATE TRIGGER trg_audit_ledger_no_delete BEFORE DELETE ON audit_ledger BEGIN
                 SELECT RAISE(ABORT, 'immutable');
             END;

             INSERT INTO policy_domains (code, popular_label, loa_function_code, pilot_priority) VALUES
                 ('educacao', 'Educação', '12', 1);
             INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                 ('recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00+00:00');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at) VALUES
                 ('sec-educ', 'Sec Educ', 'executive', 'secretariat_or_ministry', 'municipal', '2026-01-01T00:00:00+00:00'),
                 ('parl-1', 'Gabinete 1', 'legislative', 'parliamentary_office', 'municipal', '2026-01-01T00:00:00+00:00');
             INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, term_start, created_at) VALUES
                 ('m-1', 'parl-1', 'Vereadora Teste', 'Vereador(a)', '2025-01-01', '2026-01-01T00:00:00+00:00'),
                 ('m-2', 'parl-1', 'Vereador Nulo', 'Vereador(a)', '2025-01-01', '2026-01-01T00:00:00+00:00');
             INSERT INTO mandate_territory_votes (mandate_id, territory_id, election_year, nominal_votes, vote_share) VALUES
                 ('m-1', 'recife', 2024, 15234, 0.043215),
                 ('m-2', 'recife', 2024, 500, NULL);
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value, unit, reference_year, source_name, updated_at) VALUES
                 ('recife', 'taxa_mortalidade_infantil', 10.93, 'obitos', 2022, 'SIM', '2026-01-01T00:00:00+00:00'),
                 ('recife', 'ideb_anos_iniciais', 5.5, 'nota', 2023, 'INEP', '2026-01-01T00:00:00+00:00');
             INSERT INTO algedonic_signals (id, protocol_code, territory_id, policy_domain_code, demand_nature, federative_sphere, primary_authority_unit_id, severity, summary, reporter_pseudonym_hash, trust_tier, algedonic_score, created_at, updated_at) VALUES
                 ('sig-old', 'CAP-2026-OLD001', 'recife', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-educ', 4, 'Goteira legada', 'rep-old', 'corroborated', 12.34, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');
             INSERT INTO signal_corroborations (signal_id, corroborator_type, corroborator_ref_hash, created_at) VALUES
                 ('sig-old', 'citizen', 'cit-1', '2026-01-01T00:00:00+00:00');",
        )
        .expect("seed old schema");

        append_event(&conn, "legacy_event", "recife", &json!({"v": 1}), None).expect("ledger");

        // Executa migração duas vezes (idempotência)
        init_schema(&conn).expect("migrate 1");
        init_schema(&conn).expect("migrate 2");

        // Ledger intocado e válido
        let chain = verify_chain(&conn).expect("verify chain");
        assert!(chain.valid);
        assert_eq!(chain.checked_entries, 1);

        // Valores exatos escalados em INTEGER
        let score_x100: i64 = conn
            .query_row(
                "SELECT algedonic_score_x100 FROM algedonic_signals WHERE id = 'sig-old'",
                [],
                |r| r.get(0),
            )
            .expect("score_x100");
        assert_eq!(score_x100, 1234);

        let mort_x10000: i64 = conn
            .query_row(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'recife' AND metric_key = 'taxa_mortalidade_infantil'",
                [],
                |r| r.get(0),
            )
            .expect("mort_x10000");
        assert_eq!(mort_x10000, 109_300);

        let share_ppm: i64 = conn
            .query_row(
                "SELECT vote_share_ppm FROM mandate_territory_votes WHERE mandate_id = 'm-1'",
                [],
                |r| r.get(0),
            )
            .expect("share_ppm");
        assert_eq!(share_ppm, 43_215);

        let null_share_ppm: i64 = conn
            .query_row(
                "SELECT vote_share_ppm FROM mandate_territory_votes WHERE mandate_id = 'm-2'",
                [],
                |r| r.get(0),
            )
            .expect("null_share_ppm");
        assert_eq!(null_share_ppm, 0);

        // FK integrity check
        let fk_count: i64 = conn
            .prepare("PRAGMA foreign_key_check")
            .expect("prep")
            .query_map([], |_| Ok(1_i64))
            .expect("exec")
            .count() as i64;
        assert_eq!(fk_count, 0);
    }

    #[test]
    fn list_top_territory_mandates_walks_ancestry_and_handles_empty() {
        use crate::territory_repo::list_top_territory_mandates;

        let conn = setup_mini_recife();

        // Sem dados TSE ingeridos -> retorna Vec vazio limpo
        let empty = list_top_territory_mandates(&conn, "recife-bairro-ibura", 3)
            .expect("empty mandates");
        assert!(empty.is_empty());

        conn.execute_batch(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at) VALUES
                ('gab-1', 'Gabinete Vereadora Ana', 'legislative', 'parliamentary_office', 'municipal', 1, 15, 1, '2026-01-01T00:00:00+00:00'),
                ('gab-2', 'Gabinete Vereador Bruno', 'legislative', 'parliamentary_office', 'municipal', 1, 15, 1, '2026-01-01T00:00:00+00:00'),
                ('gab-3', 'Gabinete Vereadora Carla', 'legislative', 'parliamentary_office', 'municipal', 1, 15, 1, '2026-01-01T00:00:00+00:00'),
                ('gab-4', 'Gabinete Vereador Diego', 'legislative', 'parliamentary_office', 'municipal', 1, 15, 1, '2026-01-01T00:00:00+00:00');
             INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, party_acronym, term_start, status, election_year, term_status, created_at) VALUES
                ('m-ana', 'gab-1', 'Ana Silva', 'Vereadora', 'PSOL', '2025-01-01', 'active', 2024, 'in_office', '2026-01-01T00:00:00+00:00'),
                ('m-bruno', 'gab-2', 'Bruno Lima', 'Vereador', 'PT', '2025-01-01', 'active', 2024, 'in_office', '2026-01-01T00:00:00+00:00'),
                ('m-carla', 'gab-3', 'Carla Souza', 'Vereadora', 'PSB', '2025-01-01', 'active', 2024, 'in_office', '2026-01-01T00:00:00+00:00'),
                ('m-diego', 'gab-4', 'Diego Costa', 'Vereador', 'REDE', '2025-01-01', 'active', 2024, 'in_office', '2026-01-01T00:00:00+00:00');
             INSERT INTO mandate_territory_votes (mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm) VALUES
                ('m-ana', 'recife', 2024, 18500, 32100),
                ('m-bruno', 'recife', 2024, 14200, 24600),
                ('m-carla', 'recife', 2024, 12900, 22400),
                ('m-diego', 'recife', 2024, 9100, 15800),
                ('m-carla', 'recife-bairro-coelhos', 2024, 2400, 120000);",
        )
        .expect("seed mandates");

        // Bairro sem votação própria sobe a ancestralidade até o município ('recife')
        let ibura_top = list_top_territory_mandates(&conn, "recife-bairro-ibura", 3)
            .expect("ibura top 3");
        assert_eq!(ibura_top.len(), 3);
        assert_eq!(ibura_top[0].mandate_id, "m-ana");
        assert_eq!(ibura_top[0].votes_received, 18500);
        assert_eq!(ibura_top[0].vote_share_ppm, 32100);
        assert_eq!(ibura_top[0].territory_id, "recife");
        assert_eq!(ibura_top[1].mandate_id, "m-bruno");
        assert_eq!(ibura_top[2].mandate_id, "m-carla");

        // Bairro com votação própria usa o nível local antes de subir
        let coelhos_top = list_top_territory_mandates(&conn, "recife-bairro-coelhos", 3)
            .expect("coelhos top 3");
        assert_eq!(coelhos_top.len(), 1);
        assert_eq!(coelhos_top[0].mandate_id, "m-carla");
        assert_eq!(coelhos_top[0].votes_received, 2400);
        assert_eq!(coelhos_top[0].territory_id, "recife-bairro-coelhos");
    }

    #[test]
    fn algedonic_notifications_are_permanent_and_generated_from_data_updates() {
        use crate::notifications_repo::{
            NotificationQuery, list_algedonic_notifications, sync_notifications_from_data,
        };
        use crate::territory_repo::upsert_data_provenance;

        let conn = setup_mini_recife();

        // 1. Primeira ingestão -> notificação info; omissão -> notificação pain; recuperação -> pleasure
        upsert_data_provenance(
            &conn,
            "recife",
            "A",
            "siconfi_loa",
            "SICONFI LOA",
            "ingested",
            Some(2025),
            12,
            Some("https://apidatalake.tesouro.gov.br"),
            Some("hash-v1"),
            "12 funções LOA",
            "2026-01-01T10:00:00+00:00",
        )
        .expect("upsert v1");

        // Chamada idempotente repetida com os mesmos dados não duplica
        upsert_data_provenance(
            &conn,
            "recife",
            "A",
            "siconfi_loa",
            "SICONFI LOA",
            "ingested",
            Some(2025),
            12,
            Some("https://apidatalake.tesouro.gov.br"),
            Some("hash-v1"),
            "12 funções LOA",
            "2026-01-01T11:00:00+00:00",
        )
        .expect("upsert same");

        upsert_data_provenance(
            &conn,
            "recife",
            "C",
            "ideb_inep",
            "INEP IDEB",
            "entity_omission_verified",
            Some(2025),
            0,
            Some("https://inep.gov.br"),
            Some("hash-omission"),
            "Sem publicação municipal",
            "2026-01-02T10:00:00+00:00",
        )
        .expect("upsert omission");

        upsert_data_provenance(
            &conn,
            "recife",
            "C",
            "ideb_inep",
            "INEP IDEB",
            "ingested",
            Some(2025),
            42,
            Some("https://inep.gov.br"),
            Some("hash-recovered"),
            "42 escolas publicadas",
            "2026-01-03T10:00:00+00:00",
        )
        .expect("upsert recovery");

        // 2. Reconciliação de dados reais (inclui contrato S3* em silêncio de setup_mini_recife)
        let added = sync_notifications_from_data(&conn, Some("recife")).expect("sync notifs");
        assert!(added >= 1);
        assert_eq!(
            sync_notifications_from_data(&conn, Some("recife")).expect("idempotent sync"),
            0
        );

        let feed = list_algedonic_notifications(
            &conn,
            &NotificationQuery {
                territory_id: Some("recife"),
                limit: 50,
                ..Default::default()
            },
        )
        .expect("list notifs");

        assert!(feed.permanent);
        assert_eq!(feed.total_count, 4);
        assert!(feed.pain_count >= 2);
        assert_eq!(feed.pleasure_count, 1);
        assert_eq!(feed.info_count, 1);

        // 3. Triggers SQLite bloqueiam UPDATE e DELETE (permanência estrita)
        assert!(
            conn.execute(
                "UPDATE algedonic_notifications SET title = 'tampered' WHERE id = 1",
                []
            )
            .is_err()
        );
        assert!(
            conn.execute("DELETE FROM algedonic_notifications WHERE id = 1", [])
                .is_err()
        );
    }

    #[test]
    fn large_territory_subtree_exceeding_sqlite_variable_limit_does_not_fail() {
        use crate::algedonia_repo::list_signals;
        use crate::notifications_repo::{
            NotificationQuery, list_algedonic_notifications, sync_notifications_from_data,
        };
        use crate::reputation_repo::{
            evaluate_official_outcome_index, evaluate_structural_load, find_similar_open_signals,
            get_reputation_rankings_scoped,
        };
        use crate::territory_repo::{
            get_territory_dossier, list_community_orgs, list_facilities,
            list_territories_in_subtree, upsert_data_provenance,
        };

        let mut conn = open_connection(Path::new(":memory:")).expect("open mem");
        init_schema(&conn).expect("init schema");

        {
            let tx = conn.transaction().expect("begin tx");
            tx.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                    ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00+00:00'),
                    ('br-pe', 'br', 'state', 'Pernambuco', '2026-01-01T00:00:00+00:00'),
                    ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2026-01-01T00:00:00+00:00');

                 INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at) VALUES
                    ('auth-fed-cgu', 'Controladoria-Geral da União', 'audit_and_control', 'comptroller_or_ombudsman', 'federal', 1, 15, 1, '2026-01-01T00:00:00+00:00');

                 INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                    ('auth-fed-cgu', 'br', 'primary');

                 INSERT INTO public_facilities (id, territory_id, facility_type, managing_sphere, policy_domain_code, managing_authority_id, name, source_name, updated_at) VALUES
                    ('fac-recife-1', 'br-pe-recife', 'school', 'municipal', 'educacao', 'auth-fed-cgu', 'Escola Municipal Teste', 'INEP', '2026-01-01T00:00:00+00:00');

                 INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, created_at) VALUES
                    ('org-recife-1', 'Associação Teste', 'br-pe-recife', 'associacao_comunitaria', 'verified', '2026-01-01T00:00:00+00:00');

                 INSERT INTO algedonic_signals (
                    id, protocol_code, territory_id, facility_id, policy_domain_code,
                    demand_nature, federative_sphere, primary_authority_unit_id,
                    current_escalation_stage, severity, summary, reporter_pseudonym_hash,
                    trust_tier, algedonic_score_x100, created_at, updated_at
                 ) VALUES (
                    'sig-recife-1', 'CAP-BIG-001', 'br-pe-recife', 'fac-recife-1', 'educacao',
                    'service_or_infrastructure_gap', 'municipal', 'auth-fed-cgu',
                    1, 4, 'Falta de manutenção na escola', 'pseudo-big-1',
                    'alert_ready', 450, '2026-01-02T00:00:00+00:00', '2026-01-02T00:00:00+00:00'
                 );",
            )
            .expect("seed base rows");

            // Insere 35.000 setores censitários sob br-pe-recife (> SQLITE_MAX_VARIABLE_NUMBER = 32.766)
            {
                let mut stmt = tx
                    .prepare(
                        "INSERT INTO territories (id, parent_id, level, name, created_at)
                         VALUES (?1, 'br-pe-recife', 'census_tract', ?2, '2026-01-01T00:00:00+00:00')",
                    )
                    .expect("prepare tract insert");
                for i in 0..35_000_u32 {
                    let id = format!("tract-{i}");
                    let name = format!("Setor {i}");
                    stmt.execute(params![id, name]).expect("insert tract");
                }
            }
            tx.commit().expect("commit 35k tracts");
        }

        upsert_data_provenance(
            &conn,
            "br-pe-recife",
            "A",
            "siconfi_loa",
            "SICONFI LOA",
            "ingested",
            Some(2025),
            5,
            None,
            Some("hash-big"),
            "Dados LOA",
            "2026-01-03T00:00:00+00:00",
        )
        .expect("provenance");

        let load = evaluate_structural_load(&conn, Some("br")).expect("structural load br");
        assert_eq!(load.indicators.get("public_facilities_count").copied(), Some(1.0));

        let _oi = evaluate_official_outcome_index(&conn, Some("br")).expect("official index br");

        let auth_ranks =
            get_reputation_rankings_scoped(&conn, "authority", None, Some("br-pe-recife"), 40, None)
                .expect("authority rankings scoped recife");
        assert!(
            auth_ranks.iter().any(|r| r.entity_id == "auth-fed-cgu"),
            "federal authority linked to 'br' must appear in municipal scope"
        );

        let terr_ranks = get_reputation_rankings_scoped(&conn, "territory", None, Some("br"), 40, None)
            .expect("territory rankings br");
        assert!(terr_ranks.iter().any(|r| r.entity_id == "br-pe-recife"));

        let fac_ranks = get_reputation_rankings_scoped(&conn, "facility", None, Some("br"), 40, None)
            .expect("facility rankings br");
        assert_eq!(fac_ranks.len(), 1);
        assert_eq!(fac_ranks[0].entity_id, "fac-recife-1");

        let profile =
            get_entity_reputation_profile(&conn, "territory", "br", None).expect("profile br");
        assert_eq!(profile.reputation.total_signals, 1);

        let similar = find_similar_open_signals(&conn, "br", None, None, 10).expect("similar br");
        assert_eq!(similar.len(), 1);

        let facilities = list_facilities(&conn, Some("br"), None, None).expect("list facilities br");
        assert_eq!(facilities.len(), 1);

        let orgs = list_community_orgs(&conn, Some("br"), false).expect("list orgs br");
        assert_eq!(orgs.len(), 1);

        let signals = list_signals(&conn, Some("br"), None, None, None, 10).expect("list signals br");
        assert_eq!(signals.len(), 1);

        let dossier = get_territory_dossier(&conn, "br").expect("dossier br");
        assert_eq!(dossier.facilities.len(), 1);
        assert_eq!(dossier.community_orgs.len(), 1);

        let subtree = list_territories_in_subtree(&conn, "br", Some("municipality"))
            .expect("list subtree br");
        assert_eq!(subtree.len(), 1);

        let cmp = compare_municipalities(&conn, &[String::from("br")]).expect("compare br");
        assert_eq!(cmp.len(), 1);
        assert_eq!(cmp[0].facilities_count, 1);

        let added = sync_notifications_from_data(&conn, Some("br")).expect("sync notifs br");
        assert!(added >= 1);
        let feed = list_algedonic_notifications(
            &conn,
            &NotificationQuery {
                territory_id: Some("br"),
                limit: 10,
                ..Default::default()
            },
        )
        .expect("list notifs br");
        assert!(feed.total_count >= 1);
    }

    #[test]
    fn s3star_threshold_resolves_loa_and_population_without_proxy() {
        let conn = setup_mini_recife();
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('mun-loa-peq', NULL, 'municipality', 'Município LOA Pequeno', '2600001', '{}', '2026-01-01T00:00:00+00:00'),
                ('mun-pop-peq', NULL, 'municipality', 'Município Pop Pequeno', '2600002', '{}', '2026-01-01T00:00:00+00:00');
             INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, paid_cents, source_name, updated_at) VALUES
                ('mun-loa-peq', 'educacao', 2025, '12', 2_000_000_000, 1_000_000_000, 'SICONFI', '2026-01-01T00:00:00+00:00');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('mun-pop-peq', 'populacao_total', 150_000_000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00+00:00');
             INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, amendments_value_cents, paid_value_cents, start_date, status, source_name, updated_at) VALUES
                ('ctr-loa-120k', 'PNCP-LOA-120', 'cnpj-teste', 'sec-educ-recife', 'mun-loa-peq', 'educacao', 'Transporte escolar', 12_000_000, 0, 8_000_000, '2026-01-01', 'active', 'PNCP', '2026-01-01T00:00:00+00:00'),
                ('ctr-pop-150k', 'PNCP-POP-150', 'cnpj-teste', 'sec-educ-recife', 'mun-pop-peq', 'educacao', 'Merenda municipal', 15_000_000, 0, 9_000_000, '2026-01-01', 'active', 'PNCP', '2026-01-01T00:00:00+00:00');",
        )
        .expect("seed s3 thresholds");

        let q_loa = crate::capital_repo::get_silent_high_value_audit_queue_scoped(
            &conn,
            None,
            Some("mun-loa-peq"),
            10,
        )
        .expect("queue loa");
        assert_eq!(q_loa.len(), 1);
        assert_eq!(q_loa[0].id, "ctr-loa-120k");
        assert_eq!(q_loa[0].applied_silence_threshold_cents, Some(10_000_000));
        assert_eq!(
            q_loa[0].threshold_basis.as_deref(),
            Some("loa_0_5pct_clamped")
        );
        assert_eq!(
            q_loa[0].observability_status,
            "unverified_high_value_silence"
        );

        let q_pop = crate::capital_repo::get_silent_high_value_audit_queue_scoped(
            &conn,
            None,
            Some("mun-pop-peq"),
            10,
        )
        .expect("queue pop");
        assert_eq!(q_pop.len(), 1);
        assert_eq!(q_pop[0].id, "ctr-pop-150k");
        assert_eq!(q_pop[0].applied_silence_threshold_cents, Some(10_000_000));
        assert_eq!(
            q_pop[0].threshold_basis.as_deref(),
            Some("ibge_population_band")
        );
    }

    #[test]
    fn wave1b2a_multi_reporter_burst_qsa_confidence_and_protocol_only_work() {
        let mut conn = setup_mini_recife();

        // 1. DEC-028 Burst: 1 remetente barulhento com 5 relatos não pode rebaixar 2º cidadão distinto;
        //    mas >= 3 remetentes distintos somando >= 5 sinais aciona flagged_anomaly.
        for i in 0..5 {
            let s = submit_signal(
                &mut conn,
                &SubmitSignalInput {
                    territory_id: String::from("recife-bairro-ibura"),
                    summary: format!("Relato sequencial #{i} de buraco na via principal."),
                    severity: 3,
                    reporter_pseudonym_hash: String::from("noisy-reporter-1"),
                    policy_domain_code: Some(String::from("educacao")),
                    demand_nature: String::from("service_or_infrastructure_gap"),
                    federative_sphere: Some(String::from("municipal")),
                    facility_id: None,
                    external_protocol_channel: None,
                    external_protocol_code: None,
                    location_verification_status: String::from("not_provided"),
                    ..Default::default()
                },
                None,
            )
            .expect("noisy submit");
            assert_eq!(s.trust_tier, "logged");
        }
        // 6º sinal do mesmo remetente isolado é limitado como flagged_anomaly
        let same_6 = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("recife-bairro-ibura"),
                summary: String::from("Sexto envio do mesmo remetente barulhento."),
                severity: 3,
                reporter_pseudonym_hash: String::from("noisy-reporter-1"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                facility_id: None,
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .expect("same 6th");
        assert_eq!(same_6.trust_tier, "flagged_anomaly");

        // Cidadão #2 distinto não é punido se ainda < 3 remetentes distintos
        let other_citizen = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("recife-bairro-ibura"),
                summary: String::from("Outro cidadão relatando problema distinto na escola."),
                severity: 4,
                reporter_pseudonym_hash: String::from("distinct-reporter-2"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                facility_id: Some(String::from("creche-ibura-1")),
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .expect("distinct 2");
        assert_eq!(other_citizen.trust_tier, "logged");

        // 2. DEC-036 Anti-boilerplate: protocol_only (evidence_hash = None) NÃO avança trust_tier
        //    nem infla responses_total em reputação.
        corroborate_signal(
            &mut conn,
            &other_citizen.signal_id,
            "community_org",
            "org-hash-boil-1",
            Some("org-ibura"),
            Some("Confirmado em campo"),
            None,
        )
        .expect("corroborate");

        let ack_entry = record_authority_response(
            &mut conn,
            &other_citizen.signal_id,
            "sec-educ-recife",
            "Protocolo recebido no sistema de protocolo geral.",
            None,
            true,
        )
        .expect("protocol_only ack");
        assert_eq!(ack_entry.event_type, "authority_protocol_ack_recorded");
        let tier_after_ack: String = conn
            .query_row(
                "SELECT trust_tier FROM algedonic_signals WHERE id = ?1",
                [&other_citizen.signal_id],
                |r| r.get(0),
            )
            .expect("tier");
        assert_eq!(tier_after_ack, "alert_ready");
        let prof_ack =
            get_entity_reputation_profile(&conn, "authority", "sec-educ-recife", Some(1))
                .expect("prof ack");
        assert_eq!(prof_ack.reputation.responses_total, 0);

        // 3. DEC-028 QSA match_confidence: name_only -> medium (nunca high);
        //    partner_doc_hash distinto sob mesmo nome não se funde; doc igual -> high.
        conn.execute_batch(
            "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at) VALUES
                ('ctr-q1', '11111111000101', 'Alpha Serviços LTDA', 'RFB', '2026-01-01T00:00:00+00:00'),
                ('ctr-q2', '22222222000102', 'Beta Obras LTDA', 'RFB', '2026-01-01T00:00:00+00:00'),
                ('ctr-q3', '33333333000103', 'Gamma Saúde LTDA', 'RFB', '2026-01-01T00:00:00+00:00');
             INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, cpf_cnpj_socio, role_description, reference_year, source_name) VALUES
                ('ctr-q1', 'JOSE SILVA', 'name:jose silva', NULL, 'Sócio', 2025, 'RFB'),
                ('ctr-q2', 'JOSE SILVA', 'name:jose silva', NULL, 'Sócio', 2025, 'RFB'),
                ('ctr-q3', 'JOSE SILVA', 'deadbeef000011112222333344445555', '***123456**', 'Sócio', 2025, 'RFB'),
                ('ctr-q1', 'MARIA SOUZA', 'cafebabe000011112222333344445555', '12345678909', 'Sócia', 2025, 'RFB'),
                ('ctr-q2', 'MARIA SOUZA', 'cafebabe000011112222333344445555', '12345678909', 'Sócia', 2025, 'RFB');",
        )
        .expect("seed qsa conf");

        let qsa_alerts =
            crate::capital_repo::evaluate_qsa_risk_alerts(&conn, None).expect("qsa alerts");
        let jose_alert = qsa_alerts
            .iter()
            .find(|a| a.partner_name == "JOSE SILVA" && a.alert_kind == "shared_partner_across_contractors")
            .expect("jose name_only alert");
        assert_eq!(jose_alert.match_confidence, "name_only");
        assert_eq!(jose_alert.severity, "medium");
        assert_eq!(jose_alert.contractor_ids.len(), 2);

        let maria_alert = qsa_alerts
            .iter()
            .find(|a| a.partner_name == "MARIA SOUZA")
            .expect("maria full_doc alert");
        assert_eq!(maria_alert.match_confidence, "full_doc");
        assert_eq!(maria_alert.severity, "high");
        assert_eq!(maria_alert.contractor_ids.len(), 2);
    }

    #[test]
    fn wave1b2b_loa_materiality_truncation_mandates_solvency_dispersion_and_dossier_work() {
        use crate::algedonia_repo::{SubmitSignalInput, list_signals_page, submit_signal};
        use crate::capital_repo::{get_loa_execution, list_contracts_with_audit};
        use crate::comparison_repo::get_states_overview;
        use crate::official_index::evaluate_official_outcome_index;
        use crate::reputation_repo::{
            compute_level1_cue_from_profile, get_entity_reputation_profile,
            get_reputation_rankings_with_status,
        };
        use crate::territory_repo::get_territory_dossier;
        use capiba_stoch::disclosure::RegimeTag;

        let mut conn = setup_mini_recife();
        let now = "2026-12-05T12:00:00Z";

        // 1. Seed UFs + 2 municípios + 1 UF pendente (AC) para DEC-015 e DEC-031(d)
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', '76', '{}', '2026-01-01T00:00:00Z'),
                ('br-pe', 'br', 'state', 'Pernambuco', '26', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z'),
                ('br-ac', 'br', 'state', 'Acre', '12', '{\"uf\":\"AC\"}', '2026-01-01T00:00:00Z'),
                ('br-pe-small', 'br-pe', 'municipality', 'Itacuruba', '2607406', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z'),
                ('br-pe-small-setor1', 'br-pe-small', 'census_tract', 'Setor Rural 01', NULL, '{}', '2026-01-01T00:00:00Z');
             UPDATE territories SET parent_id = 'br-pe', metadata_json = '{\"uf\":\"PE\"}' WHERE id = 'recife';
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, is_provisional, reference_period, updated_at) VALUES
                ('recife', 'ideb_anos_iniciais', 54000, 'nota', 2023, 'INEP', 0, NULL, '2026-01-01T00:00:00Z'),
                ('recife', 'meta_ideb_anos_iniciais', 60000, 'nota', 2023, 'INEP', 0, NULL, '2026-01-01T00:00:00Z'),
                ('recife', 'renda_domiciliar_per_capita_brl', 25000000, 'BRL', 2022, 'IBGE', 0, NULL, '2026-01-01T00:00:00Z'),
                ('recife', 'populacao_total', 14889200000, 'hab', 2022, 'IBGE', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-small', 'ideb_anos_iniciais', 40000, 'nota', 2023, 'INEP', 1, 'preliminar_q4', '2026-01-01T00:00:00Z'),
                ('br-pe-small', 'renda_domiciliar_per_capita_brl', 9000000, 'BRL', 2022, 'IBGE', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-small', 'populacao_total', 42000000, 'hab', 2022, 'IBGE', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-small', 'nascidos_vivos', 500000, 'nascidos', 2024, 'SINASC', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-small', 'saneamento_adequado_pct', 320000, '%', 2022, 'SNIS', 1, 'estimado', '2026-01-01T00:00:00Z'),
                ('br-pe-small', 'capag_nota_score', 30000, 'nota_1_4', 2026, 'CAPAG', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-small', 'capag_rcl_brl', 10000000000, 'BRL', 2026, 'CAPAG', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-small', 'transferencias_correntes_brl', 3500000000, 'BRL', 2025, 'SICONFI', 0, NULL, '2026-01-01T00:00:00Z');
             INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, records_count, is_truncated, checked_at) VALUES
                ('recife', 'B', 'cnes_datasus', 'CNES', 'ingested', 2, 0, '2026-01-01T00:00:00Z'),
                ('br-pe-small', 'B', 'cnes_datasus', 'CNES', 'ingested', 50, 1, '2026-01-01T00:00:00Z'),
                ('br-ac', 'A', 'siconfi_loa', 'SICONFI', 'connector_pending', 0, 0, '2026-01-01T00:00:00Z');
             INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, paid_cents, source_name, budget_basis, updated_at) VALUES
                ('recife', 'saude', 2025, '10', 96000000, 86400000, 'SICONFI', 'loa_authorized', '2026-01-01T00:00:00Z'),
                ('recife', 'assistencia_social', 2025, '08', 4000000, 400000, 'SICONFI', 'loa_authorized', '2026-01-01T00:00:00Z'),
                ('br-pe-small', 'saude', 2025, '10', 20000000, 6000000, 'SICONFI', 'dca_committed', '2026-01-01T00:00:00Z'),
                ('br-pe-small', 'educacao', 2025, '12', 80000000, 72000000, 'SICONFI', 'dca_committed', '2026-01-01T00:00:00Z');
             INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, amendments_value_cents, paid_value_cents, start_date, status, source_name, updated_at) VALUES
                ('ctr-recife-loa', 'CT-REC/2025', 'cnpj-teste', 'sec-educ-recife', 'recife', 'educacao', 'Contrato municipal Recife', 6000000, 0, 1000000, '2025-01-01', 'active', 'PNCP', '2026-01-01T00:00:00Z');",
        )
        .expect("seed 1b2b");

        // 2. DEC-014 & DEC-027: Recife tem 08-Assistência < 5% (não puxa s_gov_ppm) + loa_authorized
        let rec_oi = evaluate_official_outcome_index(&conn, Some("recife"))
            .expect("rec oi")
            .expect("rec some");
        assert_eq!(rec_oi.indicators.loa_budget_basis.as_deref(), Some("loa_authorized"));
        assert!(!rec_oi.indicators.loa_material_vital_alert);
        let worst_rec = rec_oi
            .indicators
            .worst_loa_function
            .as_ref()
            .expect("worst loa");
        assert_eq!(worst_rec.code, "08");
        assert!(!worst_rec.is_material);
        assert!(
            rec_oi.s_gov_ppm.unwrap_or(0) > 800_000,
            "residual <5% LOA rubric must not collapse s_gov_ppm: {:?}",
            rec_oi.s_gov_ppm
        );
        assert_eq!(
            rec_oi.indicators.ideb_anchor_basis.as_deref(),
            Some("inep_municipal_target")
        );

        let loa_rows = get_loa_execution(&conn, Some("br-pe-small"), None, None).expect("loa");
        assert_eq!(loa_rows[0].budget_basis, "dca_committed");
        let contracts = list_contracts_with_audit(&conn, None, None, None, false).expect("contracts");
        let ctr_rec = contracts
            .iter()
            .find(|c| c.id == "ctr-recife-loa")
            .expect("ctr-recife-loa");
        assert_eq!(ctr_rec.budget_basis.as_deref(), Some("loa_authorized"));

        // 3. DEC-031(c) truncamento, DEC-029 baixa estabilidade & safras, DEC-040(b) CAPAG ordinal, DEC-041 overlap
        let sm_oi = evaluate_official_outcome_index(&conn, Some("br-pe-small"))
            .expect("sm oi")
            .expect("sm some");
        assert!(sm_oi.indicators.loa_material_vital_alert);
        assert_eq!(sm_oi.indicators.loa_material_vital_floor_ppm, Some(300_000));
        assert!(sm_oi.truncated_sources.iter().any(|s| s == "cnes_datasus"));
        assert_eq!(
            sm_oi.indicators.cnes_per_100k, None,
            "is_truncated=true must block cnes_per_100k derivation"
        );
        assert!(sm_oi.indicators.low_stability_flags.iter().any(|f| f == "small_population_lt_5k"));
        assert!(sm_oi.indicators.low_stability_flags.iter().any(|f| f == "small_live_births_lt_100"));
        assert!(sm_oi.indicators.low_stability_flags.iter().any(|f| f == "small_signal_cluster_lt_10"));
        assert_eq!(sm_oi.indicators.live_births_n, Some(50));
        assert!(
            sm_oi.indicators.indicator_vintages["ideb_anos_iniciais"].is_provisional
        );
        let solv = sm_oi.fiscal_solvency.as_ref().expect("fiscal solvency");
        assert_eq!(solv.capag_grade.as_deref(), Some("B"));
        assert_eq!(solv.capag_scale_kind, "ordinal");
        assert!(solv.soft_budget_dependency_alert);
        assert!(
            sm_oi.binding_axis_inconclusive,
            "overlapping bands vital [270k,370k] vs gov [250k,350k] must mark binding_axis_inconclusive, tied={:?}",
            sm_oi.tied_or_overlapping_axes
        );
        assert!(sm_oi.tied_or_overlapping_axes.contains(&String::from("vital")));
        assert!(sm_oi.tied_or_overlapping_axes.contains(&String::from("governance")));
        assert!(sm_oi.independently_breached_axes.contains(&String::from("vital")));
        assert!(sm_oi.independently_breached_axes.contains(&String::from("governance")));

        // 4. DEC-015 & DEC-031(d): Estados overview
        let states = get_states_overview(&conn).expect("states");
        let pe = states.iter().find(|s| s.uf == "PE").expect("PE");
        assert_eq!(pe.data_status_label, "Auditado");
        let ideb_sum = pe.ideb_iniciais_summary.as_ref().expect("PE ideb summary");
        assert_eq!(ideb_sum.measured_municipalities, 2);
        assert_eq!(ideb_sum.min, Some(4.0));
        assert_eq!(ideb_sum.max, Some(5.4));
        assert_eq!(ideb_sum.worst_municipality_id.as_deref(), Some("br-pe-small"));
        assert_eq!(ideb_sum.unweighted_mean, Some(4.7));
        assert!(ideb_sum.population_weighted_mean.unwrap_or(0.0) > 5.3);

        let ac = states.iter().find(|s| s.uf == "AC").expect("AC");
        assert_eq!(ac.data_status_label, "Não ingerido");
        assert_eq!(ac.pending_connectors, 1);

        // 5. DEC-023: Janela temporal do mandato + filtro status active|ended|all
        conn.execute_batch(
            "INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, party_acronym, term_start, term_end, status, election_year, term_status, created_at) VALUES
                ('mand-old', 'sec-educ-recife', 'Gestora Anterior', 'Secretária', 'PA', '2021-01-01', '2024-12-31', 'ended', 2020, 'ended', '2021-01-01T00:00:00Z'),
                ('mand-cur', 'sec-educ-recife', 'Gestor Atual', 'Secretário', 'PB', '2025-01-01', '2028-12-31', 'active', 2024, 'in_office', '2025-01-01T00:00:00Z');
             INSERT INTO algedonic_signals (id, protocol_code, territory_id, policy_domain_code, demand_nature, federative_sphere, primary_authority_unit_id, severity, summary, reporter_pseudonym_hash, trust_tier, created_at, updated_at) VALUES
                ('sig-pre-closed', 'PROT-PRE1', 'recife-bairro-ibura', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-educ-recife', 3, 'Problema já resolvido no mandato passado.', 'rep-1', 'resolved_confirmed', '2023-05-01T00:00:00Z', '2024-06-01T00:00:00Z'),
                ('sig-pre-open',   'PROT-PRE2', 'recife-bairro-ibura', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-educ-recife', 4, 'Passivo aberto herdado da gestão anterior.', 'rep-2', 'alert_ready', '2024-03-01T00:00:00Z', '2024-03-01T00:00:00Z'),
                ('sig-in-term',    'PROT-CUR1', 'recife-bairro-ibura', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-educ-recife', 4, 'Problema aberto dentro do mandato atual.', 'rep-3', 'alert_ready', '2026-02-01T00:00:00Z', '2026-02-01T00:00:00Z'),
                ('sig-anomaly',    'PROT-ANOM', 'recife-bairro-ibura', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-educ-recife', 2, 'Anomalia sinalizada no dossiê.', 'rep-4', 'flagged_anomaly', '2026-03-01T00:00:00Z', '2026-03-01T00:00:00Z');
             INSERT INTO signal_authority_targets (id, signal_id, authority_unit_id, raci_role, activation_stage, assignment_origin, status, created_at, updated_at) VALUES
                ('sat-pre1', 'sig-pre-closed', 'sec-educ-recife', 'primary_executor', 1, 'matrix_rule', 'responded', '2023-05-01T00:00:00Z', '2024-06-01T00:00:00Z'),
                ('sat-pre2', 'sig-pre-open', 'sec-educ-recife', 'primary_executor', 1, 'matrix_rule', 'notified', '2024-03-01T00:00:00Z', '2024-03-01T00:00:00Z'),
                ('sat-cur1', 'sig-in-term', 'sec-educ-recife', 'primary_executor', 1, 'matrix_rule', 'notified', '2026-02-01T00:00:00Z', '2026-02-01T00:00:00Z');",
        )
        .expect("seed mandates and signals");

        let cur_prof = get_entity_reputation_profile(&conn, "mandate", "mand-cur", Some(1))
            .expect("cur mandate prof");
        let attr_cur = &cur_prof.related["attribution_breakdown"];
        assert_eq!(attr_cur["in_term_signals"], 1);
        assert_eq!(attr_cur["pre_term_inherited_signals"], 1);
        assert_eq!(attr_cur["excluded_pre_term_closed_signals"], 1);
        assert_eq!(cur_prof.reputation.total_signals, 2);

        let old_prof = get_entity_reputation_profile(&conn, "mandate", "mand-old", Some(1))
            .expect("old mandate prof");
        let attr_old = &old_prof.related["attribution_breakdown"];
        assert_eq!(attr_old["in_term_signals"], 2);
        assert_eq!(attr_old["excluded_post_term_signals"], 1);

        let active_mands = get_reputation_rankings_with_status(
            &conn, "mandate", None, None, 20, Some(1), Some("active"),
        )
        .expect("active mandates");
        assert!(active_mands.iter().any(|m| m.entity_id == "mand-cur"));
        assert!(!active_mands.iter().any(|m| m.entity_id == "mand-old"));

        let ended_mands = get_reputation_rankings_with_status(
            &conn, "mandate", None, None, 20, Some(1), Some("ended"),
        )
        .expect("ended mandates");
        assert_eq!(ended_mands.len(), 1);
        assert_eq!(ended_mands[0].entity_id, "mand-old");

        let all_mands = get_reputation_rankings_with_status(
            &conn, "mandate", None, None, 20, Some(1), Some("all"),
        )
        .expect("all mandates");
        assert_eq!(all_mands.len(), 2);

        let bad_status = get_reputation_rankings_with_status(
            &conn, "mandate", None, None, 20, Some(1), Some("invalid_status"),
        );
        assert!(bad_status.is_err());

        // 6. DEC-032(b)+(c): flagged_anomaly_count, data_resolution_note, list_signals_page
        let rec_dossier = get_territory_dossier(&conn, "recife").expect("recife dossier");
        assert_eq!(rec_dossier.flagged_anomaly_count, 1);
        assert_eq!(rec_dossier.data_resolution_note, None);

        let sub_dossier =
            get_territory_dossier(&conn, "br-pe-small-setor1").expect("setor1 dossier");
        assert!(
            sub_dossier
                .data_resolution_note
                .as_deref()
                .is_some_and(|n| n.contains("Dados agregados no município"))
        );

        let s_extra = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("recife-bairro-ibura"),
                summary: String::from("Sinal adicional para testar paginação ordenada por score."),
                severity: 5,
                reporter_pseudonym_hash: String::from("rep-pag-1"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .expect("submit extra");
        assert!(!s_extra.signal_id.is_empty());

        let (p1, tot) = list_signals_page(&conn, Some("recife"), None, None, None, 2, 0)
            .expect("page 1");
        let (p2, tot2) = list_signals_page(&conn, Some("recife"), None, None, None, 2, 2)
            .expect("page 2");
        assert!(tot >= 5);
        assert_eq!(tot, tot2);
        assert_eq!(p1.len(), 2);
        assert_eq!(p2.len(), 2);
        assert_ne!(p1[0].id, p2[0].id);

        // 7. DEC-040(a): colapso retrospectivo sem violação vital -> InwardAction (nunca AlgedonicHalt)
        let mut collapse_rep = cur_prof.reputation.clone();
        collapse_rep.verdict = String::from("collapse");
        collapse_rep.rapid_degradation_alert = true;
        let cue = compute_level1_cue_from_profile(&collapse_rep, None);
        assert_eq!(cue.regime, RegimeTag::InwardAction);
        assert!(!cue.algedonic);
        let _ = now;
    }

    #[test]
    fn wave1b2b_round1_epistemic_and_mandate_window_guards() {
        use crate::official_index::evaluate_official_outcome_index;
        use crate::reputation_repo::{
            evaluate_structural_load, get_entity_reputation_profile,
        };
        use crate::territory_repo::get_territory_dossier;

        let conn = setup_mini_recife();

        // 1. Sub-1.0 IDEB meta (< 1.0) cai para PNE; CAPAG fracionário -> None;
        //    PNCP truncado e Eixo B truncado suprimem cobertura/CEI/blind-spot de 0 equipamentos.
        conn.execute_batch(
            "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('recife', 'ideb_anos_iniciais', 48000, 'nota', 2023, 'INEP', '2026-01-01T00:00:00Z'),
                ('recife', 'meta_ideb_anos_iniciais', 5000, 'nota', 2023, 'INEP', '2026-01-01T00:00:00Z'),
                ('recife', 'capag_nota_score', 25000, 'nota_1_4', 2026, 'CAPAG', '2026-01-01T00:00:00Z'),
                ('recife', 'populacao_total', 500000000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00Z');
             INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, records_count, is_truncated, checked_at) VALUES
                ('recife', 'B', 'cnes_datasus', 'CNES', 'ingested', 10, 1, '2026-01-01T00:00:00Z'),
                ('recife', 'B', 'inep_censo_escolar', 'INEP Escolas', 'inapplicable', 0, 0, '2026-01-01T00:00:00Z'),
                ('recife', 'C', 'pncp_contracts', 'PNCP', 'ingested', 50, 1, '2026-01-01T00:00:00Z');",
        )
        .expect("seed round1 epistemic");

        let sl = evaluate_structural_load(&conn, Some("recife")).expect("sl ok");
        assert_eq!(sl.indicators.get("facilities_count").copied(), None);

        let oi = evaluate_official_outcome_index(&conn, Some("recife"))
            .expect("oi ok")
            .expect("oi some");
        assert_eq!(oi.indicators.pncp_transparency_pct, None);
        // DEC-135: fontes truncadas não contam no denominador de proveniência (`prov_denom = 1 < 3`),
        // e eixos correspondentes entram em incerteza `±50_000 ppm`.
        assert_eq!(oi.indicators.official_provenance_coverage_pct, None);
        assert!(oi.binding_axis_inconclusive || oi.s_vital_ppm.is_none());
        assert_eq!(
            oi.indicators.ideb_anchor_basis.as_deref(),
            Some("pne_meta_7_national")
        );
        assert_eq!(
            oi.fiscal_solvency
                .as_ref()
                .and_then(|s| s.capag_grade.as_deref()),
            None
        );
        // Município isolado apenas com população >= 5k e CNES truncado (0 equipamentos):
        // garante que axis_b_truncated=1 bloqueia marcador falso de 0 equipamentos no blind spot.
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('br-pe-trunc', NULL, 'municipality', 'Teste Truncado PE', '2699999', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('br-pe-trunc', 'populacao_total', 500000000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00Z');
             INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, records_count, is_truncated, checked_at) VALUES
                ('br-pe-trunc', 'B', 'cnes_datasus', 'CNES', 'ingested', 10, 1, '2026-01-01T00:00:00Z');",
        )
        .expect("seed br-pe-trunc");
        let tr_oi = evaluate_official_outcome_index(&conn, Some("br-pe-trunc"))
            .expect("tr oi ok")
            .expect("tr oi some");
        let bs = tr_oi
            .epistemic_blind_spot
            .as_ref()
            .expect("blind spot struct");
        assert!(!bs.warning);
        assert_eq!(bs.official_vulnerability_markers, 0);

        // DEC-135: 3 fontes não-truncadas + 1 fonte truncada -> prov_denom = 3 -> cobertura 100.0%
        // e a fonte truncada marca seu eixo como incerto (`hw = 50_000` -> overlapping axes).
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('br-pe-pos-trunc', NULL, 'municipality', 'Teste Truncado Positivo PE', '2699998', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('br-pe-pos-trunc', 'ideb_anos_iniciais', 52000, 'nota', 2023, 'INEP', '2026-01-01T00:00:00Z'),
                ('br-pe-pos-trunc', 'taxa_mortalidade_infantil', 120000, 'por_mil', 2023, 'SIM', '2026-01-01T00:00:00Z'),
                ('br-pe-pos-trunc', 'populacao_total', 500000000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00Z');
             INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, records_count, is_truncated, checked_at) VALUES
                ('br-pe-pos-trunc', 'B', 'cnes_datasus', 'CNES', 'ingested', 10, 1, '2026-01-01T00:00:00Z'),
                ('br-pe-pos-trunc', 'B', 'inep_censo_escolar', 'INEP', 'ingested', 5, 0, '2026-01-01T00:00:00Z'),
                ('br-pe-pos-trunc', 'A', 'sim_datasus', 'SIM', 'ingested', 5, 0, '2026-01-01T00:00:00Z'),
                ('br-pe-pos-trunc', 'C', 'siconfi_rreo', 'SICONFI', 'ingested', 5, 0, '2026-01-01T00:00:00Z');",
        )
        .expect("seed br-pe-pos-trunc");
        let pos_oi = evaluate_official_outcome_index(&conn, Some("br-pe-pos-trunc"))
            .expect("pos oi ok")
            .expect("pos oi some");
        assert_eq!(pos_oi.indicators.official_provenance_coverage_pct, Some(100.0));
        assert!(pos_oi.truncated_sources.contains(&String::from("cnes_datasus")));

        // Mix meta municipal válida (iniciais) + fallback PNE (finais)
        conn.execute_batch(
            "INSERT OR REPLACE INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('recife', 'meta_ideb_anos_iniciais', 62000, 'nota', 2023, 'INEP', '2026-01-01T00:00:00Z'),
                ('recife', 'ideb_anos_finais', 44000, 'nota', 2023, 'INEP', '2026-01-01T00:00:00Z');",
        )
        .expect("seed mixed ideb");
        let oi_mixed = evaluate_official_outcome_index(&conn, Some("recife"))
            .expect("oi mixed ok")
            .expect("oi mixed some");
        assert_eq!(
            oi_mixed.indicators.ideb_anchor_basis.as_deref(),
            Some("mixed_municipal_and_pne_meta_7")
        );

        // 2. Janela temporal do mandato para resolved_confirmed, eventos, timestamp inválido e reference_only
        conn.execute_batch(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, sla_days, can_receive_direct_dispatch, created_at) VALUES
                ('sec-saude-recife', 'Secretaria de Saúde do Recife', 'executive', 'secretariat_or_ministry', 'municipal', 7, 1, '2026-01-01T00:00:00Z');
             INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, term_start, term_end, status, created_at) VALUES
                ('mand-21', 'sec-educ-recife', 'Gestora 2021', 'Secretária', '2021-01-01', '2024-12-31', 'ended', '2021-01-01T00:00:00Z'),
                ('mand-25', 'sec-educ-recife', 'Gestor 2025', 'Secretário', '2025-01-01', NULL, 'active', '2025-01-01T00:00:00Z');
             INSERT INTO algedonic_signals (id, protocol_code, territory_id, policy_domain_code, demand_nature, federative_sphere, primary_authority_unit_id, severity, algedonic_score_x100, summary, reporter_pseudonym_hash, trust_tier, sla_due_at, created_at, updated_at) VALUES
                ('sig-late-res', 'PROT-LR', 'recife-bairro-ibura', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-educ-recife', 4, 400, 'Sinal aberto em 2024, resolvido só em 2025.', 'rep-lr', 'resolved_confirmed', '2024-11-15T00:00:00Z', '2024-11-01T10:00:00Z', '2025-02-01T10:00:00Z'),
                ('sig-corrupt-ts', 'PROT-BADTS', 'recife-bairro-ibura', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-educ-recife', 3, 300, 'Timestamp corrompido.', 'rep-bt', 'alert_ready', NULL, 'not-a-timestamp', '2025-01-02T00:00:00Z'),
                ('sig-ref-only', 'PROT-REF', 'recife-bairro-ibura', 'saude', 'service_or_infrastructure_gap', 'municipal', 'sec-saude-recife', 3, 300, 'Alvo apenas referencial.', 'rep-rf', 'alert_ready', NULL, '2025-03-01T00:00:00Z', '2025-03-01T00:00:00Z'),
                ('sig-legit', 'PROT-LEG', 'recife-bairro-ibura', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-saude-recife', 2, 100, 'Sinal legítimo com score baixo.', 'rep-leg', 'logged', NULL, '2026-01-10T00:00:00Z', '2026-01-10T00:00:00Z');
             INSERT INTO signal_authority_targets (id, signal_id, authority_unit_id, raci_role, activation_stage, assignment_origin, status, created_at, updated_at) VALUES
                ('sat-lr', 'sig-late-res', 'sec-educ-recife', 'primary_executor', 1, 'matrix_rule', 'responded', '2024-11-01T10:00:00Z', '2025-02-01T10:00:00Z'),
                ('sat-ref', 'sig-ref-only', 'sec-educ-recife', 'legal_guarantor', 2, 'matrix_rule', 'reference_only', '2025-03-01T00:00:00Z', '2025-03-01T00:00:00Z');
             INSERT INTO authority_events (id, signal_id, authority_unit_id, event_kind, stage, summary, verified_by_authority, response_kind, created_at) VALUES
                ('ev-24-contest', 'sig-late-res', 'sec-educ-recife', 'response_contested_by_community', 1, 'Resposta padronizada contestada em 2024.', 0, 'substantive_response', '2024-12-01T12:00:00Z'),
                ('ev-25-resp', 'sig-late-res', 'sec-educ-recife', 'authority_response', 1, 'Resposta efetiva entregue em 2025.', 1, 'substantive_response', '2025-02-01T09:00:00Z');",
        )
        .expect("seed round1 mandate window");

        let p21 = get_entity_reputation_profile(&conn, "mandate", "mand-21", Some(1))
            .expect("mand-21 prof");
        let b21 = &p21.related["attribution_breakdown"];
        assert_eq!(b21["in_term_signals"], 1);
        assert_eq!(b21["excluded_unparseable_signals"], 1);
        assert_eq!(p21.reputation.confirmed_resolutions, 0);
        assert_eq!(p21.reputation.open_signals, 1);
        assert_eq!(p21.reputation.overdue_or_escalated, 1);
        assert_eq!(p21.reputation.responses_total, 0);
        assert_eq!(p21.reputation.contested_responses, 1);

        let p25 = get_entity_reputation_profile(&conn, "mandate", "mand-25", Some(1))
            .expect("mand-25 prof");
        let b25 = &p25.related["attribution_breakdown"];
        assert_eq!(b25["pre_term_inherited_signals"], 1);
        assert_eq!(p25.reputation.confirmed_resolutions, 1);
        assert_eq!(p25.reputation.responses_total, 1);
        assert_eq!(p25.reputation.contested_responses, 0);

        // Unparseable updated_at / sla_due_at never coerce into overdue_or_escalated or confirmed_resolutions
        let (corrupt_inp, _) = crate::reputation_repo::aggregate_reputation_inputs(
            &[
                (
                    String::from("sig-bad-upd"),
                    String::from("resolved_confirmed"),
                    1,
                    Some(String::from("2024-11-15T00:00:00Z")),
                    String::from("bad-upd-ts"),
                ),
                (
                    String::from("sig-bad-sla"),
                    String::from("alert_ready"),
                    1,
                    Some(String::from("not-a-date")),
                    String::from("2024-11-10T00:00:00Z"),
                ),
            ],
            &[],
            "2026-12-05T12:00:00Z",
            Some(crate::reputation_repo::MetricTimeWindow {
                start_iso: "2021-01-01",
                end_iso: "2024-12-31",
            }),
            1,
            capiba_core::reputation::TemporalDeltas::default(),
        );
        assert_eq!(corrupt_inp.confirmed_resolutions, 0);
        assert_eq!(corrupt_inp.open_signals, 1);
        assert_eq!(corrupt_inp.overdue_or_escalated, 0);

        // 3. 55 flagged_anomaly de score alto não deslocam sinais legítimos do LIMIT 50 do dossiê
        for i in 0..55 {
            conn.execute(
                "INSERT INTO algedonic_signals (id, protocol_code, territory_id, policy_domain_code, demand_nature, federative_sphere, primary_authority_unit_id, severity, algedonic_score_x100, summary, reporter_pseudonym_hash, trust_tier, created_at, updated_at)
                 VALUES (?1, ?2, 'recife-bairro-ibura', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-saude-recife', 5, 99900, 'Anomalia alta', 'rep-anom', 'flagged_anomaly', '2026-04-01T00:00:00Z', '2026-04-01T00:00:00Z')",
                params![format!("sig-anom-{i:02}"), format!("PROT-AN{i:02}")],
            )
            .expect("insert high score anomaly");
        }
        let dossier = get_territory_dossier(&conn, "recife").expect("recife dossier");
        assert_eq!(dossier.flagged_anomaly_count, 55);
        assert!(dossier.signals.iter().any(|s| s.id == "sig-legit"));
        assert!(dossier.signals.iter().all(|s| s.trust_tier != "flagged_anomaly"));
    }

    #[test]
    fn official_index_resolves_real_connector_metric_keys_and_small_births_guard() {
        use crate::official_index::evaluate_official_outcome_index;
        let conn = setup_mini_recife();
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', '76', '{}', '2026-01-01T00:00:00Z'),
                ('br-pe', 'br', 'state', 'Pernambuco', '26', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'br-pe', 'municipality', 'Jataúba', '2608008', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, is_provisional, reference_period, updated_at) VALUES
                ('br-pe-jatauba', 'populacao_total', 150000000, 'hab', 2022, 'IBGE', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'registro_civil_nascidos_vivos', 800000, 'nascidos', 2024, 'IBGE Registro Civil', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'taxa_mortalidade_infantil', 250000, 'obitos_por_mil', 2024, 'IBGE', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'saneamento_adequado_pct', 820000, '%', 2022, 'SNIS', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'cnes_equipes_esf', 70000, 'equipes', 2025, 'CNES', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'inep_matriculas_basica', 28000000, 'matriculas', 2024, 'INEP', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'capag_nota_score', 40000, 'nota_1_4', 2026, 'STN CAPAG', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'capag_rcl_brl', 500000000000, 'BRL', 2026, 'STN CAPAG', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'capag_indicador_1_endividamento', 240000, 'pct', 2026, 'STN CAPAG', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'capag_indicador_2_poupanca', 810000, 'pct', 2026, 'STN CAPAG', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'capag_indicador_3_liquidez', 1500000, 'pct', 2026, 'STN CAPAG', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'tesouro_fpm_transferido_brl', 120000000000, 'BRL', 2025, 'Tesouro', 0, NULL, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'tesouro_fundeb_transferido_brl', 80000000000, 'BRL', 2025, 'Tesouro', 0, NULL, '2026-01-01T00:00:00Z');
             INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, records_count, is_truncated, checked_at) VALUES
                ('br-pe-jatauba', 'A', 'pncp_contracts', 'PNCP', 'ingested', 1, 0, '2026-01-01T00:00:00Z'),
                ('br-pe-jatauba', 'C', 'mapas_culturais', 'Mapas', 'ingested', 1, 0, '2026-01-01T00:00:00Z');",
        )
        .expect("seed real connector keys");

        let oi = evaluate_official_outcome_index(&conn, Some("br-pe-jatauba"))
            .expect("eval")
            .expect("some");
        assert_eq!(oi.indicators.live_births_n, Some(80));
        assert_eq!(oi.indicators.esf_teams_n, Some(7));
        assert_eq!(oi.indicators.enrolled_students_basic_n, Some(2800));
        assert!(oi.indicators.low_stability_flags.iter().any(|f| f == "small_live_births_lt_100"));
        assert!(!oi.critical_vital_alert, "small_live_births_lt_100 must suppress false critical_vital_alert");
        assert_eq!(oi.s_gov_ppm, None, "pncp/mapas_culturais without LOA must not fabricate s_gov_ppm");

        let solv = oi.fiscal_solvency.expect("fiscal solvency");
        assert_eq!(solv.capag_ind1_endividamento, Some(24.0));
        assert_eq!(solv.capag_ind2_poupanca, Some(81.0));
        assert_eq!(solv.capag_ind3_liquidez, Some(150.0));
        assert!(solv.soft_budget_dependency_alert, "(12M + 8M) / 50M = 40% >= 30%");
    }

    #[test]
    fn wave7b_cross_domain_anti_flood_flags_single_reporter_territory_burst_without_penalizing_peers() {
        use capiba_core::algedonia::AlgedoniaConfig;
        use crate::db::DEFAULT_POLICY_DOMAINS;
        let mut conn = setup_mini_recife();
        let domain_codes: Vec<&str> = DEFAULT_POLICY_DOMAINS
            .iter()
            .take(6)
            .map(|&(code, _, _, _, _, _)| code)
            .collect();
        for &dom in &domain_codes {
            if dom == "educacao" {
                continue;
            }
            conn.execute(
                "INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes)
                 VALUES (?1, ?2, 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'sec-educ-recife', 'primary_executor', 1, 0, 'domínio extra teste')",
                params![format!("r-{dom}"), dom],
            )
            .expect("insert rule");
        }
        let cfg = Some(AlgedoniaConfig {
            burst_max_unverified_signals: 3,
            burst_window_minutes: 60,
            ..AlgedoniaConfig::default()
        });

        // Distinct reporters spreading across domains stay "logged" (tested on isolated Coelhos territory)
        for i in 0..10 {
            let dom = domain_codes[i % domain_codes.len()];
            let res = submit_signal(
                &mut conn,
                &SubmitSignalInput {
                    territory_id: String::from("recife-bairro-coelhos"),
                    summary: format!("Relato de cidadão distinto {i} no domínio {dom}."),
                    severity: 3,
                    reporter_pseudonym_hash: format!("peer-distinct-{i}"),
                    policy_domain_code: Some(String::from(dom)),
                    demand_nature: String::from("service_or_infrastructure_gap"),
                    federative_sphere: Some(String::from("municipal")),
                    location_verification_status: String::from("not_provided"),
                    ..Default::default()
                },
                cfg,
            )
            .expect("distinct peer submit");
            assert_eq!(res.trust_tier, "logged");
        }

        // One single reporter sending at most 2 signals per domain (below single-domain limit=3)
        // hits limit * 3 = 9 territory-wide signals; the 10th cross-domain signal is flagged.
        for i in 0..9 {
            let dom = domain_codes[i % 5]; // 5 domains -> at most 2 per domain
            let res = submit_signal(
                &mut conn,
                &SubmitSignalInput {
                    territory_id: String::from("recife-bairro-ibura"),
                    summary: format!("Flood distribuído #{i} em {dom}."),
                    severity: 2,
                    reporter_pseudonym_hash: String::from("cross-domain-flooder"),
                    policy_domain_code: Some(String::from(dom)),
                    demand_nature: String::from("service_or_infrastructure_gap"),
                    federative_sphere: Some(String::from("municipal")),
                    location_verification_status: String::from("not_provided"),
                    ..Default::default()
                },
                cfg,
            )
            .expect("flooder pre-cap");
            assert_eq!(res.trust_tier, "logged", "signal #{i} should still be logged");
        }
        let flagged = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("recife-bairro-ibura"),
                summary: String::from("Décimo sinal em 6º domínio diferente do mesmo remetente."),
                severity: 2,
                reporter_pseudonym_hash: String::from("cross-domain-flooder"),
                policy_domain_code: Some(String::from(domain_codes[5])),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            cfg,
        )
        .expect("cross-domain flood flagged");
        assert_eq!(flagged.trust_tier, "flagged_anomaly");
    }
}
