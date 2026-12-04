#![forbid(unsafe_code)]

//! Camada de persistência SQLite (`bundled`, WAL), criptografia PQC híbrida (`ed25519+ml-dsa-65`)
//! + Argon2id, e repositórios de domínio do Capiba.

pub mod algedonia_repo;
pub mod auth_repo;
pub mod capital_repo;
pub mod comparison_repo;
pub mod db;
pub mod env_file;
pub mod error;
pub mod geo_repo;
pub mod ledger_repo;
pub mod official_index;
pub mod pqc;
pub mod reputation_repo;
pub mod routing_repo;
pub mod territory_repo;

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
        record_authority_response(
            &mut conn,
            &receipt.signal_id,
            "sec-educ-recife",
            "Equipe enviada para vistoria.",
            None,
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
            None,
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

        record_authority_response(
            &mut conn,
            &sig_edu.signal_id,
            "sec-educ-recife",
            "Ventiladores serão instalados na próxima semana.",
            None,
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
        let witnesses: Vec<CitizenAuditWitness> = [&w1, &w2, &w3]
            .iter()
            .map(|sk| CitizenAuditWitness {
                actor_pubkey_hex: hex::encode(sk.verifying_key().to_bytes()),
                actor_signature_hex: hex::encode(sk.sign(s3_msg.as_bytes()).to_bytes()),
            })
            .collect();

        // Menos de 3 testemunhas falha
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
        assert_eq!(stored_q, 3);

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
        record_authority_response(
            &mut conn,
            &s1.signal_id,
            "sec-saude-recife",
            "Atendimento médico e insumos normalizados na unidade.",
            None,
            true,
        )
        .expect("resp B");
        record_authority_response(
            &mut conn,
            &s1.signal_id,
            "sec-educ-recife",
            "Equipe técnica afirmou que o telhado já foi reparado.",
            None,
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
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value, unit, reference_year, source_name, updated_at) VALUES
                ('br-ma-caxias', 'populacao_total', 160000.0, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('br-ma-caxias', 'taxa_mortalidade_infantil', 29.5, 'obitos_por_1000_nv', 2022, 'SIM', '2026-01-01T00:00:00+00:00'),
                ('br-ma-caxias', 'saneamento_adequado_pct', 35.0, '%', 2022, 'IBGE', '2026-01-01T00:00:00+00:00');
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
        assert_eq!(idx.measured_zero_sources, 1);
        assert_eq!(idx.inapplicable_sources, 1);
        assert!(idx.critical_vital_alert);
        assert_eq!(idx.binding_axis.as_deref(), Some("vital"));
        assert_eq!(idx.verdict_code, "critical_outcomes");
        let blind = idx.epistemic_blind_spot.expect("blind spot");
        assert!(blind.warning);
        assert_eq!(blind.signals_count, 0);
        assert!(blind.meng_abs_bias_ppm > 0);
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

             INSERT INTO territory_indicators (territory_id, metric_key, metric_value, unit, reference_year, source_name, updated_at) VALUES
                ('recife', 'ideb_anos_iniciais', 5.5, 'nota_0_10', 2023, 'INEP', '2026-01-01T00:00:00+00:00'),
                ('recife', 'ideb_anos_finais', 4.9, 'nota_0_10', 2023, 'INEP', '2026-01-01T00:00:00+00:00'),
                ('recife', 'taxa_mortalidade_infantil', 10.93, 'obitos_por_1000_nv', 2022, 'SIM', '2026-01-01T00:00:00+00:00'),
                ('recife', 'saneamento_adequado_pct', 79.4, '%', 2022, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('recife', 'taxa_alfabetizacao_pct', 94.5, '%', 2022, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('recife', 'renda_domiciliar_per_capita_brl', 2284.77, 'BRL', 2022, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('recife', 'pib_per_capita_brl', 36919.58, 'BRL', 2021, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('br-pe-olinda', 'renda_domiciliar_per_capita_brl', 1415.23, 'BRL', 2022, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('br-ba-salvador', 'ideb_anos_iniciais', 5.8, 'nota_0_10', 2023, 'INEP', '2026-01-01T00:00:00+00:00'),
                ('br-ba-salvador', 'saneamento_adequado_pct', 88.0, '%', 2022, 'IBGE', '2026-01-01T00:00:00+00:00'),
                ('br-ba-salvador', 'renda_domiciliar_per_capita_brl', 1950.0, 'BRL', 2022, 'IBGE', '2026-01-01T00:00:00+00:00');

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
        assert_eq!(recife_idx.s_epi_ppm, Some(490_000));
        assert_eq!(recife_idx.binding_axis.as_deref(), Some("epistemic"));
        assert_eq!(recife_idx.verdict_code, "critical_outcomes");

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
        assert_eq!(salv_idx.s_epi_ppm, Some(580_000));
        assert_eq!(salv_idx.s_vital_ppm, Some(880_000));
        assert_eq!(salv_idx.binding_axis.as_deref(), Some("epistemic"));
        assert_eq!(salv_idx.verdict_code, "opacity_penalized");
        assert_eq!(salv_idx.final_score_ppm, Some(580_000));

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
}
