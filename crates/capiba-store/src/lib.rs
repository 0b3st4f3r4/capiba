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
    use crate::db::{init_schema, open_connection};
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
        let conn = setup_mini_recife();
        let kp = HybridKeypair::from_seed_material("seed-dossier-pqc").expect("kp");
        let salt = "salt-test-capiba";

        // 1. Pessoa em situação de rua sem CEP obrigatório
        let (acc, _tok, _exp) = register_citizen(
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
            authenticate_citizen(&conn, "529.982.247-25", "senha-forte-123", salt).expect("login");
        assert_eq!(acc.id, acc2.id);

        // Não elegível na RPA 6 antes de estadia temporária
        let elig_before = check_territory_eligibility(&conn, &acc, "recife-bairro-ibura")
            .expect("elig");
        assert!(!elig_before.allowed);

        // Estadia temporária libera RPA 6
        create_temporary_stay(&conn, &acc.id, "recife-rpa6", "unhoused_mobility", None, 15)
            .expect("stay");
        let elig_after = check_territory_eligibility(&conn, &acc, "recife-bairro-ibura")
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
            &conn,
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
            &conn,
            &receipt.signal_id,
            "community_org",
            "org-ibura-hash",
            Some("org-ibura"),
            Some("Conferido presencialmente"),
            None,
        )
        .expect("corroborate");
        assert_eq!(corr.trust_tier, "alert_ready");

        // Registrar vistoria S3* irregular dispara Divergência Financeira
        record_s3star_field_audit(
            &conn,
            &RecordFieldAuditInput {
                community_org_id: String::from("org-ibura"),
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

        // Anti-maquiagem: resposta oficial -> contestação -> confirmação comunitária
        record_authority_response(
            &conn,
            &receipt.signal_id,
            "sec-educ-recife",
            "Equipe enviada para vistoria.",
            None,
            true,
        )
        .expect("respond");
        contest_authority_response(
            &conn,
            &receipt.signal_id,
            "org-ibura",
            "sec-educ-recife",
            "Infiltração continua sem reparo efetivo.",
            None,
        )
        .expect("contest");
        confirm_community_resolution(
            &conn,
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
            &conn,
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
        assert_eq!(recife_idx.verdict_code, "moderate_outcomes");

        // Autoridade vinculada a Salvador herda penalidade explícita de entity_omission_verified
        let salv_auth_prof =
            get_entity_reputation_profile(&conn, "authority", "sec-educ-salvador", Some(1))
                .expect("salvador auth profile");
        let salv_idx = salv_auth_prof
            .official_outcome_index
            .as_ref()
            .expect("authority has official_outcome_index");
        assert_eq!(salv_idx.opacity_penalty_ppm, 120_000);
        assert!(salv_idx.opacity_alert);
        assert_eq!(salv_idx.verdict_code, "opacity_penalized");
        assert_eq!(
            salv_idx.final_score_ppm,
            salv_idx.base_outcome_ppm.map(|b| (b - 120_000).max(0))
        );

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
