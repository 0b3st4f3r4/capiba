    use super::{
        AlgedoniaConfig, BurstAnomalyKind, assess_signal_vital_halt, classify_burst_counts,
        generate_protocol_code,
    };
    use chrono::{Duration, Utc};
    use std::collections::HashSet;

    #[test]
    fn classify_burst_distinguishes_single_reporter_quarantine_from_organic_multi_author_review() {
        let cfg = AlgedoniaConfig::default(); // limit = 5, cross = 15
        assert_eq!(classify_burst_counts(4, 4, 1, 1, cfg), BurstAnomalyKind::None);
        // Same noisy reporter >= 5 -> strict single_reporter_quarantine
        assert_eq!(
            classify_burst_counts(5, 1, 5, 5, cfg),
            BurstAnomalyKind::SingleReporterQuarantine
        );
        // 5 distinct citizens -> multi_author_organic_review eligible for OSC/council verification
        assert_eq!(
            classify_burst_counts(5, 5, 1, 1, cfg),
            BurstAnomalyKind::MultiAuthorOrganicReview
        );
    }

    #[test]
    fn dec144_assess_signal_vital_halt_floors_severity4_remaining_3h() {
        let now = Utc::now();
        let sla_3h = (now + Duration::hours(3)).to_rfc3339();
        let (sla_overdue, halt_triggered) =
            assess_signal_vital_halt("saude", 4, Some(&sla_3h), now);
        assert!(!sla_overdue);
        assert!(
            halt_triggered,
            "severity 4 vital signal with 3h remaining SLA must still trigger vital_halt"
        );
    }

    #[test]
    fn generate_protocol_code_has_at_least_48_bits_entropy_and_prefix() {
        let now = Utc::now();
        let mut seen = HashSet::with_capacity(2_000);
        for _ in 0..2_000 {
            let code = generate_protocol_code(now);
            let parts: Vec<&str> = code.split('-').collect();
            assert_eq!(parts.len(), 3);
            assert_eq!(parts[0], "CAP");
            assert_eq!(parts[1].len(), 4);
            assert_eq!(parts[2].len(), 12);
            assert!(parts[2].chars().all(|c| c.is_ascii_hexdigit()));
            assert!(seen.insert(code));
        }
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn p0_mediated_accepts_policy_council_rejects_regulatory_and_sets_embargo_168h() {
        use super::{
            MediatedSignalInput, SubmitSignalInput, corroborate_signal_full,
            get_mediated_entity_profile, get_signal_detail, submit_mediated_signal, submit_signal,
        };
        let mut conn = crate::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
        crate::db::init_schema(&conn).expect("schema");
        let now = "2026-01-01T00:00:00Z";
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00Z'),
                ('br-pe', 'br', 'state', 'Pernambuco', '2026-01-01T00:00:00Z'),
                ('br-pe-rec', 'br-pe', 'municipality', 'Recife', '2026-01-01T00:00:00Z');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, active, can_receive_direct_dispatch, sla_days, created_at) VALUES
                ('au-pref', 'Prefeitura Recife', 'executive', 'executive_head', 'municipal', 1, 1, 15, '2026-01-01T00:00:00Z'),
                ('cms-recife', 'Conselho Municipal de Saúde (CMS)', 'participatory_council', 'rights_or_policy_council', 'municipal', 1, 0, 15, '2026-01-01T00:00:00Z'),
                ('arpe-reg', 'Agência Reguladora ARPE', 'executive', 'autarchy_or_agency', 'state', 1, 0, 15, '2026-01-01T00:00:00Z'),
                ('tcm-pe', 'TCM Tribunal de Contas', 'audit_and_control', 'audit_court', 'state', 1, 1, 15, '2026-01-01T00:00:00Z');
             INSERT INTO authority_territories (authority_unit_id, territory_id) VALUES
                ('au-pref', 'br-pe-rec'),
                ('cms-recife', 'br-pe-rec'),
                ('arpe-reg', 'br-pe'),
                ('tcm-pe', 'br-pe');
             INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                ('r-saude-1', 'saude', 'service_or_infrastructure_gap', 'municipal', 'executive_head', 'municipal', 'au-pref', 'primary_executor', 1, 0, 'Executivo municipal'),
                ('r-saude-2', 'saude', 'rights_omission_or_denial', 'municipal', 'executive_head', 'municipal', 'au-pref', 'primary_executor', 1, 0, 'Executivo municipal');
             INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, created_at) VALUES
                ('osc-recife', 'Associação Bairro Recife', 'br-pe-rec', 'osc', 'verified', '2026-01-01T00:00:00Z');",
        )
        .expect("seed");
        let _ = now;

        // PolicyCouncil (CMS) is eligible; RegulatoryBody (ARPE) MUST be rejected
        let cms_prof = get_mediated_entity_profile(&conn, "cms-recife")
            .expect("cms query")
            .expect("cms eligible");
        assert_eq!(cms_prof.entity_kind, "policy_council");
        assert!(
            get_mediated_entity_profile(&conn, "arpe-reg")
                .expect("arpe query")
                .is_none(),
            "RegulatoryBody must NOT be eligible for mediated reporting"
        );
        assert!(
            submit_mediated_signal(
                &mut conn,
                &MediatedSignalInput {
                    submit: SubmitSignalInput {
                        territory_id: String::from("br-pe-rec"),
                        summary: String::from("Tentativa via reguladora"),
                        severity: 4,
                        demand_nature: String::from("service_or_infrastructure_gap"),
                        location_verification_status: String::from("not_provided"),
                        ..Default::default()
                    },
                    mediated_entity_id: String::from("arpe-reg"),
                    mediated_entity_kind: String::from("agencia_reguladora"),
                    mediated_municipality_id: String::from("br-pe"),
                    actor_pubkey_hex: String::from("aa"),
                    is_community_org: false,
                },
                None,
            )
            .is_err()
        );

        // OSC + ExternalGuarantor (TCM) promotes via evaluate_qualified_collective_mediation
        // and places signal under protective embargo (+168h)
        let med_rec = submit_mediated_signal(
            &mut conn,
            &MediatedSignalInput {
                submit: SubmitSignalInput {
                    territory_id: String::from("br-pe-rec"),
                    summary: String::from("Falta crônica de insumos na UBS"),
                    severity: 5,
                    policy_domain_code: Some(String::from("saude")),
                    demand_nature: String::from("service_or_infrastructure_gap"),
                    location_verification_status: String::from("not_provided"),
                    ..Default::default()
                },
                mediated_entity_id: String::from("osc-recife"),
                mediated_entity_kind: String::from("osc"),
                mediated_municipality_id: String::from("br-pe-rec"),
                actor_pubkey_hex: String::from("bb"),
                is_community_org: true,
            },
            None,
        )
        .expect("submit osc mediated");
        assert_eq!(med_rec.trust_tier, "mediated_institutional");

        let corr_rec = corroborate_signal_full(
            &mut conn,
            &med_rec.signal_id,
            "mediated_institutional",
            "tcm-pe-hash",
            Some("tcm-pe"),
            Some("TCM valida mediação coletiva qualificada."),
            None,
            false,
            None,
        )
        .expect("tcm corroborate");
        assert_eq!(corr_rec.trust_tier, "alert_ready");
        let detail = get_signal_detail(&conn, &med_rec.signal_id).expect("detail");
        assert_eq!(detail.signal.embargo_status, "embargoed_pending_guarantor");
        assert!(detail.signal.protective_embargo_until.is_some());

        // Citizen signal with protective_mode=true also persists embargo +168h
        let prot_sig = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("br-pe-rec"),
                summary: String::from("Coação em equipamento público"),
                severity: 4,
                reporter_pseudonym_hash: String::from("prot-rep-1"),
                policy_domain_code: Some(String::from("saude")),
                demand_nature: String::from("rights_omission_or_denial"),
                location_verification_status: String::from("not_provided"),
                protective_mode: true,
                ..Default::default()
            },
            None,
        )
        .expect("submit protective");
        let prot_detail = get_signal_detail(&conn, &prot_sig.signal_id).expect("prot detail");
        assert_eq!(
            prot_detail.signal.embargo_status,
            "embargoed_pending_guarantor"
        );
        assert!(prot_detail.signal.protective_embargo_until.is_some());
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn phase2_contract_subject_dual_quorum_suppression_and_cooptation_bypass() {
        use super::{
            CommunityAttestationInput, ContractSubjectTargetInput, SubmitSignalInput,
            SubmitSignalWithTargetInput, community_attestation_message, get_signal_detail,
            is_contract_subject_suppressed_pre_quorum, list_signals, submit_community_attestation,
            submit_signal_with_target,
        };
        use crate::db::{init_schema, open_connection};
        use capiba_core::sha256::sha256_hex;
        use ed25519_dalek::{Signer, SigningKey};

        let tmp = std::env::temp_dir().join(format!(
            "capiba_p2_alg_{}_{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos()
        ));
        let _ = std::fs::remove_file(&tmp);
        let mut conn = open_connection(&tmp).expect("open");
        init_schema(&conn).expect("schema");
        let now = "2026-12-08T10:00:00Z";
        conn.execute_batch(
            "INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description) VALUES
                ('saneamento', 'Saneamento', '17', '512', 1, 'Saneamento');
             INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('br-pe-rec', NULL, 'municipality', 'Recife', '2611606', '{\"uf\":\"PE\"}', '2026-12-08T10:00:00Z'),
                ('br-pe-rec-b1', 'br-pe-rec', 'neighborhood', 'Boa Vista', NULL, '{}', '2026-12-08T10:00:00Z');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, official_channels_json, policy_domain_code, institution_taxonomy_code, active, created_at) VALUES
                ('sec-san-rec', 'Secretaria Saneamento', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, '{}', 'saneamento', NULL, 1, '2026-12-08T10:00:00Z'),
                ('cms-rec', 'CMS Recife', 'participatory_council', 'rights_or_policy_council', 'municipal', 1, 15, '{}', 'saude', 'CMS', 1, '2026-12-08T10:00:00Z'),
                ('tce-pe', 'TCE-PE', 'audit_and_control', 'audit_court', 'state', 1, 30, '{}', NULL, NULL, 1, '2026-12-08T10:00:00Z');
             INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                ('sec-san-rec', 'br-pe-rec', 'primary'),
                ('cms-rec', 'br-pe-rec', 'primary'),
                ('tce-pe', 'br-pe-rec', 'primary');
             INSERT INTO contractors (id, cnpj, legal_name, entity_kind, source_name, cnpj_root_8, created_at) VALUES
                ('ctr-1', '12345678000199', 'Empresa Água Limpa LTDA', 'empresa_privada', 'PNCP', '12345678', '2026-12-08T10:00:00Z');
             INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, status, source_name, updated_at) VALUES
                ('ct-1', 'CT-2026-01', 'ctr-1', 'sec-san-rec', 'br-pe-rec', 'saneamento', 'Manutenção de rede', 50000000, '2026-01-01', 'active', 'PNCP', '2026-12-08T10:00:00Z');
             INSERT OR IGNORE INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                ('p2-alg-san', 'saneamento', 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'primary_executor', 1, 0, 'Executivo saneamento');",
        )
        .expect("seed");
        let _ = now;

        // 1. Submit signal against public_contract -> enriched fields persisted, suppressed from public listing pre-quorum!
        let rec = submit_signal_with_target(
            &mut conn,
            &SubmitSignalWithTargetInput {
                base: SubmitSignalInput {
                    territory_id: String::from("br-pe-rec"),
                    summary: String::from("Obra contratada paralisada sem justificativa"),
                    severity: 4,
                    reporter_pseudonym_hash: String::from("rep-ct-1"),
                    policy_domain_code: Some(String::from("saneamento")),
                    demand_nature: String::from("service_or_infrastructure_gap"),
                    location_verification_status: String::from("not_provided"),
                    ..Default::default()
                },
                subject: ContractSubjectTargetInput {
                    target_subject_kind: Some(String::from("public_contract")),
                    contract_id: Some(String::from("ct-1")),
                    ..Default::default()
                },
            },
            None,
        )
        .expect("submit contract signal");

        let detail = get_signal_detail(&conn, &rec.signal_id).expect("detail");
        assert_eq!(detail.signal.target_subject_kind, "public_contract");
        assert_eq!(detail.signal.contract_id.as_deref(), Some("ct-1"));
        assert_eq!(detail.signal.contractor_id.as_deref(), Some("ctr-1"));
        assert_eq!(detail.signal.cnpj_root_8.as_deref(), Some("12345678"));

        let public_pre = list_signals(&conn, Some("br-pe-rec"), None, None, None, 50)
            .expect("list pre-quorum");
        assert!(
            public_pre.iter().all(|s| s.id != rec.signal_id),
            "Sinal contra contrato em logged deve ficar suprimido da listagem pública antes do quórum dual"
        );

        // Dual quorum helper checks K>=5, >=48h, >=2 locations for continuous/concession, and promoted tier
        assert!(is_contract_subject_suppressed_pre_quorum(
            "public_contract",
            "logged",
            4,
            72,
            1,
            false,
            false
        ));
        assert!(is_contract_subject_suppressed_pre_quorum(
            "public_contract",
            "logged",
            5,
            48,
            1,
            false,
            false
        ));
        assert!(!is_contract_subject_suppressed_pre_quorum(
            "public_contract",
            "alert_ready",
            5,
            48,
            1,
            false,
            false
        ));
        assert!(is_contract_subject_suppressed_pre_quorum(
            "concession_operator",
            "alert_ready",
            5,
            48,
            1,
            true,
            false
        ));
        assert!(!is_contract_subject_suppressed_pre_quorum(
            "concession_operator",
            "alert_ready",
            5,
            48,
            2,
            true,
            false
        ));
        assert!(!is_contract_subject_suppressed_pre_quorum(
            "public_contract",
            "logged",
            1,
            0,
            1,
            false,
            true
        ));

        // 2. Cooptation bypass rule on 1st citizen contestation when sector council + S3* irregularity co-exist
        let sig_coop = submit_signal_with_target(
            &mut conn,
            &SubmitSignalWithTargetInput {
                base: SubmitSignalInput {
                    territory_id: String::from("br-pe-rec"),
                    summary: String::from("Falta de medicamento na UBS"),
                    severity: 4,
                    reporter_pseudonym_hash: String::from("rep-coop-1"),
                    policy_domain_code: Some(String::from("saude")),
                    demand_nature: String::from("rights_omission_or_denial"),
                    location_verification_status: String::from("not_provided"),
                    ..Default::default()
                },
                subject: ContractSubjectTargetInput {
                    target_subject_kind: Some(String::from("public_contract")),
                    contract_id: Some(String::from("ct-1")),
                    ..Default::default()
                },
            },
            None,
        )
        .expect("submit sig_coop");
        conn.execute_batch(&format!(
            "UPDATE algedonic_signals
             SET trust_tier = 'response_under_review',
                 current_escalation_stage = 1
             WHERE id = '{}';
             INSERT OR IGNORE INTO signal_authority_targets (
                signal_id, authority_unit_id, raci_role, activation_stage,
                assignment_origin, status, justification, updated_at
             ) VALUES (
                '{}', 'cms-rec', 'articulator_requester', 1, 'matrix_rule', 'active', 'Conselho local', '2026-12-08T10:00:00Z'
             );
             INSERT INTO field_audits_s3star (id, territory_id, contract_id, finding_status, summary, created_at)
             VALUES ('fa-coop-1', 'br-pe-rec', 'ct-1', 'irregularity_found', 'Desabastecimento constatado em S3*', '2026-12-08T09:00:00Z');",
            sig_coop.signal_id, sig_coop.signal_id
        ))
        .expect("mark dispatched with cms + s3* irregularity");

        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let contest_summary = "Conselho local endossou prefeitura sem resolver.";
        let msg = community_attestation_message(
            &sig_coop.signal_id,
            "contest",
            Some("sec-san-rec"),
            &sha256_hex(contest_summary.as_bytes()),
            None,
        );
        let sig_hex = hex::encode(sk.sign(msg.as_bytes()).to_bytes());

        let att_res = submit_community_attestation(
            &mut conn,
            &CommunityAttestationInput {
                signal_id: sig_coop.signal_id.clone(),
                action_kind: String::from("contest"),
                contested_authority_id: Some(String::from("sec-san-rec")),
                actor_pubkey_hex: pk_hex,
                actor_signature_hex: sig_hex,
                summary: String::from(contest_summary),
                evidence_hash: None,
                action_nullifier: Some(String::from("nullif-bypass-1")),
                actor_pep_declared: false,
            },
        )
        .expect("contest cooptation");
        assert!(att_res.transitioned, "1st contestation must escalate under cooptation bypass");
        assert_eq!(att_res.quorum_required, 1);
        assert_eq!(att_res.new_trust_tier, "escalated");
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn fase0_sumula227_quorum_dedup_boilerplate_osc_confirm_vital_halt_and_embargo_168h() {
        use super::{
            ContractSubjectTargetInput, MediatedSignalInput, SubmitSignalInput,
            SubmitSignalWithTargetInput, confirm_community_resolution, corroborate_signal,
            escalate_overdue_signal, get_signal_detail, list_signals, record_authority_response,
            submit_mediated_signal, submit_signal, submit_signal_with_target,
            sweep_expired_protective_embargoes,
        };
        use capiba_core::sha256::sha256_hex;

        let mut conn = crate::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
        crate::db::init_schema(&conn).expect("schema");
        conn.execute_batch(
            "INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description) VALUES
                ('saude', 'Saúde', '10', '301', 1, 'Saúde'),
                ('educacao', 'Educação', '12', '361', 1, 'Educação');
             INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00Z'),
                ('br-pe', 'br', 'state', 'Pernambuco', '2026-01-01T00:00:00Z'),
                ('br-pe-rec', 'br-pe', 'municipality', 'Recife', '2026-01-01T00:00:00Z');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, active, can_receive_direct_dispatch, sla_days, created_at) VALUES
                ('au-pref', 'Prefeitura Recife', 'executive', 'executive_head', 'municipal', 1, 1, 15, '2026-01-01T00:00:00Z'),
                ('tce-pe', 'TCE Pernambuco', 'audit_and_control', 'audit_court', 'state', 1, 1, 15, '2026-01-01T00:00:00Z');
             INSERT INTO authority_territories (authority_unit_id, territory_id) VALUES
                ('au-pref', 'br-pe-rec'),
                ('tce-pe', 'br-pe');
             INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                ('r-saude-1', 'saude', 'service_or_infrastructure_gap', 'municipal', 'executive_head', 'municipal', 'au-pref', 'primary_executor', 1, 0, 'Executivo'),
                ('r-saude-2', 'saude', 'service_or_infrastructure_gap', 'state', 'audit_court', 'state', 'tce-pe', 'audit_control', 2, 0, 'TCE'),
                ('r-edu-1', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'executive_head', 'municipal', 'au-pref', 'primary_executor', 1, 0, 'Executivo');
             INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, created_at) VALUES
                ('osc-1', 'OSC Um', 'br-pe-rec', 'osc', 'verified', '2026-01-01T00:00:00Z'),
                ('osc-2', 'OSC Dois', 'br-pe-rec', 'osc', 'verified', '2026-01-01T00:00:00Z');
             INSERT INTO contractors (id, cnpj, legal_name, entity_kind, source_name, cnpj_root_8, created_at) VALUES
                ('ctr-s227', '12345678000199', 'Construtora Alvo LTDA', 'empresa_privada', 'PNCP', '12345678', '2026-01-01T00:00:00Z');
             INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, status, source_name, updated_at) VALUES
                ('ct-s227', 'CT-S227-01', 'ctr-s227', 'au-pref', 'br-pe-rec', 'educacao', 'Reforma escolar', 50000000, '2026-01-01', 'active', 'PNCP', '2026-01-01T00:00:00Z');",
        )
        .expect("seed");

        // 1. Súmula 227 STJ: 1 actor submitting 5 signals with same contract-scoped nullifier
        //    even promoted to alert_ready MUST stay suppressed in list_signals (< 5 distinct actors & < 48h).
        let shared_actor_nullif = sha256_hex(b"actor-1:sumula227:contract:ct-s227");
        let mut sybil_ids = Vec::new();
        for i in 0..5 {
            let rec = submit_signal_with_target(
                &mut conn,
                &SubmitSignalWithTargetInput {
                    base: SubmitSignalInput {
                        territory_id: String::from("br-pe-rec"),
                        summary: format!("Denúncia {i} contra obra contratada sem entrega."),
                        severity: 3,
                        reporter_pseudonym_hash: format!("ephem-sybil-{i}"),
                        policy_domain_code: Some(String::from("educacao")),
                        demand_nature: String::from("service_or_infrastructure_gap"),
                        location_verification_status: String::from("not_provided"),
                        author_corroborate_nullifier: Some(shared_actor_nullif.clone()),
                        ..Default::default()
                    },
                    subject: ContractSubjectTargetInput {
                        target_subject_kind: Some(String::from("public_contract")),
                        contract_id: Some(String::from("ct-s227")),
                        ..Default::default()
                    },
                },
                None,
            )
            .expect("submit sybil contract signal");
            sybil_ids.push(rec.signal_id);
        }
        corroborate_signal(
            &mut conn,
            &sybil_ids[0],
            "community_org",
            "osc-1-hash",
            Some("osc-1"),
            None,
            None,
        )
        .expect("corr osc-1");
        let listed = list_signals(&conn, Some("br-pe-rec"), None, None, None, 50).expect("list");
        assert!(
            listed.iter().all(|s| !sybil_ids.contains(&s.id)),
            "pre-quorum contract signal (including alert_ready) must remain suppressed"
        );

        // 2. Anti-boilerplate Decisão 2-A & n >= 2 OSC resolution confirmation with distinct evidence_hash
        let s_edu = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("br-pe-rec"),
                summary: String::from("Falta de cobertura na quadra da escola municipal."),
                severity: 3,
                reporter_pseudonym_hash: String::from("rep-edu-a"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .expect("submit s_edu");
        corroborate_signal(
            &mut conn,
            &s_edu.signal_id,
            "community_org",
            "osc-1-hash-edu",
            Some("osc-1"),
            None,
            None,
        )
        .expect("corr s_edu");

        let ev_auth_1 = sha256_hex(b"oficio-pref-quadra-1");
        record_authority_response(
            &mut conn,
            &s_edu.signal_id,
            "au-pref",
            "Cobertura da quadra contratada conforme nota técnica.",
            Some(&ev_auth_1),
            true,
        )
        .expect("resp 1");

        let s_edu_2 = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("br-pe-rec"),
                summary: String::from("Falta de ventilação na biblioteca da escola municipal."),
                severity: 3,
                reporter_pseudonym_hash: String::from("rep-edu-b"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .expect("submit s_edu_2");
        corroborate_signal(
            &mut conn,
            &s_edu_2.signal_id,
            "community_org",
            "osc-1-hash-edu2",
            Some("osc-1"),
            None,
            None,
        )
        .expect("corr s_edu_2");
        assert!(
            record_authority_response(
                &mut conn,
                &s_edu_2.signal_id,
                "au-pref",
                "Texto diferente para o segundo protocolo.",
                Some(&ev_auth_1),
                true,
            )
            .is_err(),
            "repeating evidence_hash across signals of same authority must fail"
        );
        assert!(
            record_authority_response(
                &mut conn,
                &s_edu_2.signal_id,
                "au-pref",
                "Cobertura da quadra contratada conforme nota técnica.",
                Some(&sha256_hex(b"oficio-pref-biblioteca-2")),
                true,
            )
            .is_err(),
            "repeating boilerplate summary across signals of same authority must fail"
        );

        assert!(
            confirm_community_resolution(
                &mut conn,
                &s_edu.signal_id,
                "osc-1",
                "Confirmamos sem hash.",
                None,
            )
            .is_err(),
            "confirm_community_resolution without evidence_hash must fail"
        );
        assert!(
            confirm_community_resolution(
                &mut conn,
                &s_edu.signal_id,
                "osc-1",
                "Tentativa copiando hash da prefeitura.",
                Some(&ev_auth_1),
            )
            .is_err(),
            "confirm_community_resolution repeating authority evidence_hash must fail"
        );
        let c1 = confirm_community_resolution(
            &mut conn,
            &s_edu.signal_id,
            "osc-1",
            "Primeira OSC vistoriou a quadra concluída.",
            Some(&sha256_hex(b"vistoria-osc-1")),
        )
        .expect("first osc confirm pending");
        assert_eq!(c1.event_type, "resolution_confirm_quorum_pending");
        assert_eq!(
            get_signal_detail(&conn, &s_edu.signal_id)
                .expect("detail")
                .signal
                .trust_tier,
            "response_under_review"
        );
        assert!(
            confirm_community_resolution(
                &mut conn,
                &s_edu.signal_id,
                "osc-1",
                "Mesma OSC tentando votar 2x.",
                Some(&sha256_hex(b"vistoria-osc-1-dup")),
            )
            .is_err(),
            "same OSC cannot fulfill n>=2 alone"
        );
        let c2 = confirm_community_resolution(
            &mut conn,
            &s_edu.signal_id,
            "osc-2",
            "Segunda OSC confirmou conclusão em campo.",
            Some(&sha256_hex(b"vistoria-osc-2")),
        )
        .expect("second osc completes n=2 quorum");
        assert_eq!(c2.event_type, "community_resolution_confirmed");
        assert_eq!(
            get_signal_detail(&conn, &s_edu.signal_id)
                .expect("detail")
                .signal
                .trust_tier,
            "resolved_confirmed"
        );

        // 3. AlgedonicHalt vital unlocked from `logged` and `mediated_institutional`,
        //    while non-vital `logged` remains blocked!
        assert!(
            escalate_overdue_signal(&mut conn, &s_edu_2.signal_id, "Não vital em corroborated no prazo")
                .is_err()
        );
        let non_vital_logged = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("br-pe-rec"),
                summary: String::from("Lâmpadas queimadas na quadra escolar."),
                severity: 3,
                reporter_pseudonym_hash: String::from("rep-nv-logged"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .expect("non-vital logged");
        assert!(
            escalate_overdue_signal(&mut conn, &non_vital_logged.signal_id, "Tentativa sem vital halt")
                .is_err(),
            "non-vital logged must not escalate"
        );

        let vital_logged = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("br-pe-rec"),
                summary: String::from("Desabastecimento total de oxigênio na UPA municipal."),
                severity: 5,
                reporter_pseudonym_hash: String::from("rep-vital-logged"),
                policy_domain_code: Some(String::from("saude")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                location_verification_status: String::from("not_provided"),
                protective_mode: true,
                ..Default::default()
            },
            None,
        )
        .expect("vital logged");
        let esc_logged = escalate_overdue_signal(
            &mut conn,
            &vital_logged.signal_id,
            "Parada Algedônica vital imediata a partir de logged.",
        )
        .expect("vital halt from logged must succeed");
        assert!(esc_logged.payload_json.contains("\"vital_halt\":true"));

        let vital_mediated = submit_mediated_signal(
            &mut conn,
            &MediatedSignalInput {
                submit: SubmitSignalInput {
                    territory_id: String::from("br-pe-rec"),
                    summary: String::from("Falta crítica de insulina na UBS local."),
                    severity: 5,
                    policy_domain_code: Some(String::from("saude")),
                    demand_nature: String::from("service_or_infrastructure_gap"),
                    location_verification_status: String::from("not_provided"),
                    protective_mode: true,
                    ..Default::default()
                },
                mediated_entity_id: String::from("osc-1"),
                mediated_entity_kind: String::from("osc"),
                mediated_municipality_id: String::from("br-pe-rec"),
                actor_pubkey_hex: String::from("aa"),
                is_community_org: true,
            },
            None,
        )
        .expect("vital mediated");
        let esc_med = escalate_overdue_signal(
            &mut conn,
            &vital_mediated.signal_id,
            "Parada Algedônica vital imediata a partir de mediated_institutional.",
        )
        .expect("vital halt from mediated_institutional must succeed");
        assert!(esc_med.payload_json.contains("\"vital_halt\":true"));

        // 4. 168h embargo auto-escalation sweep
        conn.execute(
            "UPDATE algedonic_signals
             SET protective_embargo_until = '2020-01-01T00:00:00+00:00'
             WHERE id = ?1",
            [&vital_logged.signal_id],
        )
        .expect("expire 168h embargo");
        let emb_sweep = sweep_expired_protective_embargoes(&mut conn, Some("br-pe-rec"), 20)
            .expect("sweep 168h");
        assert_eq!(emb_sweep.swept_count, 1);
        assert_eq!(emb_sweep.escalated_signal_ids, vec![vital_logged.signal_id.clone()]);
        let after_emb = get_signal_detail(&conn, &vital_logged.signal_id).expect("detail after 168h");
        assert_eq!(after_emb.signal.embargo_status, "auto_escalated_168h");
        assert!(after_emb.signal.current_escalation_stage >= 2);
    }
