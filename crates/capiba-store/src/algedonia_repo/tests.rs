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
