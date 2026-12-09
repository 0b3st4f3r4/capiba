    #[cfg(feature = "sqlite")]
    use super::s3star::validate_s3star_input;
    #[cfg(feature = "sqlite")]
    use super::*;
    #[cfg(not(feature = "sqlite"))]
    use super::{
        ContractAuditInput, PaidDisbursementState,
        detect_paid_disbursement_state, paid_disbursement_state_code,
    };
    #[cfg(not(feature = "sqlite"))]
    use capiba_core::capital::HIGH_VALUE_SILENCE_CENTS;
    use capiba_core::capital::evaluate_contract_audit_with_disbursement;

    #[test]
    fn dec131_pncp_zero_paid_routes_to_unknown_source_omitted_without_zero_claim() {
        let state = detect_paid_disbursement_state(0, "PNCP API v1");
        assert_eq!(state, PaidDisbursementState::UnknownSourceOmitted);
        assert_eq!(
            paid_disbursement_state_code(state),
            "unknown_source_omitted"
        );

        let res = evaluate_contract_audit_with_disbursement(
            ContractAuditInput {
                initial_value_cents: 100_000_000,
                amendments_value_cents: 0,
                paid_value_cents: 0,
                total_signals: 3,
                corroborated_signals: 2,
                affected_facilities: 2,
                field_audits_count: 0,
                field_audit_irregularities: 0,
            },
            HIGH_VALUE_SILENCE_CENTS,
            state,
        );
        assert_eq!(
            res.paid_disbursement_state,
            PaidDisbursementState::UnknownSourceOmitted
        );
        assert!(res.capital_divergence_alert);
        assert!(
            res.divergence_reasons
                .iter()
                .all(|r| !r.contains("0.0% pago")),
            "reasons={:?}",
            res.divergence_reasons
        );
        assert_eq!(
            detect_paid_disbursement_state(0, "Portal Municipal SICONFI"),
            PaidDisbursementState::Measured
        );
    }

    #[cfg(feature = "sqlite")]
    fn setup_capital_test_db() -> Connection {
        let conn = Connection::open_in_memory().expect("mem");
        crate::db::init_schema(&conn).expect("schema");
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                    ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                    ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z'),
                    ('br-pe-olinda-b1', 'br-pe-olinda', 'neighborhood', 'Rio Doce', NULL, '2026-01-01T00:00:00Z');
             INSERT INTO policy_domains (code, popular_label, loa_function_code, pilot_priority)
             VALUES ('saude', 'Saúde', '10', 1), ('educacao', 'Educação', '12', 1)
             ON CONFLICT DO NOTHING;
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
             VALUES ('pref-olinda', 'Prefeitura de Olinda', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z');
             INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
             VALUES ('ctr-1', '10.404.184/0001-09', 'Construtora X LTDA', 'PNCP', '2026-01-01T00:00:00Z');
             INSERT INTO public_facilities (id, territory_id, facility_type, name, source_name, updated_at)
             VALUES ('fac-1', 'br-pe-olinda-b1', 'ubs', 'UBS Rio Doce', 'CNES', '2026-01-01T00:00:00Z');",
        )
        .expect("seed base");
        conn
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn cap44_3_resolve_silence_threshold_prefers_non_provisional_and_marks_mixed_basis() {
        let conn = setup_capital_test_db();
        // Provisional 2026 (is_provisional=1) vs closed 2025 (is_provisional=0) with mixed bases
        conn.execute_batch(
            "INSERT INTO budget_execution_loa (
                territory_id, policy_domain_code, fiscal_year, loa_function_code,
                authorized_cents, paid_cents, source_name, is_provisional, budget_basis, updated_at
             ) VALUES
                ('br-pe-olinda', 'saude', 2026, '10', 10_000_000_000, 1_000_000_000, 'RREO-B1', 1, 'loa_authorized', '2026-03-01T00:00:00Z'),
                ('br-pe-olinda', 'saude', 2025, '10', 2_000_000_000, 1_500_000_000, 'RREO-2025', 0, 'loa_authorized', '2026-01-15T00:00:00Z'),
                ('br-pe-olinda', 'educacao', 2025, '12', 2_000_000_000, 1_500_000_000, 'DCA-2025', 0, 'dca_committed', '2026-01-15T00:00:00Z');",
        )
        .expect("seed loa");

        let (threshold, basis, budget_basis) =
            resolve_territory_silence_threshold(&conn, "br-pe-olinda").expect("threshold");
        // Must select 2025 (non-provisional): sum = 4_000_000_000 -> 0.5% = 20_000_000, and flag 'mixed_basis'
        assert_eq!(threshold, 20_000_000);
        assert_eq!(basis, "loa_0_5pct_clamped");
        assert_eq!(budget_basis.as_deref(), Some("mixed_basis"));
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn cap44_5_facility_linkage_and_cap46_2_quantiles_work_without_official_index() {
        let conn = setup_capital_test_db();
        conn.execute_batch(
            "INSERT INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                object_summary, initial_value_cents, amendments_value_cents, paid_value_cents,
                start_date, status, source_name, updated_at
             ) VALUES
                ('ct-linked', '01/2024', 'ctr-1', 'pref-olinda', 'br-pe-olinda-b1', 'saude', 'Reforma UBS', 60_000_000, 0, 0, '2024-02-01', 'active', 'PNCP', '2026-01-01T00:00:00Z'),
                ('ct-unlinked', '02/2024', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude', 'Aquisição genérica', 80_000_000, 0, 0, '2024-03-01', 'active', 'SICONFI', '2026-01-01T00:00:00Z');
             INSERT INTO contract_facilities (contract_id, facility_id) VALUES ('ct-linked', 'fac-1');
             INSERT INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, is_provisional, reference_period, updated_at
             ) VALUES
                ('br-pe-olinda', 'contracts_value_median_brl', 7_000_000_000, 'BRL', 2024, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 0, '2024', '2026-02-01T00:00:00Z'),
                ('br-pe-olinda', 'contracts_value_p90_brl', 12_000_000_000, 'BRL', 2024, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 0, '2024', '2026-02-01T00:00:00Z'),
                ('br-pe-olinda', 'contracts_max_share_pct', 571_428, 'pct', 2024, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 0, '2024', '2026-02-01T00:00:00Z');",
        )
        .expect("seed contracts & quantiles");

        let list = list_contracts_with_audit_scoped(&conn, None, None, None, Some("br-pe-olinda"), false)
            .expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "ct-unlinked");
        assert_eq!(list[0].facility_linkage_status, "unlinked_no_match");
        assert_eq!(list[0].paid_disbursement_state, "measured");

        let linked_list =
            list_contracts_with_audit_scoped(&conn, None, None, None, Some("br-pe-olinda-b1"), false)
                .expect("linked");
        let linked = linked_list.iter().find(|c| c.id == "ct-linked").expect("ct-linked");
        assert_eq!(linked.facility_linkage_status, "linked");
        assert_eq!(linked.paid_disbursement_state, "unknown_source_omitted");
        let tq = linked.tail_quantiles.as_ref().expect("tail_quantiles from municipality");
        assert_eq!(tq.territory_id, "br-pe-olinda");
        assert_eq!(tq.reference_year, 2024);
        assert!(!tq.is_provisional);
        assert_eq!(tq.contracts_count, 2);
        assert_eq!(tq.contracts_value_median_brl, Some(700_000.0));
        assert_eq!(tq.contracts_value_p90_brl, Some(1_200_000.0));
        assert_eq!(tq.contracts_value_p99_brl, None);
        assert_eq!(tq.contracts_max_share_pct, Some(57.1428));
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn dec048_s3star_reopens_on_amendment_and_disbursement_and_guards_stale_attestations() {
        use ed25519_dalek::{Signer, SigningKey};

        let mut conn = setup_capital_test_db();
        conn.execute_batch(
            "INSERT INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                object_summary, initial_value_cents, amendments_value_cents, paid_value_cents,
                start_date, status, source_name, updated_at
             ) VALUES (
                'ct-reopen', '99/2025', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude',
                'Reforma completa da rede de UBS', 60_000_000, 0, 10_000_000,
                '2025-01-10', 'active', 'SICONFI', '2025-01-10T00:00:00Z'
             );",
        )
        .expect("seed contract");

        // Anti-SLAPP: rejects raw .gov.br URL as evidence_hash
        let anti_slapp_err = validate_s3star_input(&RecordFieldAuditInput {
            territory_id: String::from("br-pe-olinda"),
            finding_status: String::from("irregularity_found"),
            summary: String::from("Relato técnico válido sem dados pessoais."),
            contract_id: Some(String::from("ct-reopen")),
            evidence_hash: Some(String::from("https://portal.empresa.gov.br/processo.pdf")),
            ..Default::default()
        })
        .unwrap_err();
        assert!(format!("{anti_slapp_err}").contains("anti-SLAPP"));

        let sign_witness = |sk: &SigningKey, ev_hash: &str, summary: &str| -> (String, String) {
            let msg = s3star_audit_message(
                "br-pe-olinda",
                Some("ct-reopen"),
                None,
                "regular_verified",
                ev_hash,
                &sha256_hex(summary.as_bytes()),
            );
            (
                hex::encode(sk.verifying_key().to_bytes()),
                hex::encode(sk.sign(msg.as_bytes()).to_bytes()),
            )
        };

        // 1. Citizen quorum (2 witnesses) seals regular_verified -> leaves S3* queue
        let sum1 = "Obra inicial conferida regularmente no local.";
        let ev1 = sha256_hex(b"vistoria-1");
        let w1 = SigningKey::from_bytes(&[11u8; 32]);
        let w2 = SigningKey::from_bytes(&[12u8; 32]);
        let (pk1, sig1) = sign_witness(&w1, &ev1, sum1);
        let (pk2, sig2) = sign_witness(&w2, &ev1, sum1);

        let r1 = record_s3star_field_audit_or_quorum(
            &mut conn,
            &RecordFieldAuditInput {
                territory_id: String::from("br-pe-olinda"),
                finding_status: String::from("regular_verified"),
                summary: String::from(sum1),
                contract_id: Some(String::from("ct-reopen")),
                evidence_hash: Some(ev1.clone()),
                actor_pubkey_hex: Some(pk1),
                actor_signature_hex: Some(sig1),
                action_nullifier: Some(String::from("nullif-w1")),
                ..Default::default()
            },
        )
        .expect("w1");
        assert!(!r1.sealed);
        let r2 = record_s3star_field_audit_or_quorum(
            &mut conn,
            &RecordFieldAuditInput {
                territory_id: String::from("br-pe-olinda"),
                finding_status: String::from("regular_verified"),
                summary: String::from(sum1),
                contract_id: Some(String::from("ct-reopen")),
                evidence_hash: Some(ev1),
                actor_pubkey_hex: Some(pk2),
                actor_signature_hex: Some(sig2),
                action_nullifier: Some(String::from("nullif-w2")),
                ..Default::default()
            },
        )
        .expect("w2");
        assert!(r2.sealed);

        let q_after_seal =
            get_silent_high_value_audit_queue_scoped(&conn, None, Some("br-pe-olinda"), 10)
                .expect("queue");
        assert!(q_after_seal.is_empty());

        // 2. New contract amendment reopens S3* and returns contract to the queue!
        conn.execute(
            "UPDATE public_contracts SET amendments_value_cents = 5_000_000 WHERE id = 'ct-reopen'",
            [],
        )
        .expect("add amendment");

        let q_reopened =
            get_silent_high_value_audit_queue_scoped(&conn, None, Some("br-pe-olinda"), 10)
                .expect("queue reopened");
        assert_eq!(q_reopened.len(), 1);
        assert!(q_reopened[0].s3star_reopened);
        assert_eq!(
            q_reopened[0].observability_status,
            "unverified_high_value_silence"
        );
        assert!(q_reopened[0].s3star_reopen_reasons[0].contains("aditivo"));

        // 3. A single new witness post-reopening MUST NOT auto-seal by reusing old w1/w2!
        let sum2 = "Nova vistoria pós-aditivo realizada em campo.";
        let ev2 = sha256_hex(b"vistoria-2");
        let w3 = SigningKey::from_bytes(&[13u8; 32]);
        let w4 = SigningKey::from_bytes(&[14u8; 32]);
        let (pk3, sig3) = sign_witness(&w3, &ev2, sum2);
        let (pk4, sig4) = sign_witness(&w4, &ev2, sum2);

        let r3 = record_s3star_field_audit_or_quorum(
            &mut conn,
            &RecordFieldAuditInput {
                territory_id: String::from("br-pe-olinda"),
                finding_status: String::from("regular_verified"),
                summary: String::from(sum2),
                contract_id: Some(String::from("ct-reopen")),
                evidence_hash: Some(ev2.clone()),
                actor_pubkey_hex: Some(pk3),
                actor_signature_hex: Some(sig3),
                action_nullifier: Some(String::from("nullif-w3")),
                ..Default::default()
            },
        )
        .expect("w3");
        assert!(!r3.sealed, "1 nova testemunha não pode reaproveitar quórum pré-reabertura");
        assert_eq!(r3.quorum_count, 1);

        // 4. 2nd new witness re-seals and closes the reopening
        let r4 = record_s3star_field_audit_or_quorum(
            &mut conn,
            &RecordFieldAuditInput {
                territory_id: String::from("br-pe-olinda"),
                finding_status: String::from("regular_verified"),
                summary: String::from(sum2),
                contract_id: Some(String::from("ct-reopen")),
                evidence_hash: Some(ev2),
                actor_pubkey_hex: Some(pk4),
                actor_signature_hex: Some(sig4),
                action_nullifier: Some(String::from("nullif-w4")),
                ..Default::default()
            },
        )
        .expect("w4");
        assert!(r4.sealed);

        let q_reclosed =
            get_silent_high_value_audit_queue_scoped(&conn, None, Some("br-pe-olinda"), 10)
                .expect("queue reclosed");
        assert!(q_reclosed.is_empty());

        // 5. Subsequent disbursement/payment also reopens S3*
        conn.execute(
            "UPDATE public_contracts SET paid_value_cents = 35_000_000 WHERE id = 'ct-reopen'",
            [],
        )
        .expect("add disbursement");
        let q_disb =
            get_silent_high_value_audit_queue_scoped(&conn, None, Some("br-pe-olinda"), 10)
                .expect("queue disb");
        assert_eq!(q_disb.len(), 1);
        assert!(q_disb[0].s3star_reopened);
        assert!(q_disb[0].s3star_reopen_reasons[0].contains("desembolso"));
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn fiscal_flow_edges_computes_hub_capture_ratio_without_summing_fungible_or_opaque() {
        let conn = rusqlite::Connection::open_in_memory().expect("mem");
        crate::db::init_schema(&conn).expect("schema");
        let now = "2026-12-08T00:00:00Z";
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at)
             VALUES ('br-pe-rec', NULL, 'municipality', 'Recife', ?1)",
            rusqlite::params![now],
        )
        .expect("insert territory");

        assert!(FiscalEdgeKind::DeterministicKey.can_sum_weight_cents());
        assert!(FiscalEdgeKind::DeterministicKey.can_trigger_capital_divergence());
        assert!(!FiscalEdgeKind::FungiblePool.can_sum_weight_cents());
        assert!(!FiscalEdgeKind::OpaqueGap.can_sum_weight_cents());
        assert!(!FiscalEdgeKind::StructuralAffiliation.can_trigger_capital_divergence());

        let inputs = [
            FiscalFlowEdgeInput {
                id: String::from("e-det-hub"),
                source_node_type: String::from("federal_transfer"),
                source_node_id: String::from("sus-bloco-custeio"),
                target_node_type: String::from("consortium_hub"),
                target_node_id: String::from("cons-rmr"),
                edge_kind: FiscalEdgeKind::DeterministicKey,
                weight_cents: 750_000,
                fiscal_year: 2026,
                territory_id: Some(String::from("br-pe-rec")),
                policy_domain_code: Some(String::from("saude")),
                contract_id: None,
                cnpj_root_8: Some(String::from("11112222")),
                source_name: String::from("FNS"),
                evidence_ref: None,
                metadata_json: None,
            },
            FiscalFlowEdgeInput {
                id: String::from("e-det-local"),
                source_node_type: String::from("federal_transfer"),
                source_node_id: String::from("sus-bloco-custeio"),
                target_node_type: String::from("municipality"),
                target_node_id: String::from("br-pe-rec"),
                edge_kind: FiscalEdgeKind::DeterministicKey,
                weight_cents: 250_000,
                fiscal_year: 2026,
                territory_id: Some(String::from("br-pe-rec")),
                policy_domain_code: Some(String::from("saude")),
                contract_id: None,
                cnpj_root_8: Some(String::from("33334444")),
                source_name: String::from("FNS"),
                evidence_ref: None,
                metadata_json: None,
            },
            FiscalFlowEdgeInput {
                id: String::from("e-fungible"),
                source_node_type: String::from("treasury"),
                source_node_id: String::from("fpm"),
                target_node_type: String::from("municipality"),
                target_node_id: String::from("br-pe-rec"),
                edge_kind: FiscalEdgeKind::FungiblePool,
                weight_cents: 99_000_000,
                fiscal_year: 2026,
                territory_id: Some(String::from("br-pe-rec")),
                policy_domain_code: None,
                contract_id: None,
                cnpj_root_8: None,
                source_name: String::from("STN"),
                evidence_ref: None,
                metadata_json: None,
            },
            FiscalFlowEdgeInput {
                id: String::from("e-opaque"),
                source_node_type: String::from("emenda_pix"),
                source_node_id: String::from("ep-1"),
                target_node_type: String::from("municipality"),
                target_node_id: String::from("br-pe-rec"),
                edge_kind: FiscalEdgeKind::OpaqueGap,
                weight_cents: 50_000_000,
                fiscal_year: 2026,
                territory_id: Some(String::from("br-pe-rec")),
                policy_domain_code: None,
                contract_id: None,
                cnpj_root_8: None,
                source_name: String::from("Transparencia"),
                evidence_ref: None,
                metadata_json: None,
            },
        ];
        for edge in &inputs {
            upsert_fiscal_flow_edge(&conn, edge).expect("upsert fiscal flow edge");
        }

        let summary = summarize_fiscal_flow_edges(&conn, "br-pe-rec", Some(2026)).expect("summary");
        // Strictly sums DeterministicKey (750k + 250k = 1_000_000), ignoring FungiblePool (99M) and OpaqueGap (50M)
        assert_eq!(summary.deterministic_weight_cents, 1_000_000);
        assert_eq!(summary.hub_weight_cents, 750_000);
        assert_eq!(summary.hub_capture_ratio_ppm, 750_000);
        assert_eq!(summary.deterministic_edges, 2);
        assert_eq!(summary.fungible_pool_edges, 1);
        assert_eq!(summary.opaque_gap_edges, 1);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn phase3_dummy_logged_signal_cannot_expel_high_value_contract_from_s3star_queue() {
        let conn = setup_capital_test_db();
        conn.execute_batch(
            "INSERT INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                object_summary, initial_value_cents, amendments_value_cents, paid_value_cents,
                start_date, status, source_name, updated_at
             ) VALUES (
                'ct-500k-plus', '77/2026', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude',
                'Reforma ampla acima de R$ 500k', 60_000_000, 0, 10_000_000,
                '2026-01-15', 'active', 'SICONFI', '2026-01-15T00:00:00Z'
             );
             INSERT INTO contract_facilities (contract_id, facility_id) VALUES ('ct-500k-plus', 'fac-1');
             INSERT INTO algedonic_signals (
                id, protocol_code, territory_id, facility_id, policy_domain_code, demand_nature,
                federative_sphere, primary_authority_unit_id, severity, summary,
                reporter_pseudonym_hash, trust_tier, created_at, updated_at
             ) VALUES (
                'sig-dummy-logged', 'CAP-DUMMY-01', 'br-pe-olinda-b1', 'fac-1', 'saude',
                'service_or_infrastructure_gap', 'municipal', 'pref-olinda', 2,
                'Sinal dummy isolado ainda não corroborado.', 'dummy-reporter-1',
                'logged', '2026-02-01T00:00:00Z', '2026-02-01T00:00:00Z'
             );",
        )
        .expect("seed contract + dummy logged signal");

        let queue_with_dummy =
            get_silent_high_value_audit_queue_scoped(&conn, None, Some("br-pe-olinda"), 10)
                .expect("queue with dummy logged signal");
        assert_eq!(
            queue_with_dummy.len(),
            1,
            "1 dummy 'logged' signal MUST NOT expel > R$ 500k contract from S3* queue"
        );
        assert_eq!(queue_with_dummy[0].id, "ct-500k-plus");
        assert_eq!(queue_with_dummy[0].total_signals, 1);
        assert_eq!(queue_with_dummy[0].corroborated_signals, 0);
        assert_eq!(
            queue_with_dummy[0].observability_status,
            "unverified_high_value_silence"
        );

        // Once truly corroborated, the contract is no longer silent and leaves S3* queue.
        conn.execute(
            "UPDATE algedonic_signals SET trust_tier = 'corroborated' WHERE id = 'sig-dummy-logged'",
            [],
        )
        .expect("promote signal to corroborated");
        let queue_after_corr =
            get_silent_high_value_audit_queue_scoped(&conn, None, Some("br-pe-olinda"), 10)
                .expect("queue after corroboration");
        assert!(
            queue_after_corr.is_empty(),
            "corroborated signal removes contract from silent S3* queue"
        );
    }
