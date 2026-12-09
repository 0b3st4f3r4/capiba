    #[cfg(not(feature = "sqlite"))]
    use capiba_core::reputation::compute_anti_shadow_reputation;
    use super::*;

    fn dummy_item(
        id: &str,
        name: &str,
        verdict: &str,
        floor_ppm: Option<i64>,
        total_signals: i64,
        eligible_signals: i64,
        responses_total: i64,
    ) -> ReputationRankingItemOut {
        ReputationRankingItemOut {
            entity_type: String::from("authority"),
            entity_id: String::from(id),
            name: String::from(name),
            subtitle: String::from("sub"),
            territory_id: Some(String::from("br-pe-recife")),
            reputation: ReputationMetricsOut {
                total_signals,
                eligible_signals,
                open_signals: 0,
                confirmed_resolutions: 0,
                responses_total,
                contested_responses: 0,
                overdue_or_escalated: 0,
                open_within_sla_signals: 0,
                resolution_confirmed_ppm: floor_ppm,
                resolution_confirmed_upper_ppm: None,
                sla_compliance_ppm: floor_ppm,
                response_integrity_ppm: if responses_total > 0 { floor_ppm } else { None },
                leontief_floor_ppm: floor_ppm,
                resolution_confirmed_pct: ppm_to_pct_opt(floor_ppm),
                resolution_confirmed_upper_pct: None,
                sla_compliance_pct: ppm_to_pct_opt(floor_ppm),
                response_integrity_pct: if responses_total > 0 {
                    ppm_to_pct_opt(floor_ppm)
                } else {
                    None
                },
                leontief_floor_pct: ppm_to_pct_opt(floor_ppm),
                binding_axis: None,
                binding_axis_label: None,
                verdict: String::from(verdict),
                verdict_label: String::from(verdict),
                min_quorum: 3,
                axis_verdicts: BTreeMap::new(),
                spread_ppm: None,
                spread_pct: None,
                degraded_non_binding_axes: Vec::new(),
                shadow_masking_risk: false,
                recent_delta_ppm: BTreeMap::new(),
                rapid_degradation_alert: false,
            },
            structural_load: StructuralLoadOut {
                level: String::from("normal"),
                label: String::from("Normal"),
                explanation: String::new(),
                framing: String::from("balanced"),
                v_struct_ppm: Some(200_000),
                v_op_ppm: Some(200_000),
                indicators: BTreeMap::new(),
            },
            official_outcome_index: None,
            disclosure_level1_packed_byte: 0,
        }
    }

    #[test]
    fn diagnostic_sort_does_not_rank_by_score_and_prioritizes_alerts_and_alphabetical() {
        let mut items = [
            // Same interior regime, Z has higher score (95%) than A (78%), must sort alphabetically (A before Z)
            dummy_item("auth-z", "Zelo Público", "interior", Some(950_000), 5, 5, 5),
            dummy_item("auth-a", "Assistência Social", "interior", Some(780_000), 5, 5, 5),
            // Dormant 0-signal entity goes after active quorum-forming and interior
            dummy_item("auth-0", "Abastecimento Zero", "insufficient_data", None, 0, 0, 0),
            // Quorum forming (total_signals > 0) precedes interior
            dummy_item("auth-q", "Quórum em Formação", "insufficient_data", None, 2, 2, 1),
            // Boundary A-mark precedes quorum forming
            dummy_item("auth-b", "Bairro Boundary", "boundary", Some(800_000), 4, 4, 0),
            // Collapse precedes boundary
            dummy_item("auth-c", "Colapso Local", "collapse", Some(200_000), 4, 4, 4),
        ];

        items.sort_by_cached_key(diagnostic_priority_key);
        let ids: Vec<&str> = items.iter().map(|i| i.entity_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["auth-c", "auth-b", "auth-q", "auth-a", "auth-z", "auth-0"]
        );
    }

    #[test]
    fn recent_signals_within_sla_do_not_trigger_right_censored_rapid_degradation() {
        let rows = vec![
            (String::from("s1"), Some(String::from("2026-01-15T00:00:00Z")), String::from("2026-01-01T00:00:00Z")),
            (String::from("s2"), Some(String::from("2026-02-15T00:00:00Z")), String::from("2026-02-01T00:00:00Z")),
            (String::from("s3"), Some(String::from("2026-03-15T00:00:00Z")), String::from("2026-03-01T00:00:00Z")),
            (String::from("s4"), Some(String::from("2026-04-15T00:00:00Z")), String::from("2026-04-01T00:00:00Z")),
            (String::from("s5"), Some(String::from("2026-12-20T00:00:00Z")), String::from("2026-12-01T00:00:00Z")),
            (String::from("s6"), Some(String::from("2026-12-22T00:00:00Z")), String::from("2026-12-02T00:00:00Z")),
        ];
        // Only 4 matured signals (< 6 required for 3+3 quorum): right-censoring suppressed!
        assert!(partition_matured_delta_ids(&rows, "2026-12-06T00:00:00Z", None).is_none());

        // On 2027-01-01 all 6 signals have matured -> partitions 3 vs 3
        let (early, late) = partition_matured_delta_ids(&rows, "2027-01-01T00:00:00Z", None)
            .expect("all 6 matured");
        assert_eq!(early.len(), 3);
        assert_eq!(late.len(), 3);
    }

    #[test]
    fn inherited_pre_term_signal_receives_transition_grace_on_day_one() {
        let rows = vec![
            (
                String::from("sig-old-escalated"),
                String::from("escalated"),
                2_i64,
                Some(String::from("2024-06-01T00:00:00Z")),
                String::from("2024-06-02T00:00:00Z"),
                String::from("2024-05-01T00:00:00Z"),
            ),
            (
                String::from("sig-late-dec-open"),
                String::from("alert_ready"),
                1_i64,
                Some(String::from("2025-01-02T00:00:00Z")),
                String::from("2024-12-18T00:00:00Z"),
                String::from("2024-12-18T00:00:00Z"),
            ),
        ];
        let win_day5 = Some(MetricTimeWindow {
            start_iso: "2025-01-01",
            end_iso: "2025-01-05",
        });
        let (day5, _) = aggregate_reputation_inputs_with_created(
            &rows,
            &[],
            "2025-01-05T12:00:00Z",
            win_day5,
            1,
            TemporalDeltas::default(),
        );
        assert_eq!(day5.overdue_or_escalated, 0);

        let delta_rows = vec![
            (String::from("s1"), Some(String::from("2024-06-01T00:00:00Z")), String::from("2024-05-01T00:00:00Z")),
            (String::from("s2"), Some(String::from("2024-07-01T00:00:00Z")), String::from("2024-06-01T00:00:00Z")),
            (String::from("s3"), Some(String::from("2024-08-01T00:00:00Z")), String::from("2024-07-01T00:00:00Z")),
            (String::from("s4"), Some(String::from("2024-09-01T00:00:00Z")), String::from("2024-08-01T00:00:00Z")),
            (String::from("s5"), Some(String::from("2024-10-01T00:00:00Z")), String::from("2024-09-01T00:00:00Z")),
            (String::from("s6"), Some(String::from("2025-01-02T00:00:00Z")), String::from("2024-12-18T00:00:00Z")),
        ];
        assert!(partition_matured_delta_ids(&delta_rows, "2025-01-05T12:00:00Z", win_day5).is_none());

        let (after_grace, _) = aggregate_reputation_inputs_with_created(
            &rows,
            &[],
            "2025-02-01T12:00:00Z",
            Some(MetricTimeWindow {
                start_iso: "2025-01-01",
                end_iso: "2028-12-31",
            }),
            1,
            TemporalDeltas::default(),
        );
        assert_eq!(after_grace.overdue_or_escalated, 2);

        // CAP-48-2: multiple substantive responses on the same signal_id count at most once,
        // without inflating `responses_total` via orphan contestation in a split window (preserves Codd `ApplicableUnknown`).
        let spam_events = vec![
            (
                String::from("sig-late-dec-open"),
                String::from("authority_response"),
                String::from("substantive_response"),
                String::from("2025-01-03T10:00:00Z"),
            ),
            (
                String::from("sig-late-dec-open"),
                String::from("authority_response"),
                String::from("substantive_response"),
                String::from("2025-01-03T11:00:00Z"),
            ),
            (
                String::from("sig-grace-old"),
                String::from("response_contested_by_community"),
                String::new(),
                String::from("2025-01-04T09:00:00Z"),
            ),
        ];
        let (dedup_rep, _) = aggregate_reputation_inputs_with_created(
            &rows,
            &spam_events,
            "2025-01-05T12:00:00Z",
            win_day5,
            1,
            TemporalDeltas::default(),
        );
        assert_eq!(dedup_rep.responses_total, 1);
        assert_eq!(dedup_rep.contested_responses, 1);

        // `build_subunit_dispersion_json` exposes quorum vs signals and Manski coverage (`DEC-075`)
        let mut floors = vec![
            (800_000, String::from("s1"), String::from("Sub 1")),
            (400_000, String::from("s2"), String::from("Sub 2")),
        ];
        let disp = build_subunit_dispersion_json(5, 3, 1, &mut floors);
        assert_eq!(disp["subunits_total"], 5);
        assert_eq!(disp["subunits_with_signals"], 3);
        assert_eq!(disp["subunits_meeting_quorum"], 2);
        assert_eq!(disp["observed_coverage_ppm"], 400_000);
        assert_eq!(disp["unobserved_subunits_warning"], true);
        assert_eq!(disp["dispersion_pct"], 40.0);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn evaluate_structural_load_filters_inactive_inep_schools_matching_official_index() {
        let conn = crate::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
        crate::db::init_schema(&conn).expect("schema");
        let now = "2026-12-01T00:00:00Z";
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES ('t1', NULL, 'municipality', 'Recife', ?1)",
            [now],
        )
        .expect("territory");
        conn.execute(
            "INSERT INTO public_facilities (id, territory_id, facility_type, managing_sphere, name, source_name, metadata_json, updated_at) VALUES
             ('s1', 't1', 'school', 'municipal', 'Esc Ativa', 'INEP', '{\"operational_status\":\"ativa\"}', ?1),
             ('s2', 't1', 'daycare', 'municipal', 'Creche Legada', 'INEP', '{}', ?1),
             ('s3', 't1', 'school', 'municipal', 'Esc Paralisada', 'INEP', '{\"operational_status\":\"paralisada\"}', ?1),
             ('s4', 't1', 'daycare', 'municipal', 'Creche Extinta', 'INEP', '{\"operational_status\":\"extinta\"}', ?1),
             ('u1', 't1', 'ubs', 'municipal', 'UBS Central', 'CNES', '{\"operational_status\":\"extinta\"}', ?1)",
            [now],
        )
        .expect("facilities");
        conn.execute(
            "INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, records_count, checked_at)
             VALUES ('t1', 'B', 'inep', 'INEP', 'ingested', 3, ?1)",
            [now],
        )
        .expect("prov");

        let out = evaluate_structural_load(&conn, Some("t1")).expect("structural load");
        assert_eq!(
            out.indicators.get("public_facilities_count").copied(),
            Some(3.0),
            "2 active schools + 1 ubs; excludes s3 & s4"
        );
    }

    #[test]
    fn dec135_dec141_dec144_level1_cue_upper_bound_and_empty_quarantine() {
        use crate::official_index::{OfficialOutcomeIndicatorsOut, OfficialOutcomeIndexOut};

        let metrics = compute_anti_shadow_reputation(ReputationInput {
            total_signals: 1,
            eligible_signals: 1,
            open_signals: 1,
            confirmed_resolutions: 0,
            responses_total: 0,
            contested_responses: 0,
            overdue_or_escalated: 0,
            min_quorum: 1,
            deltas: TemporalDeltas::default(),
        });
        let out_m = ReputationMetricsOut::from(metrics);
        assert_eq!(out_m.resolution_confirmed_ppm, Some(0));
        assert_eq!(out_m.resolution_confirmed_upper_ppm, Some(1_000_000));
        assert_eq!(out_m.resolution_confirmed_upper_pct, Some(100.0));

        // 0 signals and no official index -> Quarantine (never NoAction, DEC-144)
        let empty_metrics = ReputationMetricsOut::from(compute_anti_shadow_reputation(
            ReputationInput {
                total_signals: 0,
                eligible_signals: 0,
                open_signals: 0,
                confirmed_resolutions: 0,
                responses_total: 0,
                contested_responses: 0,
                overdue_or_escalated: 0,
                min_quorum: 1,
                deltas: TemporalDeltas::default(),
            },
        ));
        let empty_cue = compute_level1_cue_from_profile(&empty_metrics, None);
        assert_eq!(empty_cue.regime, RegimeTag::Quarantine);
        assert_eq!(empty_cue.binding_axis, BindingAxisTag::None);

        // Inconclusive tie without unilateral collapse -> BindingAxisTag::None (DEC-141)
        let mut inc_oi = OfficialOutcomeIndexOut {
            base_outcome_ppm: Some(450_000),
            base_outcome_pct: Some(45.0),
            opacity_penalty_ppm: 0,
            opacity_penalty_pct: 0.0,
            final_score_ppm: Some(450_000),
            final_score_pct: Some(45.0),
            audited_metrics_count: 3,
            ingested_sources: 3,
            measured_zero_sources: 0,
            inapplicable_sources: 0,
            entity_omissions_verified: 0,
            pending_connectors: 0,
            unavailable_sources: 0,
            not_audited_sources_count: 0,
            capacity_support_needed: false,
            opacity_alert: false,
            verdict_code: String::from("critical_outcomes"),
            verdict_label: String::from("Crítico"),
            binding_axis: None,
            binding_axis_inconclusive: true,
            olc_calibrated: false,
            tied_or_overlapping_axes: vec![String::from("epistemic"), String::from("governance")],
            independently_breached_axes: Vec::new(),
            threshold_penumbra_axes: Vec::new(),
            truncated_sources: Vec::new(),
            fiscal_solvency: None,
            s_vital_ppm: Some(800_000),
            s_epi_ppm: Some(450_000),
            s_gov_ppm: Some(450_000),
            s_vital_pct: Some(80.0),
            s_epi_pct: Some(45.0),
            s_gov_pct: Some(45.0),
            vital_shortfall_ppm: Some(0),
            epistemic_shortfall_ppm: Some(50_000),
            governance_shortfall_ppm: Some(50_000),
            critical_vital_alert: false,
            epistemic_blind_spot: None,
            territorial_equity: None,
            zero_synthetic_policy: true,
            indicators: OfficialOutcomeIndicatorsOut::default(),
        };
        let tie_cue = compute_level1_cue_from_profile(&empty_metrics, Some(&inc_oi));
        assert_eq!(tie_cue.binding_axis, BindingAxisTag::None);

        // With `binding_axis_inconclusive = false`, tie-break follows [Vital, Epistemic, Governance]
        inc_oi.binding_axis_inconclusive = false;
        let order_cue = compute_level1_cue_from_profile(&empty_metrics, Some(&inc_oi));
        assert_eq!(order_cue.binding_axis, BindingAxisTag::Epistemic);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn compute_structural_load_deflates_v_struct_using_ipca_2020_vs_2024() {
        let conn = rusqlite::Connection::open_in_memory().expect("mem sqlite");
        conn.execute_batch(
            "CREATE TABLE territories (id TEXT PRIMARY KEY, parent_id TEXT, name TEXT, level TEXT);
             CREATE TABLE territory_indicators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                territory_id TEXT, metric_key TEXT, metric_value_x10000 INTEGER,
                reference_year INTEGER, is_provisional INTEGER DEFAULT 0,
                reference_period TEXT, updated_at TEXT
             );
             CREATE TABLE budget_execution_loa (
                territory_id TEXT, policy_domain_code TEXT, fiscal_year INTEGER,
                loa_function_code TEXT, authorized_cents INTEGER, paid_cents INTEGER,
                liquidated_cents INTEGER DEFAULT 0, budget_basis TEXT DEFAULT 'dca_committed',
                is_provisional INTEGER DEFAULT 0
             );
             CREATE TABLE public_facilities (id TEXT, territory_id TEXT, facility_type TEXT, metadata_json TEXT);
             CREATE TABLE territory_data_provenance (territory_id TEXT, source_code TEXT, status TEXT, axis_code TEXT, is_truncated INTEGER DEFAULT 0);
             INSERT INTO territories VALUES ('br', NULL, 'Brasil', 'country'), ('br-pe', 'br', 'PE', 'state'), ('br-pe-mun', 'br-pe', 'Mun', 'municipality');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, reference_year, updated_at) VALUES
                ('br', 'ipca_indice_numero', 55000000, 2020, '2026-01-01T00:00:00Z'),
                ('br', 'ipca_indice_numero', 70400000, 2024, '2026-01-01T00:00:00Z'),
                ('br-pe-mun', 'populacao_total', 1000000000, 2024, '2026-01-01T00:00:00Z');
             INSERT INTO territory_data_provenance VALUES ('br-pe-mun', 'cnes', 'ingested', 'B', 0);
             INSERT INTO budget_execution_loa (territory_id, fiscal_year, loa_function_code, authorized_cents, paid_cents) VALUES
                ('br-pe-mun', 2024, '10', 5000000000, 4500000000);",
        )
        .expect("seed");

        let sl = evaluate_structural_load(&conn, Some("br-pe-mun")).expect("ok");
        // Nominal R$ 500/hab in 2024 when IPCA grew +28% (5500 -> 7040) implies real ~ R$ 390.62/hab (< R$ 500 base floor!)
        assert!(sl.indicators.get("loa_authorized_real_per_capita_brl").is_some_and(|&v| v < 400.0));
        assert!(sl.v_struct_ppm.is_some_and(|vs| vs > 200_000));
    }

#[cfg(feature = "sqlite")]
#[test]
fn mandate_profile_pairs_electoral_votes_amendments_and_idhm_rcl_without_pii() {
    let tmp = std::env::temp_dir().join(format!("capiba_mandate_geo_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("pub.db");
    let conn = crate::db::open_connection(&db_path).expect("open db");
    crate::db::init_schema(&conn).expect("init schema");
    conn.execute_batch(
        "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
            ('br-pe', NULL, 'state', 'Pernambuco', '2026-01-01T00:00:00Z'),
            ('br-pe-mun1', 'br-pe', 'municipality', 'Recife', '2026-01-01T00:00:00Z'),
            ('br-pe-mun2', 'br-pe', 'municipality', 'Caruaru', '2026-01-01T00:00:00Z');
         INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at) VALUES
            ('gab-dep-1', 'Gabinete Dep. Teste', 'legislative', 'parliamentary_office', 'federal', 1, 15, 1, '2026-01-01T00:00:00Z');
         INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, party_acronym, term_start, status, election_year, term_status, created_at) VALUES
            ('mand-dep-1', 'gab-dep-1', 'Deputada Teste Equity', 'Deputada Federal', 'PSB', '2023-02-01', 'active', 2022, 'in_office', '2026-01-01T00:00:00Z');
         INSERT INTO mandate_territory_votes (mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name) VALUES
            ('mand-dep-1', 'br-pe-mun1', 2022, 40000, 120000, 'TSE'),
            ('mand-dep-1', 'br-pe-mun2', 2022, 10000, 50000, 'TSE');
         INSERT INTO parliamentary_amendments (id, mandate_id, territory_id, policy_domain_code, fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at) VALUES
            ('am-1', 'mand-dep-1', 'br-pe-mun1', 'saude', 2024, 150000000, 100000000, 'UBS Equipamentos', 'CGU', '2026-01-01T00:00:00Z');
         INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
            ('br-pe-mun1', 'adh_idhm', 7720, 'indice', 2010, 'IPEA', '2026-01-01T00:00:00Z'),
            ('br-pe-mun1', 'capag_rcl_brl', 4000000000000, 'BRL', 2024, 'STN', '2026-01-01T00:00:00Z');",
    )
    .expect("seed mandate geo");

    let profile =
        crate::reputation_repo::get_entity_reputation_profile(&conn, "mandate", "mand-dep-1", Some(1))
            .expect("profile");
    assert_eq!(profile.related["votes_concentration_hhi"], serde_json::json!(6800));
    let geo = profile.related["electoral_amendments_geography"]
        .as_array()
        .expect("geo array");
    assert_eq!(geo.len(), 2);
    assert_eq!(geo[0]["territory_id"], "br-pe-mun1");
    assert_eq!(geo[0]["nominal_votes"], 40000);
    assert_eq!(geo[0]["amendments_count"], 1);
    assert_eq!(geo[0]["amendments_allocated_brl"], 1500000.0);
    assert_eq!(geo[0]["adh_idhm"], 0.772);
    assert_eq!(geo[0]["rcl_brl"], 400000000.0);
    assert_eq!(geo[1]["territory_id"], "br-pe-mun2");
    assert_eq!(geo[1]["amendments_count"], 0);
    assert!(geo[1]["adh_idhm"].is_null());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn pre_election_window_90d_detects_surge_vs_baseline_without_mutating_triad() {
    let timestamps = vec![
        String::from("2024-02-01T12:00:00Z"),
        String::from("2024-02-15T12:00:00Z"),
        String::from("2024-05-01T12:00:00Z"),
        String::from("2024-05-20T12:00:00Z"),
        String::from("2024-07-10T12:00:00Z"),
        String::from("2024-08-05T12:00:00Z"),
        String::from("2024-09-01T12:00:00Z"),
        String::from("2024-09-25T12:00:00Z"),
    ];
    let res = crate::reputation_repo::evaluate_pre_election_window_90d(Some(2024), &timestamps)
        .expect("window");
    assert_eq!(res.election_date, "2024-10-06");
    assert_eq!(res.window_start, "2024-07-08");
    assert_eq!(res.signals_in_90d_window, 4);
    assert_eq!(res.baseline_90d_median, 2);
    assert!(res.pre_election_surge_alert);

    let calm = crate::reputation_repo::evaluate_pre_election_window_90d(
        Some(2024),
        &timestamps[..6],
    )
    .expect("calm window");
    assert_eq!(calm.signals_in_90d_window, 2);
    assert!(!calm.pre_election_surge_alert);
}

#[cfg(feature = "sqlite")]
#[test]
fn contractor_profile_and_rankings_enforce_sumula_227_pre_quorum_suppression() {
    use crate::algedonia_repo::{
        ContractSubjectTargetInput, SubmitSignalInput, SubmitSignalWithTargetInput,
        corroborate_signal, submit_signal_with_target,
    };
    let mut conn = crate::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
    crate::db::init_schema(&conn).expect("schema");
    conn.execute_batch(
        "INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description) VALUES
            ('saneamento', 'Saneamento', '17', '512', 1, 'Saneamento');
         INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
            ('br-pe-rec', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z');
         INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, active, can_receive_direct_dispatch, sla_days, created_at) VALUES
            ('au-pref', 'Prefeitura Recife', 'executive', 'executive_head', 'municipal', 1, 1, 15, '2026-01-01T00:00:00Z');
         INSERT INTO authority_territories (authority_unit_id, territory_id) VALUES ('au-pref', 'br-pe-rec');
         INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
            ('r-san-1', 'saneamento', 'service_or_infrastructure_gap', 'municipal', 'executive_head', 'municipal', 'au-pref', 'primary_executor', 1, 0, 'Executivo');
         INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, created_at) VALUES
            ('osc-san', 'OSC Saneamento', 'br-pe-rec', 'osc', 'verified', '2026-01-01T00:00:00Z');
         INSERT INTO contractors (id, cnpj, legal_name, entity_kind, source_name, cnpj_root_8, created_at) VALUES
            ('ctr-rep', '98765432000110', 'Saneadora Teste SA', 'empresa_privada', 'PNCP', '98765432', '2026-01-01T00:00:00Z');
         INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, status, source_name, updated_at) VALUES
            ('ct-rep', 'CT-REP-01', 'ctr-rep', 'au-pref', 'br-pe-rec', 'saneamento', 'Obra esgoto', 90000000, '2026-01-01', 'active', 'PNCP', '2026-01-01T00:00:00Z');",
    )
    .expect("seed");

    let rec = submit_signal_with_target(
        &mut conn,
        &SubmitSignalWithTargetInput {
            base: SubmitSignalInput {
                territory_id: String::from("br-pe-rec"),
                summary: String::from("Acusação pré-quórum contra Saneadora Teste SA."),
                severity: 4,
                reporter_pseudonym_hash: String::from("rep-ctr-1"),
                policy_domain_code: Some(String::from("saneamento")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            subject: ContractSubjectTargetInput {
                target_subject_kind: Some(String::from("public_contract")),
                contract_id: Some(String::from("ct-rep")),
                ..Default::default()
            },
        },
        None,
    )
    .expect("submit");
    corroborate_signal(
        &mut conn,
        &rec.signal_id,
        "community_org",
        "osc-san-hash",
        Some("osc-san"),
        None,
        None,
    )
    .expect("corroborate");

    // signal_ids_for_entity now finds contract-linked signals even without contract_facilities
    let linked = signal_ids_for_entity(&conn, "contractor", "ctr-rep").expect("linked");
    assert_eq!(linked, vec![rec.signal_id.clone()]);

    // Pre-quorum (< 5 actors & < 48h, no S3*) -> profile & rankings must NOT expose summary or counts!
    let profile_pre =
        crate::reputation_repo::get_entity_reputation_profile(&conn, "contractor", "ctr-rep", None)
            .expect("profile pre");
    assert_eq!(profile_pre.reputation.total_signals, 0);
    assert!(
        profile_pre.recent_signals.is_empty(),
        "pre-quorum contract signal must not leak in contractor recent_signals"
    );
    let ranks_pre = crate::reputation_repo::get_reputation_rankings(
        &conn,
        "contractor",
        None,
        20,
        None,
    )
    .expect("rankings pre");
    assert_eq!(ranks_pre[0].reputation.total_signals, 0);

    // Verified S3* divergence lifts Súmula 227 suppression
    conn.execute(
        "INSERT INTO field_audits_s3star (id, territory_id, contract_id, finding_status, summary, created_at)
         VALUES ('fa-rep-1', 'br-pe-rec', 'ct-rep', 'irregularity_found', 'Irregularidade verificada em campo.', '2026-01-02T00:00:00Z')",
        [],
    )
    .expect("insert s3*");
    let profile_post =
        crate::reputation_repo::get_entity_reputation_profile(&conn, "contractor", "ctr-rep", None)
            .expect("profile post");
    assert_eq!(profile_post.reputation.total_signals, 1);
    assert_eq!(profile_post.recent_signals.len(), 1);
}
