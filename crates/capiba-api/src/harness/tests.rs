use std::collections::HashSet;

use capiba_core::harness::{Bounds, FdeState, GuardSite, HarnessError, Instrument, Regime, Score};
use capiba_store::ports::SurvivalClockInputs;
use chrono::Utc;

use super::filter::{evaluate_survival_clock_inputs, seal_evidence_bundle};
use super::*;

#[test]
fn unsealed_evidence_bundle_propagates_unparsable_without_synthetic_seal() {
    let bundle = EvidenceBundle {
        territory_id: None,
        territory_label: String::from("Teste"),
        regional_scope: None,
        context_lines: Vec::new(),
        valid_ref_ids: HashSet::new(),
        sources_consulted: Vec::new(),
        fde_summary: FdeSummary {
            true_count: 0,
            false_count: 0,
            neither_gaps: 1,
            both_conflicts: 0,
        },
        fde_conflicts: Vec::new(),
        archive_gaps: vec![String::from("Estado não selado")],
        site_scores: [Score::Missing; 7],
        instrument: Instrument::Incomplete(GuardSite::T1Framing),
        bounds: Bounds {
            lower_ppm: 800_000,
            upper_ppm: 500_000,
            capacity_ppm: DEFAULT_ACCEPT_PPM,
        },
        gov_channel_ok: false,
        tools_used: 1,
        max_tools: DEFAULT_MAX_TOOLS,
        evidence_hashes: Vec::new(),
        tts_seconds: 100,
        ttr_seconds: Some(10),
        vital_halt_triggered: false,
        survival_clock: SurvivalClockAssessment {
            tts_seconds: 100,
            ttr_seconds: Some(10),
            ..SurvivalClockAssessment::default()
        },
        epistemic_blind_spot: None,
        equivocation_certificates: Vec::new(),
        seal_error: Some(HarnessError::BoundsInverted),
        regime: Regime::Quarantine(GuardSite::T1Framing),
    };

    let (_answer, report) = verify_llm_output("Resumo", "Resposta teste", 50, &bundle);
    assert_eq!(report.verdict, "unparsable");
    assert_eq!(report.unparsable_reason.as_deref(), Some("skeleton"));
    assert_eq!(report.regime, "quarantine");
    assert!(!bundle.gov_channel_ok);
}

#[test]
fn survival_clock_removes_synthetic_15d_uses_p90_and_separates_backlog() {
    let now = Utc::now();

    // 1. Empty inputs -> ttr_seconds is None (never synthetic 15d!)
    let empty = evaluate_survival_clock_inputs(SurvivalClockInputs::default(), now);
    assert_eq!(empty.ttr_seconds, None);
    assert_eq!(empty.ttr_source, "none");
    assert!(!empty.ttr_censored_underestimate_warning);
    assert_eq!(empty.ttr_sample_n, 0);
    assert!(!empty.halt_triggered);

    // 2. n = 3 (< 5) uses median for display without statistical-tail AlgedonicHalt
    let mk_pair = |days_ago: i64, latency_days: i64| {
        let sig = (now - chrono::Duration::days(days_ago + latency_days)).to_rfc3339();
        let resp = (now - chrono::Duration::days(days_ago)).to_rfc3339();
        (sig, resp)
    };
    let small = evaluate_survival_clock_inputs(
        SurvivalClockInputs {
            response_latencies: vec![mk_pair(5, 2), mk_pair(4, 10), mk_pair(3, 50)],
            open_signals: vec![(3, String::from("educacao"), None)],
            ..SurvivalClockInputs::default()
        },
        now,
    );
    assert_eq!(small.ttr_sample_n, 3);
    assert_eq!(small.ttr_source, "empirical_median_low_n");
    assert_eq!(small.ttr_p90_seconds, None);
    assert_eq!(small.ttr_median_seconds, Some(10 * 86_400));
    assert!(!small.halt_triggered);

    // 3. Sanity filter drops <= 0 and > 365d; n >= 5 computes p90 + corroborated backlog alert
    let mut latencies = vec![
        mk_pair(20, 0),    // invalid 0s -> filtered
        mk_pair(19, 500),  // > 365d -> filtered
        mk_pair(10, 2),
        mk_pair(9, 4),
        mk_pair(8, 6),
        mk_pair(7, 8),
        mk_pair(6, 20),
    ];
    // Add 5 more so p90 = 20d
    latencies.extend(vec![mk_pair(5, 10), mk_pair(4, 12), mk_pair(3, 14), mk_pair(2, 16), mk_pair(1, 20)]);
    let full = evaluate_survival_clock_inputs(
        SurvivalClockInputs {
            response_latencies: latencies,
            contested_or_unanswered_count: 3,
            total_responded_or_open_count: 10,
            corroborated_open_created_at: vec![(now - chrono::Duration::days(45)).to_rfc3339()],
            ..SurvivalClockInputs::default()
        },
        now,
    );
    assert_eq!(full.ttr_sample_n, 10);
    assert_eq!(full.ttr_source, "empirical_p90");
    assert_eq!(full.ttr_p90_seconds, Some(20 * 86_400));
    assert_eq!(full.censored_ratio_ppm, Some(300_000));
    assert!(full.backlog_age_alert);
    assert!(!full.ttr_censored_underestimate_warning);
    assert!(!full.halt_triggered);

    // 4. Expired SLA on routine signal (sev = 2) must not collapse TTS to 0 or trigger AlgedonicHalt;
    //    small sample (n = 3 < 5) with tts < ttr on non-vital signal keeps halt_triggered == false.
    let routine_overdue = evaluate_survival_clock_inputs(
        SurvivalClockInputs {
            response_latencies: vec![mk_pair(5, 2), mk_pair(4, 35), mk_pair(3, 50)],
            open_signals: vec![(
                2,
                String::from("educacao"),
                Some((now - chrono::Duration::days(5)).to_rfc3339()),
            )],
            ..SurvivalClockInputs::default()
        },
        now,
    );
    assert!(routine_overdue.tts_seconds > 0);
    assert!(!routine_overdue.halt_triggered);

    // 5. Wave 3A P1-3A2: vital (saude) sev-4 uses 6h (21_600s) domain TTS -> 12h TTR triggers halt
    let health_sev4 = evaluate_survival_clock_inputs(
        SurvivalClockInputs {
            response_latencies: vec![
                mk_pair(10, 1),
                mk_pair(9, 1),
                mk_pair(8, 1),
                mk_pair(7, 1),
                mk_pair(6, 1),
            ],
            open_signals: vec![(
                4,
                String::from("saude"),
                Some((now + chrono::Duration::hours(12)).to_rfc3339()),
            )],
            ..SurvivalClockInputs::default()
        },
        now,
    );
    assert_eq!(health_sev4.tts_seconds, 21_600);
    assert!(health_sev4.halt_triggered);

    // 6. `CAP-47-5`: sla_nominal_fallback and censoring >= 50% + old backlog underestimate warning
    let censored_fallback = evaluate_survival_clock_inputs(
        SurvivalClockInputs {
            active_sla_days: vec![7],
            contested_or_unanswered_count: 5,
            total_responded_or_open_count: 10,
            corroborated_open_created_at: vec![(now - chrono::Duration::days(40)).to_rfc3339()],
            ..SurvivalClockInputs::default()
        },
        now,
    );
    assert_eq!(censored_fallback.ttr_source, "sla_nominal_fallback");
    assert_eq!(censored_fallback.ttr_seconds, Some(7 * 86_400));
    assert!(censored_fallback.ttr_censored_underestimate_warning);
}

#[test]
fn verify_llm_output_blocks_unanchored_claims_empty_claims_and_free_text() {
    let mut valid_ref_ids = HashSet::new();
    valid_ref_ids.insert(String::from("DOSSIER:br-pe-recife"));
    let bundle = EvidenceBundle {
        territory_id: Some(String::from("br-pe-recife")),
        territory_label: String::from("Recife"),
        regional_scope: None,
        context_lines: vec![String::from("[DOSSIER:br-pe-recife] Recife ok")],
        valid_ref_ids,
        sources_consulted: Vec::new(),
        fde_summary: FdeSummary {
            true_count: 1,
            false_count: 0,
            neither_gaps: 0,
            both_conflicts: 0,
        },
        fde_conflicts: Vec::new(),
        archive_gaps: Vec::new(),
        site_scores: [Score::Present(850_000); 7],
        instrument: Instrument::Sealed([850_000; 7]),
        bounds: Bounds {
            lower_ppm: 500_000,
            upper_ppm: 850_000,
            capacity_ppm: DEFAULT_ACCEPT_PPM,
        },
        gov_channel_ok: true,
        tools_used: 1,
        max_tools: DEFAULT_MAX_TOOLS,
        evidence_hashes: Vec::new(),
        tts_seconds: 3600,
        ttr_seconds: Some(60),
        vital_halt_triggered: false,
        survival_clock: SurvivalClockAssessment {
            tts_seconds: 3600,
            ttr_seconds: Some(60),
            ..SurvivalClockAssessment::default()
        },
        epistemic_blind_spot: None,
        equivocation_certificates: Vec::new(),
        seal_error: None,
        regime: Regime::BufferedAction,
    };

    // 1. JSON with claims[0].source_refs == []
    let empty_refs_json = r#"{"answer":"Afirmação sem lastro.","claims":[{"text":"Sem fonte.","evidentiality":"official_record","source_refs":[]}]}"#;
    let (ans1, rep1) = verify_llm_output("Pergunta", empty_refs_json, 40, &bundle);
    assert_eq!(rep1.verdict, "unparsable");
    assert_eq!(rep1.unparsable_reason.as_deref(), Some("unverified_citation"));
    assert_eq!(rep1.unverified_citations_blocked, 1);
    assert!(!rep1.evidential_claims[0].verified);
    assert!(!ans1.contains("Afirmação sem lastro."));

    // 2. JSON with claims == [] and non-empty answer -> unverified_citation (precedes missing margin)
    let no_claims_json = r#"{"answer":"Resposta sem vetor de claims.","claims":[]}"#;
    let (ans2, rep2) = verify_llm_output("Pergunta", no_claims_json, 40, &bundle);
    assert_eq!(rep2.verdict, "unparsable");
    assert_eq!(rep2.unparsable_reason.as_deref(), Some("unverified_citation"));
    assert_eq!(rep2.unverified_citations_blocked, 1);
    assert!(!rep2.evidential_claims[0].verified);
    assert!(!ans2.contains("Resposta sem vetor de claims."));

    // 2b. JSON with empty answer + empty claims is blocked as skeleton
    let empty_ans_json = r#"{"answer":"   ","claims":[]}"#;
    let (_ans2b, rep2b) = verify_llm_output("Pergunta", empty_ans_json, 40, &bundle);
    assert_eq!(rep2b.verdict, "unparsable");
    assert_eq!(rep2b.unparsable_reason.as_deref(), Some("skeleton"));
    assert_eq!(rep2b.unverified_citations_blocked, 1);

    // 3. Free text outside JSON
    let (ans3, rep3) = verify_llm_output("Pergunta", "Texto livre inventado fora de JSON.", 40, &bundle);
    assert_eq!(rep3.verdict, "unparsable");
    assert_eq!(rep3.unverified_citations_blocked, 1);
    assert_eq!(rep3.evidential_claims[0].evidentiality, "unverified");
    assert!(!rep3.evidential_claims[0].verified);
    assert!(!ans3.contains("Texto livre inventado"));

    // 4. Valid grounded JSON passes, and LLM CANNOT overwrite archive_blind_spots / downside_asymmetry
    let grounded_json = r#"{
        "answer":"Recife possui dossiê ativo.",
        "claims":[{"text":"Dossiê oficial consultado.","evidentiality":"official_record","source_refs":["DOSSIER:br-pe-recife"]}],
        "three_question_filter":{
            "falsifier":"Conferência presencial na UBS.",
            "downside_asymmetry":"Sem risco.",
            "archive_blind_spots":"Nenhuma lacuna."
        }
    }"#;
    let (ans4, rep4) = verify_llm_output("Pergunta", grounded_json, 40, &bundle);
    assert_eq!(ans4, "Recife possui dossiê ativo.");
    assert_eq!(rep4.unverified_citations_blocked, 0);
    assert!(rep4.evidential_claims[0].verified);
    assert_ne!(rep4.verdict, "unparsable");
    assert_ne!(rep4.three_question_filter.falsifier, "Conferência presencial na UBS.");
    assert!(rep4.three_question_filter.falsifier.contains("Recife"));
    assert_ne!(rep4.three_question_filter.downside_asymmetry, "Sem risco.");
    assert_ne!(rep4.three_question_filter.archive_blind_spots, "Nenhuma lacuna.");
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn build_territory_evidence_bundle_uses_neither_for_unaudited_contracts_and_no_magic_250k() {
    let tmp = std::env::temp_dir().join(format!("capiba_harness_fde_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db_path = tmp.join("capiba.db");
    let static_dir = tmp.join("static");
    capiba_etl::run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    let conn = capiba_store::db::open_connection(&db_path).expect("open db");
    let existing_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM public_contracts", [], |r| r.get(0))
        .expect("cnt");
    assert!(existing_cnt >= 1);
    conn.execute(
        "UPDATE public_contracts SET initial_value_cents = 1_000_000, paid_value_cents = 500_000",
        [],
    )
    .expect("upd contracts");
    drop(conn);

    let store = capiba_store::sqlite_adapter::SqliteCivicStore::new(db_path.clone(), true);
    let mut bundle = build_territory_evidence_bundle(&store, Some("br-pe-recife"), None, None, None)
        .await
        .expect("bundle");

    // Unmeasured sites T1, T2, T4, T7 stay Score::Missing and Instrument is Incomplete
    assert_eq!(bundle.site_scores[0], Score::Missing);
    assert_eq!(bundle.site_scores[1], Score::Missing);
    assert_eq!(bundle.site_scores[3], Score::Missing);
    assert_eq!(bundle.site_scores[6], Score::Missing);
    assert!(matches!(bundle.instrument, Instrument::Incomplete(_)));

    // Real enrich_bundle_with_vector_lakehouse dynamically raises max_tools without duplicating widen notes
    let sync_rep = capiba_etl::sync_lakehouse(&db_path, &static_dir, None)
        .await
        .expect("sync_lakehouse");
    let lk = capiba_lakehouse::CapibaLakehouse::open_local(
        std::path::PathBuf::from(&sync_rep.lakehouse_dir),
    );
    let embedder = capiba_lakehouse::vector::DeterministicHashEmbedder::default();
    let initial_max_tools = bundle.max_tools;
    let widen_before = bundle
        .context_lines
        .iter()
        .filter(|l| l.starts_with("[SYS:epistemic-widen]"))
        .count();
    enrich_bundle_with_vector_lakehouse(&mut bundle, "Recife", &lk.vector, &embedder).await;
    assert!(
        bundle.max_tools > initial_max_tools,
        "enrich_bundle_with_vector_lakehouse must expand max_tools beyond {initial_max_tools}, got {}",
        bundle.max_tools
    );
    let widen_after = bundle
        .context_lines
        .iter()
        .filter(|l| l.starts_with("[SYS:epistemic-widen]"))
        .count();
    assert_eq!(widen_after, widen_before, "re-seal after vector enrichment must not duplicate widen notes");

    let (_a, rep_budget) = verify_llm_output(
        "Pergunta",
        r#"{"answer":"Recife consultado.","claims":[{"text":"Dossiê oficial.","evidentiality":"official_record","source_refs":["DOSSIER:br-pe-recife"]}]}"#,
        30,
        &bundle,
    );
    assert_ne!(
        rep_budget.unparsable_reason.as_deref(),
        Some("budget_exceeded")
    );

    let contract_refs: Vec<&EvidenceSourceRef> = bundle
        .sources_consulted
        .iter()
        .filter(|s| s.ref_id.starts_with("CONTRACT:"))
        .collect();
    assert!(!contract_refs.is_empty());
    assert!(
        contract_refs.iter().all(|s| s.fde == "neither"),
        "unaudited contracts without S3* must be FdeState::Neither, got {contract_refs:?}"
    );
    assert!(bundle.fde_summary.neither_gaps >= contract_refs.len());

    // Wave 4A: build_deterministic_fallback_report preserves grounding and seal_evidence_bundle never widens bounds
    let present_scores: Vec<i64> = bundle
        .site_scores
        .iter()
        .filter_map(|s| match s {
            Score::Present(v) => Some(*v),
            Score::Missing => None,
        })
        .collect();
    if let (Some(&min_s), Some(&max_s)) = (present_scores.iter().min(), present_scores.iter().max()) {
        assert_eq!(bundle.bounds.lower_ppm, min_s);
        assert_eq!(bundle.bounds.upper_ppm, max_s.max(min_s));
    }
    let (fb_answer, fb_report) = build_deterministic_fallback_report(
        "Pergunta fallback",
        &bundle,
        "Provedor LLM externo indisponível.",
    );
    assert!(fb_answer.contains("Provedor LLM externo indisponível."));
    assert_eq!(fb_report.unverified_citations_blocked, 0);
    assert_eq!(fb_report.fde_summary.true_count, bundle.fde_summary.true_count);

    // CAP-50-1: echo deduplication (delta K_j = 0) and deterministic appendix for FDE=both omission
    let mut conflict_bundle = bundle.clone();
    conflict_bundle.valid_ref_ids.insert(String::from("CONFLICT:qsa-1"));
    conflict_bundle.sources_consulted.push(EvidenceSourceRef {
        ref_id: String::from("CONFLICT:qsa-1"),
        label: String::from("Alerta QSA conflitante"),
        fde: String::from("both"),
        sha256: None,
    });
    conflict_bundle.fde_conflicts = vec![String::from("Sócios em comum detectados no QSA.")];
    let echo_and_omit_json = r#"{
        "answer":"Dossiê consultado sem mencionar o conflito societário.",
        "claims":[
            {"text":"Dossiê oficial válido.","evidentiality":"official_record","source_refs":["DOSSIER:br-pe-recife","DOSSIER:br-pe-recife"]},
            {"text":"Repetição do mesmo ref_id em segundo claim.","evidentiality":"official_record","source_refs":["DOSSIER:br-pe-recife"]}
        ]
    }"#;
    let (ans_omit, rep_omit) = verify_llm_output("Pergunta", echo_and_omit_json, 25, &conflict_bundle);
    assert_eq!(rep_omit.unverified_citations_blocked, 0);
    assert_eq!(rep_omit.evidential_claims[0].source_refs.len(), 1);
    assert_eq!(rep_omit.distinct_verified_refs_count, 1);
    assert_eq!(rep_omit.echo_claims_count, 1);
    assert!(rep_omit.fde_conflict_omission_appended);
    assert!(ans_omit.contains("Conflitos FDE=both omitidos na síntese"));
    assert!(ans_omit.contains("Sócios em comum detectados no QSA."));

    // CAP-48-5 / P1-4C2: enrich_bundle_with_gold_diagnostics injects lateral context without mutating scores
    // and does NOT leak national `bunching_alert` to a municipality below BUNCHING_MIN_QUORUM (20).
    let before_sites = conflict_bundle.site_scores;
    let before_conflicts_len = conflict_bundle.fde_conflicts.len();
    let mut fake_diag = capiba_lakehouse::diagnostics::build_gold_diagnostics_report(
        &[],
        "2026-12",
        50_000,
        &[],
    );
    fake_diag.threshold_bunching.bunching_alert = true;
    enrich_bundle_with_gold_diagnostics(&mut conflict_bundle, &fake_diag);
    assert_eq!(conflict_bundle.site_scores, before_sites);
    assert_eq!(
        conflict_bundle.fde_conflicts.len(),
        before_conflicts_len,
        "national bunching_alert must not leak into municipal scope without local quorum"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn canonical_refs_dedup_aliases_and_enforce_evidentiality_ceiling() {
    assert_eq!(canonical_evidence_ref_id("VEC:CTR:c-10"), "CONTRACT:c-10");
    assert_eq!(canonical_evidence_ref_id("CTR:c-10"), "CONTRACT:c-10");
    assert_eq!(canonical_evidence_ref_id("CONTRACT:c-10"), "CONTRACT:c-10");
    assert_eq!(canonical_evidence_ref_id("VEC:PROV:br-pe-recife:siconfi"), "PROV:siconfi");
    assert_eq!(canonical_evidence_ref_id("PROV:br-pe-recife:siconfi"), "PROV:siconfi");

    let mut bundle = EvidenceBundle {
        territory_id: Some(String::from("br-pe-recife")),
        territory_label: String::from("Recife"),
        regional_scope: None,
        context_lines: Vec::new(),
        valid_ref_ids: [
            "CONTRACT:c-10",
            "VEC:CTR:c-10",
            "SIG:CAP-001",
            "DOSSIER:br-pe-recife",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        sources_consulted: vec![
            EvidenceSourceRef {
                ref_id: String::from("CONTRACT:c-10"),
                label: String::from("Contrato c-10"),
                fde: String::from("both"),
                sha256: None,
            },
            EvidenceSourceRef {
                ref_id: String::from("VEC:CTR:c-10"),
                label: String::from("Vetor c-10"),
                fde: String::from("both"),
                sha256: None,
            },
            EvidenceSourceRef {
                ref_id: String::from("SIG:CAP-001"),
                label: String::from("Sinal não corroborado"),
                fde: String::from("neither"),
                sha256: None,
            },
            EvidenceSourceRef {
                ref_id: String::from("DOSSIER:br-pe-recife"),
                label: String::from("Dossiê Recife"),
                fde: String::from("true"),
                sha256: None,
            },
        ],
        fde_summary: FdeSummary {
            true_count: 1,
            false_count: 0,
            neither_gaps: 1,
            both_conflicts: 1,
        },
        fde_conflicts: vec![String::from("Conflito em c-10")],
        archive_gaps: Vec::new(),
        site_scores: [
            Score::Missing,
            Score::Missing,
            Score::Present(800_000),
            Score::Missing,
            Score::Present(800_000),
            Score::Present(800_000),
            Score::Missing,
        ],
        instrument: Instrument::Incomplete(GuardSite::T1Framing),
        bounds: Bounds {
            lower_ppm: 800_000,
            upper_ppm: 800_000,
            capacity_ppm: DEFAULT_ACCEPT_PPM,
        },
        gov_channel_ok: true,
        tools_used: 2,
        max_tools: DEFAULT_MAX_TOOLS,
        evidence_hashes: Vec::new(),
        tts_seconds: 100,
        ttr_seconds: Some(20),
        vital_halt_triggered: false,
        survival_clock: SurvivalClockAssessment {
            tts_seconds: 100,
            ttr_seconds: Some(20),
            ..SurvivalClockAssessment::default()
        },
        epistemic_blind_spot: None,
        equivocation_certificates: Vec::new(),
        seal_error: None,
        regime: Regime::Quarantine(GuardSite::T1Framing),
    };
    seal_evidence_bundle(&mut bundle, false);

    let llm_json = r#"{
        "answer":"Contrato em conflito e sinal comunitário analisados.",
        "claims":[
            {"text":"Contrato c-10 pago vs campo.","evidentiality":"official_record","source_refs":["CONTRACT:c-10"]},
            {"text":"Mesmo contrato via índice vetorial.","evidentiality":"official_record","source_refs":["VEC:CTR:c-10"]},
            {"text":"Sinal cidadão rotulado incorretamente como registro oficial.","evidentiality":"official_record","source_refs":["SIG:CAP-001"]},
            {"text":"Lacuna preservada.","evidentiality":"archive_gap","source_refs":["SIG:CAP-001"]}
        ]
    }"#;
    let (_ans, rep) = verify_llm_output("Pergunta", llm_json, 15, &bundle);
    assert_eq!(rep.distinct_verified_refs_count, 2, "CONTRACT:c-10 == VEC:CTR:c-10");
    assert_eq!(rep.echo_claims_count, 2, "VEC:CTR:c-10 and duplicate SIG:CAP-001 are echoes");
    assert_eq!(rep.evidential_claims[0].evidentiality, "contested_both");
    assert_eq!(rep.evidential_claims[2].evidentiality, "archive_gap");
    assert_eq!(rep.evidential_claims[3].evidentiality, "archive_gap");
    assert!(!rep.fde_conflict_omission_appended);

    // Corroborated `SIG:` (`FdeState::True`) promotes to `community_signal`, whereas
    // `community_signal` tied to `FdeState::Neither` downgrades to `archive_gap`.
    let mut sig_bundle = bundle.clone();
    sig_bundle.valid_ref_ids.insert(String::from("SIG:CAP-002"));
    sig_bundle.sources_consulted.push(EvidenceSourceRef {
        ref_id: String::from("SIG:CAP-002"),
        label: String::from("Sinal corroborado"),
        fde: String::from("true"),
        sha256: None,
    });
    let sig_json = r#"{
        "answer":"Sinais analisados.",
        "claims":[
            {"text":"Sinal não corroborado rotulado como community_signal.","evidentiality":"community_signal","source_refs":["SIG:CAP-001"]},
            {"text":"Sinal corroborado.","evidentiality":"official_record","source_refs":["SIG:CAP-002"]}
        ]
    }"#;
    let (_ans_s, rep_s) = verify_llm_output("Pergunta", sig_json, 10, &sig_bundle);
    assert_eq!(rep_s.evidential_claims[0].evidentiality, "archive_gap");
    assert_eq!(rep_s.evidential_claims[1].evidentiality, "community_signal");

    // `web_external` must be blocked as unverified!
    let bad_web_json = r#"{
        "answer":"Fonte externa.",
        "claims":[{"text":"Web externa","evidentiality":"web_external","source_refs":["DOSSIER:br-pe-recife"]}]
    }"#;
    let (_ans_w, rep_w) = verify_llm_output("Pergunta", bad_web_json, 10, &bundle);
    assert_eq!(rep_w.unverified_citations_blocked, 1);
    assert!(!rep_w.evidential_claims[0].verified);

    // DEC-147 S1: isolated `spot_check_reconstructed_ex_post = true` does NOT inject DIAG:s3star;
    // `cross_unit_domain_watches` or `spot_check_low_sample_warning` inject it properly.
    let mut s1_bundle = bundle.clone();
    s1_bundle.valid_ref_ids.remove("DIAG:s3star");
    let mut diag_ex_post = capiba_lakehouse::diagnostics::build_gold_diagnostics_report(
        &[],
        "2026-12",
        50_000,
        &[],
    );
    diag_ex_post.s3star_brier = Some(capiba_lakehouse::diagnostics::MurphyBrierReport {
        sample_n: 10,
        bins_n: 2,
        base_rate_ppm: 200_000,
        brier_ppm: 100_000,
        reliability_ppm: 0,
        resolution_ppm: 100_000,
        uncertainty_ppm: 160_000,
        rounding_residual_ppm: 0,
        low_sample_warning: false,
        binary_alert_regime: true,
        positive_n: 2,
        spot_check_n: 10,
        targeted_n: 0,
        verification_bias_warning: false,
        lookahead_excluded_n: 0,
        beats_climatology: true,
        spot_check_brier_ppm: Some(100_000),
        spot_check_positive_n: 2,
        spot_check_low_sample_warning: false,
        spot_check_zero_event_upper_ppm: None,
        spot_check_reconstructed_ex_post: true,
        excluded_share_ppm: 0,
        brier_manski_lower_ppm: 100_000,
        brier_manski_upper_ppm: 100_000,
        support_censoring_warning: false,
    });
    enrich_bundle_with_gold_diagnostics(&mut s1_bundle, &diag_ex_post);
    assert!(
        !s1_bundle.valid_ref_ids.contains("DIAG:s3star"),
        "S1: spot_check_reconstructed_ex_post alone must not inject DIAG:s3star"
    );

    let mut diag_watch = diag_ex_post;
    diag_watch
        .cross_unit_domain_watches
        .push(capiba_lakehouse::diagnostics::CrossUnitDomainWatch {
            territory_id: String::from("br-pe-recife"),
            uf: String::from("PE"),
            contractor_cnpj: String::from("12345678000199"),
            policy_domain_code: String::from("saude"),
            fiscal_year: 2026,
            distinct_authority_units_n: 3,
            below_threshold_contracts_n: 3,
            cumulative_value_cents: 60_000_000,
            silence_threshold_cents: 50_000_000,
            excess_over_threshold_cents: 10_000_000,
            contract_ids: vec![String::from("c1"), String::from("c2"), String::from("c3")],
        });
    enrich_bundle_with_gold_diagnostics(&mut s1_bundle, &diag_watch);
    assert!(s1_bundle.valid_ref_ids.contains("DIAG:s3star"));
}

#[test]
fn wave7b_cognitive_budget_and_lateral_perimeter_theta_work_without_mutating_triad() {
    let mut bundle = EvidenceBundle {
        territory_id: Some(String::from("br-pe-recife")),
        territory_label: String::from("Recife"),
        regional_scope: None,
        context_lines: Vec::new(),
        valid_ref_ids: HashSet::from([String::from("PROV:test")]),
        sources_consulted: vec![EvidenceSourceRef {
            ref_id: String::from("PROV:test"),
            label: String::from("Fonte de teste"),
            fde: String::from("true"),
            sha256: None,
        }],
        fde_summary: FdeSummary {
            true_count: 1,
            false_count: 0,
            neither_gaps: 0,
            both_conflicts: 0,
        },
        fde_conflicts: Vec::new(),
        archive_gaps: Vec::new(),
        site_scores: [
            Score::Present(700_000),
            Score::Present(720_000),
            Score::Present(740_000),
            Score::Present(750_000),
            Score::Present(760_000),
            Score::Present(780_000),
            Score::Present(790_000),
        ],
        instrument: Instrument::Sealed([
            700_000, 720_000, 740_000, 750_000, 760_000, 780_000, 790_000,
        ]),
        bounds: Bounds {
            lower_ppm: 700_000,
            upper_ppm: 790_000,
            capacity_ppm: DEFAULT_ACCEPT_PPM,
        },
        gov_channel_ok: true,
        tools_used: 1,
        max_tools: DEFAULT_MAX_TOOLS,
        evidence_hashes: Vec::new(),
        tts_seconds: 100,
        ttr_seconds: Some(10),
        vital_halt_triggered: false,
        survival_clock: SurvivalClockAssessment::default(),
        epistemic_blind_spot: None,
        equivocation_certificates: Vec::new(),
        seal_error: None,
        regime: Regime::BufferedAction,
    };
    let baseline_scores = bundle.site_scores;

    // 1. State proxy never attributes local perimeter degradation to municipality; only records telemetry gap
    let mut proxy_bundle = bundle.clone();
    enrich_bundle_with_perimeter_theta(
        &mut proxy_bundle,
        Some(300_000),
        Some("uf_sanitation_proxy_as_of_2023"),
    );
    assert_eq!(proxy_bundle.site_scores, baseline_scores);
    assert!(proxy_bundle.valid_ref_ids.contains("DIAG:theta_basin"));
    assert!(proxy_bundle.archive_gaps.iter().any(|g| g.contains("uf_sanitation_proxy_as_of_2023") && g.contains("sem atribuir déficit estadual ao município")));
    assert!(!proxy_bundle.archive_gaps.iter().any(|g| g.contains("Degradação ambiental/perimetral direta")));

    // 2. Direct environmental telemetry below 500_000 ppm emits perimeter advisory without mutating site_scores
    enrich_bundle_with_perimeter_theta(
        &mut bundle,
        Some(420_000),
        Some("direct_environmental"),
    );
    assert_eq!(bundle.site_scores, baseline_scores);
    assert!(bundle.archive_gaps.iter().any(|g| g.contains("Degradação ambiental/perimetral direta") && g.contains("420000")));

    // 3. Cognitive budget (> 250 words -> cognitive_budget_exceeded = true; concise answer -> false)
    let short_json = serde_json::json!({
        "answer": "Síntese curta com lastro oficial.",
        "claims": [{"text": "Fato verificado.", "evidentiality": "official_record", "source_refs": ["PROV:test"]}],
        "three_question_filter": {
            "falsifier": "Auditável",
            "downside_asymmetry": "Irreversível",
            "archive_blind_spots": "Nenhuma"
        },
        "reversible_options": ["Verificar fonte"]
    })
    .to_string();
    let (_, rep_short) = verify_llm_output("Resumo?", &short_json, 5, &bundle);
    assert!(rep_short.answer_word_count <= 250);
    assert!(!rep_short.cognitive_budget_exceeded);

    let long_words = vec!["palavra"; 260].join(" ");
    let long_json = serde_json::json!({
        "answer": long_words,
        "claims": [{"text": "Fato longo.", "evidentiality": "official_record", "source_refs": ["PROV:test"]}],
        "three_question_filter": {
            "falsifier": "Auditável",
            "downside_asymmetry": "Irreversível",
            "archive_blind_spots": "Nenhuma"
        },
        "reversible_options": ["Verificar fonte"]
    })
    .to_string();
    let (_, rep_long) = verify_llm_output("Resumo?", &long_json, 5, &bundle);
    assert!(rep_long.answer_word_count > 250);
    assert!(rep_long.cognitive_budget_exceeded);
}

#[test]
fn verify_llm_output_clamps_unverified_lead_from_official_record_to_archive_gap() {
    let mut bundle = EvidenceBundle {
        territory_id: Some(String::from("br-pe-recife")),
        territory_label: String::from("Recife"),
        regional_scope: None,
        context_lines: vec![String::from("[VEC:DOC:lead-1] Pista preliminar sem auditoria")],
        valid_ref_ids: HashSet::from([String::from("VEC:DOC:lead-1")]),
        sources_consulted: vec![EvidenceSourceRef {
            ref_id: String::from("VEC:DOC:lead-1"),
            label: String::from("pista_sem_auditoria"),
            fde: String::from(FdeState::Neither.as_str()),
            sha256: Some(String::from("abcd")),
        }],
        fde_summary: FdeSummary {
            true_count: 0,
            false_count: 0,
            neither_gaps: 1,
            both_conflicts: 0,
        },
        fde_conflicts: Vec::new(),
        archive_gaps: Vec::new(),
        site_scores: [
            Score::Missing,
            Score::Missing,
            Score::Present(800_000),
            Score::Missing,
            Score::Present(800_000),
            Score::Present(800_000),
            Score::Missing,
        ],
        instrument: Instrument::Incomplete(GuardSite::T1Framing),
        bounds: Bounds {
            lower_ppm: 800_000,
            upper_ppm: 800_000,
            capacity_ppm: DEFAULT_ACCEPT_PPM,
        },
        gov_channel_ok: true,
        tools_used: 1,
        max_tools: DEFAULT_MAX_TOOLS,
        evidence_hashes: Vec::new(),
        tts_seconds: 100,
        ttr_seconds: Some(20),
        vital_halt_triggered: false,
        survival_clock: SurvivalClockAssessment {
            tts_seconds: 100,
            ttr_seconds: Some(20),
            ..SurvivalClockAssessment::default()
        },
        epistemic_blind_spot: None,
        equivocation_certificates: Vec::new(),
        seal_error: None,
        regime: Regime::Quarantine(GuardSite::T1Framing),
    };
    seal_evidence_bundle(&mut bundle, false);

    let llm_json = serde_json::json!({
        "answer": "Há pista preliminar registrada para verificação em campo.",
        "claims": [{
            "text": "Pista citada incorretamente como registro oficial.",
            "evidentiality": "official_record",
            "source_refs": ["VEC:DOC:lead-1"]
        }]
    })
    .to_string();
    let (_ans, rep) = verify_llm_output("Pergunta", &llm_json, 10, &bundle);
    assert_eq!(rep.evidential_claims[0].evidentiality, "archive_gap");
}

#[test]
fn select_stratified_indicators_prevents_alphabetical_truncation() {
    use capiba_store::territory_repo::TerritoryIndicatorOut;
    use super::filter::select_stratified_indicators;

    let mk = |key: &str, val: f64| TerritoryIndicatorOut {
        metric_key: String::from(key),
        metric_value: val,
        metric_value_x10000: (val * 10_000.0) as i64,
        unit: String::from("u"),
        reference_year: 2024,
        source_name: String::from("IBGE"),
        source_url: None,
        is_provisional: false,
        reference_period: None,
        aggregated_subdivisions_covered: None,
        aggregated_subdivisions_total: None,
        coverage_ratio_ppm: None,
        municipal_fallback: false,
        ecological_scale: None,
    };

    let indicators = vec![
        mk("abastecimento_agua_a", 1.0),
        mk("abastecimento_agua_b", 2.0),
        mk("abastecimento_esgoto_c", 3.0),
        mk("anatel_4g_cobertura", 90.0),
        mk("aneel_tarifa_a", 10.0),
        mk("aneel_tarifa_b", 11.0),
        mk("aneel_tarifa_c", 12.0),
        mk("ideb_anos_iniciais", 5.8),
        mk("populacao_total", 125_000.0),
        mk("renda_domiciliar_per_capita_brl", 1_450.0),
        mk("saneamento_adequado_pct", 78.0),
        mk("taxa_mortalidade_infantil", 11.2),
    ];

    let picked = select_stratified_indicators(&indicators);
    let keys: HashSet<&str> = picked.iter().map(|i| i.metric_key.as_str()).collect();
    assert!(keys.contains("populacao_total"));
    assert!(keys.contains("renda_domiciliar_per_capita_brl"));
    assert!(keys.contains("taxa_mortalidade_infantil"));
    assert!(keys.contains("ideb_anos_iniciais"));
    assert!(keys.contains("saneamento_adequado_pct"));
    assert!(picked.len() <= 10);
}

#[test]
fn verify_llm_output_keeps_deterministic_falsifier_and_caveats_immutable() {
    let mut bundle = EvidenceBundle {
        territory_id: Some(String::from("br-pe-small")),
        territory_label: String::from("Itacuruba"),
        regional_scope: None,
        context_lines: vec![
            String::from("[OI:br-pe-small] resultado_oficial=Some(45.0)%"),
            String::from("[GUARDRAIL:low_stability] small_population_lt_5k"),
            String::from("[GUARDRAIL:is_truncated] fontes=cnes_datasus"),
        ],
        valid_ref_ids: HashSet::from([String::from("OI:br-pe-small")]),
        sources_consulted: vec![EvidenceSourceRef {
            ref_id: String::from("OI:br-pe-small"),
            label: String::from("Resultado Oficial"),
            fde: String::from(FdeState::True.as_str()),
            sha256: None,
        }],
        fde_summary: FdeSummary {
            true_count: 1,
            false_count: 0,
            neither_gaps: 0,
            both_conflicts: 0,
        },
        fde_conflicts: Vec::new(),
        archive_gaps: vec![
            String::from("Ressalva estatística: small_population_lt_5k e municipal_fallback ativos."),
        ],
        site_scores: [
            Score::Missing,
            Score::Missing,
            Score::Present(700_000),
            Score::Missing,
            Score::Present(700_000),
            Score::Present(700_000),
            Score::Missing,
        ],
        instrument: Instrument::Incomplete(GuardSite::T1Framing),
        bounds: Bounds {
            lower_ppm: 700_000,
            upper_ppm: 700_000,
            capacity_ppm: DEFAULT_ACCEPT_PPM,
        },
        gov_channel_ok: true,
        tools_used: 1,
        max_tools: DEFAULT_MAX_TOOLS,
        evidence_hashes: Vec::new(),
        tts_seconds: 100,
        ttr_seconds: Some(20),
        vital_halt_triggered: false,
        survival_clock: SurvivalClockAssessment {
            tts_seconds: 100,
            ttr_seconds: Some(20),
            ..SurvivalClockAssessment::default()
        },
        epistemic_blind_spot: None,
        equivocation_certificates: Vec::new(),
        seal_error: None,
        regime: Regime::Quarantine(GuardSite::T1Framing),
    };
    seal_evidence_bundle(&mut bundle, false);

    let llm_json = serde_json::json!({
        "answer": "Resumo sintético com lastro oficial.",
        "claims": [{
            "text": "Dados oficiais apontam necessidade de monitoramento.",
            "evidentiality": "official_record",
            "source_refs": ["OI:br-pe-small"]
        }],
        "three_question_filter": {
            "falsifier": "TENTATIVA_DE_SOBRESCRITA_DO_LLM"
        }
    })
    .to_string();

    let (_ans, rep) = verify_llm_output("Resumo", &llm_json, 12, &bundle);
    assert!(!rep.three_question_filter.falsifier.contains("TENTATIVA_DE_SOBRESCRITA"));
    assert!(rep.three_question_filter.falsifier.contains("Itacuruba"));
    assert!(rep.three_question_filter.falsifier.contains("pequeno-N populacional"));
    assert!(rep.three_question_filter.falsifier.contains("falácia ecológica"));
    assert!(rep.three_question_filter.falsifier.contains("truncada"));
}

#[test]
fn provisional_rollup_receipt_stamping_and_anti_alibi_both_preserve() {
    use super::filter::{merge_anti_alibi_vector_fde, stamp_provisional_rollup_provenance};
    use capiba_core::civic_stoch::compute_harness_receipt_hash;
    use capiba_lakehouse::vector::{EvidenceProvenanceClass, VectorCollection};

    let mut bundle = EvidenceBundle {
        territory_id: Some(String::from("ter_reg_macro_ne")),
        territory_label: String::from("Nordeste"),
        regional_scope: None,
        context_lines: vec![String::from("[CONTRACT:CT-1] Conflito aberto")],
        valid_ref_ids: ["CONTRACT:CT-1"].into_iter().map(String::from).collect(),
        sources_consulted: vec![EvidenceSourceRef {
            ref_id: String::from("CONTRACT:CT-1"),
            label: String::from("Contrato CT-1"),
            fde: String::from(FdeState::Both.as_str()),
            sha256: None,
        }],
        fde_summary: FdeSummary {
            true_count: 0,
            false_count: 0,
            neither_gaps: 0,
            both_conflicts: 1,
        },
        fde_conflicts: vec![String::from("Pago x campo divergente")],
        archive_gaps: Vec::new(),
        site_scores: [
            Score::Missing,
            Score::Missing,
            Score::Present(700_000),
            Score::Missing,
            Score::Present(700_000),
            Score::Present(700_000),
            Score::Missing,
        ],
        instrument: Instrument::Incomplete(GuardSite::T1Framing),
        bounds: Bounds {
            lower_ppm: 700_000,
            upper_ppm: 700_000,
            capacity_ppm: DEFAULT_ACCEPT_PPM,
        },
        gov_channel_ok: true,
        tools_used: 1,
        max_tools: DEFAULT_MAX_TOOLS,
        evidence_hashes: Vec::new(),
        tts_seconds: 100,
        ttr_seconds: Some(20),
        vital_halt_triggered: false,
        survival_clock: SurvivalClockAssessment {
            tts_seconds: 100,
            ttr_seconds: Some(20),
            ..SurvivalClockAssessment::default()
        },
        epistemic_blind_spot: None,
        equivocation_certificates: Vec::new(),
        seal_error: None,
        regime: Regime::Quarantine(GuardSite::T1Framing),
    };

    let h_before = compute_harness_receipt_hash("nominal", "accepted", None, "prompt1", &[]);
    stamp_provisional_rollup_provenance(&mut bundle, "local_abc", Some("frost_xyz"));
    let refs: Vec<&str> = bundle.evidence_hashes.iter().map(String::as_str).collect();
    assert_eq!(refs, vec!["prov:1|local:local_abc|frost:frost_xyz"]);
    let h_after = compute_harness_receipt_hash("nominal", "accepted", None, "prompt1", &refs);
    assert_ne!(h_before, h_after);

    let fde_unpaired = merge_anti_alibi_vector_fde(
        VectorCollection::ResponsesAndS3Star,
        FdeState::True,
        "VEC:RESP:99",
        EvidenceProvenanceClass::CorroboratedField,
        Some("ter_reg_macro_ne"),
        "Resposta regular sem vínculo com CT-1",
        &bundle,
    );
    assert_eq!(
        fde_unpaired,
        FdeState::True,
        "unpaired conflict must NOT globally invert unrelated ResponsesAndS3Star"
    );

    let fde_paired_ref = merge_anti_alibi_vector_fde(
        VectorCollection::ResponsesAndS3Star,
        FdeState::True,
        "VEC:s3star:CT-1",
        EvidenceProvenanceClass::CorroboratedField,
        Some("ter_reg_macro_ne"),
        "Vistoria no contrato CT-1 aponta irregularidade",
        &bundle,
    );
    assert_eq!(fde_paired_ref, FdeState::Both);

    // Paired PROV measured_zero <-> S3* irregularity_found in same (territory_id, domain)
    bundle.territory_id = Some(String::from("br-pe-recife"));
    bundle.sources_consulted.push(EvidenceSourceRef {
        ref_id: String::from("PROV:sinisa"),
        label: String::from("SINISA Saneamento"),
        fde: String::from(FdeState::True.as_str()),
        sha256: None,
    });
    bundle.context_lines.push(String::from(
        "[PROV:sinisa] fonte=SINISA, status=measured_zero, fde=true, registros=0, detalhe=Zero oficial",
    ));
    let fde_paired_prov = merge_anti_alibi_vector_fde(
        VectorCollection::ResponsesAndS3Star,
        FdeState::True,
        "VEC:s3star:saneamento:12",
        EvidenceProvenanceClass::CorroboratedField,
        Some("br-pe-recife"),
        "s3star irregularity_found em saneamento e esgoto",
        &bundle,
    );
    assert_eq!(fde_paired_prov, FdeState::Both);

    // Cross-territory hit must NOT merge into Both
    let fde_other_terr = merge_anti_alibi_vector_fde(
        VectorCollection::ResponsesAndS3Star,
        FdeState::True,
        "VEC:s3star:saneamento:13",
        EvidenceProvenanceClass::CorroboratedField,
        Some("br-ba-salvador"),
        "s3star irregularity_found em saneamento",
        &bundle,
    );
    assert_eq!(fde_other_terr, FdeState::True);
}

#[cfg(feature = "sqlite")]
#[test]
fn strict_prov1_inheritance_excludes_transversal_meshes_and_honors_nuclear_municipal() {
    use super::filter::resolve_provisional_rollup_provenance_db;
    use capiba_store::sql_db::{CivicSqlDb, SqlParam};

    let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("mem db");
    db.init_schema().expect("init schema");
    let now = "2026-12-08T00:00:00Z";
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, ?1),
             ('br-uf-pe', 'br', 'state', 'Pernambuco', '26', ?1),
             ('br-pe-recife', 'br-uf-pe', 'municipality', 'Recife', '2611606', ?1),
             ('ter_reg_macro_ne', NULL, 'macroregion', 'Nordeste', NULL, ?1),
             ('cir-pe-01', NULL, 'health_region', 'CIR I PE', NULL, ?1)",
            &[SqlParam::from(now)],
        )?;
        tx.execute(
            "INSERT INTO territory_meshes (mesh_id, mesh_kind, vintage_year, valid_from, is_exact_partition, source_name, created_at) VALUES
             ('ibge_macro_5', 'macroregion', 2020, '2020-01-01', 1, 'ibge', ?1),
             ('sus_cir', 'health_region', 2024, '2024-01-01', 0, 'datasus', ?1)",
            &[SqlParam::from(now)],
        )?;
        tx.execute(
            "INSERT INTO territory_closure (mesh_id, ancestor_id, descendant_id, depth) VALUES
             ('ibge_macro_5', 'ter_reg_macro_ne', 'br-pe-recife', 2),
             ('sus_cir', 'cir-pe-01', 'br-pe-recife', 1)",
            &[],
        )?;
        tx.execute(
            "INSERT INTO territory_rollup_snapshots (
                mesh_id, territory_id, territory_level, valid_year, metric_code,
                n_total, n_known, n_applicable_unknown, n_inapplicable, n_not_askable,
                eligible_universe, coverage_ppm, num_sum_text, den_sum_text, ratio_codd_tag,
                is_provisional, local_membership_manifest_sha256, data_epoch_sha256, computed_at
             ) VALUES
             ('sus_cir', 'cir-pe-01', 'health_region', 2025, 'saneamento_adequado_pct', 1, 1, 0, 0, 0, 1, 1000000, '500000', '1000000', 0, 1, 'cir_local', 'ep_cir', ?1),
             ('ibge_macro_5', 'ter_reg_macro_ne', 'macroregion', 2025, 'saneamento_adequado_pct', 1, 1, 0, 0, 0, 1, 1000000, '500000', '1000000', 0, 1, 'macro_local', 'ep_macro', ?1)",
            &[SqlParam::from(now)],
        )?;
        Ok(())
    })
    .expect("seed prov1");

    // 1. Pure municipal query MUST NOT inherit prov:1 from sus_cir or unrequested ibge_macro_5
    assert!(
        resolve_provisional_rollup_provenance_db(
            &db,
            "br-pe-recife",
            "Como está o saneamento em Recife?",
            Some("br-pe-recife"),
            None,
        )
        .is_none()
    );

    // 2. Direct query on transversal sus_cir node does NOT stamp prov:1
    assert!(
        resolve_provisional_rollup_provenance_db(
            &db,
            "cir-pe-01",
            "Resumo da CIR I",
            Some("cir-pe-01"),
            None,
        )
        .is_none()
    );

    // 3. Explicit regional comparison against Macro DOES inherit prov:1 from ibge_macro_5
    let macro_prov = resolve_provisional_rollup_provenance_db(
        &db,
        "br-pe-recife",
        "Comparar Recife com a macrorregião Nordeste (ibge_macro_5)",
        Some("br-pe-recife"),
        None,
    );
    assert_eq!(macro_prov.as_ref().map(|x| x.0.as_str()), Some("macro_local"));

    // 4. Provisional nuclear municipal LOA DOES stamp prov:1 on pure municipal query
    db.execute(
        "INSERT INTO budget_execution_loa (
            territory_id, policy_domain_code, fiscal_year, loa_function_code,
            authorized_cents, committed_cents, liquidated_cents, paid_cents,
            source_name, is_provisional, updated_at
         ) VALUES ('br-pe-recife', 'saude', 2025, '10', 1000, 500, 400, 300, 'SICONFI', 1, ?1)",
        &[SqlParam::from(now)],
    )
    .expect("insert provisional loa");
    let mun_prov = resolve_provisional_rollup_provenance_db(
        &db,
        "br-pe-recife",
        "Como está a saúde em Recife?",
        Some("br-pe-recife"),
        None,
    );
    assert_eq!(
        mun_prov.as_ref().map(|x| x.0.as_str()),
        Some("municipal-nuclear")
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn multi_region_unimesh_closure_rejects_cross_mesh_and_labels_public_documents_non_causal() {
    use super::filter::{
        enrich_bundle_with_vector_lakehouse, resolve_provisional_rollup_provenance_db,
        resolve_regional_harness_scope_db,
    };
    use capiba_core::sha256::sha256_hex;
    use capiba_lakehouse::vector::{
        DeterministicHashEmbedder, EmbeddingPort, EvidenceProvenanceClass,
        HybridVectorLakehousePort, LocalHybridVectorStore, SanitizedVectorChunk, VectorCollection,
    };
    use capiba_store::sql_db::{CivicSqlDb, SqlParam};

    let tmp = std::env::temp_dir().join(format!("capiba_multi_reg_unit_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("mem db");
    db.init_schema().expect("init schema");
    let now = "2026-12-08T00:00:00Z";
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, ?1),
             ('br-uf-pe', 'br', 'state', 'Pernambuco', '26', ?1),
             ('br-pe-recife', 'br-uf-pe', 'municipality', 'Recife', '2611606', ?1),
             ('br-pe-olinda', 'br-uf-pe', 'municipality', 'Olinda', '2609600', ?1),
             ('br-ba-salvador', 'br-uf-pe', 'municipality', 'Salvador', '2927408', ?1),
             ('ter_reg_macro_ne', NULL, 'macroregion', 'Nordeste', NULL, ?1),
             ('cir-pe-01', NULL, 'health_region', 'CIR I PE', NULL, ?1)",
            &[SqlParam::from(now)],
        )?;
        tx.execute(
            "INSERT INTO territory_meshes (mesh_id, mesh_kind, vintage_year, valid_from, is_exact_partition, source_name, created_at) VALUES
             ('ibge_macro_5', 'macroregion', 2020, '2020-01-01', 1, 'ibge', ?1),
             ('sus_cir', 'health_region', 2024, '2024-01-01', 0, 'datasus', ?1)",
            &[SqlParam::from(now)],
        )?;
        tx.execute(
            "INSERT INTO territory_closure (mesh_id, ancestor_id, descendant_id, depth) VALUES
             ('ibge_macro_5', 'ter_reg_macro_ne', 'br-pe-recife', 2),
             ('ibge_macro_5', 'ter_reg_macro_ne', 'br-pe-olinda', 2),
             ('sus_cir', 'cir-pe-01', 'br-pe-recife', 1),
             ('sus_cir', 'cir-pe-01', 'br-pe-olinda', 1)",
            &[],
        )?;
        tx.execute(
            "INSERT INTO territory_rollup_snapshots (
                mesh_id, territory_id, territory_level, valid_year, metric_code,
                n_total, n_known, n_applicable_unknown, n_inapplicable, n_not_askable,
                eligible_universe, coverage_ppm, num_sum_text, den_sum_text, ratio_codd_tag,
                is_provisional, local_membership_manifest_sha256, data_epoch_sha256, computed_at
             ) VALUES
             ('sus_cir', 'cir-pe-01', 'health_region', 2025, 'saneamento_adequado_pct', 2, 2, 0, 0, 0, 2, 1000000, '1000000', '2000000', 0, 1, 'cir_local', 'ep_cir', ?1)",
            &[SqlParam::from(now)],
        )?;
        Ok(())
    })
    .expect("seed closure");

    // 1. Uni-mesh resolution succeeds for explicit (mesh_id, region_id) and analytical Plano B territory_id
    let sus_scope = resolve_regional_harness_scope_db(
        &db,
        Some("sus_cir"),
        Some("cir-pe-01"),
        None,
        None,
    )
    .expect("sus_cir scope")
    .expect("some scope");
    assert_eq!(sus_scope.mesh_id, "sus_cir");
    assert_eq!(sus_scope.region_id, "cir-pe-01");
    assert_eq!(
        sus_scope.leaf_territory_ids,
        vec![String::from("br-pe-olinda"), String::from("br-pe-recife")]
    );

    let macro_scope = resolve_regional_harness_scope_db(
        &db,
        None,
        None,
        Some("ter_reg_macro_ne"),
        None,
    )
    .expect("macro scope")
    .expect("some macro");
    assert_eq!(macro_scope.mesh_id, "ibge_macro_5");
    assert_eq!(macro_scope.leaf_territory_ids.len(), 2);

    // 2. Cross-mesh queries are strictly rejected
    assert!(
        resolve_regional_harness_scope_db(
            &db,
            Some("ibge_macro_5,sus_cir"),
            Some("cir-pe-01"),
            None,
            None,
        )
        .is_err()
    );
    assert!(
        resolve_regional_harness_scope_db(
            &db,
            Some("ibge_macro_5"),
            Some("cir-pe-01"),
            None,
            None,
        )
        .is_err()
    );
    assert!(
        resolve_regional_harness_scope_db(
            &db,
            Some("sus_cir"),
            Some("cir-pe-01"),
            Some("ter_reg_macro_ne"),
            None,
        )
        .is_err()
    );
    assert!(
        resolve_regional_harness_scope_db(
            &db,
            Some("sus_cir"),
            Some("cir-pe-01"),
            Some("br-ba-salvador"),
            None,
        )
        .is_err()
    );

    // 3. Pure municipal query still never inherits prov:1 from transversal sus_cir
    assert!(
        resolve_provisional_rollup_provenance_db(
            &db,
            "br-pe-recife",
            "Como está a saúde em Recife?",
            Some("br-pe-recife"),
            None,
        )
        .is_none()
    );

    // 4. Multi-region PublicDocuments query uses territory_ids, includes qd: gazettes across leaves,
    //    labels them as non-causal official administrative context, and leaves site_scores untouched.
    let vector_store = LocalHybridVectorStore::new(tmp.clone());
    let embedder = DeterministicHashEmbedder::default();
    let chunks = vec![
        SanitizedVectorChunk::from_official_public_text(
            String::from("qd-rec-1"),
            String::from("qd:2611606:2026-01-15:abc123"),
            sha256_hex(b"qd-rec-merenda"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("educacao")),
            Some(2026),
            "Diário Oficial Recife: contrato emergencial de merenda escolar e creches.",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap(),
        SanitizedVectorChunk::from_official_public_text(
            String::from("qd-oli-1"),
            String::from("qd:2609600:2026-01-16:def456"),
            sha256_hex(b"qd-oli-merenda"),
            Some(String::from("br-pe-olinda")),
            Some(String::from("PE")),
            Some(String::from("educacao")),
            Some(2026),
            "Diário Oficial Olinda: pregão de transporte escolar e merenda municipal.",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap(),
        SanitizedVectorChunk::from_official_public_text(
            String::from("qd-ssa-outside"),
            String::from("qd:2927408:2026-01-17:999999"),
            sha256_hex(b"qd-ssa-outside"),
            Some(String::from("br-ba-salvador")),
            Some(String::from("BA")),
            Some(String::from("educacao")),
            Some(2026),
            "Diário Oficial Salvador: merenda escolar fora da região CIR I PE.",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap(),
    ];
    let texts: Vec<&str> = chunks.iter().map(|c| c.text()).collect();
    let vecs = embedder.embed_batch(&texts).await.unwrap();
    vector_store
        .upsert_chunks(
            VectorCollection::PublicDocuments,
            embedder.spec(),
            &chunks,
            &vecs,
        )
        .await
        .unwrap();

    let baseline_scores = [
        Score::Missing,
        Score::Missing,
        Score::Present(700_000),
        Score::Missing,
        Score::Present(750_000),
        Score::Present(800_000),
        Score::Missing,
    ];
    let mut bundle = EvidenceBundle {
        territory_id: Some(String::from("cir-pe-01")),
        territory_label: String::from("CIR I PE"),
        regional_scope: Some(sus_scope),
        context_lines: Vec::new(),
        valid_ref_ids: HashSet::new(),
        sources_consulted: Vec::new(),
        fde_summary: FdeSummary {
            true_count: 0,
            false_count: 0,
            neither_gaps: 0,
            both_conflicts: 0,
        },
        fde_conflicts: Vec::new(),
        archive_gaps: Vec::new(),
        site_scores: baseline_scores,
        instrument: Instrument::Incomplete(GuardSite::T1Framing),
        bounds: Bounds {
            lower_ppm: 700_000,
            upper_ppm: 800_000,
            capacity_ppm: DEFAULT_ACCEPT_PPM,
        },
        gov_channel_ok: true,
        tools_used: 1,
        max_tools: DEFAULT_MAX_TOOLS,
        evidence_hashes: Vec::new(),
        tts_seconds: 100,
        ttr_seconds: Some(20),
        vital_halt_triggered: false,
        survival_clock: SurvivalClockAssessment::default(),
        epistemic_blind_spot: None,
        equivocation_certificates: Vec::new(),
        seal_error: None,
        regime: Regime::Quarantine(GuardSite::T1Framing),
    };
    enrich_bundle_with_vector_lakehouse(
        &mut bundle,
        "merenda escolar creches transporte",
        &vector_store,
        &embedder,
    )
    .await;

    assert_eq!(bundle.site_scores, baseline_scores);
    assert!(bundle.valid_ref_ids.contains("VEC:qd:2611606:2026-01-15:abc123"));
    assert!(bundle.valid_ref_ids.contains("VEC:qd:2609600:2026-01-16:def456"));
    assert!(!bundle.valid_ref_ids.contains("VEC:qd:2927408:2026-01-17:999999"));
    assert!(
        bundle
            .sources_consulted
            .iter()
            .any(|s| s.label.contains("Registros Administrativos Oficiais / PublicDocuments Multi-Região"))
    );
    assert!(
        bundle
            .context_lines
            .iter()
            .any(|l| l.contains("contexto administrativo oficial não-causal"))
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn verify_llm_output_enforces_answer_grounding_and_blocks_unverified_vec_s3_and_sys_official() {
    let mut bundle = EvidenceBundle {
        territory_id: Some(String::from("br-pe-recife")),
        territory_label: String::from("Recife"),
        regional_scope: None,
        context_lines: vec![
            String::from("[DOSSIER:br-pe-recife] Recife"),
            String::from("[SYS:capiba-methodology] Metodologia"),
            String::from("[VEC:S3STAR:lead-9] Pista sem verificação oficial"),
        ],
        valid_ref_ids: HashSet::from([
            String::from("DOSSIER:br-pe-recife"),
            String::from("SYS:capiba-methodology"),
            String::from("VEC:S3STAR:lead-9"),
            String::from("VEC:S3:unlisted"),
        ]),
        sources_consulted: vec![
            EvidenceSourceRef {
                ref_id: String::from("DOSSIER:br-pe-recife"),
                label: String::from("Dossiê Recife"),
                fde: String::from(FdeState::True.as_str()),
                sha256: None,
            },
            EvidenceSourceRef {
                ref_id: String::from("VEC:S3STAR:lead-9"),
                label: String::from("Lead S3*"),
                fde: String::from(FdeState::Neither.as_str()),
                sha256: None,
            },
        ],
        fde_summary: FdeSummary {
            true_count: 1,
            false_count: 0,
            neither_gaps: 1,
            both_conflicts: 0,
        },
        fde_conflicts: Vec::new(),
        archive_gaps: Vec::new(),
        site_scores: [
            Score::Missing,
            Score::Missing,
            Score::Present(700_000),
            Score::Missing,
            Score::Present(700_000),
            Score::Present(700_000),
            Score::Missing,
        ],
        instrument: Instrument::Incomplete(GuardSite::T1Framing),
        bounds: Bounds {
            lower_ppm: 700_000,
            upper_ppm: 700_000,
            capacity_ppm: DEFAULT_ACCEPT_PPM,
        },
        gov_channel_ok: true,
        tools_used: 1,
        max_tools: DEFAULT_MAX_TOOLS,
        evidence_hashes: Vec::new(),
        tts_seconds: 100,
        ttr_seconds: Some(20),
        vital_halt_triggered: false,
        survival_clock: SurvivalClockAssessment::default(),
        epistemic_blind_spot: None,
        equivocation_certificates: Vec::new(),
        seal_error: None,
        regime: Regime::Quarantine(GuardSite::T1Framing),
    };
    seal_evidence_bundle(&mut bundle, false);

    // 1. Empty claim text cannot ground `structured.answer`
    let empty_claim_text = serde_json::json!({
        "answer": "Afirmação fabricada sem lastro real.",
        "claims": [{"text": "   ", "evidentiality": "official_record", "source_refs": ["DOSSIER:br-pe-recife"]}]
    })
    .to_string();
    let (ans_empty, rep_empty) = verify_llm_output("Pergunta", &empty_claim_text, 10, &bundle);
    assert!(rep_empty.unverified_citations_blocked >= 1);
    assert!(!ans_empty.contains("Afirmação fabricada"));

    // 2. Unverified inline ref inside `structured.answer` is blocked even if `claims` is valid
    let inline_fake = serde_json::json!({
        "answer": "Conforme [CONTRACT:FAKE-999], houve irregularidade.",
        "claims": [{"text": "Dossiê consultado.", "evidentiality": "official_record", "source_refs": ["DOSSIER:br-pe-recife"]}]
    })
    .to_string();
    let (ans_fake, rep_fake) = verify_llm_output("Pergunta", &inline_fake, 10, &bundle);
    assert!(rep_fake.unverified_citations_blocked >= 1);
    assert!(!ans_fake.contains("CONTRACT:FAKE-999"));

    // 3. `SYS:` and unverified `VEC:S3*` prefixes cannot pass as `official_record`
    let prefix_test = serde_json::json!({
        "answer": "Síntese com ressalvas.",
        "claims": [
            {"text": "Nota metodológica.", "evidentiality": "official_record", "source_refs": ["SYS:capiba-methodology"]},
            {"text": "Lead S3* sem auditoria.", "evidentiality": "official_record", "source_refs": ["VEC:S3STAR:lead-9"]},
            {"text": "VEC:S3 sem fonte consultada.", "evidentiality": "official_record", "source_refs": ["VEC:S3:unlisted"]}
        ]
    })
    .to_string();
    let (_ans_p, rep_p) = verify_llm_output("Pergunta", &prefix_test, 10, &bundle);
    assert_eq!(rep_p.evidential_claims[0].evidentiality, "deduction");
    assert_eq!(rep_p.evidential_claims[1].evidentiality, "archive_gap");
    assert_eq!(rep_p.evidential_claims[2].evidentiality, "archive_gap");
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn build_bundle_no_cross_axis_t5_fallback_and_exact_integer_t3_provenance() {
    use capiba_store::sql_db::{CivicSqlDb, SqlParam};

    let tmp = std::env::temp_dir().join(format!("capiba_harness_no_comp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db_path = tmp.join("capiba.db");

    let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
    db.init_schema().expect("init schema");
    let now = "2026-12-08T00:00:00Z";
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br-pe-nocomp', NULL, 'municipality', 'Sem Vital', '2699999', ?1)",
            &[SqlParam::from(now)],
        )?;
        // 3 ingested + 1 verified omission -> exact provenance coverage = 3/4 = 750_000 ppm, no educational or vital indicators
        tx.execute(
            "INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, records_count, is_truncated, is_provisional, detail, checked_at) VALUES
             ('br-pe-nocomp', 'A', 'src_a', 'Src A', 'ingested', 1, 0, 0, 'ok', ?1),
             ('br-pe-nocomp', 'B', 'src_b', 'Src B', 'ingested', 1, 0, 0, 'ok', ?1),
             ('br-pe-nocomp', 'C', 'src_c', 'Src C', 'measured_zero', 0, 0, 0, 'ok', ?1),
             ('br-pe-nocomp', 'D', 'src_d', 'Src D', 'entity_omission_verified', 0, 0, 0, 'omit', ?1)",
            &[SqlParam::from(now)],
        )?;
        // LOA present so `s_gov_ppm` and `leontief_floor_ppm` exist even though `s_vital_ppm` is Missing
        tx.execute(
            "INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, committed_cents, liquidated_cents, paid_cents, source_name, is_provisional, updated_at) VALUES
             ('br-pe-nocomp', 'saude', 2025, '10', 1000, 900, 800, 800, 'SICONFI', 0, ?1)",
            &[SqlParam::from(now)],
        )?;
        Ok(())
    })
    .expect("seed");
    drop(db);

    let store = capiba_store::sqlite_adapter::SqliteCivicStore::new(db_path, true);
    let bundle = build_territory_evidence_bundle(&store, Some("br-pe-nocomp"), None, None, None)
        .await
        .expect("bundle");

    assert_eq!(
        bundle.site_scores[2],
        Score::Present(750_000),
        "T3 provenance coverage must be exact integer 750_000 ppm"
    );
    assert_eq!(
        bundle.site_scores[4],
        Score::Missing,
        "T5 (s_vital_ppm) must stay Missing rather than falling back to rep_leontief_floor"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
