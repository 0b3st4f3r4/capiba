use capiba_stoch::disclosure::{BindingAxisTag, Level1Cue, RegimeTag};
use capiba_stoch::math::CoddValue;

use super::*;

#[tokio::test]
async fn iceberg_bitemporal_lpa2v_diagnose_and_time_travel_work() {
    let dir = std::env::temp_dir().join(format!("capiba_iceberg_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cat = FileIcebergCatalog::new(dir.clone());

    let r1 = cat
        .append_silver_rows(
            SilverTable::OfficialIndicators,
            "PE",
            2024,
            &[SilverRow::OfficialIndicator {
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                valid_year: 2024,
                recorded_at: String::from("2025-01-01T00:00:00Z"),
                s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(700_000)),
                s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(750_000)),
                theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(650_000)),
                reserve_i64: 900,
                reserve_known: true,
                is_provisional: false,
                reference_period: None,
                population_n: Some(1_500_000),
                n_obs: 3,
                absorbed: false,
                theta_basin_source: None,
                source_payload_sha256: String::from("hash-ind-2024"),
            }],
            "prov-2024",
        )
        .await
        .unwrap();
    assert_eq!(r1.snapshot_id, 1);

    // Snapshot 2: year 2025 with absorption (ruin_step == 1) + LPA2v conflict + Bitemporal
    let r2 = cat
        .append_silver_rows(
            SilverTable::OfficialIndicators,
            "PE",
            2025,
            &[SilverRow::OfficialIndicator {
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                valid_year: 2025,
                recorded_at: String::from("2026-01-01T00:00:00Z"),
                s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(720_000)),
                s_vital_ppm: CoddMetricCell::from_codd(CoddValue::ApplicableUnknown),
                s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(780_000)),
                theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(400_000)),
                reserve_i64: 0,
                reserve_known: false,
                is_provisional: false,
                reference_period: None,
                population_n: Some(1_500_000),
                n_obs: 2,
                absorbed: true,
                theta_basin_source: None,
                source_payload_sha256: String::from("hash-ind-2025"),
            }],
            "prov-2025",
        )
        .await
        .unwrap();
    assert_eq!(r2.snapshot_id, 2);

    cat.append_silver_rows(
        SilverTable::BudgetLoaSiconfi,
        "PE",
        2025,
        &[SilverRow::BudgetLoa {
            territory_id: String::from("br-pe-recife"),
            uf: String::from("PE"),
            fiscal_year: 2025,
            recorded_at: String::from("2026-01-01T00:00:00Z"),
            authorized_cents: 1_000_000,
            committed_cents: 900_000,
            liquidated_cents: 800_000,
            paid_cents: 800_000, // ex_ante = 800_000 ppm
            codd_tag: 0,
            source_payload_sha256: String::from("hash-loa-2025"),
        }],
        "prov-loa",
    )
    .await
    .unwrap();
    cat.append_silver_rows(
        SilverTable::ContractsPncp,
        "PE",
        2025,
        &[SilverRow::ContractPncp {
            contract_id: String::from("c1"),
            territory_id: String::from("br-pe-recife"),
            uf: String::from("PE"),
            signed_year: 2025,
            recorded_at: String::from("2026-01-01T00:00:00Z"),
            contractor_cnpj: String::from("11222333000181"),
            authority_unit_id: String::from("sec-saude-recife"),
            loa_domain_code: String::from("saude"),
            initial_cents: 1_000_000,
            amendments_cents: 0,
            paid_cents: 900_000, // kairos = 900_000 ppm
            source_payload_sha256: String::from("hash-pncp-2025"),
        }],
        "prov-pncp",
    )
    .await
    .unwrap();
    cat.append_silver_rows(
        SilverTable::CivicEventsPublic,
        "PE",
        2025,
        &[SilverRow::CivicEventPublic {
            event_id: String::from("ev1"),
            territory_id: String::from("br-pe-recife"),
            uf: String::from("PE"),
            valid_year: 2025,
            recorded_at: String::from("2026-01-01T00:00:00Z"),
            favorable_ppm: 700_000,
            unfavorable_ppm: 600_000, // G_ct = +300_000 (overdetermined!)
            field_delivery_ppm: Some(400_000), // ex_post = 400_000 -> min(800k,900k,400k)=400k
            source_payload_sha256: String::from("hash-ev-2025"),
        }],
        "prov-ev",
    )
    .await
    .unwrap();

    // Time Travel as_of snapshot 1: not absorbed yet!
    let gold_t1 = cat.compute_gold_snapshots(Some(1), Some("PE")).await.unwrap();
    assert_eq!(gold_t1.len(), 1);
    assert!(!gold_t1[0].trajectory_absorbed);
    assert_eq!(gold_t1[0].ruin_step, None);

    // Current state: absorbed at ruin_step=1, Bitemporal=400_000 (800k, 900k, 400k), LPA2v overdetermined
    let gold_now = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
    assert_eq!(gold_now[0].bitemporal_ex_ante_ppm, Some(800_000));
    assert_eq!(gold_now[0].bitemporal_kairos_ppm, Some(900_000));
    assert_eq!(gold_now[0].bitemporal_ex_post_ppm, Some(400_000));
    assert_eq!(gold_now[0].bitemporal_responsibility_ppm, Some(400_000));
    assert_eq!(gold_now[0].bitemporal_binding_phase.as_deref(), Some("ex_post"));
    // CAP-49-2: s_gov_ppm remains decoupled from fiscal moral luck (base value = 780_000, not 400_000)
    assert_eq!(gold_now[0].s_gov_ppm, Some(780_000));
    assert!(gold_now[0].lpa_overdetermined);
    assert_eq!(gold_now[0].lpa_contradiction_ppm, 300_000);
    assert!(gold_now[0].trajectory_absorbed);
    assert_eq!(gold_now[0].ruin_step, Some(1));
    assert_eq!(gold_now[0].theta_basin_ppm, Some(400_000));
    assert!(Level1Cue::unpack(gold_now[0].level1_packed_byte).is_ok());

    let traj = cat
        .load_territory_trajectory("br-pe-recife", 2024, 2025)
        .await
        .unwrap();
    assert_eq!(traj.points.len(), 2);
    assert_eq!(traj.points[1].bitemporal_ex_ante_ppm, Some(800_000));
    assert_eq!(traj.points[1].bitemporal_kairos_ppm, Some(900_000));
    assert_eq!(traj.points[1].bitemporal_ex_post_ppm, Some(400_000));
    assert!(traj.absorbed);
    assert_eq!(traj.ruin_step, Some(1));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gold_keeps_theta_outside_triad_and_gov_alert_non_algedonic() {
    let dir = std::env::temp_dir().join(format!("capiba_iceberg_regime_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cat = FileIcebergCatalog::new(dir.clone());

    // t1: theta_basin_ppm = 0 does not drag down the triad or trigger AlgedonicHalt;
    // gov_alert (s_gov=300k < 500k) with healthy vital (850k) produces non-algedonic InwardAction (DEC-040(a)).
    cat.append_silver_rows(
        SilverTable::OfficialIndicators,
        "PE",
        2026,
        &[SilverRow::OfficialIndicator {
            territory_id: String::from("br-pe-test-reg"),
            uf: String::from("PE"),
            valid_year: 2026,
            recorded_at: String::from("2026-06-01T00:00:00Z"),
            s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
            s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(850_000)),
            s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(300_000)),
            theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(0)),
            reserve_i64: 100,
            reserve_known: true,
            is_provisional: false,
            reference_period: None,
            population_n: Some(50_000),
            n_obs: 5,
            absorbed: false,
            theta_basin_source: None,
            source_payload_sha256: String::from("hash-reg-2026"),
        }],
        "prov-reg",
    )
    .await
    .unwrap();

    let gold = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
    assert_eq!(gold.len(), 1);
    assert_eq!(gold[0].theta_basin_ppm, Some(0));
    assert!(!gold[0].trajectory_absorbed);
    let cue = Level1Cue::unpack(gold[0].level1_packed_byte).unwrap();
    assert!(!cue.algedonic);
    assert_eq!(cue.regime, RegimeTag::InwardAction);
    assert_eq!(cue.binding_axis, BindingAxisTag::Governance);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn compute_gold_is_readonly_preserves_triad_across_incomplete_past_year_and_codd_reserve() {
    let dir = std::env::temp_dir().join(format!("capiba_iceberg_ro_fold_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cat = FileIcebergCatalog::new(dir.clone());

    // Incomplete 2022 (s_epi/s_gov Missing) + 2024 field event vs complete 2025 without LOA (`reserve_known = false`)
    cat.overwrite_silver_partitions_sync(
        SilverTable::OfficialIndicators,
        &[
            (
                (String::from("PE"), 2022),
                vec![SilverRow::OfficialIndicator {
                    territory_id: String::from("br-pe-fold-ok"),
                    uf: String::from("PE"),
                    valid_year: 2022,
                    recorded_at: String::from("2022-12-31T00:00:00Z"),
                    s_epi_ppm: CoddMetricCell::from_codd(CoddValue::ApplicableUnknown),
                    s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    s_gov_ppm: CoddMetricCell::from_codd(CoddValue::ApplicableUnknown),
                    theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::ApplicableUnknown),
                    reserve_i64: 0,
                    reserve_known: false,
                    is_provisional: false,
                    reference_period: None,
                    population_n: Some(100_000),
                    n_obs: 1,
                    absorbed: false,
                    theta_basin_source: None,
                    source_payload_sha256: String::from("hash-2022"),
                }],
            ),
            (
                (String::from("PE"), 2025),
                vec![SilverRow::OfficialIndicator {
                    territory_id: String::from("br-pe-fold-ok"),
                    uf: String::from("PE"),
                    valid_year: 2025,
                    recorded_at: String::from("2025-12-31T00:00:00Z"),
                    s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(820_000)),
                    s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(830_000)),
                    s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(790_000)),
                    theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(760_000)),
                    reserve_i64: 0,
                    reserve_known: false,
                    is_provisional: false,
                    reference_period: None,
                    population_n: Some(100_000),
                    n_obs: 5,
                    absorbed: false,
                    theta_basin_source: None,
                    source_payload_sha256: String::from("hash-2025"),
                }],
            ),
        ],
        "prov-multi",
    )
    .expect("overwrite ind");

    cat.append_silver_rows(
        SilverTable::CivicEventsPublic,
        "PE",
        2024,
        &[SilverRow::CivicEventPublic {
            event_id: String::from("ev-old-2024"),
            territory_id: String::from("br-pe-fold-ok"),
            uf: String::from("PE"),
            valid_year: 2024,
            recorded_at: String::from("2024-06-01T00:00:00Z"),
            favorable_ppm: 500_000,
            unfavorable_ppm: 200_000,
            field_delivery_ppm: Some(100_000),
            source_payload_sha256: String::from("hash-ev-2024"),
        }],
        "prov-ev-2024",
    )
    .await
    .unwrap();

    let gold = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
    assert_eq!(gold.len(), 1);
    assert_eq!(gold[0].s_epi_ppm, Some(820_000));
    assert_eq!(gold[0].s_vital_ppm, Some(830_000));
    assert_eq!(gold[0].s_gov_ppm, Some(790_000));
    assert_eq!(gold[0].theta_basin_ppm, Some(760_000));
    assert_eq!(gold[0].bitemporal_ex_post_ppm, None); // 2024 does not leak into 2025
    let cue = Level1Cue::unpack(gold[0].level1_packed_byte).unwrap();
    assert_ne!(cue.regime, RegimeTag::Quarantine);

    // `compute_gold_snapshots` is strictly read-only on disk
    let gold_json = dir.join("warehouse/capiba/gold_territory_stoch_snapshots/latest.json");
    assert!(!gold_json.exists());
    cat.save_gold_snapshots_json(&gold).expect("save gold json");
    assert!(gold_json.exists());

    // Unknown reserve returns terminal_reserve_i64 = None (Codd ApplicableUnknown)
    let traj = cat
        .load_territory_trajectory("br-pe-fold-ok", 2020, 2030)
        .await
        .unwrap();
    assert_eq!(traj.points.len(), 2);
    assert!(!traj.points[1].reserve_known);
    assert_eq!(traj.terminal_reserve_i64, None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gold_argmin_binding_axis_and_dec040a_no_retrospective_algedonic_halt() {
    let dir = std::env::temp_dir().join(format!("capiba_iceberg_3b1_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cat = FileIcebergCatalog::new(dir.clone());

    let mk_ind = |tid: &str, epi: i64, vital: i64, gov: i64, absorbed: bool| SilverRow::OfficialIndicator {
        territory_id: tid.to_owned(),
        uf: String::from("PE"),
        valid_year: 2026,
        recorded_at: String::from("2026-06-01T00:00:00Z"),
        s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(epi)),
        s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(vital)),
        s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(gov)),
        theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
        reserve_i64: 100,
        reserve_known: true,
        is_provisional: false,
        reference_period: None,
        population_n: Some(40_000),
        n_obs: 5,
        absorbed,
        theta_basin_source: None,
        source_payload_sha256: format!("hash-{tid}"),
    };

    cat.append_silver_rows(
        SilverTable::OfficialIndicators,
        "PE",
        2026,
        &[
            mk_ind("br-pe-argmin", 800_000, 740_000, 200_000, false),
            mk_ind("br-pe-vital-retro", 800_000, 400_000, 780_000, false),
            mk_ind("br-pe-absorbed", 800_000, 400_000, 780_000, true),
        ],
        "prov-3b1",
    )
    .await
    .unwrap();

    let gold = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
    assert_eq!(gold.len(), 3);

    let g_argmin = gold.iter().find(|g| g.territory_id == "br-pe-argmin").unwrap();
    let c_argmin = Level1Cue::unpack(g_argmin.level1_packed_byte).unwrap();
    assert_eq!(c_argmin.binding_axis, BindingAxisTag::Governance);
    assert_eq!(c_argmin.regime, RegimeTag::InwardAction);
    assert!(!c_argmin.algedonic);

    let g_retro = gold.iter().find(|g| g.territory_id == "br-pe-vital-retro").unwrap();
    let c_retro = Level1Cue::unpack(g_retro.level1_packed_byte).unwrap();
    assert_eq!(c_retro.binding_axis, BindingAxisTag::Vital);
    assert_eq!(c_retro.regime, RegimeTag::InwardAction);
    assert!(!c_retro.algedonic, "DEC-040(a): retrospective vital collapse must not trigger AlgedonicHalt");

    let g_abs = gold.iter().find(|g| g.territory_id == "br-pe-absorbed").unwrap();
    assert!(g_abs.trajectory_absorbed, "retrospective diagnose still records absorption");
    let c_abs = Level1Cue::unpack(g_abs.level1_packed_byte).unwrap();
    assert_eq!(c_abs.binding_axis, BindingAxisTag::Vital);
    assert_eq!(c_abs.regime, RegimeTag::InwardAction);
    assert!(
        !c_abs.algedonic,
        "core::step must stay separated from retrospective diagnose::trajectory_absorbed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn pncp_uncollected_paid_zero_does_not_collapse_kairos_to_zero() {
    let dir = std::env::temp_dir().join(format!("capiba_iceberg_c2b_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cat = FileIcebergCatalog::new(dir.clone());

    cat.append_silver_rows(
        SilverTable::OfficialIndicators,
        "PE",
        2025,
        &[SilverRow::OfficialIndicator {
            territory_id: String::from("br-pe-pncp0"),
            uf: String::from("PE"),
            valid_year: 2025,
            recorded_at: String::from("2025-12-31T00:00:00Z"),
            s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
            s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(820_000)),
            s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(860_000)),
            theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
            reserve_i64: 100,
            reserve_known: true,
            is_provisional: false,
            reference_period: None,
            population_n: Some(50_000),
            n_obs: 5,
            absorbed: false,
            theta_basin_source: None,
            source_payload_sha256: String::from("h-ind"),
        }],
        "prov-c2b-1",
    )
    .await
    .unwrap();
    cat.append_silver_rows(
        SilverTable::BudgetLoaSiconfi,
        "PE",
        2025,
        &[SilverRow::BudgetLoa {
            territory_id: String::from("br-pe-pncp0"),
            uf: String::from("PE"),
            fiscal_year: 2025,
            recorded_at: String::from("2025-12-31T00:00:00Z"),
            authorized_cents: 1_000_000,
            committed_cents: 900_000,
            liquidated_cents: 860_000,
            paid_cents: 860_000,
            codd_tag: 0,
            source_payload_sha256: String::from("h-loa"),
        }],
        "prov-c2b-2",
    )
    .await
    .unwrap();
    cat.append_silver_rows(
        SilverTable::ContractsPncp,
        "PE",
        2025,
        &[SilverRow::ContractPncp {
            contract_id: String::from("ct-1"),
            territory_id: String::from("br-pe-pncp0"),
            uf: String::from("PE"),
            signed_year: 2025,
            recorded_at: String::from("2025-06-01T00:00:00Z"),
            contractor_cnpj: String::from("11111111000111"),
            authority_unit_id: String::from("pref"),
            loa_domain_code: String::from("educacao"),
            initial_cents: 500_000,
            amendments_cents: 0,
            paid_cents: 0, // PNCP without payment collection
            source_payload_sha256: String::from("h-ct"),
        }],
        "prov-c2b-3",
    )
    .await
    .unwrap();
    cat.append_silver_rows(
        SilverTable::CivicEventsPublic,
        "PE",
        2025,
        &[SilverRow::CivicEventPublic {
            event_id: String::from("ev-1"),
            territory_id: String::from("br-pe-pncp0"),
            uf: String::from("PE"),
            valid_year: 2025,
            recorded_at: String::from("2025-07-01T00:00:00Z"),
            favorable_ppm: 900_000,
            unfavorable_ppm: 50_000,
            field_delivery_ppm: Some(900_000),
            source_payload_sha256: String::from("h-ev"),
        }],
        "prov-c2b-4",
    )
    .await
    .unwrap();

    let gold = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
    assert_eq!(gold.len(), 1);
    assert_eq!(gold[0].bitemporal_ex_ante_ppm, Some(860_000));
    assert_eq!(gold[0].bitemporal_kairos_ppm, None);
    assert_eq!(gold[0].bitemporal_responsibility_ppm, None);
    assert_eq!(gold[0].s_gov_ppm, Some(860_000));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bitemporal_ex_ante_uses_rreo_liquidated_fallback_and_ignores_provisional_codd() {
    let dir = std::env::temp_dir().join(format!("capiba_iceberg_3c1_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cat = FileIcebergCatalog::new(dir.clone());

    cat.append_silver_rows(
        SilverTable::OfficialIndicators,
        "PE",
        2025,
        &[SilverRow::OfficialIndicator {
            territory_id: String::from("br-pe-rreo"),
            uf: String::from("PE"),
            valid_year: 2025,
            recorded_at: String::from("2025-12-31T00:00:00Z"),
            s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
            s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(820_000)),
            s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(860_000)),
            theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
            reserve_i64: 100,
            reserve_known: true,
            is_provisional: false,
            reference_period: None,
            population_n: Some(50_000),
            n_obs: 5,
            absorbed: false,
            theta_basin_source: None,
            source_payload_sha256: String::from("h-ind"),
        }],
        "prov-3c1-1",
    )
    .await
    .unwrap();
    // Sealed 2025 RREO (`paid = 0, liquidated = 860k`, `codd_tag = 0`) + ignored provisional row (`codd_tag = 1`)
    cat.append_silver_rows(
        SilverTable::BudgetLoaSiconfi,
        "PE",
        2025,
        &[
            SilverRow::BudgetLoa {
                territory_id: String::from("br-pe-rreo"),
                uf: String::from("PE"),
                fiscal_year: 2025,
                recorded_at: String::from("2025-12-31T00:00:00Z"),
                authorized_cents: 1_000_000,
                committed_cents: 900_000,
                liquidated_cents: 860_000,
                paid_cents: 0,
                codd_tag: 0,
                source_payload_sha256: String::from("h-loa"),
            },
            SilverRow::BudgetLoa {
                territory_id: String::from("br-pe-rreo"),
                uf: String::from("PE"),
                fiscal_year: 2025,
                recorded_at: String::from("2025-03-01T00:00:00Z"),
                authorized_cents: 1_000_000,
                committed_cents: 100_000,
                liquidated_cents: 50_000,
                paid_cents: 0,
                codd_tag: 1,
                source_payload_sha256: String::from("h-loa-prov"),
            },
        ],
        "prov-3c1-2",
    )
    .await
    .unwrap();
    cat.append_silver_rows(
        SilverTable::ContractsPncp,
        "PE",
        2025,
        &[SilverRow::ContractPncp {
            contract_id: String::from("ct-paid"),
            territory_id: String::from("br-pe-rreo"),
            uf: String::from("PE"),
            signed_year: 2025,
            recorded_at: String::from("2025-06-01T00:00:00Z"),
            contractor_cnpj: String::from("11111111000111"),
            authority_unit_id: String::from("pref"),
            loa_domain_code: String::from("educacao"),
            initial_cents: 500_000,
            amendments_cents: 0,
            paid_cents: 430_000,
            source_payload_sha256: String::from("h-ct"),
        }],
        "prov-3c1-3",
    )
    .await
    .unwrap();
    cat.append_silver_rows(
        SilverTable::CivicEventsPublic,
        "PE",
        2025,
        &[SilverRow::CivicEventPublic {
            event_id: String::from("ev-1"),
            territory_id: String::from("br-pe-rreo"),
            uf: String::from("PE"),
            valid_year: 2025,
            recorded_at: String::from("2025-07-01T00:00:00Z"),
            favorable_ppm: 900_000,
            unfavorable_ppm: 50_000,
            field_delivery_ppm: Some(900_000),
            source_payload_sha256: String::from("h-ev"),
        }],
        "prov-3c1-4",
    )
    .await
    .unwrap();

    let gold = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
    assert_eq!(gold.len(), 1);
    assert_eq!(gold[0].bitemporal_ex_ante_ppm, Some(860_000));
    assert_eq!(gold[0].bitemporal_kairos_ppm, Some(860_000));
    assert_eq!(gold[0].bitemporal_ex_post_ppm, Some(900_000));
    assert_eq!(gold[0].bitemporal_responsibility_ppm, Some(860_000));
    assert_eq!(gold[0].bitemporal_binding_phase, None);
    assert_eq!(gold[0].s_gov_ppm, Some(860_000));
    assert!(!gold[0].is_provisional);
    assert_eq!(gold[0].population_n, Some(50_000));
    assert_eq!(gold[0].n_obs, Some(5));

    // Bitemporality (`DEC-079`): rejects `recorded_at < valid_year` and preserves sealed vintage over non-collapsed preliminary vintage
    let backdated = cat
        .append_silver_rows(
            SilverTable::OfficialIndicators,
            "PE",
            2026,
            &[SilverRow::OfficialIndicator {
                territory_id: String::from("br-pe-bitemp"),
                uf: String::from("PE"),
                valid_year: 2026,
                recorded_at: String::from("2025-12-31T00:00:00Z"),
                s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                reserve_i64: 100,
                reserve_known: true,
                is_provisional: false,
                reference_period: None,
                population_n: Some(50_000),
                n_obs: 3,
                absorbed: false,
                theta_basin_source: None,
                source_payload_sha256: String::from("h-bad"),
            }],
            "prov-bad",
        )
        .await;
    assert!(backdated.is_err());

    cat.append_silver_rows(
        SilverTable::OfficialIndicators,
        "PE",
        2025,
        &[
            SilverRow::OfficialIndicator {
                territory_id: String::from("br-pe-bitemp"),
                uf: String::from("PE"),
                valid_year: 2025,
                recorded_at: String::from("2026-01-10T00:00:00Z"),
                s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(820_000)),
                s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(840_000)),
                s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(810_000)),
                theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(850_000)),
                reserve_i64: 500,
                reserve_known: true,
                is_provisional: false,
                reference_period: Some(String::from("2025")),
                population_n: Some(50_000),
                n_obs: 4,
                absorbed: false,
                theta_basin_source: None,
                source_payload_sha256: String::from("h-sealed"),
            },
            SilverRow::OfficialIndicator {
                territory_id: String::from("br-pe-bitemp"),
                uf: String::from("PE"),
                valid_year: 2026,
                recorded_at: String::from("2026-06-01T00:00:00Z"),
                s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(780_000)),
                s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(770_000)),
                s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(760_000)),
                theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(790_000)),
                reserve_i64: 400,
                reserve_known: true,
                is_provisional: true,
                reference_period: Some(String::from("2026-B1")),
                population_n: Some(50_000),
                n_obs: 1,
                absorbed: false,
                theta_basin_source: None,
                source_payload_sha256: String::from("h-prov-ok"),
            },
        ],
        "prov-bitemp",
    )
    .await
    .unwrap();
    let gold_bi = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
    let bi = gold_bi
        .iter()
        .find(|r| r.territory_id == "br-pe-bitemp")
        .expect("bitemp gold");
    assert_eq!(bi.valid_year, 2025);
    assert!(!bi.is_provisional);
    assert_eq!(bi.population_n, Some(50_000));
    assert_eq!(bi.n_obs, Some(4));

    // Longitudinal trajectory ignores provisional LOA (codd_tag=1) and PNCP A-mark (paid=0)
    let traj = cat.load_territory_trajectory_sync("br-pe-rreo", 2024, 2026);
    let traj = traj.expect("traj");
    assert_eq!(traj.points.len(), 1);
    assert_eq!(traj.points[0].bitemporal_ex_ante_ppm, Some(860_000));
    assert_eq!(traj.points[0].bitemporal_kairos_ppm, Some(860_000));

    let backdated_overwrite = cat.overwrite_silver_partitions_sync(
        SilverTable::OfficialIndicators,
        &[(
            (String::from("PE"), 2026),
            vec![SilverRow::OfficialIndicator {
                territory_id: String::from("br-pe-bitemp"),
                uf: String::from("PE"),
                valid_year: 2026,
                recorded_at: String::from("2025-12-31T00:00:00Z"),
                s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                reserve_i64: 100,
                reserve_known: true,
                is_provisional: false,
                reference_period: None,
                population_n: Some(50_000),
                n_obs: 3,
                absorbed: false,
                theta_basin_source: None,
                source_payload_sha256: String::from("h-bad-ow"),
            }],
        )],
        "prov-bad-ow",
    );
    assert!(backdated_overwrite.is_err());
    let dec_contract_ok = cat.overwrite_silver_partitions_sync(
        SilverTable::ContractsPncp,
        &[(
            (String::from("PE"), 2026),
            vec![SilverRow::ContractPncp {
                contract_id: String::from("ct-dec"),
                territory_id: String::from("br-pe-bitemp"),
                uf: String::from("PE"),
                signed_year: 2026,
                recorded_at: String::from("2025-12-20T00:00:00Z"),
                contractor_cnpj: String::from("11111111000111"),
                authority_unit_id: String::from("pref"),
                loa_domain_code: String::from("saude"),
                initial_cents: 500_000,
                amendments_cents: 0,
                paid_cents: 0,
                source_payload_sha256: String::from("h-dec"),
            }],
        )],
        "prov-dec-ct",
    );
    assert!(dec_contract_ok.is_ok());

    // `CAP-47-2` + `DEC-088`: negative liquidity preserved (without `.max(0)`) and diagnostic tail risk without AlgedonicHalt
    cat.overwrite_silver_partitions_sync(
        SilverTable::OfficialIndicators,
        &[
            (
                (String::from("PE"), 2020),
                vec![SilverRow::OfficialIndicator {
                    territory_id: String::from("br-pe-gap"),
                    uf: String::from("PE"),
                    valid_year: 2020,
                    recorded_at: String::from("2021-02-01T00:00:00Z"),
                    s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    reserve_i64: 1_000_000,
                    reserve_known: true,
                    is_provisional: false,
                    reference_period: None,
                    population_n: Some(25_000),
                    n_obs: 3,
                    absorbed: false,
                    theta_basin_source: None,
                    source_payload_sha256: String::from("h-gap-20"),
                }],
            ),
            (
                (String::from("PE"), 2022),
                vec![SilverRow::OfficialIndicator {
                    territory_id: String::from("br-pe-tail"),
                    uf: String::from("PE"),
                    valid_year: 2022,
                    recorded_at: String::from("2023-02-01T00:00:00Z"),
                    s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    reserve_i64: 1_000_000,
                    reserve_known: true,
                    is_provisional: false,
                    reference_period: None,
                    population_n: Some(30_000),
                    n_obs: 3,
                    absorbed: false,
                    theta_basin_source: None,
                    source_payload_sha256: String::from("h-tail-22"),
                }],
            ),
            (
                (String::from("PE"), 2023),
                vec![SilverRow::OfficialIndicator {
                    territory_id: String::from("br-pe-tail"),
                    uf: String::from("PE"),
                    valid_year: 2023,
                    recorded_at: String::from("2024-02-01T00:00:00Z"),
                    s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                    reserve_i64: 400_000,
                    reserve_known: true,
                    is_provisional: false,
                    reference_period: None,
                    population_n: Some(30_000),
                    n_obs: 3,
                    absorbed: false,
                    theta_basin_source: None,
                    source_payload_sha256: String::from("h-tail-23"),
                }],
            ),
            (
                (String::from("PE"), 2024),
                vec![
                    SilverRow::OfficialIndicator {
                        territory_id: String::from("br-pe-tail"),
                        uf: String::from("PE"),
                        valid_year: 2024,
                        recorded_at: String::from("2025-02-01T00:00:00Z"),
                        s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                        s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                        s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                        theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                        reserve_i64: 500_000,
                        reserve_known: true,
                        is_provisional: false,
                        reference_period: None,
                        population_n: Some(30_000),
                        n_obs: 3,
                        absorbed: false,
                        theta_basin_source: None,
                        source_payload_sha256: String::from("h-tail-24"),
                    },
                    SilverRow::OfficialIndicator {
                        territory_id: String::from("br-pe-neg"),
                        uf: String::from("PE"),
                        valid_year: 2024,
                        recorded_at: String::from("2025-02-01T00:00:00Z"),
                        s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                        s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                        s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                        theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                        reserve_i64: -500,
                        reserve_known: true,
                        is_provisional: false,
                        reference_period: None,
                        population_n: Some(25_000),
                        n_obs: 3,
                        absorbed: false,
                        theta_basin_source: None,
                        source_payload_sha256: String::from("h-neg-24"),
                    },
                    SilverRow::OfficialIndicator {
                        territory_id: String::from("br-pe-gap"),
                        uf: String::from("PE"),
                        valid_year: 2024,
                        recorded_at: String::from("2025-02-01T00:00:00Z"),
                        s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                        s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                        s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                        theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
                        reserve_i64: 400_000,
                        reserve_known: true,
                        is_provisional: false,
                        reference_period: None,
                        population_n: Some(25_000),
                        n_obs: 3,
                        absorbed: false,
                        theta_basin_source: None,
                        source_payload_sha256: String::from("h-gap-24"),
                    },
                ],
            ),
        ],
        "prov-tail-neg",
    )
    .unwrap();
    let gold_tail = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
    let t_risk = gold_tail
        .iter()
        .find(|r| r.territory_id == "br-pe-tail")
        .expect("tail gold");
    assert_eq!(t_risk.reserve_brl, Some(500_000));
    assert!(!t_risk.fiscal_liquidity_deficit);
    assert!(t_risk.liquidity_tail_ruin_risk);
    assert!(!t_risk.trajectory_absorbed);

    let t_neg = gold_tail
        .iter()
        .find(|r| r.territory_id == "br-pe-neg")
        .expect("neg gold");
    assert_eq!(t_neg.reserve_brl, Some(-500));
    assert!(t_neg.fiscal_liquidity_deficit);
    assert!(!t_neg.liquidity_tail_ruin_risk);
    assert!(!t_neg.trajectory_absorbed);
    let neg_traj = cat
        .load_territory_trajectory_sync("br-pe-neg", 2024, 2024)
        .expect("neg traj");
    assert_eq!(neg_traj.terminal_reserve_i64, Some(-500));
    assert!(!neg_traj.absorbed);

    // Multi-year hiatus 2020 -> 2024 without intermediate fiscal year does not become max_yoy_drop (`P2-4B2`)
    let t_gap = gold_tail
        .iter()
        .find(|r| r.territory_id == "br-pe-gap")
        .expect("gap gold");
    assert_eq!(t_gap.reserve_brl, Some(400_000));
    assert!(!t_gap.liquidity_tail_ruin_risk);
    assert_eq!(t_gap.trajectory_hiatus_years, 3);
    assert_eq!(t_gap.reserve_history_years_n, 2);

    // DEC-138: bitemporal cutoff `t_cut` excludes later revisions (`recorded_at > t_cut`) in Gold replay.
    let as_of_2024 = cat
        .compute_gold_snapshots_sync_as_of(None, Some("PE"), Some("2024-12-31T23:59:59Z"))
        .unwrap();
    assert!(
        !as_of_2024.iter().any(|r| r.territory_id == "br-pe-neg"),
        "br-pe-neg (recorded_at 2025-02-01) must not exist at t_cut 2024-12-31"
    );
    let t_tail_2024 = as_of_2024
        .iter()
        .find(|r| r.territory_id == "br-pe-tail")
        .expect("br-pe-tail present via vintages up to 2023");
    assert_eq!(t_tail_2024.valid_year, 2023);
    assert_eq!(t_tail_2024.reserve_brl, Some(400_000));

    let as_of_before = cat
        .compute_gold_snapshots_sync_as_of(None, Some("PE"), Some("2020-01-01T00:00:00Z"))
        .unwrap();
    assert!(
        as_of_before.is_empty(),
        "replay prior to all Silver rows (`recorded_at >= 2021-02-01`) must be empty"
    );

    let dir_src = std::env::temp_dir().join(format!(
        "capiba_iceberg_theta_src_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir_src);
    let cat_src = FileIcebergCatalog::new(dir_src.clone());
    cat_src
        .overwrite_silver_partitions_sync(
            SilverTable::OfficialIndicators,
            &[
                (
                    (String::from("PE"), 2023),
                    vec![
                        SilverRow::OfficialIndicator {
                            territory_id: String::from("br-pe-homog"),
                            uf: String::from("PE"),
                            valid_year: 2023,
                            recorded_at: String::from("2024-01-01T00:00:00Z"),
                            s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(700_000)),
                            s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(750_000)),
                            s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(720_000)),
                            theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(650_000)),
                            reserve_i64: 1_000,
                            reserve_known: true,
                            is_provisional: false,
                            reference_period: None,
                            population_n: None,
                            n_obs: 3,
                            absorbed: false,
                            theta_basin_source: Some(String::from("direct_environmental")),
                            source_payload_sha256: String::from("aa"),
                        },
                        SilverRow::OfficialIndicator {
                            territory_id: String::from("br-pe-mixed"),
                            uf: String::from("PE"),
                            valid_year: 2023,
                            recorded_at: String::from("2024-01-01T00:00:00Z"),
                            s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(700_000)),
                            s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(750_000)),
                            s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(720_000)),
                            theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(600_000)),
                            reserve_i64: 1_000,
                            reserve_known: true,
                            is_provisional: false,
                            reference_period: None,
                            population_n: None,
                            n_obs: 3,
                            absorbed: false,
                            theta_basin_source: Some(String::from("uf_sanitation_proxy_as_of_2022")),
                            source_payload_sha256: String::from("cc"),
                        },
                    ],
                ),
                (
                    (String::from("PE"), 2024),
                    vec![
                        SilverRow::OfficialIndicator {
                            territory_id: String::from("br-pe-homog"),
                            uf: String::from("PE"),
                            valid_year: 2024,
                            recorded_at: String::from("2025-01-01T00:00:00Z"),
                            s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(710_000)),
                            s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(760_000)),
                            s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(730_000)),
                            theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(640_000)),
                            reserve_i64: 1_100,
                            reserve_known: true,
                            is_provisional: false,
                            reference_period: None,
                            population_n: None,
                            n_obs: 3,
                            absorbed: false,
                            theta_basin_source: Some(String::from("direct_environmental")),
                            source_payload_sha256: String::from("bb"),
                        },
                        SilverRow::OfficialIndicator {
                            territory_id: String::from("br-pe-mixed"),
                            uf: String::from("PE"),
                            valid_year: 2024,
                            recorded_at: String::from("2025-01-01T00:00:00Z"),
                            s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(710_000)),
                            s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(760_000)),
                            s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(730_000)),
                            theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(500_000)),
                            reserve_i64: 1_100,
                            reserve_known: true,
                            is_provisional: false,
                            reference_period: None,
                            population_n: None,
                            n_obs: 3,
                            absorbed: false,
                            theta_basin_source: Some(String::from("direct_environmental")),
                            source_payload_sha256: String::from("dd"),
                        },
                    ],
                ),
            ],
            "prov-theta-src",
        )
        .unwrap();

    let homog_traj = cat_src
        .load_territory_trajectory_sync("br-pe-homog", 2020, 2030)
        .unwrap();
    assert_eq!(homog_traj.theta_basin_source.as_deref(), Some("direct_environmental"));
    assert_eq!(homog_traj.points[0].theta_basin_source.as_deref(), Some("direct_environmental"));

    let mixed_traj = cat_src
        .load_territory_trajectory_sync("br-pe-mixed", 2020, 2030)
        .unwrap();
    assert_eq!(mixed_traj.theta_basin_source.as_deref(), Some("mixed"));
    assert_eq!(mixed_traj.points[0].theta_basin_source.as_deref(), Some("uf_sanitation_proxy_as_of_2022"));
    assert_eq!(mixed_traj.points[1].theta_basin_source.as_deref(), Some("direct_environmental"));

    let _ = std::fs::remove_dir_all(&dir_src);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gold_lpa2v_uses_only_latest_year_window() {
    let dir = std::env::temp_dir().join(format!("capiba_iceberg_lpa_yr_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cat = FileIcebergCatalog::new(dir.clone());

    cat.append_silver_rows(
        SilverTable::OfficialIndicators,
        "PE",
        2025,
        &[SilverRow::OfficialIndicator {
            territory_id: String::from("br-pe-lpa-yr"),
            uf: String::from("PE"),
            valid_year: 2025,
            recorded_at: String::from("2025-12-31T00:00:00Z"),
            s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
            s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
            s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
            theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
            reserve_i64: 100,
            reserve_known: true,
            is_provisional: false,
            reference_period: None,
            population_n: Some(50_000),
            n_obs: 3,
            absorbed: false,
            theta_basin_source: None,
            source_payload_sha256: String::from("h-ind-2025"),
        }],
        "prov-lpa-1",
    )
    .await
    .unwrap();

    // Stale 2021 contradictory event must NOT bleed into 2025 LPA2v snapshot
    cat.append_silver_rows(
        SilverTable::CivicEventsPublic,
        "PE",
        2021,
        &[SilverRow::CivicEventPublic {
            event_id: String::from("ev-2021-stale"),
            territory_id: String::from("br-pe-lpa-yr"),
            uf: String::from("PE"),
            valid_year: 2021,
            recorded_at: String::from("2021-12-31T00:00:00Z"),
            favorable_ppm: 900_000,
            unfavorable_ppm: 900_000,
            field_delivery_ppm: Some(200_000),
            source_payload_sha256: String::from("h-ev-2021"),
        }],
        "prov-lpa-2",
    )
    .await
    .unwrap();

    cat.append_silver_rows(
        SilverTable::CivicEventsPublic,
        "PE",
        2025,
        &[SilverRow::CivicEventPublic {
            event_id: String::from("ev-2025-clean"),
            territory_id: String::from("br-pe-lpa-yr"),
            uf: String::from("PE"),
            valid_year: 2025,
            recorded_at: String::from("2025-12-31T00:00:00Z"),
            favorable_ppm: 850_000,
            unfavorable_ppm: 50_000,
            field_delivery_ppm: Some(900_000),
            source_payload_sha256: String::from("h-ev-2025"),
        }],
        "prov-lpa-3",
    )
    .await
    .unwrap();

    let gold = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
    assert_eq!(gold.len(), 1);
    assert!(!gold[0].lpa_overdetermined);
    assert_eq!(gold[0].lpa_contradiction_ppm, -100_000);

    // Adding an opposing event in 2025 must aggregate without `(max, max)` artificial saturation
    cat.append_silver_rows(
        SilverTable::CivicEventsPublic,
        "PE",
        2025,
        &[SilverRow::CivicEventPublic {
            event_id: String::from("ev-2025-adverse"),
            territory_id: String::from("br-pe-lpa-yr"),
            uf: String::from("PE"),
            valid_year: 2025,
            recorded_at: String::from("2025-12-31T00:00:00Z"),
            favorable_ppm: 150_000,
            unfavorable_ppm: 850_000,
            field_delivery_ppm: Some(150_000),
            source_payload_sha256: String::from("h-ev-2025-2"),
        }],
        "prov-lpa-4",
    )
    .await
    .unwrap();
    let gold_multi = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
    assert_eq!(gold_multi[0].lpa_mu_ppm, 500_000);
    assert_eq!(gold_multi[0].lpa_lambda_ppm, 450_000);
    assert!(!gold_multi[0].lpa_overdetermined);
    assert_eq!(gold_multi[0].lpa_contradiction_ppm, -50_000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn consortium_contracts_and_rollups_isolate_to_consortium_scope_and_interstate_br_uf() {
    let dir = std::env::temp_dir().join(format!(
        "capiba_iceberg_consortium_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let cat = FileIcebergCatalog::new(dir.clone());

    // Leaf municipality in PE
    cat.append_silver_rows(
        SilverTable::OfficialIndicators,
        "PE",
        2025,
        &[SilverRow::OfficialIndicator {
            territory_id: String::from("br-pe-petrolina"),
            uf: String::from("PE"),
            valid_year: 2025,
            recorded_at: String::from("2025-12-31T00:00:00Z"),
            s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(800_000)),
            s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(780_000)),
            s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(810_000)),
            theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(750_000)),
            reserve_i64: 100,
            reserve_known: true,
            is_provisional: false,
            reference_period: None,
            population_n: Some(380_000),
            n_obs: 5,
            absorbed: false,
            theta_basin_source: None,
            source_payload_sha256: String::from("h-petrolina"),
        }],
        "prov-cons-1",
    )
    .await
    .unwrap();

    // Leaf municipality in BA
    cat.append_silver_rows(
        SilverTable::OfficialIndicators,
        "BA",
        2025,
        &[SilverRow::OfficialIndicator {
            territory_id: String::from("br-ba-juazeiro"),
            uf: String::from("BA"),
            valid_year: 2025,
            recorded_at: String::from("2025-12-31T00:00:00Z"),
            s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(760_000)),
            s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(700_000)),
            s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(740_000)),
            theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(700_000)),
            reserve_i64: 100,
            reserve_known: true,
            is_provisional: false,
            reference_period: None,
            population_n: Some(230_000),
            n_obs: 5,
            absorbed: false,
            theta_basin_source: None,
            source_payload_sha256: String::from("h-juazeiro"),
        }],
        "prov-cons-2",
    )
    .await
    .unwrap();

    // Interstate consortium with contracts spanning PE and BA (must isolate to territory_scope='consortium' & uf='BR')
    cat.append_silver_rows(
        SilverTable::ContractsPncp,
        "PE",
        2025,
        &[
            SilverRow::ContractPncp {
                contract_id: String::from("ct-cons-1"),
                territory_id: String::from("ter_cons_sao_francisco"),
                uf: String::from("PE"),
                signed_year: 2025,
                recorded_at: String::from("2025-12-31T00:00:00Z"),
                contractor_cnpj: String::from("12345678000199"),
                authority_unit_id: String::from("consortium-sf"),
                loa_domain_code: String::from("saude"),
                initial_cents: 1_000_000,
                amendments_cents: 0,
                paid_cents: 800_000,
                source_payload_sha256: String::from("h-cons-1"),
            },
            // Consortium contract tagged to leaf territory_id must not pollute leaf municipality snapshot
            SilverRow::ContractPncp {
                contract_id: String::from("ct-cons-leaf-leak"),
                territory_id: String::from("br-pe-petrolina"),
                uf: String::from("PE"),
                signed_year: 2025,
                recorded_at: String::from("2025-12-31T00:00:00Z"),
                contractor_cnpj: String::from("12345678000199"),
                authority_unit_id: String::from("consortium-sf"),
                loa_domain_code: String::from("saude"),
                initial_cents: 5_000_000,
                amendments_cents: 0,
                paid_cents: 100_000,
                source_payload_sha256: String::from("h-cons-leak"),
            },
        ],
        "prov-cons-3",
    )
    .await
    .unwrap();

    cat.append_silver_rows(
        SilverTable::ContractsPncp,
        "BA",
        2025,
        &[SilverRow::ContractPncp {
            contract_id: String::from("ct-cons-2"),
            territory_id: String::from("ter_cons_sao_francisco"),
            uf: String::from("BA"),
            signed_year: 2025,
            recorded_at: String::from("2025-12-31T00:00:00Z"),
            contractor_cnpj: String::from("98765432000111"),
            authority_unit_id: String::from("consortium-sf"),
            loa_domain_code: String::from("saude"),
            initial_cents: 2_000_000,
            amendments_cents: 0,
            paid_cents: 1_000_000,
            source_payload_sha256: String::from("h-cons-2"),
        }],
        "prov-cons-4",
    )
    .await
    .unwrap();

    // Filtering by UF=PE must NOT include the interstate consortium (`uf=BR`)
    let pe_snaps = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
    assert_eq!(pe_snaps.len(), 1);
    assert_eq!(pe_snaps[0].territory_id, "br-pe-petrolina");
    assert_eq!(pe_snaps[0].territory_scope, TERRITORY_SCOPE_MUNICIPALITY);
    assert_eq!(pe_snaps[0].bitemporal_kairos_ppm, None);

    // Unfiltered snapshots isolate consortium in territory_scope='consortium' and uf='BR'
    let all_snaps = cat.compute_gold_snapshots(None, None).await.unwrap();
    let cons_snap = all_snaps
        .iter()
        .find(|s| s.territory_id == "ter_cons_sao_francisco")
        .expect("consortium snapshot");
    assert_eq!(cons_snap.territory_scope, TERRITORY_SCOPE_CONSORTIUM);
    assert_eq!(cons_snap.uf, "BR");

    let rollups = cat
        .compute_gold_regional_rollups_from_silver(
            "munic_consortia",
            &[
                (
                    String::from("ter_cons_sao_francisco"),
                    String::from("intermunicipal_consortium"),
                    vec![
                        String::from("br-pe-petrolina"),
                        String::from("br-ba-juazeiro"),
                    ],
                ),
                (
                    String::from("ter_reg_ride_sf"),
                    String::from("metropolitan_region"),
                    vec![
                        String::from("br-pe-petrolina"),
                        String::from("br-ba-juazeiro"),
                    ],
                ),
            ],
            None,
        )
        .unwrap();
    assert_eq!(rollups.len(), 2);
    let cons_rollup = rollups
        .iter()
        .find(|r| r.territory_id == "ter_cons_sao_francisco")
        .unwrap();
    assert_eq!(cons_rollup.territory_scope, TERRITORY_SCOPE_CONSORTIUM);
    assert_eq!(cons_rollup.uf, "BR");
    assert_eq!(cons_rollup.consortium_contract_total_cents, 3_000_000);
    assert_eq!(cons_rollup.consortium_contract_paid_cents, 1_800_000);
    assert_eq!(cons_rollup.consortium_contracts_count, 2);
    assert_eq!(cons_rollup.lpa2v_mu, 740_000);
    assert_eq!(cons_rollup.lpa2v_lambda, 150_000);
    assert_ne!(cons_rollup.level1_packed_byte, 0);
    let cons_cue = Level1Cue::unpack(cons_rollup.level1_packed_byte).unwrap();
    assert_eq!(cons_cue.regime, RegimeTag::ReversibleFractionalProbe);
    assert_eq!(cons_cue.binding_axis, BindingAxisTag::Vital);

    let reg_rollup = rollups
        .iter()
        .find(|r| r.territory_id == "ter_reg_ride_sf")
        .unwrap();
    assert_eq!(reg_rollup.territory_scope, TERRITORY_SCOPE_REGION);
    assert_eq!(reg_rollup.consortium_contracts_count, 0);
    assert_eq!(reg_rollup.lpa2v_lambda, 150_000);
    let reg_cue = Level1Cue::unpack(reg_rollup.level1_packed_byte).unwrap();
    assert_eq!(reg_cue.regime, RegimeTag::ReversibleFractionalProbe);
    assert_eq!(reg_cue.binding_axis, BindingAxisTag::Vital);

    let _ = std::fs::remove_dir_all(&dir);
}
