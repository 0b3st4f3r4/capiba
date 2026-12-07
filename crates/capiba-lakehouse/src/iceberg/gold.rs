//! Gold layer territory snapshot materialization (`compute_gold_snapshots_sync*` and `save_gold_snapshots_json`).

use std::collections::{BTreeMap, BTreeSet};

use capiba_core::sha256::sha256_hex;
use capiba_stoch::core::{
    self as stoch_core, Axis as StochAxis, SCALE, Score as StochScore,
    StepReading as StochStepReading, Trajectory as StochTrajectory,
};
use capiba_stoch::disclosure::{BindingAxisTag, CoddStatusTag, Level1Cue, RegimeTag};
use capiba_stoch::math::CoddValue;
use capiba_stoch::math::governance::Bitemporal;
use capiba_stoch::math::paraconsistent::AnnotatedEvidence;

use crate::error::LakehouseResult;

use super::{
    CoddMetricCell, FileIcebergCatalog, GoldTerritorySnapshot, SilverRow, SilverTable,
    bitemporal_phase_name, cell_opt, effective_loa_paid_cents, ratio_ppm_i64, score_opt,
};

impl FileIcebergCatalog {
    pub fn compute_gold_snapshots_sync(
        &self,
        as_of_snapshot_id: Option<i64>,
        uf_filter: Option<&str>,
    ) -> LakehouseResult<Vec<GoldTerritorySnapshot>> {
        self.compute_gold_snapshots_sync_as_of(as_of_snapshot_id, uf_filter, None)
    }

    /// Recomputes Gold snapshots with optional bitemporal cutoff `recorded_at <= t_cut` (`Ch. 88`, `DEC-138`).
    pub fn compute_gold_snapshots_sync_as_of(
        &self,
        as_of_snapshot_id: Option<i64>,
        uf_filter: Option<&str>,
        as_of_recorded_at: Option<&str>,
    ) -> LakehouseResult<Vec<GoldTerritorySnapshot>> {
        let (ind_snap, mut ind_rows) =
            self.read_table_rows(SilverTable::OfficialIndicators, as_of_snapshot_id)?;
        let (_loa_snap, mut loa_rows) =
            self.read_table_rows(SilverTable::BudgetLoaSiconfi, as_of_snapshot_id)?;
        let (_ctr_snap, mut ctr_rows) =
            self.read_table_rows(SilverTable::ContractsPncp, as_of_snapshot_id)?;
        let (_ev_snap, mut ev_rows) =
            self.read_table_rows(SilverTable::CivicEventsPublic, as_of_snapshot_id)?;

        if let Some(t_cut) = as_of_recorded_at.map(str::trim).filter(|s| !s.is_empty()) {
            ind_rows.retain(|r| r.recorded_at() <= t_cut);
            loa_rows.retain(|r| r.recorded_at() <= t_cut);
            ctr_rows.retain(|r| r.recorded_at() <= t_cut);
            ev_rows.retain(|r| r.recorded_at() <= t_cut);
        }

        let uf_norm = uf_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_uppercase());

        let mut territories: BTreeSet<String> = BTreeSet::new();
        for r in ind_rows
            .iter()
            .chain(loa_rows.iter())
            .chain(ctr_rows.iter())
            .chain(ev_rows.iter())
        {
            if let Some(tid) = r.territory_id() {
                if let Some(ref target_uf) = uf_norm
                    && !r.uf().is_some_and(|u| u.eq_ignore_ascii_case(target_uf))
                {
                    continue;
                }
                territories.insert(tid.to_owned());
            }
        }

        let mut snapshots_out = Vec::new();
        for tid in territories {
            snapshots_out.push(build_territory_gold_snapshot(
                tid,
                ind_snap,
                &ind_rows,
                &loa_rows,
                &ctr_rows,
                &ev_rows,
            ));
        }

        Ok(snapshots_out)
    }

    /// Atomically persists Gold snapshots during ETL (`lakehouse_sync`), keeping
    /// `compute_gold_snapshots_sync` 100% read-only for HTTP routes (`@cross-verifier` P1-2).
    pub fn save_gold_snapshots_json(
        &self,
        snapshots: &[GoldTerritorySnapshot],
    ) -> LakehouseResult<()> {
        let gold_dir = self
            .root_dir
            .join("warehouse")
            .join("capiba")
            .join("gold_territory_stoch_snapshots");
        std::fs::create_dir_all(&gold_dir)?;
        let path = gold_dir.join("latest.json");
        let tmp = gold_dir.join(format!(".latest.{}.json.tmp", std::process::id()));
        std::fs::write(&tmp, serde_json::to_string_pretty(snapshots)?)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }
}

fn build_territory_gold_snapshot(
    tid: String,
    ind_snap: i64,
    ind_rows: &[SilverRow],
    loa_rows: &[SilverRow],
    ctr_rows: &[SilverRow],
    ev_rows: &[SilverRow],
) -> GoldTerritorySnapshot {
    let mut ind_by_year: BTreeMap<i32, &SilverRow> = BTreeMap::new();
    let mut uf_code = String::from("BR");
    let mut input_hashes: Vec<String> = Vec::new();

    for r in ind_rows {
        if let SilverRow::OfficialIndicator {
            territory_id,
            uf,
            valid_year,
            source_payload_sha256,
            ..
        } = r
            && territory_id == &tid
        {
            uf_code = uf.clone();
            ind_by_year.insert(*valid_year, r);
            input_hashes.push(source_payload_sha256.clone());
        }
    }

    let mut loa_by_year: BTreeMap<i32, (i64, i64)> = BTreeMap::new();
    for r in loa_rows {
        if let SilverRow::BudgetLoa {
            territory_id,
            uf,
            fiscal_year,
            authorized_cents,
            liquidated_cents,
            paid_cents,
            codd_tag,
            source_payload_sha256,
            ..
        } = r
            && territory_id == &tid
        {
            if uf_code == "BR" {
                uf_code = uf.clone();
            }
            input_hashes.push(source_payload_sha256.clone());
            if *codd_tag != 0 {
                continue;
            }
            let eff_paid = effective_loa_paid_cents(*paid_cents, *liquidated_cents);
            let e = loa_by_year.entry(*fiscal_year).or_insert((0, 0));
            e.0 = e.0.saturating_add((*authorized_cents).max(0));
            e.1 = e.1.saturating_add(eff_paid.max(0));
        }
    }

    let mut ctr_by_year: BTreeMap<i32, (i64, i64)> = BTreeMap::new();
    for r in ctr_rows {
        if let SilverRow::ContractPncp {
            territory_id,
            uf,
            signed_year,
            initial_cents,
            amendments_cents,
            paid_cents,
            source_payload_sha256,
            ..
        } = r
            && territory_id == &tid
        {
            if uf_code == "BR" {
                uf_code = uf.clone();
            }
            let e = ctr_by_year.entry(*signed_year).or_insert((0, 0));
            e.0 = e.0.saturating_add(initial_cents.saturating_add(*amendments_cents));
            e.1 = e.1.saturating_add(*paid_cents);
            input_hashes.push(source_payload_sha256.clone());
        }
    }

    let mut ev_lpa_by_year: BTreeMap<i32, (i64, i64)> = BTreeMap::new();
    // Conservative (worst-case) per year: min(field_delivery_ppm) prevents dilution of failed critical deliveries (`DEC-024`).
    let mut ev_by_year: BTreeMap<i32, i64> = BTreeMap::new();
    let mut max_ev_year: Option<i32> = None;
    for r in ev_rows {
        if let SilverRow::CivicEventPublic {
            territory_id,
            uf,
            valid_year,
            favorable_ppm,
            unfavorable_ppm,
            field_delivery_ppm,
            source_payload_sha256,
            ..
        } = r
            && territory_id == &tid
        {
            if uf_code == "BR" {
                uf_code = uf.clone();
            }
            let lpa_entry = ev_lpa_by_year.entry(*valid_year).or_insert((0, 0));
            lpa_entry.0 = lpa_entry.0.max((*favorable_ppm).clamp(0, SCALE));
            lpa_entry.1 = lpa_entry.1.max((*unfavorable_ppm).clamp(0, SCALE));
            if let Some(fd) = field_delivery_ppm {
                let clamped = (*fd).clamp(0, SCALE);
                ev_by_year
                    .entry(*valid_year)
                    .and_modify(|cur| *cur = (*cur).min(clamped))
                    .or_insert(clamped);
            }
            max_ev_year = Some(max_ev_year.map_or(*valid_year, |cur| cur.max(*valid_year)));
            input_hashes.push(source_payload_sha256.clone());
        }
    }

    // Select the most recent sealed vintage (`!is_provisional`) when available (`45:251`),
    // while preserving ruin/collapse alerts already present in a newer preliminary vintage.
    let latest_sealed_ind_year = ind_by_year.iter().rev().find_map(|(&yr, row)| match row {
        SilverRow::OfficialIndicator {
            is_provisional: false,
            ..
        } => Some(yr),
        _ => None,
    });
    let latest_ind_year = latest_sealed_ind_year.or_else(|| ind_by_year.keys().next_back().copied());
    let latest_year = latest_ind_year
        .or_else(|| loa_by_year.keys().next_back().copied())
        .or_else(|| ctr_by_year.keys().next_back().copied())
        .or(max_ev_year)
        .unwrap_or(2025);

    // Strict annual window (`DEC-048`): LPA2v considers only events from `latest_year`.
    let (fav_max, unfav_max) = ev_lpa_by_year.get(&latest_year).copied().unwrap_or((0, 0));
    let lpa = AnnotatedEvidence::new(fav_max, unfav_max)
        .unwrap_or_else(|_| AnnotatedEvidence::new(0, 0).expect("zero LPA2v"));
    let ex_post_min = ev_by_year.get(&latest_year).copied();

    // Build longitudinal trajectory for `capiba_stoch::core::diagnose(&Trajectory)`
    let mut steps: Vec<StochStepReading> = Vec::new();
    for row in ind_by_year.values() {
        if let SilverRow::OfficialIndicator {
            s_epi_ppm,
            s_vital_ppm,
            s_gov_ppm,
            theta_basin_ppm,
            reserve_i64,
            absorbed,
            ..
        } = row
        {
            let to_score = |c: CoddMetricCell| -> StochScore {
                match c.to_codd() {
                    CoddValue::Known(v) => StochScore::Present(v.clamp(0, SCALE)),
                    _ => StochScore::Missing,
                }
            };
            steps.push(StochStepReading::new(
                to_score(*s_epi_ppm),
                to_score(*s_vital_ppm),
                to_score(*s_gov_ppm),
                to_score(*theta_basin_ppm),
                *absorbed,
                *reserve_i64,
            ));
        }
    }

    let diag_view = if !steps.is_empty() {
        let traj = StochTrajectory::seal(&steps);
        Some(stoch_core::diagnose(&traj).observe())
    } else {
        None
    };

    // Current snapshot axes reflect the `latest_year` step (no poisoning from prior-year `Score::Missing` in the longitudinal fold).
    let (
        mut s_epi_ppm,
        mut s_vital_ppm,
        mut s_gov_base,
        theta_basin_ppm,
        mut snapshot_is_provisional,
        snapshot_pop_n,
        snapshot_n_obs,
        latest_reserve_brl,
        theta_basin_source,
    ) = match ind_by_year.get(&latest_year) {
        Some(SilverRow::OfficialIndicator {
            s_epi_ppm,
            s_vital_ppm,
            s_gov_ppm,
            theta_basin_ppm,
            reserve_i64,
            reserve_known,
            is_provisional,
            population_n,
            n_obs,
            theta_basin_source,
            ..
        }) => (
            cell_opt(*s_epi_ppm),
            cell_opt(*s_vital_ppm),
            cell_opt(*s_gov_ppm),
            cell_opt(*theta_basin_ppm),
            *is_provisional,
            *population_n,
            Some(*n_obs),
            (*reserve_known).then_some(*reserve_i64),
            theta_basin_source.clone(),
        ),
        _ => (
            diag_view.and_then(|d| score_opt(d.s_epi)),
            diag_view.and_then(|d| score_opt(d.s_vital)),
            diag_view.and_then(|d| score_opt(d.s_gov)),
            diag_view.and_then(|d| score_opt(d.theta_basin)),
            false,
            None,
            None,
            None,
            None,
        ),
    };

    let ind_years_upto: Vec<i32> = ind_by_year.range(..=latest_year).map(|(&yr, _)| yr).collect();
    let hiatus_sum: i64 = ind_years_upto
        .windows(2)
        .map(|w| i64::from(w[1].saturating_sub(w[0]).saturating_sub(1)).max(0))
        .sum();
    let trajectory_hiatus_years = u32::try_from(hiatus_sum).unwrap_or(u32::MAX);
    let fiscal_liquidity_deficit = latest_reserve_brl.is_some_and(|r| r < 0);
    let known_reserves: Vec<(i32, i64)> = ind_by_year
        .range(..=latest_year)
        .filter_map(|(&yr, row)| match row {
            SilverRow::OfficialIndicator {
                reserve_i64,
                reserve_known: true,
                ..
            } => Some((yr, *reserve_i64)),
            _ => None,
        })
        .collect();
    let liquidity_tail_ruin_risk = match (known_reserves.len() >= 2, latest_reserve_brl) {
        (true, Some(latest_res)) => {
            let max_yoy_drop = known_reserves
                .windows(2)
                .filter(|w| w[0].0 + 1 == w[1].0 && w[0].1 > w[1].1)
                .map(|w| w[0].1.saturating_sub(w[1].1))
                .max()
                .unwrap_or(0);
            if max_yoy_drop > 0 {
                capiba_stoch::math::vital::ReserveDynamics::new(0, 0, max_yoy_drop)
                    .ok()
                    .and_then(|dyn_model| {
                        capiba_stoch::math::vital::ruined_by_tail(dyn_model, latest_res, 1).ok()
                    })
                    .unwrap_or(false)
            } else {
                false
            }
        }
        _ => false,
    };

    // Guard `45:251`: if a preliminary vintage newer than the sealed one reports collapse (< 500k), preserve the worst floor without automatic optimism.
    for row in ind_by_year.range((latest_year + 1)..).map(|(_, row)| row) {
        if let SilverRow::OfficialIndicator {
            is_provisional: true,
            s_epi_ppm: pe,
            s_vital_ppm: pv,
            s_gov_ppm: pg,
            ..
        } = row
        {
            let mut triggered_prov = false;
            if let Some(p_val) = cell_opt(*pe)
                && p_val < 500_000
            {
                s_epi_ppm = Some(s_epi_ppm.map_or(p_val, |cur| cur.min(p_val)));
                triggered_prov = true;
            }
            if let Some(p_val) = cell_opt(*pv)
                && p_val < 500_000
            {
                s_vital_ppm = Some(s_vital_ppm.map_or(p_val, |cur| cur.min(p_val)));
                triggered_prov = true;
            }
            if let Some(p_val) = cell_opt(*pg)
                && p_val < 500_000
            {
                s_gov_base = Some(s_gov_base.map_or(p_val, |cur| cur.min(p_val)));
                triggered_prov = true;
            }
            if triggered_prov {
                snapshot_is_provisional = true;
            }
        }
    }
    let trajectory_absorbed = diag_view.is_some_and(|d| d.absorbed);
    let ruin_step = diag_view.and_then(|d| d.ruin_step);

    // Operator III (`governance::Bitemporal`): LOA (ex_ante) x PNCP Contract (kairos) x S3*/Field (ex_post)
    let ex_ante = loa_by_year
        .range(..=latest_year)
        .next_back()
        .and_then(|(_, &(auth, paid))| ratio_ppm_i64(paid, auth));
    // `kairos` only enters when real payment telemetry exists (`paid > 0`); PNCP without
    // payment collection records `paid_value_cents = 0` (`A-mark`) and must not push `s_gov_ppm` to 0.
    let kairos = ctr_by_year
        .get(&latest_year)
        .and_then(|&(tot, paid)| ratio_ppm_i64(paid, tot));
    let bitemporal_parsed = match (ex_ante, kairos, ex_post_min) {
        (Some(a), Some(k), Some(p)) => Bitemporal::new(a, k, p).ok(),
        _ => None,
    };
    let bitemporal_responsibility_ppm = bitemporal_parsed.map(Bitemporal::responsibility);
    let bitemporal_binding_phase = bitemporal_parsed
        .and_then(Bitemporal::binding_phase)
        .map(|phase| String::from(bitemporal_phase_name(phase)));

    // `CAP-49-2` (`DEC-026`): keep `s_gov_ppm` strictly equal to the base institutional coordinate,
    // decoupled from bitemporal responsibility / fiscal execution (separate orthogonal diagnosis).
    let s_gov_ppm = s_gov_base;

    // Derive Level1Cue per `DEC-040(a)` (no retrospective AlgedonicHalt) and `DEC-056` (no 3->7 cloning).
    let vital_floor_breached = s_vital_ppm.is_some_and(|v| v < 500_000);
    let gov_alert = s_gov_ppm.is_some_and(|v| v < 500_000) || lpa.is_overdetermined();
    let missing_any = s_epi_ppm.is_none() || s_vital_ppm.is_none() || s_gov_ppm.is_none();

    let diag_axis_tag = diag_view.and_then(|d| d.binding_axis).map(|a| match a {
        StochAxis::Vital => BindingAxisTag::Vital,
        StochAxis::Governance => BindingAxisTag::Governance,
        StochAxis::Epistemic => BindingAxisTag::Epistemic,
    });
    let present_axes = [
        (BindingAxisTag::Vital, s_vital_ppm),
        (BindingAxisTag::Governance, s_gov_ppm),
        (BindingAxisTag::Epistemic, s_epi_ppm),
    ];
    let min_present = present_axes.iter().filter_map(|&(_, v)| v).min();
    let min_axis = min_present.and_then(|m| {
        let tied: Vec<BindingAxisTag> = present_axes
            .iter()
            .filter_map(|&(tag, v)| (v == Some(m)).then_some(tag))
            .collect();
        if let Some(d_tag) = diag_axis_tag
            && tied.contains(&d_tag)
        {
            return Some(d_tag);
        }
        if gov_alert && tied.contains(&BindingAxisTag::Governance) {
            return Some(BindingAxisTag::Governance);
        }
        tied.into_iter().next()
    });

    let binding_axis = if trajectory_absorbed {
        BindingAxisTag::Vital
    } else if let Some(m) = min_present
        && (m < 750_000 || vital_floor_breached || gov_alert)
    {
        if gov_alert && s_gov_ppm.is_none() {
            BindingAxisTag::Governance
        } else {
            min_axis.unwrap_or(BindingAxisTag::None)
        }
    } else if gov_alert {
        BindingAxisTag::Governance
    } else {
        diag_axis_tag.unwrap_or(BindingAxisTag::None)
    };

    let codd_status = if missing_any {
        CoddStatusTag::ApplicableUnknown
    } else {
        CoddStatusTag::Known
    };

    let regime_tag = if trajectory_absorbed {
        RegimeTag::AlgedonicHalt
    } else if missing_any {
        RegimeTag::Quarantine
    } else if vital_floor_breached || gov_alert {
        RegimeTag::InwardAction
    } else if min_present.is_some_and(|m| m < 750_000) {
        RegimeTag::ReversibleFractionalProbe
    } else {
        RegimeTag::BufferedAction
    };

    let cue = Level1Cue {
        regime: regime_tag,
        binding_axis,
        algedonic: trajectory_absorbed,
        codd_status,
    };

    input_hashes.sort();
    input_hashes.dedup();
    let inputs_sha256_hex = sha256_hex(
        format!(
            "{tid}|{latest_year}|{ind_snap}|{}",
            input_hashes.join(",")
        )
        .as_bytes(),
    );

    GoldTerritorySnapshot {
        territory_id: tid,
        uf: uf_code,
        valid_year: latest_year,
        iceberg_snapshot_id: ind_snap,
        level1_packed_byte: cue.pack(),
        s_epi_ppm,
        s_vital_ppm,
        s_gov_ppm,
        bitemporal_responsibility_ppm,
        bitemporal_ex_ante_ppm: ex_ante,
        bitemporal_kairos_ppm: kairos,
        bitemporal_ex_post_ppm: ex_post_min,
        bitemporal_binding_phase,
        lpa_mu_ppm: lpa.mu(),
        lpa_lambda_ppm: lpa.lambda(),
        lpa_certainty_ppm: lpa.certainty_degree(),
        lpa_contradiction_ppm: lpa.contradiction_degree(),
        lpa_overdetermined: lpa.is_overdetermined(),
        theta_basin_ppm,
        trajectory_absorbed,
        ruin_step,
        is_provisional: snapshot_is_provisional,
        population_n: snapshot_pop_n,
        n_obs: snapshot_n_obs,
        reserve_brl: latest_reserve_brl,
        fiscal_liquidity_deficit,
        liquidity_tail_ruin_risk,
        trajectory_hiatus_years,
        reserve_history_years_n: i64::try_from(known_reserves.len()).unwrap_or(i64::MAX),
        theta_basin_source,
        inputs_sha256_hex,
    }
}
