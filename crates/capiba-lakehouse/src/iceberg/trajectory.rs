//! Longitudinal territory trajectory reconstruction (`load_territory_trajectory_sync`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use capiba_stoch::core::{
    self as stoch_core, Axis as StochAxis, SCALE, Score as StochScore,
    StepReading as StochStepReading, Trajectory as StochTrajectory,
};
use capiba_stoch::math::governance::Bitemporal;

use crate::error::LakehouseResult;

use super::{
    FileIcebergCatalog, SilverRow, SilverTable, TerritoryTrajectoryReport, TrajectoryPoint,
    bitemporal_phase_name, effective_loa_paid_cents, is_consortium_scope_marker, ratio_ppm_i64,
    score_opt,
};

impl FileIcebergCatalog {
    pub fn load_territory_trajectory_sync(
        &self,
        territory_id: &str,
        from_year: i32,
        to_year: i32,
    ) -> LakehouseResult<TerritoryTrajectoryReport> {
        let uf_hint: Option<String> = (!is_consortium_scope_marker(territory_id, None, None))
            .then(|| {
                let mut parts = territory_id.split('-');
                (parts.next() == Some("br"))
                    .then(|| parts.next())
                    .flatten()
                    .filter(|u| u.len() == 2 && u.bytes().all(|b| b.is_ascii_alphabetic()))
                    .map(str::to_ascii_uppercase)
            })
            .flatten();
        let (_, ind_rows) = self.read_table_rows_filtered(
            SilverTable::OfficialIndicators,
            None,
            uf_hint.as_deref(),
            Some((from_year, to_year)),
        )?;
        let (_, loa_rows) = self.read_table_rows_filtered(
            SilverTable::BudgetLoaSiconfi,
            None,
            uf_hint.as_deref(),
            Some((from_year, to_year)),
        )?;
        let (_, ctr_rows) = self.read_table_rows_filtered(
            SilverTable::ContractsPncp,
            None,
            uf_hint.as_deref(),
            Some((from_year, to_year)),
        )?;
        let (_, ev_rows) = self.read_table_rows_filtered(
            SilverTable::CivicEventsPublic,
            None,
            uf_hint.as_deref(),
            Some((from_year, to_year)),
        )?;

        let mut points_map: BTreeMap<i32, TrajectoryPoint> = BTreeMap::new();
        for row in ind_rows {
            if let SilverRow::OfficialIndicator {
                territory_id: tid,
                valid_year,
                s_epi_ppm,
                s_vital_ppm,
                s_gov_ppm,
                theta_basin_ppm,
                theta_basin_source,
                reserve_i64,
                reserve_known,
                absorbed,
                ..
            } = row
                && tid == territory_id
                && valid_year >= from_year
                && valid_year <= to_year
            {
                points_map.insert(
                    valid_year,
                    TrajectoryPoint {
                        valid_year,
                        s_epi_ppm: s_epi_ppm.value_i64,
                        s_vital_ppm: s_vital_ppm.value_i64,
                        s_gov_ppm: s_gov_ppm.value_i64,
                        theta_basin_ppm: theta_basin_ppm.value_i64,
                        theta_basin_source,
                        absorbed,
                        reserve_i64,
                        reserve_known,
                        bitemporal_responsibility_ppm: None,
                        bitemporal_ex_ante_ppm: None,
                        bitemporal_kairos_ppm: None,
                        bitemporal_ex_post_ppm: None,
                        bitemporal_binding_phase: None,
                    },
                );
            }
        }

        let mut loa_by_year: HashMap<i32, (i64, i64)> = HashMap::new();
        for r in &loa_rows {
            if let SilverRow::BudgetLoa {
                territory_id: tid,
                fiscal_year,
                authorized_cents,
                liquidated_cents,
                paid_cents,
                codd_tag,
                ..
            } = r
                && tid == territory_id
                && *codd_tag == 0
                && points_map.contains_key(fiscal_year)
            {
                let eff_paid = effective_loa_paid_cents(*paid_cents, *liquidated_cents);
                let acc = loa_by_year.entry(*fiscal_year).or_insert((0, 0));
                acc.0 = acc.0.saturating_add((*authorized_cents).max(0));
                acc.1 = acc.1.saturating_add(eff_paid.max(0));
            }
        }

        let mut ctr_by_year: HashMap<i32, (i64, i64)> = HashMap::new();
        for r in &ctr_rows {
            if let SilverRow::ContractPncp {
                territory_id: tid,
                signed_year,
                initial_cents,
                amendments_cents,
                paid_cents,
                ..
            } = r
                && tid == territory_id
                && points_map.contains_key(signed_year)
            {
                let acc = ctr_by_year.entry(*signed_year).or_insert((0, 0));
                acc.0 = acc
                    .0
                    .saturating_add(initial_cents.saturating_add(*amendments_cents));
                acc.1 = acc.1.saturating_add(*paid_cents);
            }
        }

        let mut ev_by_year: HashMap<i32, i64> = HashMap::new();
        for r in &ev_rows {
            if let SilverRow::CivicEventPublic {
                territory_id: tid,
                valid_year,
                field_delivery_ppm: Some(fd),
                ..
            } = r
                && tid == territory_id
                && points_map.contains_key(valid_year)
            {
                let clamped = (*fd).clamp(0, SCALE);
                ev_by_year
                    .entry(*valid_year)
                    .and_modify(|cur| *cur = (*cur).min(clamped))
                    .or_insert(clamped);
            }
        }

        // Enrich separated bitemporal components (ex_ante, kairos, ex_post) and per-year minimum (`DEC-024` + Wave 3C `DEC-079` parity)
        for (&year, pt) in &mut points_map {
            let (loa_auth, loa_paid) = loa_by_year.get(&year).copied().unwrap_or((0, 0));
            let loa = ratio_ppm_i64(loa_paid, loa_auth);

            let (ctr_tot, ctr_paid) = ctr_by_year.get(&year).copied().unwrap_or((0, 0));
            let ctr = ratio_ppm_i64(ctr_paid, ctr_tot);

            // Conservative (worst-case) per year: `min(field_delivery_ppm)` preserves local field violations without mean dilution (`DEC-024`).
            let ex_post = ev_by_year.get(&year).copied();
            pt.bitemporal_ex_ante_ppm = loa;
            pt.bitemporal_kairos_ppm = ctr;
            pt.bitemporal_ex_post_ppm = ex_post;
            if let (Some(a), Some(k), Some(p)) = (loa, ctr, ex_post)
                && let Ok(bt) = Bitemporal::new(a, k, p)
            {
                pt.bitemporal_responsibility_ppm = Some(bt.responsibility());
                pt.bitemporal_binding_phase = bt
                    .binding_phase()
                    .map(|phase| String::from(bitemporal_phase_name(phase)));
            }
        }

        let points: Vec<TrajectoryPoint> = points_map.into_values().collect();
        let steps: Vec<StochStepReading> = points
            .iter()
            .map(|p| {
                let to_s = |v: Option<i64>| match v {
                    Some(x) => StochScore::Present(x.clamp(0, SCALE)),
                    None => StochScore::Missing,
                };
                StochStepReading::new(
                    to_s(p.s_epi_ppm),
                    to_s(p.s_vital_ppm),
                    to_s(p.s_gov_ppm),
                    to_s(p.theta_basin_ppm),
                    p.absorbed,
                    p.reserve_i64,
                )
            })
            .collect();

        if steps.is_empty() {
            return Ok(TerritoryTrajectoryReport {
                territory_id: territory_id.to_owned(),
                points,
                absorbed: false,
                ruin_step: None,
                binding_axis: None,
                theta_basin_ppm: None,
                theta_basin_source: None,
                terminal_reserve_i64: None,
            });
        }

        let view = stoch_core::diagnose(&StochTrajectory::seal(&steps)).observe();
        let theta_sources: BTreeSet<&str> = points
            .iter()
            .filter(|p| p.theta_basin_ppm.is_some())
            .filter_map(|p| p.theta_basin_source.as_deref())
            .collect();
        let report_theta_source = match theta_sources.len() {
            0 => None,
            1 => theta_sources.into_iter().next().map(String::from),
            _ => Some(String::from("mixed")),
        };
        let terminal_reserve_known = points.last().is_some_and(|p| p.reserve_known);
        Ok(TerritoryTrajectoryReport {
            territory_id: territory_id.to_owned(),
            points,
            absorbed: view.absorbed,
            ruin_step: view.ruin_step,
            binding_axis: view.binding_axis.map(|a| match a {
                StochAxis::Epistemic => String::from("epistemic"),
                StochAxis::Vital => String::from("vital"),
                StochAxis::Governance => String::from("governance"),
            }),
            theta_basin_ppm: score_opt(view.theta_basin),
            theta_basin_source: report_theta_source,
            terminal_reserve_i64: if terminal_reserve_known {
                score_opt(view.terminal_reserve)
            } else {
                None
            },
        })
    }
}
