//! Gold layer territory snapshot and regional rollup materialization
//! (`compute_gold_snapshots_sync*`, `gold_regional_rollups` partitioned Parquet, and legacy JSON compat).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use capiba_core::sha256::sha256_hex;
use capiba_stoch::core::{
    self as stoch_core, Bounds as StochBounds, Capacity as StochCapacity,
    ControlTape as StochControlTape, Guards as StochGuards, Instrument as StochInstrument,
    MAX_ABS as STOCH_MAX_ABS, MissingSlot as StochMissingSlot, Params as StochParams,
    Regime as StochRegime, SCALE, Score as StochScore, SevenReadings as StochSevenReadings,
    State as StochState, StepReading as StochStepReading, Thresholds as StochThresholds,
    Trajectory as StochTrajectory,
};
use capiba_stoch::disclosure::{BindingAxisTag, CoddStatusTag, Level1Cue, RegimeTag};
use capiba_stoch::math::epistemic::effective_sample;
use capiba_stoch::math::governance::Bitemporal;
use capiba_stoch::math::paraconsistent::AnnotatedEvidence;
use capiba_stoch::math::{CoddValue, kish_design_effect};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::CivicSqlDb;

use crate::error::LakehouseResult;

use super::{
    CoddMetricCell, FileIcebergCatalog, GoldRegionalRollup, GoldTerritorySnapshot, SilverRow,
    SilverTable, TERRITORY_SCOPE_CONSORTIUM, TERRITORY_SCOPE_MUNICIPALITY, TERRITORY_SCOPE_REGION,
    bitemporal_phase_name, cell_opt, clean_uf, effective_loa_paid_cents,
    is_consortium_scope_marker, normalize_consortium_uf, ratio_ppm_i64, score_opt,
};
#[cfg(feature = "iceberg-arrow")]
use super::{GoldRegionalRollupManifestReceipt, sanitize_partition_segment};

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
        let uf_norm = uf_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(clean_uf)
            .filter(|s| !s.is_empty());
        let t_cut_norm = as_of_recorded_at
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let ind_meta = self.load_table_metadata(SilverTable::OfficialIndicators)?;
        let loa_meta = self.load_table_metadata(SilverTable::BudgetLoaSiconfi)?;
        let ctr_meta = self.load_table_metadata(SilverTable::ContractsPncp)?;
        let ev_meta = self.load_table_metadata(SilverTable::CivicEventsPublic)?;
        let cache_key = (
            as_of_snapshot_id,
            t_cut_norm.clone(),
            [
                (ind_meta.current_snapshot_id, ind_meta.metadata_version),
                (loa_meta.current_snapshot_id, loa_meta.metadata_version),
                (ctr_meta.current_snapshot_id, ctr_meta.metadata_version),
                (ev_meta.current_snapshot_id, ev_meta.metadata_version),
            ],
        );
        let filter_by_uf = |snaps: &[GoldTerritorySnapshot]| -> Vec<GoldTerritorySnapshot> {
            match uf_norm {
                Some(ref target_uf) => snaps
                    .iter()
                    .filter(|s| s.uf.eq_ignore_ascii_case(target_uf))
                    .cloned()
                    .collect(),
                None => snaps.to_vec(),
            }
        };
        if let Ok(cache) = self.gold_cache.read()
            && let Some(hit) = cache.get(&cache_key)
        {
            return Ok(filter_by_uf(hit));
        }

        let (ind_snap, mut ind_rows) =
            self.read_table_rows(SilverTable::OfficialIndicators, as_of_snapshot_id)?;
        let (_loa_snap, mut loa_rows) =
            self.read_table_rows(SilverTable::BudgetLoaSiconfi, as_of_snapshot_id)?;
        let (_ctr_snap, mut ctr_rows) =
            self.read_table_rows(SilverTable::ContractsPncp, as_of_snapshot_id)?;
        let (_ev_snap, mut ev_rows) =
            self.read_table_rows(SilverTable::CivicEventsPublic, as_of_snapshot_id)?;

        if let Some(ref t_cut) = t_cut_norm {
            ind_rows.retain(|r| r.recorded_at() <= t_cut.as_str());
            loa_rows.retain(|r| r.recorded_at() <= t_cut.as_str());
            ctr_rows.retain(|r| r.recorded_at() <= t_cut.as_str());
            ev_rows.retain(|r| r.recorded_at() <= t_cut.as_str());
        }

        let mut territory_ufs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let ind_by_tid = index_silver_by_tid(&ind_rows, &mut territory_ufs);
        let loa_by_tid = index_silver_by_tid(&loa_rows, &mut territory_ufs);
        let ctr_by_tid = index_silver_by_tid(&ctr_rows, &mut territory_ufs);
        let ev_by_tid = index_silver_by_tid(&ev_rows, &mut territory_ufs);

        let territories: BTreeSet<String> = territory_ufs.into_keys().collect();

        let mut all_snapshots = Vec::with_capacity(territories.len());
        for tid in territories {
            let tid_ind = ind_by_tid.get(tid.as_str()).map(Vec::as_slice).unwrap_or(&[]);
            let tid_loa = loa_by_tid.get(tid.as_str()).map(Vec::as_slice).unwrap_or(&[]);
            let tid_ctr = ctr_by_tid.get(tid.as_str()).map(Vec::as_slice).unwrap_or(&[]);
            let tid_ev = ev_by_tid.get(tid.as_str()).map(Vec::as_slice).unwrap_or(&[]);
            all_snapshots.push(build_territory_gold_snapshot(
                tid,
                ind_snap,
                tid_ind,
                tid_loa,
                tid_ctr,
                tid_ev,
            ));
        }

        let result = filter_by_uf(&all_snapshots);
        if let Ok(mut cache) = self.gold_cache.write() {
            if cache.len() >= 64 {
                cache.clear();
            }
            cache.insert(cache_key, Arc::new(all_snapshots));
        }

        Ok(result)
    }

    /// Computes [`GoldRegionalRollup`] rows from SQL (`territory_rollup_snapshots`, `territories`,
    /// `territory_closure`, and `public_contracts` × `authority_units`), strictly isolating public
    /// consortium metrics/contracts under `territory_scope = 'consortium'` (interstate in `uf = 'BR'`).
    pub fn compute_gold_regional_rollups_from_sql(
        &self,
        db: &CivicSqlDb,
        mesh_filter: Option<&str>,
        valid_year_filter: Option<i32>,
    ) -> LakehouseResult<Vec<GoldRegionalRollup>> {
        let terr_rows = db.query_rows(
            "SELECT id, parent_id, level, name, COALESCE(metadata_json, '{}') FROM territories",
            &[],
        )?;
        let mut terr_level: BTreeMap<String, String> = BTreeMap::new();
        let mut terr_meta: BTreeMap<String, (Option<String>, String)> = BTreeMap::new();
        for r in &terr_rows {
            let tid = r.get_string(0)?;
            let pid = r.get_opt_string(1)?;
            let lvl = r.get_string(2)?;
            let meta = r.get_string(4)?;
            terr_level.insert(tid.clone(), lvl);
            terr_meta.insert(tid, (pid, meta));
        }

        let closure_rows = db.query_rows(
            "SELECT mesh_id, ancestor_id, descendant_id FROM territory_closure",
            &[],
        )?;
        let mut member_ufs_by_region: BTreeMap<(String, String), BTreeSet<String>> =
            BTreeMap::new();
        let mut meshes_by_territory: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &closure_rows {
            let mid = r.get_string(0)?;
            let anc = r.get_string(1)?;
            let desc = r.get_string(2)?;
            meshes_by_territory
                .entry(anc.clone())
                .or_default()
                .insert(mid.clone());
            if let Some(uf) = resolve_territory_uf(&desc, &terr_meta) {
                member_ufs_by_region
                    .entry((mid, anc))
                    .or_default()
                    .insert(uf);
            }
        }

        let contract_rows = db.query_rows(
            "SELECT pc.territory_id, pc.authority_unit_id, au.unit_kind, pc.start_date,
                    pc.initial_value_cents + pc.amendments_value_cents AS total_cents,
                    pc.paid_value_cents
             FROM public_contracts pc
             JOIN authority_units au ON au.id = pc.authority_unit_id",
            &[],
        )?;
        #[derive(Default)]
        struct ConsortiumContractAgg {
            total_cents: i64,
            paid_cents: i64,
            count: i64,
            member_ufs: BTreeSet<String>,
        }
        let mut consortium_contracts: BTreeMap<(String, i32), ConsortiumContractAgg> =
            BTreeMap::new();
        for r in &contract_rows {
            let tid = r.get_string(0)?;
            let auth_id = r.get_string(1)?;
            let auth_kind = r.get_string(2)?;
            let start_date = r.get_string(3)?;
            let total_c = r.get_i64(4)?.max(0);
            let paid_c = r.get_i64(5)?.max(0);
            let t_lvl = terr_level.get(&tid).map(String::as_str);
            let is_cons = is_consortium_scope_marker(&tid, t_lvl, Some(&auth_id))
                || auth_kind.eq_ignore_ascii_case("public_consortium");
            if !is_cons {
                continue;
            }
            let yr = start_date
                .trim()
                .get(..4)
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(2025);
            let cons_tid = if is_consortium_scope_marker(&tid, t_lvl, None) {
                tid.clone()
            } else {
                format!("consortium:{auth_id}")
            };
            let entry = consortium_contracts.entry((cons_tid, yr)).or_default();
            entry.total_cents = entry.total_cents.saturating_add(total_c);
            entry.paid_cents = entry.paid_cents.saturating_add(paid_c);
            entry.count = entry.count.saturating_add(1);
            if let Some(uf) = resolve_territory_uf(&tid, &terr_meta) {
                entry.member_ufs.insert(uf);
            }
        }

        let rollup_rows = db.query_rows(
            "SELECT mesh_id, territory_id, territory_level, valid_year, metric_code,
                    n_total, n_known, n_applicable_unknown, n_inapplicable, n_not_askable,
                    eligible_universe, coverage_ppm, num_sum_text, den_sum_text,
                    ratio_ppm, ratio_codd_tag, p10_ppm, p50_ppm, p90_ppm, min_ppm, max_ppm,
                    worst_child_id, best_child_id, intra_regional_leontief_floor_ppm, gini_intra_ppm,
                    kish_deff_ppm, n_eff, fde_u8, lpa2v_mu, lpa2v_lambda, flags_bitmask,
                    level1_packed_byte, algedonic_global, algedonic_interior, algedonic_rgi_cluster,
                    is_provisional, local_membership_manifest_sha256, synced_frost_manifest_sha256,
                    sync_age_secs, hysteresis_streak_epochs, data_epoch_sha256, computed_at
             FROM territory_rollup_snapshots
             ORDER BY mesh_id ASC, valid_year ASC, territory_id ASC, metric_code ASC",
            &[],
        )?;

        let mesh_norm = mesh_filter.map(str::trim).filter(|s| !s.is_empty());
        let mut out: Vec<GoldRegionalRollup> = Vec::with_capacity(rollup_rows.len());
        let mut seen_consortium_keys: BTreeSet<(String, i32)> = BTreeSet::new();

        for r in &rollup_rows {
            let mesh_id = r.get_string(0)?;
            if let Some(mf) = mesh_norm
                && mesh_id != mf
            {
                continue;
            }
            let valid_year = r.get_i32(3)?;
            if let Some(yf) = valid_year_filter
                && valid_year != yf
            {
                continue;
            }
            let territory_id = r.get_string(1)?;
            let territory_level = r.get_string(2)?;
            let is_cons = is_consortium_scope_marker(&territory_id, Some(&territory_level), None);
            let territory_scope = if is_cons {
                String::from(TERRITORY_SCOPE_CONSORTIUM)
            } else if territory_level == "municipality" {
                String::from(TERRITORY_SCOPE_MUNICIPALITY)
            } else {
                String::from(TERRITORY_SCOPE_REGION)
            };

            let mut member_ufs: Vec<String> = member_ufs_by_region
                .get(&(mesh_id.clone(), territory_id.clone()))
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            if let Some(agg) = consortium_contracts.get(&(territory_id.clone(), valid_year)) {
                for u in &agg.member_ufs {
                    if !member_ufs.contains(u) {
                        member_ufs.push(u.clone());
                    }
                }
            }
            let direct_uf = resolve_territory_uf(&territory_id, &terr_meta)
                .unwrap_or_else(|| String::from("BR"));
            let uf = if is_cons {
                normalize_consortium_uf(&direct_uf, true, &member_ufs)
            } else if member_ufs.len() == 1 {
                member_ufs[0].clone()
            } else if member_ufs.len() > 1
                || matches!(territory_level.as_str(), "macroregion" | "country")
            {
                String::from("BR")
            } else {
                direct_uf
            };

            let (cons_tot, cons_paid, cons_cnt) = if is_cons {
                seen_consortium_keys.insert((territory_id.clone(), valid_year));
                consortium_contracts
                    .get(&(territory_id.clone(), valid_year))
                    .map(|agg| (agg.total_cents, agg.paid_cents, agg.count))
                    .unwrap_or((0, 0, 0))
            } else {
                (0, 0, 0)
            };

            out.push(GoldRegionalRollup {
                mesh_id,
                territory_id,
                territory_level,
                territory_scope,
                uf,
                valid_year,
                metric_code: r.get_string(4)?,
                n_total: r.get_i64(5)?,
                n_known: r.get_i64(6)?,
                n_applicable_unknown: r.get_i64(7)?,
                n_inapplicable: r.get_i64(8)?,
                n_not_askable: r.get_i64(9)?,
                eligible_universe: r.get_i64(10)?,
                coverage_ppm: r.get_i64(11)?,
                num_sum_text: r.get_string(12)?,
                den_sum_text: r.get_string(13)?,
                ratio_ppm: r.get_opt_i64(14)?,
                ratio_codd_tag: u8::try_from(r.get_i64(15)?.clamp(0, 3)).unwrap_or(1),
                p10_ppm: r.get_opt_i64(16)?,
                p50_ppm: r.get_opt_i64(17)?,
                p90_ppm: r.get_opt_i64(18)?,
                min_ppm: r.get_opt_i64(19)?,
                max_ppm: r.get_opt_i64(20)?,
                worst_child_id: r.get_opt_string(21)?,
                best_child_id: r.get_opt_string(22)?,
                intra_regional_leontief_floor_ppm: r.get_opt_i64(23)?,
                gini_intra_ppm: r.get_opt_i64(24)?,
                kish_deff_ppm: r.get_i64(25)?,
                n_eff: r.get_i64(26)?,
                fde_u8: u8::try_from(r.get_i64(27)?.clamp(0, 3)).unwrap_or(0),
                lpa2v_mu: r.get_i64(28)?,
                lpa2v_lambda: r.get_i64(29)?,
                flags_bitmask: r.get_i64(30)?,
                level1_packed_byte: u8::try_from(r.get_i64(31)?.clamp(0, 255)).unwrap_or(0),
                algedonic_global: r.get_i64(32)? != 0,
                algedonic_interior: r.get_i64(33)? != 0,
                algedonic_rgi_cluster: r.get_i64(34)? != 0,
                is_provisional: r.get_i64(35)? != 0,
                consortium_contract_total_cents: cons_tot,
                consortium_contract_paid_cents: cons_paid,
                consortium_contracts_count: cons_cnt,
                local_membership_manifest_sha256: r.get_string(36)?,
                synced_frost_manifest_sha256: r.get_opt_string(37)?,
                sync_age_secs: r.get_opt_i64(38)?,
                hysteresis_streak_epochs: r.get_i64(39)?,
                data_epoch_sha256: r.get_string(40)?,
                computed_at: r.get_string(41)?,
            });
        }

        let now_iso = utc_now_iso();
        for ((cons_tid, yr), agg) in consortium_contracts {
            let (tot_c, paid_c, cnt_c, ctr_ufs) =
                (agg.total_cents, agg.paid_cents, agg.count, agg.member_ufs);
            if seen_consortium_keys.contains(&(cons_tid.clone(), yr)) {
                continue;
            }
            if let Some(yf) = valid_year_filter
                && yr != yf
            {
                continue;
            }
            let mesh_id = meshes_by_territory
                .get(&cons_tid)
                .and_then(|s| s.iter().next().cloned())
                .unwrap_or_else(|| String::from("munic_consortia"));
            if let Some(mf) = mesh_norm
                && mesh_id != mf
            {
                continue;
            }
            let mut member_ufs: Vec<String> = member_ufs_by_region
                .get(&(mesh_id.clone(), cons_tid.clone()))
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            for u in ctr_ufs {
                if !member_ufs.contains(&u) {
                    member_ufs.push(u);
                }
            }
            let direct_uf =
                resolve_territory_uf(&cons_tid, &terr_meta).unwrap_or_else(|| String::from("BR"));
            let uf = normalize_consortium_uf(&direct_uf, true, &member_ufs);
            let ratio = ratio_ppm_i64(paid_c, tot_c);
            let lpa2v_mu = ratio.unwrap_or(0);
            let lpa2v_lambda = match ratio {
                Some(r) if r < 750_000 => (SCALE - r).clamp(0, SCALE),
                _ => 0,
            };
            let cons_cue = step_cue_for_metrics(
                None,
                None,
                ratio,
                BindingAxisTag::Governance,
                if ratio.is_some() {
                    CoddStatusTag::Known
                } else {
                    CoddStatusTag::ApplicableUnknown
                },
                lpa2v_mu + lpa2v_lambda > SCALE,
                tot_c.clamp(0, STOCH_MAX_ABS),
            );
            let epoch_sha = sha256_hex(
                format!("{mesh_id}|{cons_tid}|{yr}|{tot_c}|{paid_c}|{cnt_c}").as_bytes(),
            );
            out.push(GoldRegionalRollup {
                mesh_id,
                territory_id: cons_tid,
                territory_level: String::from("intermunicipal_consortium"),
                territory_scope: String::from(TERRITORY_SCOPE_CONSORTIUM),
                uf,
                valid_year: yr,
                metric_code: String::from("consortium_contracts_execution"),
                n_total: cnt_c,
                n_known: if ratio.is_some() { cnt_c } else { 0 },
                n_applicable_unknown: if ratio.is_none() { cnt_c } else { 0 },
                n_inapplicable: 0,
                n_not_askable: 0,
                eligible_universe: cnt_c,
                coverage_ppm: if ratio.is_some() { SCALE } else { 0 },
                num_sum_text: paid_c.to_string(),
                den_sum_text: tot_c.to_string(),
                ratio_ppm: ratio,
                ratio_codd_tag: if ratio.is_some() { 0 } else { 1 },
                p10_ppm: ratio,
                p50_ppm: ratio,
                p90_ppm: ratio,
                min_ppm: ratio,
                max_ppm: ratio,
                worst_child_id: None,
                best_child_id: None,
                intra_regional_leontief_floor_ppm: ratio,
                gini_intra_ppm: None,
                kish_deff_ppm: SCALE,
                n_eff: cnt_c,
                fde_u8: if ratio.is_some() { 1 } else { 0 },
                lpa2v_mu,
                lpa2v_lambda,
                flags_bitmask: 0,
                level1_packed_byte: cons_cue.pack(),
                algedonic_global: false,
                algedonic_interior: false,
                algedonic_rgi_cluster: false,
                is_provisional: false,
                consortium_contract_total_cents: tot_c,
                consortium_contract_paid_cents: paid_c,
                consortium_contracts_count: cnt_c,
                local_membership_manifest_sha256: epoch_sha.clone(),
                synced_frost_manifest_sha256: None,
                sync_age_secs: None,
                hysteresis_streak_epochs: 0,
                data_epoch_sha256: epoch_sha,
                computed_at: now_iso.clone(),
            });
        }

        Ok(out)
    }

    /// Computes [`GoldRegionalRollup`] rows directly from Silver rows and regional/consortium
    /// memberships in pure integer arithmetic (`i128` accumulators, zero floats), isolating
    /// public consortia in `territory_scope = 'consortium'` (interstate in `uf = 'BR'`).
    pub fn compute_gold_regional_rollups_from_silver(
        &self,
        mesh_id: &str,
        regions: &[(String, String, Vec<String>)],
        as_of_snapshot_id: Option<i64>,
    ) -> LakehouseResult<Vec<GoldRegionalRollup>> {
        let gold_snaps = self.compute_gold_snapshots_sync(as_of_snapshot_id, None)?;
        let (_, ctr_rows) = self.read_table_rows(SilverTable::ContractsPncp, as_of_snapshot_id)?;
        Ok(build_gold_regional_rollups_from_snapshots(
            mesh_id,
            regions,
            &gold_snaps,
            &ctr_rows,
        ))
    }

    /// Materializes `gold_regional_rollups` into partitioned Parquet (`mesh={mesh_id}/valid_year={year}/part.parquet`)
    /// with zero dependency on any monolithic `latest.json` and commits an Iceberg v2 manifest snapshot.
    #[cfg(feature = "iceberg-arrow")]
    pub fn materialize_gold_regional_rollups_parquet(
        &self,
        rollups: &[GoldRegionalRollup],
        provenance_sha256: &str,
    ) -> LakehouseResult<GoldRegionalRollupManifestReceipt> {
        let partitions = crate::iceberg_parquet::write_partitioned_gold_regional_rollups_parquet(
            &self.root_dir,
            rollups,
        )?;
        self.record_gold_regional_rollup_manifest_sync(&partitions, provenance_sha256)
    }

    /// Reads materialized `gold_regional_rollups` partitions (`mesh={mesh_id}/valid_year={year}/part.parquet`),
    /// verifying SHA-256 integrity against the Iceberg metadata manifest when present.
    #[cfg(feature = "iceberg-arrow")]
    pub fn load_gold_regional_rollups_parquet(
        &self,
        mesh_filter: Option<&str>,
        valid_year_filter: Option<i32>,
    ) -> LakehouseResult<Vec<GoldRegionalRollup>> {
        let meta = self.load_table_metadata_by_name(super::GOLD_REGIONAL_ROLLUPS_TABLE)?;
        if let Some(snap) = meta.snapshots.last() {
            let table_dir = self.table_dir_by_name(super::GOLD_REGIONAL_ROLLUPS_TABLE);
            let mesh_norm = mesh_filter.map(sanitize_partition_segment).transpose()?;
            let mut out = Vec::new();
            for df in &snap.data_files {
                let df_mesh = df.uf.strip_prefix("mesh=").unwrap_or(df.uf.as_str());
                if let Some(ref mf) = mesh_norm
                    && df_mesh != mf
                {
                    continue;
                }
                if let Some(yf) = valid_year_filter
                    && df.valid_year != yf
                {
                    continue;
                }
                let abs_path = table_dir.join(&df.relative_path);
                let raw_bytes = std::fs::read(&abs_path)?;
                let actual_sha = sha256_hex(&raw_bytes);
                if actual_sha != df.sha256_hex {
                    return Err(crate::error::LakehouseError::IntegrityMismatch(format!(
                        "Partição gold_regional_rollups adulterada ({}): esperado={}, obtido={actual_sha}",
                        df.relative_path, df.sha256_hex
                    )));
                }
                out.extend(crate::iceberg_parquet::read_gold_regional_rollups_parquet(&abs_path)?);
            }
            return Ok(out);
        }
        crate::iceberg_parquet::read_partitioned_gold_regional_rollups_parquet(
            &self.root_dir,
            mesh_filter,
            valid_year_filter,
        )
    }

    /// Materializes `GoldTerritorySnapshot` rows into partitioned Parquet
    /// (`gold_territory_stoch_snapshots/uf={uf}/valid_year={year}/part.parquet`),
    /// isolating interstate consortium snapshots under `uf=BR`.
    #[cfg(feature = "iceberg-arrow")]
    pub fn save_gold_snapshots_partitioned_parquet(
        &self,
        snapshots: &[GoldTerritorySnapshot],
    ) -> LakehouseResult<Vec<std::path::PathBuf>> {
        let mut grouped: BTreeMap<(String, i32), Vec<GoldTerritorySnapshot>> = BTreeMap::new();
        for s in snapshots {
            let is_cons = s.territory_scope == TERRITORY_SCOPE_CONSORTIUM
                || is_consortium_scope_marker(&s.territory_id, None, None);
            let uf_part = if is_cons {
                normalize_consortium_uf(&s.uf, true, std::slice::from_ref(&s.uf))
            } else {
                sanitize_partition_segment(&clean_uf(&s.uf))
                    .unwrap_or_else(|_| String::from("BR"))
            };
            grouped
                .entry((uf_part, s.valid_year))
                .or_default()
                .push(s.clone());
        }
        let base_dir = self.table_dir_by_name(super::GOLD_TERRITORY_SNAPSHOTS_TABLE);
        let mut paths = Vec::with_capacity(grouped.len());
        for ((uf_part, yr), rows) in grouped {
            let part_path = base_dir
                .join(format!("uf={uf_part}"))
                .join(format!("valid_year={yr}"))
                .join("part.parquet");
            let _ = crate::iceberg_parquet::write_gold_snapshots_parquet(&rows, &part_path)?;
            paths.push(part_path);
        }
        Ok(paths)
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

fn index_silver_by_tid<'a>(
    rows: &'a [SilverRow],
    territory_ufs: &mut BTreeMap<String, BTreeSet<String>>,
) -> HashMap<&'a str, Vec<&'a SilverRow>> {
    let mut by_tid: HashMap<&'a str, Vec<&'a SilverRow>> = HashMap::new();
    for r in rows {
        if let Some(tid) = r.territory_id() {
            let entry = territory_ufs.entry(tid.to_owned()).or_default();
            if let Some(uf) = r.uf() {
                let cu = clean_uf(uf);
                if !cu.is_empty() {
                    entry.insert(cu);
                }
            }
            by_tid.entry(tid).or_default().push(r);
        }
    }
    by_tid
}

fn build_territory_gold_snapshot(
    tid: String,
    ind_snap: i64,
    ind_rows: &[&SilverRow],
    loa_rows: &[&SilverRow],
    ctr_rows: &[&SilverRow],
    ev_rows: &[&SilverRow],
) -> GoldTerritorySnapshot {
    let mut ind_by_year: BTreeMap<i32, &SilverRow> = BTreeMap::new();
    let mut uf_code = String::from("BR");
    let mut observed_ufs: BTreeSet<String> = BTreeSet::new();
    let mut input_hashes: Vec<String> = Vec::new();
    let is_consortium_tid = is_consortium_scope_marker(&tid, None, None);

    for &r in ind_rows {
        if let SilverRow::OfficialIndicator {
            territory_id,
            uf,
            valid_year,
            source_payload_sha256,
            ..
        } = r
            && territory_id == &tid
        {
            let cu = clean_uf(uf);
            if !cu.is_empty() {
                observed_ufs.insert(cu.clone());
                uf_code = cu;
            }
            ind_by_year.insert(*valid_year, r);
            input_hashes.push(source_payload_sha256.clone());
        }
    }

    let mut loa_by_year: BTreeMap<i32, (i64, i64)> = BTreeMap::new();
    for &r in loa_rows {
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
            let cu = clean_uf(uf);
            if !cu.is_empty() {
                observed_ufs.insert(cu.clone());
                if uf_code == "BR" {
                    uf_code = cu;
                }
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
    for &r in ctr_rows {
        if let SilverRow::ContractPncp {
            territory_id,
            uf,
            signed_year,
            authority_unit_id,
            initial_cents,
            amendments_cents,
            paid_cents,
            source_payload_sha256,
            ..
        } = r
            && territory_id == &tid
        {
            if !is_consortium_tid
                && is_consortium_scope_marker(territory_id, None, Some(authority_unit_id))
            {
                continue;
            }
            let cu = clean_uf(uf);
            if !cu.is_empty() {
                observed_ufs.insert(cu.clone());
                if uf_code == "BR" {
                    uf_code = cu;
                }
            }
            let e = ctr_by_year.entry(*signed_year).or_insert((0, 0));
            e.0 = e.0.saturating_add(initial_cents.saturating_add(*amendments_cents));
            e.1 = e.1.saturating_add(*paid_cents);
            input_hashes.push(source_payload_sha256.clone());
        }
    }

    let mut ev_lpa_by_year: BTreeMap<i32, (i128, i128, i128)> = BTreeMap::new();
    // Conservative (worst-case) per year: min(field_delivery_ppm) prevents dilution of failed critical deliveries (`DEC-024`).
    let mut ev_by_year: BTreeMap<i32, i64> = BTreeMap::new();
    let mut max_ev_year: Option<i32> = None;
    for &r in ev_rows {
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
            let cu = clean_uf(uf);
            if !cu.is_empty() {
                observed_ufs.insert(cu.clone());
                if uf_code == "BR" {
                    uf_code = cu;
                }
            }
            // Aggregate annual LPA2v via exact integer mean instead of `(max, max)` so
            // uncorrelated events never saturate both evidence channels artificially.
            let lpa_entry = ev_lpa_by_year.entry(*valid_year).or_insert((0, 0, 0));
            lpa_entry.0 += i128::from((*favorable_ppm).clamp(0, SCALE));
            lpa_entry.1 += i128::from((*unfavorable_ppm).clamp(0, SCALE));
            lpa_entry.2 += 1;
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
    let (fav_agg, unfav_agg) = ev_lpa_by_year
        .get(&latest_year)
        .filter(|&&(_, _, cnt)| cnt > 0)
        .map(|&(sum_f, sum_u, cnt)| {
            (
                i64::try_from(sum_f / cnt).unwrap_or(0).clamp(0, SCALE),
                i64::try_from(sum_u / cnt).unwrap_or(0).clamp(0, SCALE),
            )
        })
        .unwrap_or((0, 0));
    let lpa = AnnotatedEvidence::new(fav_agg, unfav_agg)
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

    // Derive Level1Cue strictly via `core::step` over live step margins (`DEC-040(a)`),
    // never reading retrospective `diagnose` fields (`trajectory_absorbed` or `diag_view`).
    let gov_alert = s_gov_ppm.is_some_and(|v| v < 500_000) || lpa.is_overdetermined();
    let missing_any = s_epi_ppm.is_none() || s_vital_ppm.is_none() || s_gov_ppm.is_none();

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
        if gov_alert && tied.contains(&BindingAxisTag::Governance) {
            return Some(BindingAxisTag::Governance);
        }
        tied.into_iter().next()
    });

    let codd_status = if missing_any {
        CoddStatusTag::ApplicableUnknown
    } else {
        CoddStatusTag::Known
    };

    let cue = step_cue_for_metrics(
        s_epi_ppm,
        s_vital_ppm,
        s_gov_ppm,
        if gov_alert && s_gov_ppm.is_none() {
            BindingAxisTag::Governance
        } else {
            min_axis.unwrap_or(BindingAxisTag::None)
        },
        codd_status,
        lpa.is_overdetermined(),
        latest_reserve_brl.unwrap_or(0).clamp(0, STOCH_MAX_ABS),
    );

    input_hashes.sort();
    input_hashes.dedup();
    let inputs_sha256_hex = sha256_hex(
        format!(
            "{tid}|{latest_year}|{ind_snap}|{}",
            input_hashes.join(",")
        )
        .as_bytes(),
    );

    let observed_uf_vec: Vec<String> = observed_ufs.into_iter().collect();
    let territory_scope = if is_consortium_tid {
        String::from(TERRITORY_SCOPE_CONSORTIUM)
    } else {
        String::from(TERRITORY_SCOPE_MUNICIPALITY)
    };
    let final_uf = normalize_consortium_uf(&uf_code, is_consortium_tid, &observed_uf_vec);

    GoldTerritorySnapshot {
        territory_id: tid,
        uf: final_uf,
        territory_scope,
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

fn extract_uf_prefix(tid: &str) -> Option<String> {
    let mut parts = tid.split('-');
    if parts.next() != Some("br") {
        return None;
    }
    let uf = parts.next()?;
    (uf.len() == 2 && uf.bytes().all(|b| b.is_ascii_alphabetic()))
        .then(|| uf.to_ascii_uppercase())
}

fn resolve_territory_uf(
    tid: &str,
    terr_meta: &BTreeMap<String, (Option<String>, String)>,
) -> Option<String> {
    if let Some(uf) = extract_uf_prefix(tid) {
        return Some(uf);
    }
    let mut cur_opt = Some(tid.to_owned());
    let mut visited: BTreeSet<String> = BTreeSet::new();
    for _ in 0..16 {
        let cur = cur_opt.take()?;
        if !visited.insert(cur.clone()) {
            break;
        }
        if let Some(uf) = extract_uf_prefix(&cur) {
            return Some(uf);
        }
        let Some((parent_opt, meta_raw)) = terr_meta.get(&cur) else {
            break;
        };
        if let Ok(meta) = serde_json::from_str::<serde_json::Value>(meta_raw)
            && let Some(uf_str) = meta.get("uf").and_then(serde_json::Value::as_str)
        {
            let uf_trim = uf_str.trim();
            if uf_trim.len() == 2 && uf_trim.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Some(uf_trim.to_ascii_uppercase());
            }
        }
        cur_opt = parent_opt.clone();
    }
    None
}

/// Pure integer aggregation of [`GoldTerritorySnapshot`] + [`SilverRow::ContractPncp`]
/// into [`GoldRegionalRollup`] rows, isolating public consortium contracts/metrics under
/// `territory_scope = 'consortium'` (interstate in `uf = 'BR'`).
#[must_use]
pub fn build_gold_regional_rollups_from_snapshots(
    mesh_id: &str,
    regions: &[(String, String, Vec<String>)],
    snapshots: &[GoldTerritorySnapshot],
    contract_rows: &[SilverRow],
) -> Vec<GoldRegionalRollup> {
    let snap_by_tid: BTreeMap<&str, &GoldTerritorySnapshot> = snapshots
        .iter()
        .map(|s| (s.territory_id.as_str(), s))
        .collect();
    let mut contracts_by_key: HashMap<&str, Vec<(usize, &SilverRow)>> = HashMap::new();
    for (idx, row) in contract_rows.iter().enumerate() {
        if let SilverRow::ContractPncp {
            territory_id,
            authority_unit_id,
            ..
        } = row
        {
            contracts_by_key
                .entry(territory_id.as_str())
                .or_default()
                .push((idx, row));
            if authority_unit_id != territory_id {
                contracts_by_key
                    .entry(authority_unit_id.as_str())
                    .or_default()
                    .push((idx, row));
            }
        }
    }
    let now_iso = utc_now_iso();
    let mut out = Vec::new();

    for (region_id, region_level, leaf_ids) in regions {
        let is_cons = is_consortium_scope_marker(region_id, Some(region_level), None);
        let territory_scope = if is_cons {
            String::from(TERRITORY_SCOPE_CONSORTIUM)
        } else if region_level == "municipality" {
            String::from(TERRITORY_SCOPE_MUNICIPALITY)
        } else {
            String::from(TERRITORY_SCOPE_REGION)
        };

        let mut member_ufs: BTreeSet<String> = BTreeSet::new();
        let mut by_year_leaves: BTreeMap<i32, Vec<&GoldTerritorySnapshot>> = BTreeMap::new();
        for leaf in leaf_ids {
            if let Some(uf_p) = extract_uf_prefix(leaf)
                && uf_p != "BR"
            {
                member_ufs.insert(uf_p);
            }
            if let Some(snap) = snap_by_tid.get(leaf.as_str()) {
                if snap.uf != "BR" && !snap.uf.is_empty() {
                    member_ufs.insert(snap.uf.clone());
                }
                by_year_leaves.entry(snap.valid_year).or_default().push(snap);
            }
        }
        if let Some(reg_snap) = snap_by_tid.get(region_id.as_str()) {
            by_year_leaves
                .entry(reg_snap.valid_year)
                .or_default();
        }

        // Aggregate isolated consortium contracts matching this consortium or its authority_unit_id
        let mut cons_ctr_by_year: BTreeMap<i32, (i64, i64, i64)> = BTreeMap::new();
        if is_cons {
            let mut seen_ctr_idx: HashSet<usize> = HashSet::new();
            let mut lookup_keys: Vec<&str> = vec![region_id.as_str()];
            if let Some(stripped) = region_id.strip_prefix("consortium:")
                && stripped != region_id
            {
                lookup_keys.push(stripped);
            }
            for key in lookup_keys {
                if let Some(matched_rows) = contracts_by_key.get(key) {
                    for &(idx, row) in matched_rows {
                        if !seen_ctr_idx.insert(idx) {
                            continue;
                        }
                        if let SilverRow::ContractPncp {
                            territory_id,
                            uf,
                            signed_year,
                            authority_unit_id,
                            initial_cents,
                            amendments_cents,
                            paid_cents,
                            ..
                        } = row
                        {
                            let matches_region = territory_id == region_id
                                || authority_unit_id == region_id
                                || region_id
                                    .strip_prefix("consortium:")
                                    .is_some_and(|a| a == authority_unit_id);
                            if !matches_region {
                                continue;
                            }
                            let cu = clean_uf(uf);
                            if cu != "BR" && cu.len() == 2 {
                                member_ufs.insert(cu);
                            }
                            let entry = cons_ctr_by_year.entry(*signed_year).or_insert((0, 0, 0));
                            entry.0 = entry
                                .0
                                .saturating_add(initial_cents.saturating_add(*amendments_cents).max(0));
                            entry.1 = entry.1.saturating_add((*paid_cents).max(0));
                            entry.2 = entry.2.saturating_add(1);
                        }
                    }
                }
            }
        }

        let member_ufs_vec: Vec<String> = member_ufs.into_iter().collect();
        let direct_uf = extract_uf_prefix(region_id).unwrap_or_else(|| String::from("BR"));
        let uf = if is_cons {
            normalize_consortium_uf(&direct_uf, true, &member_ufs_vec)
        } else if member_ufs_vec.len() == 1 {
            member_ufs_vec[0].clone()
        } else {
            String::from("BR")
        };

        let mut years: BTreeSet<i32> = by_year_leaves.keys().copied().collect();
        years.extend(cons_ctr_by_year.keys().copied());

        for yr in years {
            let leaves = by_year_leaves.get(&yr).map(Vec::as_slice).unwrap_or(&[]);
            let (cons_tot, cons_paid, cons_cnt) =
                cons_ctr_by_year.get(&yr).copied().unwrap_or((0, 0, 0));
            let n_total = i64::try_from(leaf_ids.len().max(leaves.len())).unwrap_or(i64::MAX);
            let mut vals: Vec<(&str, i64)> = Vec::new();
            let mut num_acc: i128 = 0;
            let mut den_acc: i128 = 0;
            let mut n_known = 0_i64;
            let mut n_app_unk = 0_i64;
            let mut prov = false;
            let mut any_alg = false;
            let mut pop_weights: Vec<i64> = Vec::new();
            let mut lpa_mu_sum: i128 = 0;
            let mut lpa_lam_sum: i128 = 0;
            let mut lpa_cnt: i128 = 0;
            let mut epi_min: Option<i64> = None;
            let mut gov_min: Option<i64> = None;
            for s in leaves {
                prov |= s.is_provisional;
                any_alg |= s.trajectory_absorbed;
                if let Some(pop) = s.population_n.filter(|&p| p > 0) {
                    pop_weights.push(pop);
                }
                if let Some(e) = s.s_epi_ppm {
                    epi_min = Some(epi_min.map_or(e, |cur| cur.min(e)));
                }
                if let Some(g) = s.s_gov_ppm {
                    gov_min = Some(gov_min.map_or(g, |cur| cur.min(g)));
                }
                let (leaf_mu, leaf_lam) = if s.lpa_mu_ppm > 0 || s.lpa_lambda_ppm > 0 {
                    (
                        s.lpa_mu_ppm.clamp(0, SCALE),
                        s.lpa_lambda_ppm.clamp(0, SCALE),
                    )
                } else if s.trajectory_absorbed {
                    (s.s_vital_ppm.unwrap_or(0).clamp(0, SCALE), SCALE)
                } else if let Some(v) = s.s_vital_ppm {
                    let clamped = v.clamp(0, SCALE);
                    let lam = if clamped < 750_000 {
                        (SCALE - clamped).clamp(0, SCALE)
                    } else {
                        0
                    };
                    (clamped, lam)
                } else {
                    (0, 0)
                };
                lpa_mu_sum += i128::from(leaf_mu);
                lpa_lam_sum += i128::from(leaf_lam);
                lpa_cnt += 1;
                if let Some(v) = s.s_vital_ppm {
                    n_known += 1;
                    let w = i128::from(s.population_n.unwrap_or(1).max(1));
                    num_acc += i128::from(v) * w;
                    den_acc += w;
                    vals.push((s.territory_id.as_str(), v));
                } else {
                    n_app_unk += 1;
                }
            }
            vals.sort_by_key(|&(_, v)| v);
            let min_entry = vals.first().copied();
            let max_entry = vals.last().copied();
            let ratio = if den_acc > 0 {
                i64::try_from(num_acc / den_acc)
                    .ok()
                    .map(|v| v.clamp(0, SCALE))
            } else if is_cons && cons_tot > 0 {
                ratio_ppm_i64(cons_paid, cons_tot)
            } else {
                None
            };
            let p50 = (!vals.is_empty()).then(|| vals[vals.len() / 2].1);
            let p10 = (!vals.is_empty()).then(|| vals[vals.len() / 10].1);
            let p90 = (!vals.is_empty()).then(|| vals[(vals.len() * 9) / 10].1);
            let coverage_ppm = if n_total > 0 {
                i64::try_from((i128::from(n_known) * i128::from(SCALE)) / i128::from(n_total))
                    .unwrap_or(SCALE)
                    .clamp(0, SCALE)
            } else if is_cons && cons_cnt > 0 {
                SCALE
            } else {
                0
            };
            let epoch_sha = sha256_hex(
                format!(
                    "{mesh_id}|{region_id}|{yr}|{territory_scope}|{uf}|{cons_tot}|{cons_paid}|{n_known}"
                )
                .as_bytes(),
            );
            out.push(GoldRegionalRollup {
                mesh_id: mesh_id.to_owned(),
                territory_id: region_id.clone(),
                territory_level: region_level.clone(),
                territory_scope: territory_scope.clone(),
                uf: uf.clone(),
                valid_year: yr,
                metric_code: if is_cons && leaves.is_empty() {
                    String::from("consortium_contracts_execution")
                } else {
                    String::from("s_vital_ppm")
                },
                n_total,
                n_known,
                n_applicable_unknown: n_app_unk,
                n_inapplicable: 0,
                n_not_askable: 0,
                eligible_universe: n_total,
                coverage_ppm,
                num_sum_text: if num_acc > 0 {
                    num_acc.to_string()
                } else {
                    cons_paid.to_string()
                },
                den_sum_text: if den_acc > 0 {
                    den_acc.to_string()
                } else {
                    cons_tot.to_string()
                },
                ratio_ppm: ratio,
                ratio_codd_tag: if ratio.is_some() { 0 } else { 1 },
                p10_ppm: p10,
                p50_ppm: p50,
                p90_ppm: p90,
                min_ppm: min_entry.map(|x| x.1),
                max_ppm: max_entry.map(|x| x.1),
                worst_child_id: min_entry.map(|x| x.0.to_owned()),
                best_child_id: max_entry.map(|x| x.0.to_owned()),
                intra_regional_leontief_floor_ppm: min_entry.map(|x| x.1),
                gini_intra_ppm: None,
                kish_deff_ppm: if pop_weights.is_empty() {
                    SCALE
                } else {
                    kish_design_effect(&pop_weights).unwrap_or(SCALE)
                },
                n_eff: {
                    let deff = if pop_weights.is_empty() {
                        SCALE
                    } else {
                        kish_design_effect(&pop_weights).unwrap_or(SCALE)
                    };
                    effective_sample(n_known.max(0), deff).unwrap_or(n_known.max(0))
                },
                fde_u8: {
                    let overdetermined = if lpa_cnt > 0 {
                        let mu_avg = i64::try_from(lpa_mu_sum / lpa_cnt).unwrap_or(0).clamp(0, SCALE);
                        let lam_avg = i64::try_from(lpa_lam_sum / lpa_cnt).unwrap_or(0).clamp(0, SCALE);
                        mu_avg + lam_avg > SCALE
                    } else {
                        false
                    };
                    if overdetermined || (any_alg && n_known > 0) {
                        3
                    } else if n_known == 0 && !(is_cons && ratio.is_some()) {
                        0
                    } else {
                        1
                    }
                },
                lpa2v_mu: if lpa_cnt > 0 {
                    i64::try_from(lpa_mu_sum / lpa_cnt).unwrap_or(0).clamp(0, SCALE)
                } else {
                    ratio.unwrap_or(0)
                },
                lpa2v_lambda: if lpa_cnt > 0 {
                    i64::try_from(lpa_lam_sum / lpa_cnt).unwrap_or(0).clamp(0, SCALE)
                } else {
                    match ratio {
                        Some(r) if r < 750_000 => (SCALE - r).clamp(0, SCALE),
                        _ => 0,
                    }
                },
                flags_bitmask: if prov { 8 } else { 0 },
                level1_packed_byte: {
                    let rollup_codd = if n_total == 0 && !(is_cons && cons_cnt > 0) {
                        CoddStatusTag::NotAskable
                    } else if coverage_ppm >= 800_000 {
                        CoddStatusTag::Known
                    } else {
                        CoddStatusTag::ApplicableUnknown
                    };
                    let lpa_mu_eff = if lpa_cnt > 0 {
                        i64::try_from(lpa_mu_sum / lpa_cnt).unwrap_or(0).clamp(0, SCALE)
                    } else {
                        ratio.unwrap_or(0)
                    };
                    let lpa_lam_eff = if lpa_cnt > 0 {
                        i64::try_from(lpa_lam_sum / lpa_cnt).unwrap_or(0).clamp(0, SCALE)
                    } else {
                        match ratio {
                            Some(r) if r < 750_000 => (SCALE - r).clamp(0, SCALE),
                            _ => 0,
                        }
                    };
                    let lpa_over = lpa_mu_eff + lpa_lam_eff > SCALE;
                    let vital_coord = min_entry.map(|x| x.1).or_else(|| (!is_cons).then_some(ratio).flatten());
                    let gov_coord = if is_cons && leaves.is_empty() {
                        ratio
                    } else {
                        gov_min
                    };
                    let epi_coord = if rollup_codd == CoddStatusTag::Known {
                        epi_min.or(Some(coverage_ppm))
                    } else {
                        None
                    };
                    let axis_hint = if is_cons && leaves.is_empty() {
                        BindingAxisTag::Governance
                    } else {
                        BindingAxisTag::Vital
                    };
                    step_cue_for_metrics(
                        epi_coord,
                        vital_coord,
                        gov_coord,
                        axis_hint,
                        rollup_codd,
                        lpa_over,
                        0,
                    )
                    .pack()
                },
                algedonic_global: any_alg,
                algedonic_interior: min_entry.is_some_and(|x| x.1 < 750_000),
                algedonic_rgi_cluster: false,
                is_provisional: prov,
                consortium_contract_total_cents: cons_tot,
                consortium_contract_paid_cents: cons_paid,
                consortium_contracts_count: cons_cnt,
                local_membership_manifest_sha256: epoch_sha.clone(),
                synced_frost_manifest_sha256: None,
                sync_age_secs: None,
                hysteresis_streak_epochs: 0,
                data_epoch_sha256: epoch_sha,
                computed_at: now_iso.clone(),
            });
        }
    }
    out
}

/// Maps live step coordinates through [`capiba_stoch::core::step`] into an 8-bit [`Level1Cue`]
/// without consulting retrospective [`capiba_stoch::core::diagnose`] folds.
fn step_cue_for_metrics(
    s_epi_ppm: Option<i64>,
    s_vital_ppm: Option<i64>,
    s_gov_ppm: Option<i64>,
    default_binding_axis: BindingAxisTag,
    codd_status: CoddStatusTag,
    lpa_overdetermined: bool,
    reserve: i64,
) -> Level1Cue {
    let missing_any = s_epi_ppm.is_none() || s_vital_ppm.is_none() || s_gov_ppm.is_none();
    let vital_floor_breached = s_vital_ppm.is_some_and(|v| v < 500_000);
    let gov_alert = s_gov_ppm.is_some_and(|v| v < 500_000) || lpa_overdetermined;

    let instrument = if missing_any {
        let slot = if s_epi_ppm.is_none() {
            StochMissingSlot::new(3).unwrap_or(StochMissingSlot::T1)
        } else if s_vital_ppm.is_none() {
            StochMissingSlot::T5
        } else {
            StochMissingSlot::new(6).unwrap_or(StochMissingSlot::T1)
        };
        StochInstrument::Incomplete(slot)
    } else {
        let e = s_epi_ppm.unwrap_or(0).clamp(0, SCALE);
        let v = s_vital_ppm.unwrap_or(0).clamp(0, SCALE);
        let g = s_gov_ppm.unwrap_or(0).clamp(0, SCALE);
        StochInstrument::Sealed(StochSevenReadings::new([e, e, e, v, v, g, g]))
    };

    let present = [s_epi_ppm, s_vital_ppm, s_gov_ppm];
    let min_present = present
        .into_iter()
        .flatten()
        .map(|v| v.clamp(0, SCALE))
        .min();
    let max_present = present
        .into_iter()
        .flatten()
        .map(|v| v.clamp(0, SCALE))
        .max();
    let l = min_present.unwrap_or(0);
    let u = max_present.unwrap_or(l).max(l);

    let state = StochState::seal(
        StochControlTape::Attested,
        StochBounds::new(l, u, 1, 0),
        StochCapacity::new(750_000, 0, reserve.clamp(0, STOCH_MAX_ABS)),
        StochGuards::new(instrument),
        StochParams::new(
            1,
            1,
            true,
            vital_floor_breached,
            gov_alert,
            false,
            StochThresholds::new(500_000, 250_000),
        ),
    );
    let regime = state
        .and_then(|s| stoch_core::step(&s))
        .unwrap_or(StochRegime::Quarantine {
            missing: StochMissingSlot::T1,
        });
    let regime_tag = RegimeTag::from_regime(&regime);
    let algedonic = matches!(regime_tag, RegimeTag::AlgedonicHalt);
    let binding_axis = if matches!(
        regime_tag,
        RegimeTag::Quarantine | RegimeTag::InwardAction | RegimeTag::ReversibleFractionalProbe
    ) || min_present.is_some_and(|m| m < 750_000)
        || vital_floor_breached
        || gov_alert
    {
        default_binding_axis
    } else {
        BindingAxisTag::None
    };

    Level1Cue {
        regime: regime_tag,
        binding_axis,
        algedonic,
        codd_status,
    }
}
