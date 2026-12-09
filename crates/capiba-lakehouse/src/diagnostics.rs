#![forbid(unsafe_code)]

//! Deterministic zero-float diagnostics for the Lakehouse Gold layer (`DEC-036(a)`, `DEC-037(c)`):
//! - Auditable random selection (per-epoch deterministic hash) of below-threshold S3* contracts (`spot-checks`).
//! - Detection of potential cumulative contract splitting below the threshold (`(cnpj, authority, domain, year)`).
//! - Diagnostic bunching metric in the `[80%..120%]` band around the S3* threshold (with Codd quorum `n >= 5`).
//! - Murphy (1973) decomposition of the Brier score (`REL - RES + UNC`) for S3* binary alert calibration.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use capiba_core::capital::{DEFAULT_S3STAR_SPOT_CHECK_RATE_PPM, is_s3star_random_spot_check};
use capiba_core::policy_params::{LakehouseDiagnosticsPolicyParams, PolicyParams};
use capiba_core::sha256::sha256_hex;
use capiba_stoch::core::SCALE;
use capiba_stoch::math::{Interval, integer_root, moulton_cluster_deff, widen_before_seal};
use capiba_store::ledger_repo::utc_now_iso;
use serde::{Deserialize, Serialize};

use crate::error::LakehouseResult;

pub const DEFAULT_SPOT_CHECK_RATE_PPM: i64 = DEFAULT_S3STAR_SPOT_CHECK_RATE_PPM;
/// Minimum quorum for descriptive bunching snapshot (`DEC-071`, reducing false positives under H0 from 18.75% at n=5 to 5.77% at n=20).
pub const BUNCHING_MIN_QUORUM: usize = 20;
pub const BUNCHING_ALERT_SHARE_PPM: i64 = 700_000;
/// Full Brazilian municipal testing family (`M = 5,571`) for e-BH FDR multiplicity control.
pub const NATIONAL_MUNICIPALITY_UNIVERSE: usize = 5_571;
/// Conservative intraclass correlation (`rho_cl = 0.10`) for Moulton contractor-cluster DEFF.
pub const MOULTON_DEFAULT_ICC_PPM: i64 = 100_000;
/// Benjamini-Hochberg / e-BH FDR target level (`alpha = 0.05`).
pub const EBH_ALPHA_PPM: i64 = 50_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractDiagnosticInput {
    pub contract_id: String,
    pub territory_id: String,
    pub uf: String,
    pub contractor_cnpj: String,
    pub authority_unit_id: String,
    pub policy_domain_code: String,
    pub fiscal_year: i32,
    pub total_value_cents: i64,
    pub silence_threshold_cents: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpotCheckSelection {
    pub contract_id: String,
    pub territory_id: String,
    pub epoch_key: String,
    pub bucket_ppm: i64,
    pub threshold_rate_ppm: i64,
    pub total_value_cents: i64,
    pub silence_threshold_cents: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractSplittingCluster {
    pub territory_id: String,
    pub uf: String,
    pub contractor_cnpj: String,
    pub authority_unit_id: String,
    pub policy_domain_code: String,
    pub fiscal_year: i32,
    pub below_threshold_contracts_n: usize,
    pub cumulative_value_cents: i64,
    pub silence_threshold_cents: i64,
    pub excess_over_threshold_cents: i64,
    pub contract_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerritorialBunchingEntry {
    pub territory_id: String,
    pub evaluated_band_n: usize,
    pub just_below_n: usize,
    pub just_above_n: usize,
    pub just_below_share_ppm: i64,
    pub bunching_alert: bool,
    #[serde(default)]
    pub moulton_deff_ppm: i64,
    #[serde(default)]
    pub widened_lo_ppm: i64,
    #[serde(default)]
    pub widened_hi_ppm: i64,
    #[serde(default)]
    pub e_value_ppm: i64,
    #[serde(default)]
    pub ebh_rejected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThresholdBunchingReport {
    pub evaluated_band_n: usize,
    pub just_below_n: usize,
    pub just_above_n: usize,
    /// `None` when `evaluated_band_n < min_quorum` (Codd `ApplicableUnknown`).
    pub just_below_share_ppm: Option<i64>,
    pub bunching_alert: bool,
    pub min_quorum: usize,
    #[serde(default)]
    pub distinct_territories_n: usize,
    #[serde(default)]
    pub distinct_contractors_n: usize,
    #[serde(default)]
    pub single_entity_concentration_warning: bool,
    #[serde(default)]
    pub territorial_bunching: Vec<TerritorialBunchingEntry>,
    #[serde(default)]
    pub quorum_territories_n: usize,
    #[serde(default)]
    pub alerted_territories_n: usize,
    #[serde(default)]
    pub multiplicity_warning: bool,
    #[serde(default)]
    pub moulton_deff_ppm: i64,
    #[serde(default)]
    pub widened_lo_ppm: Option<i64>,
    #[serde(default)]
    pub widened_hi_ppm: Option<i64>,
    #[serde(default)]
    pub ebh_universe_n: usize,
    #[serde(default)]
    pub ebh_alpha_ppm: i64,
    #[serde(default)]
    pub ebh_rejected_n: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryCalibrationSample {
    pub forecast_ppm: i64,
    pub observed_positive: bool,
    #[serde(default)]
    pub is_spot_check: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MurphyBrierReport {
    pub sample_n: usize,
    pub bins_n: usize,
    pub base_rate_ppm: i64,
    pub brier_ppm: i64,
    pub reliability_ppm: i64,
    pub resolution_ppm: i64,
    pub uncertainty_ppm: i64,
    #[serde(default)]
    pub rounding_residual_ppm: i64,
    pub low_sample_warning: bool,
    /// Purely descriptive metadata (does not alter Murphy's formula): `true` when all observed forecasts belong to `{0, SCALE}`.
    #[serde(default)]
    pub binary_alert_regime: bool,
    #[serde(default)]
    pub positive_n: usize,
    #[serde(default)]
    pub spot_check_n: usize,
    #[serde(default)]
    pub targeted_n: usize,
    #[serde(default)]
    pub verification_bias_warning: bool,
    #[serde(default)]
    pub lookahead_excluded_n: usize,
    /// `true` iff `brier_ppm < uncertainty_ppm && resolution_ppm > 0` (Brake 1, `48:151`).
    #[serde(default)]
    pub beats_climatology: bool,
    /// Brier score restricted exclusively to random S3* spot-checks (`is_spot_check`), avoiding contamination from targeted selection (`48:317`).
    /// Suppressed (`None`) when `spot_check_n < 10 && spot_check_positive_n == 0` (`DEC-115`).
    #[serde(default)]
    pub spot_check_brier_ppm: Option<i64>,
    #[serde(default)]
    pub spot_check_positive_n: usize,
    #[serde(default)]
    pub spot_check_low_sample_warning: bool,
    #[serde(default)]
    pub spot_check_zero_event_upper_ppm: Option<i64>,
    #[serde(default)]
    pub spot_check_reconstructed_ex_post: bool,
    #[serde(default)]
    pub excluded_share_ppm: i64,
    #[serde(default)]
    pub brier_manski_lower_ppm: i64,
    #[serde(default)]
    pub brier_manski_upper_ppm: i64,
    #[serde(default)]
    pub support_censoring_warning: bool,
}

impl MurphyBrierReport {
    /// Marks that S3* labels/spot-checks in this report were reconstructed *ex post* (`DEC-123`).
    #[must_use]
    pub const fn with_reconstructed_ex_post(mut self, reconstructed: bool) -> Self {
        self.spot_check_reconstructed_ex_post = reconstructed;
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossUnitDomainWatch {
    pub territory_id: String,
    pub uf: String,
    pub contractor_cnpj: String,
    pub policy_domain_code: String,
    pub fiscal_year: i32,
    pub distinct_authority_units_n: usize,
    pub below_threshold_contracts_n: usize,
    pub cumulative_value_cents: i64,
    pub silence_threshold_cents: i64,
    pub excess_over_threshold_cents: i64,
    pub contract_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldDiagnosticsReport {
    pub generated_at: String,
    pub epoch_key: String,
    pub spot_check_rate_ppm: i64,
    pub spot_checks: Vec<SpotCheckSelection>,
    pub splitting_clusters: Vec<ContractSplittingCluster>,
    pub threshold_bunching: ThresholdBunchingReport,
    pub s3star_brier: Option<MurphyBrierReport>,
    #[serde(default)]
    pub cross_unit_domain_watches: Vec<CrossUnitDomainWatch>,
    #[serde(default)]
    pub unattributed_authority_unit_contracts_n: usize,
    #[serde(default)]
    pub policy_epoch: u64,
    #[serde(default)]
    pub policy_params_sha256: String,
}

/// Exact zero-event 95% confidence upper bound: `round((1 - 0.05^(1/n)) * 1_000_000)` for `n = 1..=30`,
/// using the Rule-of-Three integer bound (`min(SCALE, round(3_000_000 / n))`) for `n > 30`.
const ZERO_EVENT_UPPER_LUT_PPM: [i64; 30] = [
    950_000, 776_393, 631_597, 527_129, 450_720, 393_038, 348_164, 312_344, 283_129, 258_866,
    238_404, 220_922, 205_817, 192_636, 181_036, 170_750, 161_566, 153_318, 145_869, 139_108,
    132_946, 127_305, 122_123, 117_346, 112_928, 108_830, 105_019, 101_466, 98_145, 95_034,
];

#[must_use]
pub const fn zero_event_upper_bound_ppm(n: usize) -> i64 {
    if n == 0 {
        return SCALE;
    }
    if n <= 30 {
        return ZERO_EVENT_UPPER_LUT_PPM[n - 1];
    }
    let n_i = if n > (i64::MAX as usize) {
        i64::MAX
    } else {
        n as i64
    };
    let approx = (3_000_000_i64 + n_i / 2) / n_i;
    if approx > SCALE { SCALE } else { approx }
}

fn div_round_nonneg(num: i128, den: i128) -> i64 {
    if den <= 0 || num <= 0 {
        return 0;
    }
    i64::try_from((num + den / 2) / den).unwrap_or(i64::MAX)
}

/// Selects below-threshold S3* contracts via deterministic per-epoch SHA-256 hash (`DEC-036(a)`).
#[must_use]
pub fn select_below_threshold_spot_checks(
    contracts: &[ContractDiagnosticInput],
    epoch_key: &str,
    rate_ppm: i64,
) -> Vec<SpotCheckSelection> {
    let clamped_rate = rate_ppm.clamp(0, SCALE);
    let mut out = Vec::new();
    if clamped_rate == 0 {
        return out;
    }
    for c in contracts {
        if c.total_value_cents <= 0
            || c.silence_threshold_cents <= 0
            || c.total_value_cents >= c.silence_threshold_cents
        {
            continue;
        }
        if !is_s3star_random_spot_check(&c.contract_id, &c.territory_id, epoch_key, clamped_rate) {
            continue;
        }
        let seed = format!(
            "s3star-spot-check:v1|{epoch_key}|{}|{}",
            c.territory_id, c.contract_id
        );
        let hex = sha256_hex(seed.as_bytes());
        assert_eq!(hex.len(), 64, "sha256_hex must emit 64 hex chars");
        let raw_u64 = u64::from_str_radix(&hex[..16], 16).unwrap_or(u64::MAX);
        let bucket_ppm = i64::try_from(raw_u64 % (SCALE as u64)).unwrap_or(SCALE - 1);
        out.push(SpotCheckSelection {
            contract_id: c.contract_id.clone(),
            territory_id: c.territory_id.clone(),
            epoch_key: String::from(epoch_key),
            bucket_ppm,
            threshold_rate_ppm: clamped_rate,
            total_value_cents: c.total_value_cents,
            silence_threshold_cents: c.silence_threshold_cents,
        });
    }
    out.sort_by(|a, b| {
        a.territory_id
            .cmp(&b.territory_id)
            .then_with(|| a.bucket_ppm.cmp(&b.bucket_ppm))
            .then_with(|| a.contract_id.cmp(&b.contract_id))
    });
    out
}

/// Normalizes a 14-digit legal-entity CNPJ to its 8-digit root (`cnpj_root_8`),
/// capturing coordinated splitting across headquarters and branches (`CAP-48-4`).
fn normalize_cnpj_splitting_key(raw: &str) -> String {
    let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
    if digits.len() == 14 {
        digits[..8].to_owned()
    } else if !digits.is_empty() {
        digits
    } else {
        raw.trim().to_owned()
    }
}

/// Detects aggregate contract splitting by `(territory_id, cnpj_root_8, authority_unit_id, policy_domain_code, fiscal_year)`
/// over contracts individually below the S3* threshold whose sum meets or exceeds the cutoff (`DEC-036(a)`, `CAP-48-4`).
///
/// Normative scope: grouping by `fiscal_year` follows the fiscal-year boundary of Brazilian Law 14.133/2021,
/// Art. 75, § 1, I ("within the fiscal year"). The `below_threshold_contracts_n >= 2` filter
/// is an explicit defensive invariant (a single contract strictly below the cutoff cannot sum `>= cutoff`).
/// Cross-year sliding windows (year N / N+1) depend on full ISO date ingestion in `SilverRow::ContractPncp`.
#[must_use]
pub fn detect_contract_splitting(
    contracts: &[ContractDiagnosticInput],
) -> Vec<ContractSplittingCluster> {
    type Key = (String, String, String, String, i32);
    struct Accum {
        uf: String,
        threshold: i64,
        sum: i64,
        ids: BTreeSet<String>,
    }
    let mut groups: BTreeMap<Key, Accum> = BTreeMap::new();
    for c in contracts {
        let authority_unit = c.authority_unit_id.trim();
        let cnpj_key = normalize_cnpj_splitting_key(&c.contractor_cnpj);
        if authority_unit.is_empty()
            || cnpj_key.is_empty()
            || c.total_value_cents <= 0
            || c.silence_threshold_cents <= 0
            || c.total_value_cents >= c.silence_threshold_cents
        {
            continue;
        }
        let key = (
            c.territory_id.clone(),
            cnpj_key,
            authority_unit.to_owned(),
            c.policy_domain_code.clone(),
            c.fiscal_year,
        );
        let entry = groups.entry(key).or_insert_with(|| Accum {
            uf: c.uf.clone(),
            threshold: c.silence_threshold_cents,
            sum: 0,
            ids: BTreeSet::new(),
        });
        entry.threshold = entry.threshold.min(c.silence_threshold_cents);
        entry.sum = entry.sum.saturating_add(c.total_value_cents);
        entry.ids.insert(c.contract_id.clone());
    }

    let mut clusters = Vec::new();
    for ((territory_id, contractor_cnpj, authority_unit_id, policy_domain_code, fiscal_year), acc) in
        groups
    {
        if acc.ids.len() >= 2 && acc.sum >= acc.threshold {
            clusters.push(ContractSplittingCluster {
                territory_id,
                uf: acc.uf,
                contractor_cnpj,
                authority_unit_id,
                policy_domain_code,
                fiscal_year,
                below_threshold_contracts_n: acc.ids.len(),
                cumulative_value_cents: acc.sum,
                silence_threshold_cents: acc.threshold,
                excess_over_threshold_cents: acc.sum.saturating_sub(acc.threshold),
                contract_ids: acc.ids.into_iter().collect(),
            });
        }
    }
    clusters.sort_by(|a, b| {
        b.excess_over_threshold_cents
            .cmp(&a.excess_over_threshold_cents)
            .then_with(|| a.territory_id.cmp(&b.territory_id))
            .then_with(|| a.contractor_cnpj.cmp(&b.contractor_cnpj))
    });
    clusters
}

/// Detects an informational cross-authority watchlist (separate from `detect_contract_splitting`) restricted to the same
/// specific `policy_domain_code` (`!= "orcamento_integridade_administracao"`) when `distinct_authority_units_n >= 2` (`DEC-124`).
#[must_use]
pub fn detect_cross_unit_domain_watches(
    contracts: &[ContractDiagnosticInput],
) -> Vec<CrossUnitDomainWatch> {
    type Key = (String, String, String, i32);
    struct Accum {
        uf: String,
        threshold: i64,
        sum: i64,
        units: BTreeSet<String>,
        ids: BTreeSet<String>,
    }
    let mut groups: BTreeMap<Key, Accum> = BTreeMap::new();
    for c in contracts {
        let dom = c.policy_domain_code.trim();
        if dom.is_empty() || dom == "orcamento_integridade_administracao" {
            continue;
        }
        let unit = c.authority_unit_id.trim();
        if unit.is_empty() {
            continue;
        }
        let cnpj_key = normalize_cnpj_splitting_key(&c.contractor_cnpj);
        if cnpj_key.is_empty()
            || c.total_value_cents <= 0
            || c.silence_threshold_cents <= 0
            || c.total_value_cents >= c.silence_threshold_cents
        {
            continue;
        }
        let key = (
            c.territory_id.clone(),
            cnpj_key,
            dom.to_owned(),
            c.fiscal_year,
        );
        let entry = groups.entry(key).or_insert_with(|| Accum {
            uf: c.uf.clone(),
            threshold: c.silence_threshold_cents,
            sum: 0,
            units: BTreeSet::new(),
            ids: BTreeSet::new(),
        });
        entry.threshold = entry.threshold.min(c.silence_threshold_cents);
        entry.sum = entry.sum.saturating_add(c.total_value_cents);
        entry.units.insert(unit.to_owned());
        entry.ids.insert(c.contract_id.clone());
    }

    let mut watches = Vec::new();
    for ((territory_id, contractor_cnpj, policy_domain_code, fiscal_year), acc) in groups {
        if acc.units.len() >= 2 && acc.ids.len() >= 2 && acc.sum >= acc.threshold {
            watches.push(CrossUnitDomainWatch {
                territory_id,
                uf: acc.uf,
                contractor_cnpj,
                policy_domain_code,
                fiscal_year,
                distinct_authority_units_n: acc.units.len(),
                below_threshold_contracts_n: acc.ids.len(),
                cumulative_value_cents: acc.sum,
                silence_threshold_cents: acc.threshold,
                excess_over_threshold_cents: acc.sum.saturating_sub(acc.threshold),
                contract_ids: acc.ids.into_iter().collect(),
            });
        }
    }
    watches.sort_by(|a, b| {
        b.excess_over_threshold_cents
            .cmp(&a.excess_over_threshold_cents)
            .then_with(|| a.territory_id.cmp(&b.territory_id))
            .then_with(|| a.contractor_cnpj.cmp(&b.contractor_cnpj))
    });
    watches
}

fn compute_moulton_widened_interval(
    share_ppm: i64,
    band_n: usize,
    cluster_sizes: &[u64],
    moulton_default_icc_ppm: i64,
) -> (i64, i64, i64) {
    let deff_ppm = if cluster_sizes.is_empty() {
        SCALE
    } else {
        moulton_cluster_deff(cluster_sizes, moulton_default_icc_ppm).unwrap_or(SCALE)
    };
    let n = i128::try_from(band_n.max(1)).unwrap_or(1);
    let p = i128::from(share_ppm.clamp(0, SCALE));
    let var_num = p.saturating_mul(i128::from(SCALE).saturating_sub(p));
    let var_ppm2 = var_num / n;
    let se_ppm = integer_root(var_ppm2).unwrap_or(0);
    // Conservative 2-sigma baseline half-width widened by Moulton contractor-cluster DEFF.
    let raw_hw = se_ppm.saturating_mul(2).clamp(1, i128::from(SCALE));
    let raw_lo = (i128::from(share_ppm) - raw_hw).max(0) as i64;
    let raw_hi = (i128::from(share_ppm) + raw_hw).min(i128::from(SCALE)) as i64;
    let widened = Interval::new(raw_lo, raw_hi)
        .and_then(|iv| widen_before_seal(iv, 0, deff_ppm, 0))
        .unwrap_or(Interval {
            lo: raw_lo,
            hi: raw_hi,
        });
    (deff_ppm, widened.lo.max(0), widened.hi.min(SCALE))
}

/// Exact integer DEFF-adjusted binomial likelihood-ratio e-value in ppm (`p1 = 0.7` vs `H0: p <= 0.5`).
fn compute_deff_adjusted_bunching_e_value_ppm(
    below: usize,
    above: usize,
    moulton_deff_ppm: i64,
) -> i64 {
    let band_n = below.saturating_add(above);
    if band_n == 0 || below <= above {
        return 0;
    }
    let deff = i128::from(moulton_deff_ppm.max(SCALE));
    let scale = i128::from(SCALE);
    let k_eff = ((i128::try_from(below).unwrap_or(0) * scale) / deff).max(0) as usize;
    let n_eff = ((i128::try_from(band_n).unwrap_or(0) * scale + deff - 1) / deff).max(k_eff as i128)
        as usize;
    let a_eff = n_eff.saturating_sub(k_eff);

    let cap = i128::from(i64::MAX / 4);
    let mut e_ppm: i128 = scale;
    for _ in 0..k_eff {
        e_ppm = (e_ppm.saturating_mul(7) / 5).min(cap);
    }
    for _ in 0..a_eff {
        e_ppm = e_ppm.saturating_mul(3) / 5;
    }
    i64::try_from(e_ppm.clamp(0, i128::from(i64::MAX))).unwrap_or(i64::MAX)
}

/// Descriptive bunching ratio snapshot in `[80%, 100%)` vs `[100%, 120%]` of the S3* threshold
/// (`DEC-036(a)`, `DEC-076`), coupled with Moulton cluster DEFF, `widen_before_seal`, and
/// exact `e-BH` FDR control across the `5,571`-municipality national testing family.
#[must_use]
pub fn compute_threshold_bunching(contracts: &[ContractDiagnosticInput]) -> ThresholdBunchingReport {
    compute_threshold_bunching_with_params(contracts, &LakehouseDiagnosticsPolicyParams::default())
}

/// Versioned-policy variant of [`compute_threshold_bunching`].
#[must_use]
pub fn compute_threshold_bunching_with_params(
    contracts: &[ContractDiagnosticInput],
    params: &LakehouseDiagnosticsPolicyParams,
) -> ThresholdBunchingReport {
    let mut just_below_n = 0_usize;
    let mut just_above_n = 0_usize;
    let mut distinct_territories: BTreeSet<&str> = BTreeSet::new();
    let mut distinct_contractors: BTreeSet<&str> = BTreeSet::new();
    let mut by_territory: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut by_territory_contractor: BTreeMap<&str, BTreeMap<String, u64>> = BTreeMap::new();
    let mut global_contractor_clusters: BTreeMap<String, u64> = BTreeMap::new();

    for (idx, c) in contracts.iter().enumerate() {
        if c.total_value_cents <= 0 || c.silence_threshold_cents <= 0 {
            continue;
        }
        let tot = i128::from(c.total_value_cents);
        let thr = i128::from(c.silence_threshold_cents);
        let in_band = if tot * 100 >= thr * 80 && tot < thr {
            just_below_n += 1;
            if !c.territory_id.trim().is_empty() {
                by_territory.entry(c.territory_id.as_str()).or_default().0 += 1;
            }
            true
        } else if tot >= thr && tot * 100 <= thr * 120 {
            just_above_n += 1;
            if !c.territory_id.trim().is_empty() {
                by_territory.entry(c.territory_id.as_str()).or_default().1 += 1;
            }
            true
        } else {
            false
        };
        if in_band {
            let cluster_key = if c.contractor_cnpj.trim().is_empty() {
                format!("__anon_{idx}")
            } else {
                distinct_contractors.insert(c.contractor_cnpj.as_str());
                c.contractor_cnpj.clone()
            };
            *global_contractor_clusters.entry(cluster_key.clone()).or_insert(0) += 1;
            if !c.territory_id.trim().is_empty() {
                distinct_territories.insert(c.territory_id.as_str());
                *by_territory_contractor
                    .entry(c.territory_id.as_str())
                    .or_default()
                    .entry(cluster_key)
                    .or_insert(0) += 1;
            }
        }
    }

    let min_quorum = params.bunching_min_quorum.max(5);
    let evaluated_band_n = just_below_n + just_above_n;
    let just_below_share_ppm = if evaluated_band_n >= min_quorum {
        Some(div_round_nonneg(
            i128::try_from(just_below_n).unwrap_or(0) * i128::from(SCALE),
            i128::try_from(evaluated_band_n).unwrap_or(1),
        ))
    } else {
        None
    };
    let global_clusters: Vec<u64> = global_contractor_clusters.into_values().collect();
    let global_deff_ppm = if global_clusters.is_empty() {
        SCALE
    } else {
        moulton_cluster_deff(&global_clusters, params.moulton_default_icc_ppm).unwrap_or(SCALE)
    };
    let (widened_lo_ppm, widened_hi_ppm) = if let Some(share) = just_below_share_ppm {
        let (_, lo, hi) = compute_moulton_widened_interval(
            share,
            evaluated_band_n,
            &global_clusters,
            params.moulton_default_icc_ppm,
        );
        (Some(lo), Some(hi))
    } else {
        (None, None)
    };
    let bunching_alert = just_below_share_ppm.is_some_and(|s| s >= params.bunching_alert_share_ppm);
    let distinct_territories_n = distinct_territories.len();
    let distinct_contractors_n = distinct_contractors.len();
    let single_entity_concentration_warning = bunching_alert && distinct_contractors_n <= 1;

    let mut territorial_bunching: Vec<TerritorialBunchingEntry> = by_territory
        .into_iter()
        .filter_map(|(territory_id, (below, above))| {
            let band_n = below + above;
            if band_n < min_quorum {
                return None;
            }
            let share_ppm = div_round_nonneg(
                i128::try_from(below).unwrap_or(0) * i128::from(SCALE),
                i128::try_from(band_n).unwrap_or(1),
            );
            let cluster_sizes: Vec<u64> = by_territory_contractor
                .get(territory_id)
                .map(|m| m.values().copied().collect())
                .unwrap_or_default();
            let (deff_ppm, t_lo, t_hi) = compute_moulton_widened_interval(
                share_ppm,
                band_n,
                &cluster_sizes,
                params.moulton_default_icc_ppm,
            );
            let e_value_ppm = compute_deff_adjusted_bunching_e_value_ppm(below, above, deff_ppm);
            Some(TerritorialBunchingEntry {
                territory_id: String::from(territory_id),
                evaluated_band_n: band_n,
                just_below_n: below,
                just_above_n: above,
                just_below_share_ppm: share_ppm,
                bunching_alert: share_ppm >= params.bunching_alert_share_ppm,
                moulton_deff_ppm: deff_ppm,
                widened_lo_ppm: t_lo,
                widened_hi_ppm: t_hi,
                e_value_ppm,
                ebh_rejected: false,
            })
        })
        .collect();

    // e-BH step-up FDR control across M = national_municipality_universe:
    // Sort quorum territories by e_value_ppm descending and find largest k such that
    // e_{(k)} >= M / (alpha * k)  <=>  e_{(k)}_ppm * ebh_alpha_ppm * k >= M * SCALE * SCALE.
    let mut ranked: Vec<(usize, i64)> = territorial_bunching
        .iter()
        .enumerate()
        .map(|(i, e)| (i, e.e_value_ppm))
        .collect();
    ranked.sort_by_key(|a| std::cmp::Reverse(a.1));
    let universe = params.national_municipality_universe.max(1);
    let rhs = i128::try_from(universe)
        .unwrap_or(5_571)
        .saturating_mul(i128::from(SCALE))
        .saturating_mul(i128::from(SCALE));
    let mut k_max: usize = 0;
    for (pos, &(_, e_ppm)) in ranked.iter().enumerate() {
        let rank = i128::try_from(pos + 1).unwrap_or(1);
        let lhs = i128::from(e_ppm)
            .saturating_mul(i128::from(params.ebh_alpha_ppm))
            .saturating_mul(rank);
        if lhs >= rhs {
            k_max = pos + 1;
        }
    }
    for (pos, &(idx, _)) in ranked.iter().enumerate() {
        if pos < k_max {
            territorial_bunching[idx].ebh_rejected = true;
        }
    }

    let quorum_territories_n = territorial_bunching.len();
    let alerted_territories_n = territorial_bunching
        .iter()
        .filter(|e| e.bunching_alert)
        .count();
    let ebh_rejected_n = k_max;
    let multiplicity_warning =
        alerted_territories_n > ebh_rejected_n || (quorum_territories_n >= 5 && alerted_territories_n > 0);

    ThresholdBunchingReport {
        evaluated_band_n,
        just_below_n,
        just_above_n,
        just_below_share_ppm,
        bunching_alert,
        min_quorum,
        distinct_territories_n,
        distinct_contractors_n,
        single_entity_concentration_warning,
        territorial_bunching,
        quorum_territories_n,
        alerted_territories_n,
        multiplicity_warning,
        moulton_deff_ppm: global_deff_ppm,
        widened_lo_ppm,
        widened_hi_ppm,
        ebh_universe_n: universe,
        ebh_alpha_ppm: params.ebh_alpha_ppm,
        ebh_rejected_n,
    }
}

/// Murphy (1973) decomposition of the decile-quantized Brier Score (`BS = REL - RES + UNC`) in exact integer ppm (`DEC-037(c)`).
#[must_use]
pub fn compute_murphy_brier(samples: &[BinaryCalibrationSample]) -> Option<MurphyBrierReport> {
    compute_murphy_brier_with_excluded(samples, 0)
}

/// Variant explicitly recording inspections excluded due to contract lookahead (`P1-3B3`).
#[must_use]
pub fn compute_murphy_brier_with_excluded(
    samples: &[BinaryCalibrationSample],
    lookahead_excluded_n: usize,
) -> Option<MurphyBrierReport> {
    if samples.is_empty() {
        return None;
    }
    let n = i128::try_from(samples.len()).ok()?;
    let scale = i128::from(SCALE);
    let mut bins: BTreeMap<i64, (i128, i128)> = BTreeMap::new();
    let mut obs_total = 0_i128;
    let mut brier_sum = 0_i128;
    let mut binary_alert_regime = true;
    let mut spot_check_n = 0usize;
    let mut targeted_n = 0usize;

    for s in samples {
        let clamped = s.forecast_ppm.clamp(0, SCALE);
        if clamped != 0 && clamped != SCALE {
            binary_alert_regime = false;
        }
        if s.is_spot_check {
            spot_check_n += 1;
        } else {
            targeted_n += 1;
        }
        let bin_f = ((clamped + 50_000) / 100_000) * 100_000;
        let y_ppm = if s.observed_positive { scale } else { 0 };
        let diff = i128::from(bin_f) - y_ppm;
        brier_sum = brier_sum.saturating_add(diff * diff);
        if s.observed_positive {
            obs_total += 1;
        }
        let entry = bins.entry(bin_f).or_insert((0, 0));
        entry.0 += 1;
        if s.observed_positive {
            entry.1 += 1;
        }
    }

    let base_rate_ppm = div_round_nonneg(obs_total * scale, n);
    let brier_ppm = div_round_nonneg(brier_sum, n * scale);
    let uncertainty_ppm = div_round_nonneg(obs_total * (n - obs_total) * scale, n * n);

    let mut rel_num_accum = 0_i128;
    let mut res_num_accum = 0_i128;
    for (bin_f, (n_k, y_k)) in &bins {
        if *n_k <= 0 {
            continue;
        }
        let q_k = i128::from(*bin_f);
        let rel_diff = n_k * q_k - scale * y_k;
        rel_num_accum = rel_num_accum.saturating_add(((rel_diff * rel_diff) + n_k / 2) / n_k);

        let res_diff = n * y_k - n_k * obs_total;
        res_num_accum =
            res_num_accum.saturating_add(((res_diff * res_diff * scale) + n_k / 2) / n_k);
    }

    let reliability_ppm = div_round_nonneg(rel_num_accum, n * scale);
    let resolution_ppm = div_round_nonneg(res_num_accum, n * n * n);
    let rounding_residual_ppm = brier_ppm - (reliability_ppm - resolution_ppm + uncertainty_ppm);
    let positive_n = usize::try_from(obs_total).unwrap_or(samples.len());
    let beats_climatology = brier_ppm < uncertainty_ppm && resolution_ppm > 0;
    let spot_check_positive_n = samples
        .iter()
        .filter(|s| s.is_spot_check && s.observed_positive)
        .count();
    let spot_check_low_sample_warning = spot_check_n > 0 && spot_check_n < 10 && spot_check_positive_n == 0;
    let spot_check_zero_event_upper_ppm = (spot_check_n > 0 && spot_check_positive_n == 0)
        .then(|| zero_event_upper_bound_ppm(spot_check_n));
    let spot_check_brier_ppm = if spot_check_n > 0 && !spot_check_low_sample_warning {
        let mut spot_sum = 0_i128;
        let mut spot_cnt = 0_i128;
        for s in samples.iter().filter(|s| s.is_spot_check) {
            let clamped = s.forecast_ppm.clamp(0, SCALE);
            let bin_f = ((clamped + 50_000) / 100_000) * 100_000;
            let y_ppm = if s.observed_positive { scale } else { 0 };
            let diff = i128::from(bin_f) - y_ppm;
            spot_sum = spot_sum.saturating_add(diff * diff);
            spot_cnt += 1;
        }
        Some(div_round_nonneg(spot_sum, spot_cnt * scale))
    } else {
        None
    };

    let excl = i128::try_from(lookahead_excluded_n).ok()?;
    let total_n = n.saturating_add(excl);
    let excluded_share_ppm = div_round_nonneg(excl.saturating_mul(scale), total_n);
    let brier_manski_lower_ppm = div_round_nonneg(brier_sum, total_n.saturating_mul(scale));
    let brier_manski_upper_ppm = div_round_nonneg(
        brier_sum.saturating_add(excl.saturating_mul(scale).saturating_mul(scale)),
        total_n.saturating_mul(scale),
    );
    let support_censoring_warning = lookahead_excluded_n > 0 && excluded_share_ppm >= 200_000;

    Some(MurphyBrierReport {
        sample_n: samples.len(),
        bins_n: bins.len(),
        base_rate_ppm,
        brier_ppm,
        reliability_ppm,
        resolution_ppm,
        uncertainty_ppm,
        rounding_residual_ppm,
        low_sample_warning: samples.len() < 10,
        binary_alert_regime,
        positive_n,
        spot_check_n,
        targeted_n,
        verification_bias_warning: targeted_n > 0,
        lookahead_excluded_n,
        beats_climatology,
        spot_check_brier_ppm,
        spot_check_positive_n,
        spot_check_low_sample_warning,
        spot_check_zero_event_upper_ppm,
        spot_check_reconstructed_ex_post: false,
        excluded_share_ppm,
        brier_manski_lower_ppm,
        brier_manski_upper_ppm,
        support_censoring_warning,
    })
}

#[must_use]
pub fn build_gold_diagnostics_report(
    contracts: &[ContractDiagnosticInput],
    epoch_key: &str,
    spot_check_rate_ppm: i64,
    calibration_samples: &[BinaryCalibrationSample],
) -> GoldDiagnosticsReport {
    build_gold_diagnostics_report_with_excluded(
        contracts,
        epoch_key,
        spot_check_rate_ppm,
        calibration_samples,
        0,
    )
}

#[must_use]
pub fn build_gold_diagnostics_report_with_excluded(
    contracts: &[ContractDiagnosticInput],
    epoch_key: &str,
    spot_check_rate_ppm: i64,
    calibration_samples: &[BinaryCalibrationSample],
    lookahead_excluded_n: usize,
) -> GoldDiagnosticsReport {
    let mut policy = PolicyParams::default();
    policy.lakehouse_diagnostics.spot_check_rate_ppm = spot_check_rate_ppm.clamp(0, SCALE);
    build_gold_diagnostics_report_with_params(
        contracts,
        epoch_key,
        calibration_samples,
        lookahead_excluded_n,
        &policy,
    )
}

#[must_use]
pub fn build_gold_diagnostics_report_with_params(
    contracts: &[ContractDiagnosticInput],
    epoch_key: &str,
    calibration_samples: &[BinaryCalibrationSample],
    lookahead_excluded_n: usize,
    policy: &PolicyParams,
) -> GoldDiagnosticsReport {
    let spot_check_rate_ppm = policy.lakehouse_diagnostics.spot_check_rate_ppm.clamp(0, SCALE);
    let unattributed_authority_unit_contracts_n = contracts
        .iter()
        .filter(|c| c.authority_unit_id.trim().is_empty())
        .count();
    GoldDiagnosticsReport {
        generated_at: utc_now_iso(),
        epoch_key: String::from(epoch_key),
        spot_check_rate_ppm,
        spot_checks: select_below_threshold_spot_checks(contracts, epoch_key, spot_check_rate_ppm),
        splitting_clusters: detect_contract_splitting(contracts),
        threshold_bunching: compute_threshold_bunching_with_params(
            contracts,
            &policy.lakehouse_diagnostics,
        ),
        s3star_brier: compute_murphy_brier_with_excluded(calibration_samples, lookahead_excluded_n),
        cross_unit_domain_watches: detect_cross_unit_domain_watches(contracts),
        unattributed_authority_unit_contracts_n,
        policy_epoch: policy.policy_epoch,
        policy_params_sha256: policy.canonical_hash_hex(),
    }
}

/// Persists an immutable epoch file under `epochs/` before atomically renaming `latest.json`
/// (on crash between the two renames, `latest.json` is never corrupted and remains intact at the prior epoch).
pub fn save_gold_diagnostics_report(
    root_dir: &Path,
    report: &GoldDiagnosticsReport,
) -> LakehouseResult<()> {
    let dir = root_dir
        .join("warehouse")
        .join("capiba")
        .join("gold_diagnostics");
    let epochs_dir = dir.join("epochs");
    std::fs::create_dir_all(&epochs_dir)?;
    let json = serde_json::to_string_pretty(report)?;
    let sha_full = sha256_hex(json.as_bytes());
    let sha12 = &sha_full[..12];
    let safe_epoch: String = report
        .epoch_key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let safe_epoch = if safe_epoch.is_empty() {
        String::from("epoch")
    } else {
        safe_epoch
    };
    let pid = std::process::id();

    let epoch_path = epochs_dir.join(format!("{safe_epoch}_{sha12}.json"));
    let epoch_tmp = epochs_dir.join(format!(".{safe_epoch}_{sha12}.{pid}.tmp"));
    std::fs::write(&epoch_tmp, &json)?;
    std::fs::rename(&epoch_tmp, &epoch_path)?;

    let path = dir.join("latest.json");
    let tmp = dir.join(format!(".latest.{pid}.json.tmp"));
    std::fs::write(&tmp, &json)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn load_gold_diagnostics_report(
    root_dir: &Path,
) -> LakehouseResult<Option<GoldDiagnosticsReport>> {
    let path = root_dir
        .join("warehouse")
        .join("capiba")
        .join("gold_diagnostics")
        .join("latest.json");
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&path)?;
    let parsed: GoldDiagnosticsReport = serde_json::from_str(&raw)?;
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn mk_contract(
        id: &str,
        tid: &str,
        cnpj: &str,
        auth: &str,
        dom: &str,
        yr: i32,
        val: i64,
        thr: i64,
    ) -> ContractDiagnosticInput {
        ContractDiagnosticInput {
            contract_id: String::from(id),
            territory_id: String::from(tid),
            uf: String::from("PE"),
            contractor_cnpj: String::from(cnpj),
            authority_unit_id: String::from(auth),
            policy_domain_code: String::from(dom),
            fiscal_year: yr,
            total_value_cents: val,
            silence_threshold_cents: thr,
        }
    }

    #[test]
    fn spot_checks_splitting_and_bunching_work_deterministically_without_floats() {
        let thr = 50_000_000;
        let contracts: Vec<ContractDiagnosticInput> = (0..25)
            .map(|i| {
                mk_contract(
                    &format!("ctr-{i:02}"),
                    "br-pe-recife",
                    if i < 3 { "11111111000199" } else { "22222222000188" },
                    "sec-educ-recife",
                    "educacao",
                    2026,
                    if i < 6 { 45_000_000 } else { 20_000_000 },
                    thr,
                )
            })
            .collect();

        let s1 = select_below_threshold_spot_checks(&contracts, "2026-W49", DEFAULT_SPOT_CHECK_RATE_PPM);
        let s2 = select_below_threshold_spot_checks(&contracts, "2026-W49", DEFAULT_SPOT_CHECK_RATE_PPM);
        assert_eq!(s1, s2);
        assert_eq!(DEFAULT_SPOT_CHECK_RATE_PPM, 50_000);
        for sel in &s1 {
            assert!(is_s3star_random_spot_check(
                &sel.contract_id,
                &sel.territory_id,
                "2026-W49",
                DEFAULT_SPOT_CHECK_RATE_PPM
            ));
            assert!(sel.bucket_ppm < DEFAULT_SPOT_CHECK_RATE_PPM);
        }
        let s25 = select_below_threshold_spot_checks(&contracts, "2026-W49", 250_000);
        assert!(!s25.is_empty());
        assert!(s25.iter().all(|s| s.bucket_ppm < 250_000));

        let splits = detect_contract_splitting(&contracts);
        assert_eq!(splits.len(), 2);
        assert!(splits.iter().any(|cl| cl.contractor_cnpj == "11111111" && cl.below_threshold_contracts_n == 3));

        // n = 6 < BUNCHING_MIN_QUORUM (20): avoids false alarms on underpowered samples (Ch. 43, `DEC-071`)
        let small_bunch = compute_threshold_bunching(&contracts);
        assert_eq!(small_bunch.evaluated_band_n, 6);
        assert_eq!(small_bunch.just_below_share_ppm, None);
        assert!(!small_bunch.bunching_alert);

        let bunch20_contracts: Vec<ContractDiagnosticInput> = (0..20)
            .map(|i| {
                mk_contract(
                    &format!("ctr-b20-{i}"),
                    "br-pe-recife",
                    if i < 10 { "11111111000199" } else { "22222222000188" },
                    "sec-educ-recife",
                    "educacao",
                    2026,
                    if i < 16 { 45_000_000 } else { 52_000_000 },
                    thr,
                )
            })
            .collect();
        let bunch = compute_threshold_bunching(&bunch20_contracts);
        assert_eq!(bunch.evaluated_band_n, 20);
        assert_eq!(bunch.just_below_n, 16);
        assert_eq!(bunch.just_above_n, 4);
        assert_eq!(bunch.just_below_share_ppm, Some(800_000));
        assert!(bunch.bunching_alert);
        assert_eq!(bunch.distinct_territories_n, 1);
        assert_eq!(bunch.distinct_contractors_n, 2);
        assert!(!bunch.single_entity_concentration_warning);

        let single_contractor: Vec<ContractDiagnosticInput> = (0..20)
            .map(|i| {
                mk_contract(
                    &format!("ctr-solo-{i}"),
                    "br-pe-recife",
                    "33333333000177",
                    "sec-educ-recife",
                    "educacao",
                    2026,
                    45_000_000,
                    thr,
                )
            })
            .collect();
        let solo_bunch = compute_threshold_bunching(&single_contractor);
        assert!(solo_bunch.bunching_alert);
        assert!(solo_bunch.single_entity_concentration_warning);
    }

    #[test]
    fn murphy_brier_decomposition_holds_exact_integer_identity() {
        assert_eq!(compute_murphy_brier(&[]), None);

        // 5 amostras 80% positivas + 5 amostras 20% positivas -> REL = 0, UNC = 250_000, RES = 90_000, BS = 160_000
        let mut samples = Vec::new();
        for i in 0..5 {
            samples.push(BinaryCalibrationSample {
                forecast_ppm: 800_000,
                observed_positive: i < 4,
                is_spot_check: i == 0,
            });
            samples.push(BinaryCalibrationSample {
                forecast_ppm: 200_000,
                observed_positive: i == 0,
                is_spot_check: true,
            });
        }
        let rep = compute_murphy_brier_with_excluded(&samples, 2).expect("brier");
        assert_eq!(rep.sample_n, 10);
        assert_eq!(rep.positive_n, 5);
        assert_eq!(rep.spot_check_n, 6);
        assert_eq!(rep.targeted_n, 4);
        assert!(rep.verification_bias_warning);
        assert_eq!(rep.lookahead_excluded_n, 2);
        assert!(!rep.low_sample_warning);
        assert_eq!(rep.base_rate_ppm, 500_000);
        assert_eq!(rep.reliability_ppm, 0);
        assert_eq!(rep.resolution_ppm, 90_000);
        assert_eq!(rep.uncertainty_ppm, 250_000);
        assert_eq!(rep.brier_ppm, 160_000);
        assert_eq!(rep.rounding_residual_ppm, 0);
        assert!((rep.brier_ppm - (rep.reliability_ppm - rep.resolution_ppm + rep.uncertainty_ppm)).abs() <= 2);

        // Counterexample N=3 (@cross-verifier P1-5): res_diff = -1 at n_1 = 2 must not truncate resolution_ppm
        let n3_samples = vec![
            BinaryCalibrationSample { forecast_ppm: 500_000, observed_positive: true, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 500_000, observed_positive: false, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 1_000_000, observed_positive: true, is_spot_check: false },
        ];
        let r3 = compute_murphy_brier(&n3_samples).expect("brier n=3");
        assert_eq!(r3.resolution_ppm, 55_556);
        assert!(r3.rounding_residual_ppm.abs() <= 2);

        // Prime N=7 with coprime bins (n_k = 2, 3, 2)
        let n7_samples = vec![
            BinaryCalibrationSample { forecast_ppm: 100_000, observed_positive: false, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 100_000, observed_positive: true, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 600_000, observed_positive: true, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 600_000, observed_positive: true, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 600_000, observed_positive: false, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 900_000, observed_positive: true, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 900_000, observed_positive: true, is_spot_check: false },
        ];
        let r7 = compute_murphy_brier(&n7_samples).expect("brier n=7");
        assert!(!r7.binary_alert_regime);
        assert!(r7.rounding_residual_ppm.abs() <= 2);

        // Asymmetric and unbalanced N=7 (n_k = 1, 4, 2): validates base_rate, UNC, REL>0, RES>0, and identity
        let n7_asym = vec![
            BinaryCalibrationSample { forecast_ppm: 100_000, observed_positive: true, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 600_000, observed_positive: true, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 600_000, observed_positive: false, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 600_000, observed_positive: false, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 600_000, observed_positive: false, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 900_000, observed_positive: true, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 900_000, observed_positive: false, is_spot_check: false },
        ];
        let r7a = compute_murphy_brier(&n7_asym).expect("brier n=7 asym");
        assert!(!r7a.binary_alert_regime);
        assert_eq!(r7a.base_rate_ppm, 428_571);
        assert_eq!(r7a.uncertainty_ppm, 244_898);
        assert!(r7a.reliability_ppm > 0);
        assert!(r7a.resolution_ppm > 0);
        assert!(r7a.rounding_residual_ppm.abs() <= 2);

        // Deterministic binary alerts {0, SCALE}: binary_alert_regime = true, BS = error rate (2/5 = 400k)
        let hard_binary = vec![
            BinaryCalibrationSample { forecast_ppm: SCALE, observed_positive: true, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: SCALE, observed_positive: true, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: SCALE, observed_positive: false, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 0, observed_positive: false, is_spot_check: true },
            BinaryCalibrationSample { forecast_ppm: 0, observed_positive: true, is_spot_check: true },
        ];
        let rb = compute_murphy_brier(&hard_binary).expect("binary regime");
        assert!(rb.binary_alert_regime);
        assert_eq!(rb.brier_ppm, 400_000);
        assert!(rb.reliability_ppm > 0);
        assert!(rb.resolution_ppm > 0);
        assert!(rb.rounding_residual_ppm.abs() <= 2);

        // FP-only isolado (`forecast = SCALE` constante): REL = 444_444, RES = 0, UNC = 222_222, BS = 666_667
        let fp_only = vec![
            BinaryCalibrationSample { forecast_ppm: SCALE, observed_positive: true, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: SCALE, observed_positive: false, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: SCALE, observed_positive: false, is_spot_check: false },
        ];
        let r_fp = compute_murphy_brier(&fp_only).expect("fp_only");
        assert!(r_fp.binary_alert_regime);
        assert_eq!(r_fp.resolution_ppm, 0);
        assert_eq!(r_fp.brier_ppm, 666_667);
        assert_eq!(r_fp.reliability_ppm, 444_444);
        assert_eq!(r_fp.uncertainty_ppm, 222_222);
        assert!(r_fp.rounding_residual_ppm.abs() <= 2);

        // FN-only isolado (`forecast = 0` constante): REL = 444_444, RES = 0, UNC = 222_222, BS = 666_667
        let fn_only = vec![
            BinaryCalibrationSample { forecast_ppm: 0, observed_positive: false, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 0, observed_positive: true, is_spot_check: false },
            BinaryCalibrationSample { forecast_ppm: 0, observed_positive: true, is_spot_check: false },
        ];
        let r_fn = compute_murphy_brier(&fn_only).expect("fn_only");
        assert!(r_fn.binary_alert_regime);
        assert_eq!(r_fn.resolution_ppm, 0);
        assert_eq!(r_fn.brier_ppm, 666_667);
        assert_eq!(r_fn.reliability_ppm, 444_444);
        assert_eq!(r_fn.uncertainty_ppm, 222_222);
        assert!(r_fn.rounding_residual_ppm.abs() <= 2);

        // Pure climatology (constant forecast = 40% base rate): RES = 0
        let clima: Vec<BinaryCalibrationSample> = (0..5)
            .map(|i| BinaryCalibrationSample {
                forecast_ppm: 400_000,
                observed_positive: i < 2,
                is_spot_check: true,
            })
            .collect();
        let crep = compute_murphy_brier(&clima).expect("clima");
        assert!(crep.low_sample_warning);
        assert!(!crep.verification_bias_warning);
        assert_eq!(crep.resolution_ppm, 0);
        assert_eq!(crep.reliability_ppm, 0);
        assert_eq!(crep.brier_ppm, crep.uncertainty_ppm);
        assert!(!crep.beats_climatology);
        assert_eq!(crep.spot_check_brier_ppm, Some(crep.brier_ppm));
        // Under `hard_binary`, BS=400k >= UNC=240k (does not beat climatology despite RES>0)
        assert!(!rb.beats_climatology);
        assert_eq!(rb.spot_check_brier_ppm, Some(500_000));
        assert!(!r_fp.beats_climatology);

        let cal_ok: Vec<BinaryCalibrationSample> = (0..8)
            .map(|i| BinaryCalibrationSample {
                forecast_ppm: if i < 4 { 100_000 } else { 900_000 },
                observed_positive: i >= 4,
                is_spot_check: i % 2 == 0,
            })
            .collect();
        let r_cal = compute_murphy_brier(&cal_ok).expect("cal_ok");
        assert!(r_cal.beats_climatology);
        assert_eq!(r_cal.spot_check_brier_ppm, Some(10_000));
    }

    #[test]
    fn splitting_groups_by_cnpj_root8_and_bunching_reports_local_quorum() {
        let branch_contracts = vec![
            ContractDiagnosticInput {
                contract_id: String::from("c-matriz"),
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                contractor_cnpj: String::from("12345678000195"),
                authority_unit_id: String::from("sec-saude"),
                policy_domain_code: String::from("saude"),
                fiscal_year: 2025,
                total_value_cents: 30_000_000,
                silence_threshold_cents: 50_000_000,
            },
            ContractDiagnosticInput {
                contract_id: String::from("c-filial"),
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                contractor_cnpj: String::from("12.345.678/0002-76"),
                authority_unit_id: String::from("sec-saude"),
                policy_domain_code: String::from("saude"),
                fiscal_year: 2025,
                total_value_cents: 30_000_000,
                silence_threshold_cents: 50_000_000,
            },
        ];
        let clusters = detect_contract_splitting(&branch_contracts);
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].contractor_cnpj, "12345678");
        assert_eq!(clusters[0].below_threshold_contracts_n, 2);

        let mut band_contracts = Vec::new();
        for i in 0..20 {
            band_contracts.push(ContractDiagnosticInput {
                contract_id: format!("loc-{i}"),
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                contractor_cnpj: format!("1111111100{:02}00", i + 1),
                authority_unit_id: String::from("sec-educacao"),
                policy_domain_code: String::from("educacao"),
                fiscal_year: 2025,
                total_value_cents: if i < 16 { 45_000_000 } else { 52_000_000 },
                silence_threshold_cents: 50_000_000,
            });
        }
        let bunch = compute_threshold_bunching(&band_contracts);
        assert_eq!(bunch.territorial_bunching.len(), 1);
        assert_eq!(bunch.territorial_bunching[0].territory_id, "br-pe-recife");
        assert_eq!(bunch.territorial_bunching[0].evaluated_band_n, 20);
        assert!(bunch.territorial_bunching[0].bunching_alert);
    }

    #[test]
    fn save_gold_diagnostics_report_writes_versioned_epoch_and_latest_atomically() {
        let tmp = std::env::temp_dir().join(format!("capiba_diag_save_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let rep = build_gold_diagnostics_report(&[], "2026-W50", DEFAULT_SPOT_CHECK_RATE_PPM, &[]);
        save_gold_diagnostics_report(&tmp, &rep).expect("save diag");

        let latest = load_gold_diagnostics_report(&tmp).expect("load").expect("some");
        assert_eq!(latest.epoch_key, "2026-W50");

        let epochs_dir = tmp.join("warehouse/capiba/gold_diagnostics/epochs");
        let files: Vec<_> = std::fs::read_dir(&epochs_dir)
            .expect("read epochs dir")
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json"))
            .collect();
        assert_eq!(files.len(), 1);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn spot_check_zero_event_suppression_multiplicity_and_cross_unit_watches() {
        assert_eq!(zero_event_upper_bound_ppm(1), 950_000);
        assert_eq!(zero_event_upper_bound_ppm(3), 631_597);
        assert_eq!(zero_event_upper_bound_ppm(10), 258_866);

        let low_zero: Vec<BinaryCalibrationSample> = (0..5)
            .map(|_| BinaryCalibrationSample {
                forecast_ppm: 0,
                observed_positive: false,
                is_spot_check: true,
            })
            .collect();
        let rep = compute_murphy_brier(&low_zero).expect("report");
        assert!(rep.binary_alert_regime);
        assert_eq!(rep.spot_check_brier_ppm, None);
        assert!(rep.spot_check_low_sample_warning);
        assert_eq!(rep.spot_check_zero_event_upper_ppm, Some(450_720));

        let mut multi_contracts = Vec::new();
        for t in 0..5 {
            let tid = format!("br-pe-mun{t}");
            for i in 0..20 {
                multi_contracts.push(ContractDiagnosticInput {
                    contract_id: format!("m-{t}-{i}"),
                    territory_id: tid.clone(),
                    uf: String::from("PE"),
                    contractor_cnpj: format!("22222222{:02}0100", i + 1),
                    authority_unit_id: String::from("sec-saude"),
                    policy_domain_code: String::from("saude"),
                    fiscal_year: 2025,
                    total_value_cents: if t == 0 && i < 16 { 45_000_000 } else { 52_000_000 },
                    silence_threshold_cents: 50_000_000,
                });
            }
        }
        let bunch = compute_threshold_bunching(&multi_contracts);
        assert_eq!(bunch.quorum_territories_n, 5);
        assert_eq!(bunch.alerted_territories_n, 1);
        assert!(bunch.multiplicity_warning);

        let watch_contracts = vec![
            ContractDiagnosticInput {
                contract_id: String::from("w1"),
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                contractor_cnpj: String::from("33333333000100"),
                authority_unit_id: String::from("sec-saude-a"),
                policy_domain_code: String::from("saude"),
                fiscal_year: 2025,
                total_value_cents: 30_000_000,
                silence_threshold_cents: 50_000_000,
            },
            ContractDiagnosticInput {
                contract_id: String::from("w2"),
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                contractor_cnpj: String::from("33333333000200"),
                authority_unit_id: String::from("sec-saude-b"),
                policy_domain_code: String::from("saude"),
                fiscal_year: 2025,
                total_value_cents: 30_000_000,
                silence_threshold_cents: 50_000_000,
            },
            ContractDiagnosticInput {
                contract_id: String::from("g1"),
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                contractor_cnpj: String::from("44444444000100"),
                authority_unit_id: String::from("unit-a"),
                policy_domain_code: String::from("orcamento_integridade_administracao"),
                fiscal_year: 2025,
                total_value_cents: 30_000_000,
                silence_threshold_cents: 50_000_000,
            },
            ContractDiagnosticInput {
                contract_id: String::from("g2"),
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                contractor_cnpj: String::from("44444444000200"),
                authority_unit_id: String::from("unit-b"),
                policy_domain_code: String::from("orcamento_integridade_administracao"),
                fiscal_year: 2025,
                total_value_cents: 30_000_000,
                silence_threshold_cents: 50_000_000,
            },
        ];
        assert!(detect_contract_splitting(&watch_contracts).is_empty());
        let watches = detect_cross_unit_domain_watches(&watch_contracts);
        assert_eq!(watches.len(), 1);
        assert_eq!(watches[0].policy_domain_code, "saude");
        assert_eq!(watches[0].distinct_authority_units_n, 2);
    }

    #[test]
    fn manski_support_censoring_bounds_and_unattributed_splitting_skip_work_together() {
        let cal_ok: Vec<BinaryCalibrationSample> = (0..8)
            .map(|i| BinaryCalibrationSample {
                forecast_ppm: if i < 4 { 100_000 } else { 900_000 },
                observed_positive: i >= 4,
                is_spot_check: i % 2 == 0,
            })
            .collect();
        let no_excl = compute_murphy_brier_with_excluded(&cal_ok, 0).expect("no excl");
        assert_eq!(no_excl.excluded_share_ppm, 0);
        assert_eq!(no_excl.brier_manski_lower_ppm, no_excl.brier_ppm);
        assert_eq!(no_excl.brier_manski_upper_ppm, no_excl.brier_ppm);
        assert!(!no_excl.support_censoring_warning);
        assert!(no_excl.beats_climatology);

        let high_excl = compute_murphy_brier_with_excluded(&cal_ok, 2).expect("20% excl");
        assert_eq!(high_excl.excluded_share_ppm, 200_000);
        assert!(high_excl.support_censoring_warning);
        assert!(high_excl.brier_manski_lower_ppm <= high_excl.brier_ppm);
        assert!(high_excl.brier_ppm <= high_excl.brier_manski_upper_ppm);
        assert!(high_excl.beats_climatology);

        let mixed_contracts = vec![
            ContractDiagnosticInput {
                contract_id: String::from("unattr-1"),
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                contractor_cnpj: String::from("55555555000100"),
                authority_unit_id: String::from("   "),
                policy_domain_code: String::from("saude"),
                fiscal_year: 2025,
                total_value_cents: 30_000_000,
                silence_threshold_cents: 50_000_000,
            },
            ContractDiagnosticInput {
                contract_id: String::from("unattr-2"),
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                contractor_cnpj: String::from("55555555000200"),
                authority_unit_id: String::new(),
                policy_domain_code: String::from("saude"),
                fiscal_year: 2025,
                total_value_cents: 30_000_000,
                silence_threshold_cents: 50_000_000,
            },
        ];
        let rep = build_gold_diagnostics_report(&mixed_contracts, "2026-12", 50_000, &cal_ok);
        assert!(rep.splitting_clusters.is_empty());
        assert_eq!(rep.unattributed_authority_unit_contracts_n, 2);
    }

    #[test]
    fn threshold_bunching_connects_moulton_deff_widen_before_seal_and_ebh_5571_fdr() {
        // Case A: n = 50 below-threshold contracts across 50 distinct contractors -> low DEFF (= 1.0),
        // e = (7/5)^50 ≈ 55.6M >> 5571 / 0.05 (= 111,420) -> survives e-BH over 5,571 municipalities.
        let diversified: Vec<ContractDiagnosticInput> = (0..50)
            .map(|i| ContractDiagnosticInput {
                contract_id: format!("div-{i}"),
                territory_id: String::from("br-pe-diversified"),
                uf: String::from("PE"),
                contractor_cnpj: format!("1111111100{:04}", i + 1),
                authority_unit_id: String::from("sec-obras"),
                policy_domain_code: String::from("obras"),
                fiscal_year: 2025,
                total_value_cents: 45_000_000,
                silence_threshold_cents: 50_000_000,
            })
            .collect();

        // Case B: n = 50 below-threshold contracts all captured by a SINGLE contractor -> Moulton DEFF = 5.9,
        // deflating effective sample size so e-value fails 5,571-municipality e-BH FDR!
        let concentrated: Vec<ContractDiagnosticInput> = (0..50)
            .map(|i| ContractDiagnosticInput {
                contract_id: format!("conc-{i}"),
                territory_id: String::from("br-pe-concentrated"),
                uf: String::from("PE"),
                contractor_cnpj: String::from("99999999000199"),
                authority_unit_id: String::from("sec-obras"),
                policy_domain_code: String::from("obras"),
                fiscal_year: 2025,
                total_value_cents: 45_000_000,
                silence_threshold_cents: 50_000_000,
            })
            .collect();

        let rep_div = compute_threshold_bunching(&diversified);
        assert_eq!(rep_div.ebh_universe_n, 5_571);
        assert_eq!(rep_div.ebh_alpha_ppm, 50_000);
        assert_eq!(rep_div.moulton_deff_ppm, SCALE);
        assert_eq!(rep_div.ebh_rejected_n, 1);
        assert!(rep_div.territorial_bunching[0].ebh_rejected);

        let rep_conc = compute_threshold_bunching(&concentrated);
        assert_eq!(rep_conc.moulton_deff_ppm, 5_900_000);
        assert_eq!(rep_conc.ebh_rejected_n, 0);
        assert!(!rep_conc.territorial_bunching[0].ebh_rejected);
        assert!(rep_conc.multiplicity_warning);

        // Verify widen_before_seal expands interval width strictly more under higher Moulton DEFF
        let mixed_40_div: Vec<ContractDiagnosticInput> = (0..40)
            .map(|i| ContractDiagnosticInput {
                contract_id: format!("wdiv-{i}"),
                territory_id: String::from("br-pe-w1"),
                uf: String::from("PE"),
                contractor_cnpj: format!("1212121200{:04}", i + 1),
                authority_unit_id: String::from("sec-a"),
                policy_domain_code: String::from("saude"),
                fiscal_year: 2025,
                total_value_cents: if i < 28 { 45_000_000 } else { 52_000_000 },
                silence_threshold_cents: 50_000_000,
            })
            .collect();
        let mixed_40_conc: Vec<ContractDiagnosticInput> = (0..40)
            .map(|i| ContractDiagnosticInput {
                contract_id: format!("wconc-{i}"),
                territory_id: String::from("br-pe-w2"),
                uf: String::from("PE"),
                contractor_cnpj: String::from("34343434000199"),
                authority_unit_id: String::from("sec-a"),
                policy_domain_code: String::from("saude"),
                fiscal_year: 2025,
                total_value_cents: if i < 28 { 45_000_000 } else { 52_000_000 },
                silence_threshold_cents: 50_000_000,
            })
            .collect();
        let r1 = compute_threshold_bunching(&mixed_40_div);
        let r2 = compute_threshold_bunching(&mixed_40_conc);
        let w1 = r1.widened_hi_ppm.unwrap() - r1.widened_lo_ppm.unwrap();
        let w2 = r2.widened_hi_ppm.unwrap() - r2.widened_lo_ppm.unwrap();
        assert!(w2 > w1, "expected concentrated Moulton DEFF width {w2} > {w1}");
    }

    #[test]
    fn build_gold_diagnostics_report_with_params_respects_policy_overrides_and_records_hash() {
        let contracts: Vec<ContractDiagnosticInput> = (0..12)
            .map(|i| ContractDiagnosticInput {
                contract_id: format!("pol-{i}"),
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                contractor_cnpj: format!("9988776600{:04}", i + 1),
                authority_unit_id: String::from("sec-saude"),
                policy_domain_code: String::from("saude"),
                fiscal_year: 2026,
                total_value_cents: if i < 9 { 45_000_000 } else { 52_000_000 },
                silence_threshold_cents: 50_000_000,
            })
            .collect();

        let mut custom = PolicyParams {
            policy_epoch: 3,
            lakehouse_diagnostics: LakehouseDiagnosticsPolicyParams {
                bunching_min_quorum: 10,
                bunching_alert_share_ppm: 750_000,
                ..Default::default()
            },
            ..Default::default()
        };

        let rep = build_gold_diagnostics_report_with_params(
            &contracts,
            "2026-12",
            &[],
            0,
            &custom,
        );
        assert_eq!(rep.policy_epoch, 3);
        assert_eq!(rep.policy_params_sha256, custom.canonical_hash_hex());
        assert_eq!(rep.threshold_bunching.min_quorum, 10);
        // 9/12 == 750_000 ppm >= 750_000 threshold
        assert_eq!(rep.threshold_bunching.just_below_share_ppm, Some(750_000));
        assert!(rep.threshold_bunching.bunching_alert);

        // Stricter threshold (800_000) clears the alert
        custom.lakehouse_diagnostics.bunching_alert_share_ppm = 800_000;
        let rep2 = build_gold_diagnostics_report_with_params(
            &contracts,
            "2026-12",
            &[],
            0,
            &custom,
        );
        assert!(!rep2.threshold_bunching.bunching_alert);
        assert_ne!(rep2.policy_params_sha256, rep.policy_params_sha256);
    }
}
