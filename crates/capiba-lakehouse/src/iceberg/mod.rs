#![forbid(unsafe_code)]

//! Silver & Gold Layers — Apache Iceberg v2 (Bitemporal Metadata/Snapshots + JSONL/Parquet-ready)
//! and Pure-TCB Gold Aggregation (`capiba-stoch`: `Bitemporal`, `LPA2v`, `core::diagnose`, `Level1Cue`).
//!
//! Invariants:
//! - Zero floating-point arithmetic (`f32`/`f64`) in any normative cell or snapshot.
//! - Explicit 4-state Codd semantics (`CoddMetricCell`).
//! - Time travel by `snapshot_id` preserving retroactive corrections.

mod gold;
pub mod historical_ibge;
mod trajectory;

pub use gold::build_gold_regional_rollups_from_snapshots;

pub use historical_ibge::{
    HISTORICAL_IBGE_TABLE, HistoricalBridgeManifest, HistoricalSeriesPoint,
    HistoricalSeriesReport, IBGE_CONTINUITY_BREAK_YEAR, Ibge1989To2017BridgeEntry,
    IbgeHistoricalBridgeTable,
};

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use capiba_core::sha256::sha256_hex;
use capiba_stoch::core::{SCALE, Score as StochScore};
use capiba_stoch::math::CoddValue;
use capiba_stoch::math::governance::BitemporalPhase;
use capiba_store::ports::BoxFuture;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::bronze::BronzeObjectRef;
use crate::error::{LakehouseError, LakehouseResult};

/// 4-state Codd relational cell in pure integer arithmetic (`INT64`, zero float).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoddMetricCell {
    pub value_i64: Option<i64>,
    /// `0=Known`, `1=ApplicableUnknown (A-mark)`, `2=Inapplicable (I-mark)`, `3=NotAskable`.
    pub codd_tag: u8,
}

impl CoddMetricCell {
    #[must_use]
    pub const fn from_codd(val: CoddValue) -> Self {
        match val {
            CoddValue::Known(v) => Self {
                value_i64: Some(v),
                codd_tag: 0,
            },
            CoddValue::ApplicableUnknown => Self {
                value_i64: None,
                codd_tag: 1,
            },
            CoddValue::Inapplicable => Self {
                value_i64: None,
                codd_tag: 2,
            },
            CoddValue::NotAskable => Self {
                value_i64: None,
                codd_tag: 3,
            },
        }
    }

    #[must_use]
    pub const fn to_codd(self) -> CoddValue {
        match (self.codd_tag, self.value_i64) {
            (0, Some(v)) => CoddValue::Known(v),
            (2, _) => CoddValue::Inapplicable,
            (3, _) => CoddValue::NotAskable,
            _ => CoddValue::ApplicableUnknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SilverTable {
    OfficialIndicators,
    BudgetLoaSiconfi,
    ContractsPncp,
    QsaRelations,
    CivicEventsPublic,
}

impl SilverTable {
    pub const ALL: [Self; 5] = [
        Self::OfficialIndicators,
        Self::BudgetLoaSiconfi,
        Self::ContractsPncp,
        Self::QsaRelations,
        Self::CivicEventsPublic,
    ];

    #[must_use]
    pub const fn table_name(self) -> &'static str {
        match self {
            Self::OfficialIndicators => "silver_official_indicators",
            Self::BudgetLoaSiconfi => "silver_budget_loa_siconfi",
            Self::ContractsPncp => "silver_contracts_pncp",
            Self::QsaRelations => "silver_qsa_relations",
            Self::CivicEventsPublic => "silver_civic_events_public",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "row_kind", rename_all = "snake_case")]
pub enum SilverRow {
    OfficialIndicator {
        territory_id: String,
        uf: String,
        valid_year: i32,
        recorded_at: String,
        s_epi_ppm: CoddMetricCell,
        s_vital_ppm: CoddMetricCell,
        s_gov_ppm: CoddMetricCell,
        theta_basin_ppm: CoddMetricCell,
        reserve_i64: i64,
        #[serde(default)]
        reserve_known: bool,
        #[serde(default)]
        is_provisional: bool,
        #[serde(default)]
        reference_period: Option<String>,
        #[serde(default)]
        population_n: Option<i64>,
        #[serde(default)]
        n_obs: i64,
        absorbed: bool,
        #[serde(default)]
        theta_basin_source: Option<String>,
        source_payload_sha256: String,
    },
    BudgetLoa {
        territory_id: String,
        uf: String,
        fiscal_year: i32,
        recorded_at: String,
        authorized_cents: i64,
        committed_cents: i64,
        liquidated_cents: i64,
        paid_cents: i64,
        codd_tag: u8,
        source_payload_sha256: String,
    },
    ContractPncp {
        contract_id: String,
        territory_id: String,
        uf: String,
        signed_year: i32,
        recorded_at: String,
        contractor_cnpj: String,
        #[serde(default)]
        authority_unit_id: String,
        loa_domain_code: String,
        initial_cents: i64,
        amendments_cents: i64,
        paid_cents: i64,
        source_payload_sha256: String,
    },
    QsaRelation {
        contractor_cnpj: String,
        partner_key: String,
        role_code: String,
        ref_year: i32,
        recorded_at: String,
        source_payload_sha256: String,
    },
    CivicEventPublic {
        event_id: String,
        territory_id: String,
        uf: String,
        valid_year: i32,
        recorded_at: String,
        /// Favorable (`mu`) / adverse (`lambda`) evidence for `LPA2v` (`0..=1_000_000` ppm).
        favorable_ppm: i64,
        unfavorable_ppm: i64,
        /// Field delivery / `S3*` inspection (`Bitemporal` `ex_post`, `0..=1_000_000`).
        field_delivery_ppm: Option<i64>,
        source_payload_sha256: String,
    },
}

impl SilverRow {
    pub(super) fn territory_id(&self) -> Option<&str> {
        match self {
            Self::OfficialIndicator { territory_id, .. }
            | Self::BudgetLoa { territory_id, .. }
            | Self::ContractPncp { territory_id, .. }
            | Self::CivicEventPublic { territory_id, .. } => Some(territory_id.as_str()),
            Self::QsaRelation { .. } => None,
        }
    }

    pub(super) fn uf(&self) -> Option<&str> {
        match self {
            Self::OfficialIndicator { uf, .. }
            | Self::BudgetLoa { uf, .. }
            | Self::ContractPncp { uf, .. }
            | Self::CivicEventPublic { uf, .. } => Some(uf.as_str()),
            Self::QsaRelation { .. } => None,
        }
    }

    /// Bitemporal availability timestamp (`t_disp`) of the Silver row for point-in-time cutoffs (`t_cut`, Ch. 88).
    #[must_use]
    pub fn recorded_at(&self) -> &str {
        match self {
            Self::OfficialIndicator { recorded_at, .. }
            | Self::BudgetLoa { recorded_at, .. }
            | Self::ContractPncp { recorded_at, .. }
            | Self::QsaRelation { recorded_at, .. }
            | Self::CivicEventPublic { recorded_at, .. } => recorded_at.as_str(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcebergDataFile {
    pub relative_path: String,
    pub uf: String,
    pub valid_year: i32,
    pub record_count: u64,
    pub sha256_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcebergSnapshot {
    pub snapshot_id: i64,
    pub parent_snapshot_id: Option<i64>,
    pub timestamp_ms: i64,
    pub provenance_sha256: String,
    pub data_files: Vec<IcebergDataFile>,
    pub summary: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcebergTableMetadata {
    #[serde(rename = "format-version")]
    pub format_version: u8,
    #[serde(rename = "table-uuid")]
    pub table_uuid: String,
    pub table_name: String,
    #[serde(rename = "current-snapshot-id")]
    pub current_snapshot_id: i64,
    pub metadata_version: u64,
    pub snapshots: Vec<IcebergSnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcebergCommitReceipt {
    pub table: SilverTable,
    pub snapshot_id: i64,
    pub metadata_version: u64,
    pub data_file: IcebergDataFile,
}

pub const GOLD_REGIONAL_ROLLUPS_TABLE: &str = "gold_regional_rollups";
pub const GOLD_TERRITORY_SNAPSHOTS_TABLE: &str = "gold_territory_stoch_snapshots";
pub const TERRITORY_SCOPE_MUNICIPALITY: &str = "municipality";
pub const TERRITORY_SCOPE_REGION: &str = "region";
pub const TERRITORY_SCOPE_CONSORTIUM: &str = "consortium";

fn default_territory_scope() -> String {
    String::from(TERRITORY_SCOPE_MUNICIPALITY)
}

/// Returns `true` when the territory, level, or authority identifier belongs to a public consortium.
#[must_use]
pub fn is_consortium_scope_marker(
    territory_id: &str,
    territory_level: Option<&str>,
    authority_unit_id: Option<&str>,
) -> bool {
    if let Some(lvl) = territory_level {
        let low = lvl.trim().to_ascii_lowercase();
        if low == "intermunicipal_consortium" || low == "public_consortium" || low == "consortium" {
            return true;
        }
    }
    let tid_low = territory_id.trim().to_ascii_lowercase();
    if tid_low.starts_with("ter_cons_")
        || tid_low.starts_with("br-cons-")
        || tid_low.starts_with("consortium:")
        || tid_low.starts_with("cons-")
        || tid_low.contains("consorcio")
        || tid_low.contains("consortium")
    {
        return true;
    }
    if let Some(auth) = authority_unit_id {
        let auth_low = auth.trim().to_ascii_lowercase();
        if auth_low.starts_with("consortium")
            || auth_low.starts_with("consorcio")
            || auth_low.starts_with("cons-")
            || auth_low.starts_with("cons_")
            || auth_low.contains("consorcio")
            || auth_low.contains("consortium")
        {
            return true;
        }
    }
    false
}

/// Normalizes partition UF while ensuring interstate/multi-UF public consortia always land in `BR`
/// and never pollute a single leaf municipality's UF partition.
#[must_use]
pub fn normalize_consortium_uf(raw_uf: &str, is_consortium: bool, member_ufs: &[String]) -> String {
    let is_valid_state_uf = |s: &str| {
        s.len() == 2 && s != "BR" && s.bytes().all(|b| b.is_ascii_alphabetic())
    };
    let clean_member_ufs: std::collections::BTreeSet<String> = member_ufs
        .iter()
        .map(|u| clean_uf(u))
        .filter(|u| is_valid_state_uf(u))
        .collect();
    if is_consortium {
        if clean_member_ufs.len() > 1 {
            return String::from("BR");
        }
        if clean_member_ufs.len() == 1 {
            return clean_member_ufs.into_iter().next().unwrap_or_else(|| String::from("BR"));
        }
        let cleaned = clean_uf(raw_uf);
        if is_valid_state_uf(&cleaned) {
            return cleaned;
        }
        return String::from("BR");
    }
    let cleaned = clean_uf(raw_uf);
    if cleaned.is_empty() {
        String::from("BR")
    } else {
        cleaned
    }
}

/// Sanitizes a partition path segment (`mesh_id`, `uf`, etc.), rejecting traversal or empty values.
pub fn sanitize_partition_segment(raw: &str) -> LakehouseResult<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return Err(LakehouseError::BadRequest(format!(
            "Segmento de partição Iceberg inválido: '{raw}'"
        )));
    }
    Ok(cleaned)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldTerritorySnapshot {
    pub territory_id: String,
    pub uf: String,
    #[serde(default = "default_territory_scope")]
    pub territory_scope: String,
    pub valid_year: i32,
    pub iceberg_snapshot_id: i64,
    pub level1_packed_byte: u8,
    pub s_epi_ppm: Option<i64>,
    pub s_vital_ppm: Option<i64>,
    pub s_gov_ppm: Option<i64>,
    pub bitemporal_responsibility_ppm: Option<i64>,
    #[serde(default)]
    pub bitemporal_ex_ante_ppm: Option<i64>,
    #[serde(default)]
    pub bitemporal_kairos_ppm: Option<i64>,
    #[serde(default)]
    pub bitemporal_ex_post_ppm: Option<i64>,
    #[serde(default)]
    pub bitemporal_binding_phase: Option<String>,
    pub lpa_mu_ppm: i64,
    pub lpa_lambda_ppm: i64,
    pub lpa_certainty_ppm: i64,
    pub lpa_contradiction_ppm: i64,
    pub lpa_overdetermined: bool,
    pub theta_basin_ppm: Option<i64>,
    pub trajectory_absorbed: bool,
    pub ruin_step: Option<u32>,
    #[serde(default)]
    pub is_provisional: bool,
    #[serde(default)]
    pub population_n: Option<i64>,
    #[serde(default)]
    pub n_obs: Option<i64>,
    #[serde(default)]
    pub reserve_brl: Option<i64>,
    #[serde(default)]
    pub fiscal_liquidity_deficit: bool,
    #[serde(default)]
    pub liquidity_tail_ruin_risk: bool,
    #[serde(default)]
    pub trajectory_hiatus_years: u32,
    #[serde(default)]
    pub reserve_history_years_n: i64,
    #[serde(default)]
    pub theta_basin_source: Option<String>,
    pub inputs_sha256_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldRegionalRollup {
    pub mesh_id: String,
    pub territory_id: String,
    pub territory_level: String,
    pub territory_scope: String,
    pub uf: String,
    pub valid_year: i32,
    pub metric_code: String,
    pub n_total: i64,
    pub n_known: i64,
    pub n_applicable_unknown: i64,
    pub n_inapplicable: i64,
    pub n_not_askable: i64,
    pub eligible_universe: i64,
    pub coverage_ppm: i64,
    pub num_sum_text: String,
    pub den_sum_text: String,
    pub ratio_ppm: Option<i64>,
    pub ratio_codd_tag: u8,
    pub p10_ppm: Option<i64>,
    pub p50_ppm: Option<i64>,
    pub p90_ppm: Option<i64>,
    pub min_ppm: Option<i64>,
    pub max_ppm: Option<i64>,
    pub worst_child_id: Option<String>,
    pub best_child_id: Option<String>,
    pub intra_regional_leontief_floor_ppm: Option<i64>,
    pub gini_intra_ppm: Option<i64>,
    pub kish_deff_ppm: i64,
    pub n_eff: i64,
    pub fde_u8: u8,
    pub lpa2v_mu: i64,
    pub lpa2v_lambda: i64,
    pub flags_bitmask: i64,
    pub level1_packed_byte: u8,
    pub algedonic_global: bool,
    pub algedonic_interior: bool,
    pub algedonic_rgi_cluster: bool,
    pub is_provisional: bool,
    #[serde(default)]
    pub consortium_contract_total_cents: i64,
    #[serde(default)]
    pub consortium_contract_paid_cents: i64,
    #[serde(default)]
    pub consortium_contracts_count: i64,
    pub local_membership_manifest_sha256: String,
    pub synced_frost_manifest_sha256: Option<String>,
    pub sync_age_secs: Option<i64>,
    pub hysteresis_streak_epochs: i64,
    pub data_epoch_sha256: String,
    pub computed_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldRegionalRollupPartitionRef {
    pub mesh_id: String,
    pub valid_year: i32,
    pub relative_path: String,
    pub record_count: u64,
    pub byte_len: u64,
    pub sha256_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldRegionalRollupManifestReceipt {
    pub table_name: String,
    pub snapshot_id: i64,
    pub metadata_version: u64,
    pub partitions: Vec<GoldRegionalRollupPartitionRef>,
    pub total_records: u64,
}

fn validate_bitemporal_recorded_year(recorded_at: &str, event_year: i32) -> LakehouseResult<()> {
    if event_year <= 0 {
        return Ok(());
    }
    if let Some(rec_y) = recorded_at
        .trim()
        .get(..4)
        .and_then(|s| s.parse::<i32>().ok())
        && rec_y < event_year
    {
        return Err(LakehouseError::BadRequest(format!(
            "Violação bitemporal (Cap. 45: t_disp < t_ev): recorded_at={recorded_at} < valid_year={event_year}"
        )));
    }
    Ok(())
}

fn validate_silver_row_bitemporal(row: &SilverRow) -> LakehouseResult<()> {
    match row {
        SilverRow::OfficialIndicator {
            valid_year,
            recorded_at,
            ..
        }
        | SilverRow::CivicEventPublic {
            valid_year,
            recorded_at,
            ..
        } => validate_bitemporal_recorded_year(recorded_at, *valid_year),
        SilverRow::BudgetLoa {
            fiscal_year,
            recorded_at,
            ..
        } => validate_bitemporal_recorded_year(recorded_at, *fiscal_year),
        SilverRow::ContractPncp { .. } => {
            // `signed_year` reflects `start_date` (`dataVigenciaInicio`), which for contracts
            // signed in December legitimately begins in `Y+1`; allow valid future effective dates (`P1-4A2`).
            Ok(())
        }
        SilverRow::QsaRelation {
            ref_year,
            recorded_at,
            ..
        } => validate_bitemporal_recorded_year(recorded_at, *ref_year),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrajectoryPoint {
    pub valid_year: i32,
    pub s_epi_ppm: Option<i64>,
    pub s_vital_ppm: Option<i64>,
    pub s_gov_ppm: Option<i64>,
    pub theta_basin_ppm: Option<i64>,
    #[serde(default)]
    pub theta_basin_source: Option<String>,
    pub absorbed: bool,
    pub reserve_i64: i64,
    #[serde(default)]
    pub reserve_known: bool,
    pub bitemporal_responsibility_ppm: Option<i64>,
    #[serde(default)]
    pub bitemporal_ex_ante_ppm: Option<i64>,
    #[serde(default)]
    pub bitemporal_kairos_ppm: Option<i64>,
    #[serde(default)]
    pub bitemporal_ex_post_ppm: Option<i64>,
    #[serde(default)]
    pub bitemporal_binding_phase: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerritoryTrajectoryReport {
    pub territory_id: String,
    pub points: Vec<TrajectoryPoint>,
    pub absorbed: bool,
    pub ruin_step: Option<u32>,
    pub binding_axis: Option<String>,
    pub theta_basin_ppm: Option<i64>,
    #[serde(default)]
    pub theta_basin_source: Option<String>,
    pub terminal_reserve_i64: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcebergTableManifestRef {
    pub table_name: String,
    pub current_snapshot_id: i64,
    pub metadata_version: u64,
    pub snapshot_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LakehouseForkManifest {
    pub format_version: u8,
    pub generated_at: String,
    pub zero_float_policy: bool,
    pub codd_4state_policy: bool,
    pub iceberg_tables: Vec<IcebergTableManifestRef>,
    pub bronze_objects_count: usize,
    pub bronze_root_sha256_hex: String,
    pub pmtiles_sha256_hex: Option<String>,
    pub graph_sha256_hex: Option<String>,
    pub vector_collections: BTreeMap<String, u64>,
    pub manifest_sha256_hex: String,
}

pub trait IcebergLakehousePort: Send + Sync {
    fn append_silver_rows<'a>(
        &'a self,
        table: SilverTable,
        uf: &'a str,
        valid_year: i32,
        rows: &'a [SilverRow],
        provenance_sha256: &'a str,
    ) -> BoxFuture<'a, LakehouseResult<IcebergCommitReceipt>>;

    fn compute_gold_snapshots<'a>(
        &'a self,
        as_of_snapshot_id: Option<i64>,
        uf_filter: Option<&'a str>,
    ) -> BoxFuture<'a, LakehouseResult<Vec<GoldTerritorySnapshot>>>;

    fn load_territory_trajectory<'a>(
        &'a self,
        territory_id: &'a str,
        from_year: i32,
        to_year: i32,
    ) -> BoxFuture<'a, LakehouseResult<TerritoryTrajectoryReport>>;

    fn build_iceberg_refs<'a>(
        &'a self,
    ) -> BoxFuture<'a, LakehouseResult<Vec<IcebergTableManifestRef>>>;
}

pub(super) type GoldSnapshotCacheKey = (
    Option<i64>,
    Option<String>,
    [(i64, u64); 4],
);

#[derive(Clone, Debug)]
pub struct FileIcebergCatalog {
    root_dir: PathBuf,
    write_lock: Arc<Mutex<()>>,
    pub(super) gold_cache: Arc<RwLock<HashMap<GoldSnapshotCacheKey, Arc<Vec<GoldTerritorySnapshot>>>>>,
}

pub(super) fn clean_uf(uf: &str) -> String {
    uf.trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase()
}

pub(super) fn effective_loa_paid_cents(paid_cents: i64, liquidated_cents: i64) -> i64 {
    // When RREO Annex 02 arrives without DCA (`paid_cents = 0, liquidated_cents > 0`), use liquidated
    // execution in `Bitemporal::ex_ante` without collapsing `s_gov_ppm` to `0%`.
    if paid_cents > 0 {
        paid_cents
    } else {
        liquidated_cents.max(0)
    }
}

pub(super) fn ratio_ppm_i64(num: i64, den: i64) -> Option<i64> {
    (den > 0 && num > 0).then(|| {
        i64::try_from((i128::from(num) * i128::from(SCALE)) / i128::from(den))
            .unwrap_or(SCALE)
            .clamp(0, SCALE)
    })
}

pub(super) const fn score_opt(score: StochScore) -> Option<i64> {
    match score {
        StochScore::Present(v) => Some(v),
        StochScore::Missing => None,
    }
}

pub(super) fn cell_opt(cell: CoddMetricCell) -> Option<i64> {
    match cell.to_codd() {
        CoddValue::Known(v) => Some(v.clamp(0, SCALE)),
        _ => None,
    }
}

pub(super) const fn bitemporal_phase_name(phase: BitemporalPhase) -> &'static str {
    match phase {
        BitemporalPhase::ExAnte => "ex_ante",
        BitemporalPhase::Kairos => "kairos",
        BitemporalPhase::ExPost => "ex_post",
    }
}

impl FileIcebergCatalog {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            write_lock: Arc::new(Mutex::new(())),
            gold_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub(super) fn table_dir(&self, table: SilverTable) -> PathBuf {
        self.table_dir_by_name(table.table_name())
    }

    pub(crate) fn table_dir_by_name(&self, table_name: &str) -> PathBuf {
        self.root_dir
            .join("warehouse")
            .join("capiba")
            .join(table_name)
    }

    fn load_table_metadata(&self, table: SilverTable) -> LakehouseResult<IcebergTableMetadata> {
        self.load_table_metadata_by_name(table.table_name())
    }

    pub(crate) fn load_table_metadata_by_name(
        &self,
        table_name: &str,
    ) -> LakehouseResult<IcebergTableMetadata> {
        let meta_dir = self.table_dir_by_name(table_name).join("metadata");
        let empty_metadata = || IcebergTableMetadata {
            format_version: 2,
            table_uuid: sha256_hex(format!("capiba:iceberg:{table_name}").as_bytes()),
            table_name: String::from(table_name),
            current_snapshot_id: -1,
            metadata_version: 0,
            snapshots: Vec::new(),
        };
        if !meta_dir.exists() {
            return Ok(empty_metadata());
        }
        let mut versions: Vec<(u64, PathBuf)> = Vec::new();
        for entry in std::fs::read_dir(&meta_dir)? {
            let entry = entry?;
            let path = entry.path();
            if let Some(fname) = path.file_name().and_then(|n| n.to_str())
                && let Some(num_str) = fname
                    .strip_prefix('v')
                    .and_then(|s| s.strip_suffix(".metadata.json"))
                && let Ok(ver) = num_str.parse::<u64>()
            {
                versions.push((ver, path));
            }
        }
        versions.sort_by_key(|(v, _)| *v);
        if let Some((_, latest)) = versions.last() {
            let raw = std::fs::read_to_string(latest)?;
            Ok(serde_json::from_str(&raw)?)
        } else {
            Ok(empty_metadata())
        }
    }

    fn write_partition_jsonl(
        &self,
        table: SilverTable,
        uf_clean: &str,
        valid_year: i32,
        snapshot_id: i64,
        rows: &[SilverRow],
    ) -> LakehouseResult<IcebergDataFile> {
        let mut jsonl = String::new();
        for row in rows {
            validate_silver_row_bitemporal(row)?;
            jsonl.push_str(&serde_json::to_string(row)?);
            jsonl.push('\n');
        }
        let file_sha256 = sha256_hex(jsonl.as_bytes());
        let rel_data = PathBuf::from("data")
            .join(format!("uf={uf_clean}"))
            .join(format!("valid_year={valid_year}"))
            .join(format!("snap-{snapshot_id}.jsonl"));
        let abs_data = self.table_dir(table).join(&rel_data);
        if let Some(parent) = abs_data.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&abs_data, jsonl.as_bytes())?;

        Ok(IcebergDataFile {
            relative_path: rel_data.to_string_lossy().replace('\\', "/"),
            uf: uf_clean.to_owned(),
            valid_year,
            record_count: rows.len() as u64,
            sha256_hex: file_sha256,
        })
    }

    fn persist_table_metadata(
        &self,
        table: SilverTable,
        meta: &IcebergTableMetadata,
    ) -> LakehouseResult<()> {
        self.persist_table_metadata_by_name(table.table_name(), meta)
    }

    pub(crate) fn persist_table_metadata_by_name(
        &self,
        table_name: &str,
        meta: &IcebergTableMetadata,
    ) -> LakehouseResult<()> {
        let meta_dir = self.table_dir_by_name(table_name).join("metadata");
        std::fs::create_dir_all(&meta_dir)?;
        let abs_meta = meta_dir.join(format!("v{}.metadata.json", meta.metadata_version));
        let tmp_meta = meta_dir.join(format!(
            ".v{}.metadata.{}.tmp",
            meta.metadata_version,
            std::process::id()
        ));
        std::fs::write(&tmp_meta, serde_json::to_string_pretty(meta)?)?;
        std::fs::rename(&tmp_meta, &abs_meta)?;
        if let Ok(mut cache) = self.gold_cache.write() {
            cache.clear();
        }
        Ok(())
    }

    /// Commits a partitioned Gold `gold_regional_rollups` snapshot into Iceberg v2 metadata
    /// without relying on a monolithic `latest.json`, preserving the Peaceful Fork manifest.
    pub fn record_gold_regional_rollup_manifest_sync(
        &self,
        partitions: &[GoldRegionalRollupPartitionRef],
        provenance_sha256: &str,
    ) -> LakehouseResult<GoldRegionalRollupManifestReceipt> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut meta = self.load_table_metadata_by_name(GOLD_REGIONAL_ROLLUPS_TABLE)?;
        let parent_id = (meta.current_snapshot_id >= 0).then_some(meta.current_snapshot_id);
        let next_snapshot_id = if meta.current_snapshot_id < 0 {
            1
        } else {
            meta.current_snapshot_id + 1
        };
        let next_version = meta.metadata_version + 1;

        let mut total_records = 0_u64;
        let mut data_files = Vec::with_capacity(partitions.len());
        for part in partitions {
            total_records = total_records.saturating_add(part.record_count);
            data_files.push(IcebergDataFile {
                relative_path: part.relative_path.clone(),
                uf: format!("mesh={}", part.mesh_id),
                valid_year: part.valid_year,
                record_count: part.record_count,
                sha256_hex: part.sha256_hex.clone(),
            });
        }

        let mut summary = BTreeMap::new();
        summary.insert(String::from("operation"), String::from("overwrite"));
        summary.insert(
            String::from("capiba.provenance_sha256"),
            provenance_sha256.to_owned(),
        );
        summary.insert(String::from("capiba.zero_float"), String::from("true"));
        summary.insert(String::from("capiba.partition_scheme"), String::from("mesh_valid_year"));
        summary.insert(String::from("added-records"), total_records.to_string());
        summary.insert(String::from("partitions"), data_files.len().to_string());

        let snap = IcebergSnapshot {
            snapshot_id: next_snapshot_id,
            parent_snapshot_id: parent_id,
            timestamp_ms: Utc::now().timestamp_millis(),
            provenance_sha256: provenance_sha256.to_owned(),
            data_files,
            summary,
        };
        meta.current_snapshot_id = next_snapshot_id;
        meta.metadata_version = next_version;
        meta.snapshots.push(snap);
        self.persist_table_metadata_by_name(GOLD_REGIONAL_ROLLUPS_TABLE, &meta)?;

        Ok(GoldRegionalRollupManifestReceipt {
            table_name: String::from(GOLD_REGIONAL_ROLLUPS_TABLE),
            snapshot_id: next_snapshot_id,
            metadata_version: next_version,
            partitions: partitions.to_vec(),
            total_records,
        })
    }

    pub fn append_silver_rows_sync(
        &self,
        table: SilverTable,
        uf: &str,
        valid_year: i32,
        rows: &[SilverRow],
        provenance_sha256: &str,
    ) -> LakehouseResult<IcebergCommitReceipt> {
        if rows.is_empty() {
            return Err(LakehouseError::BadRequest(String::from(
                "Lote Prata não pode estar vazio.",
            )));
        }
        let uf_clean = clean_uf(uf);
        if uf_clean.is_empty() {
            return Err(LakehouseError::BadRequest(String::from(
                "UF inválida para partição Iceberg.",
            )));
        }

        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let mut meta = self.load_table_metadata(table)?;
        let parent_id = (meta.current_snapshot_id >= 0).then_some(meta.current_snapshot_id);
        let next_snapshot_id = if meta.current_snapshot_id < 0 {
            1
        } else {
            meta.current_snapshot_id + 1
        };
        let next_version = meta.metadata_version + 1;

        let data_file =
            self.write_partition_jsonl(table, &uf_clean, valid_year, next_snapshot_id, rows)?;

        let mut summary = BTreeMap::new();
        summary.insert(String::from("operation"), String::from("append"));
        summary.insert(
            String::from("capiba.provenance_sha256"),
            provenance_sha256.to_owned(),
        );
        summary.insert(String::from("capiba.codd_schema"), String::from("v1"));
        summary.insert(String::from("capiba.zero_float"), String::from("true"));
        summary.insert(String::from("added-records"), rows.len().to_string());

        let snap = IcebergSnapshot {
            snapshot_id: next_snapshot_id,
            parent_snapshot_id: parent_id,
            timestamp_ms: Utc::now().timestamp_millis(),
            provenance_sha256: provenance_sha256.to_owned(),
            data_files: vec![data_file.clone()],
            summary,
        };

        meta.current_snapshot_id = next_snapshot_id;
        meta.metadata_version = next_version;
        meta.snapshots.push(snap);
        self.persist_table_metadata(table, &meta)?;

        Ok(IcebergCommitReceipt {
            table,
            snapshot_id: next_snapshot_id,
            metadata_version: next_version,
            data_file,
        })
    }

    /// Consolidates all partitions of a Silver table into a single multi-file snapshot
    /// with `operation = "overwrite"`, aligning `snapshot_id` across tables and preventing
    /// duplicate rows on full re-synchronizations (`DEC-021`).
    pub fn overwrite_silver_partitions_sync(
        &self,
        table: SilverTable,
        partitions: &[((String, i32), Vec<SilverRow>)],
        provenance_sha256: &str,
    ) -> LakehouseResult<Option<IcebergSnapshot>> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let mut meta = self.load_table_metadata(table)?;
        let parent_id = (meta.current_snapshot_id >= 0).then_some(meta.current_snapshot_id);
        let next_snapshot_id = if meta.current_snapshot_id < 0 {
            1
        } else {
            meta.current_snapshot_id + 1
        };
        let next_version = meta.metadata_version + 1;

        let mut data_files = Vec::new();
        let mut total_records = 0_usize;
        for ((uf, valid_year), rows) in partitions {
            if rows.is_empty() {
                continue;
            }
            let uf_raw = clean_uf(uf);
            let uf_clean = if uf_raw.is_empty() {
                String::from("BR")
            } else {
                uf_raw
            };
            let data_file = self.write_partition_jsonl(
                table,
                &uf_clean,
                *valid_year,
                next_snapshot_id,
                rows,
            )?;
            total_records = total_records.saturating_add(rows.len());
            data_files.push(data_file);
        }

        if data_files.is_empty() {
            return Ok(None);
        }

        let mut summary = BTreeMap::new();
        summary.insert(String::from("operation"), String::from("overwrite"));
        summary.insert(
            String::from("capiba.provenance_sha256"),
            provenance_sha256.to_owned(),
        );
        summary.insert(String::from("capiba.codd_schema"), String::from("v1"));
        summary.insert(String::from("capiba.zero_float"), String::from("true"));
        summary.insert(String::from("added-records"), total_records.to_string());
        summary.insert(String::from("partitions"), data_files.len().to_string());

        let snap = IcebergSnapshot {
            snapshot_id: next_snapshot_id,
            parent_snapshot_id: parent_id,
            timestamp_ms: Utc::now().timestamp_millis(),
            provenance_sha256: provenance_sha256.to_owned(),
            data_files,
            summary,
        };

        meta.current_snapshot_id = next_snapshot_id;
        meta.metadata_version = next_version;
        meta.snapshots.push(snap.clone());
        self.persist_table_metadata(table, &meta)?;

        Ok(Some(snap))
    }

    pub fn read_table_rows(
        &self,
        table: SilverTable,
        as_of_snapshot_id: Option<i64>,
    ) -> LakehouseResult<(i64, Vec<SilverRow>)> {
        self.read_table_rows_filtered(table, as_of_snapshot_id, None, None)
    }

    pub fn read_table_rows_filtered(
        &self,
        table: SilverTable,
        as_of_snapshot_id: Option<i64>,
        uf_filter: Option<&str>,
        year_range: Option<(i32, i32)>,
    ) -> LakehouseResult<(i64, Vec<SilverRow>)> {
        let uf_prune = uf_filter
            .map(clean_uf)
            .filter(|u| !u.is_empty() && !u.eq_ignore_ascii_case("BR"));
        let meta = self.load_table_metadata(table)?;
        let eligible: Vec<&IcebergSnapshot> = meta
            .snapshots
            .iter()
            .filter(|snap| as_of_snapshot_id.is_none_or(|limit_id| snap.snapshot_id <= limit_id))
            .collect();
        let start_idx = eligible
            .iter()
            .rposition(|snap| snap.summary.get("operation").map(String::as_str) == Some("overwrite"))
            .unwrap_or(0);
        let mut effective_snap_id = 0_i64;
        let mut rows = Vec::new();
        for snap in &eligible[start_idx..] {
            effective_snap_id = snap.snapshot_id;
            for df in &snap.data_files {
                if let Some(ref target_uf) = uf_prune
                    && !df.uf.eq_ignore_ascii_case(target_uf)
                    && !df.uf.eq_ignore_ascii_case("BR")
                {
                    continue;
                }
                if let Some((from_y, to_y)) = year_range
                    && (df.valid_year < from_y || df.valid_year > to_y)
                {
                    continue;
                }
                let abs_path = self.table_dir(table).join(&df.relative_path);
                let raw_bytes = std::fs::read(&abs_path)?;
                let actual_sha = sha256_hex(&raw_bytes);
                if actual_sha != df.sha256_hex {
                    return Err(LakehouseError::IntegrityMismatch(format!(
                        "Arquivo Iceberg adulterado ({}): esperado={}, obtido={actual_sha}",
                        df.relative_path, df.sha256_hex
                    )));
                }
                let raw_str = String::from_utf8_lossy(&raw_bytes);
                for line in raw_str.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let row: SilverRow = serde_json::from_str(trimmed)?;
                    rows.push(row);
                }
            }
        }
        Ok((effective_snap_id, rows))
    }

    pub fn latest_provenance_sha256(&self, table: SilverTable) -> LakehouseResult<Option<String>> {
        let meta = self.load_table_metadata(table)?;
        Ok(meta.snapshots.last().map(|s| s.provenance_sha256.clone()))
    }

    pub fn build_iceberg_refs_sync(&self) -> LakehouseResult<Vec<IcebergTableManifestRef>> {
        let mut refs = Vec::new();
        for table in SilverTable::ALL {
            let meta = self.load_table_metadata(table)?;
            refs.push(IcebergTableManifestRef {
                table_name: meta.table_name,
                current_snapshot_id: meta.current_snapshot_id,
                metadata_version: meta.metadata_version,
                snapshot_count: meta.snapshots.len(),
            });
        }
        let gold_rollups_meta_dir = self
            .table_dir_by_name(GOLD_REGIONAL_ROLLUPS_TABLE)
            .join("metadata");
        if gold_rollups_meta_dir.exists() {
            let meta = self.load_table_metadata_by_name(GOLD_REGIONAL_ROLLUPS_TABLE)?;
            refs.push(IcebergTableManifestRef {
                table_name: meta.table_name,
                current_snapshot_id: meta.current_snapshot_id,
                metadata_version: meta.metadata_version,
                snapshot_count: meta.snapshots.len(),
            });
        }
        let hist_ibge_meta_dir = self
            .table_dir_by_name(HISTORICAL_IBGE_TABLE)
            .join("metadata");
        if hist_ibge_meta_dir.exists() {
            let meta = self.load_table_metadata_by_name(HISTORICAL_IBGE_TABLE)?;
            refs.push(IcebergTableManifestRef {
                table_name: meta.table_name,
                current_snapshot_id: meta.current_snapshot_id,
                metadata_version: meta.metadata_version,
                snapshot_count: meta.snapshots.len(),
            });
        }
        Ok(refs)
    }
}

impl IcebergLakehousePort for FileIcebergCatalog {
    fn append_silver_rows<'a>(
        &'a self,
        table: SilverTable,
        uf: &'a str,
        valid_year: i32,
        rows: &'a [SilverRow],
        provenance_sha256: &'a str,
    ) -> BoxFuture<'a, LakehouseResult<IcebergCommitReceipt>> {
        let cat = self.clone();
        let uf_s = uf.to_owned();
        let rows_vec = rows.to_vec();
        let prov_s = provenance_sha256.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                cat.append_silver_rows_sync(table, &uf_s, valid_year, &rows_vec, &prov_s)
            })
            .await
            .map_err(|e| LakehouseError::BadRequest(format!("Iceberg task error: {e}")))?
        })
    }

    fn compute_gold_snapshots<'a>(
        &'a self,
        as_of_snapshot_id: Option<i64>,
        uf_filter: Option<&'a str>,
    ) -> BoxFuture<'a, LakehouseResult<Vec<GoldTerritorySnapshot>>> {
        let cat = self.clone();
        let uf_s = uf_filter.map(str::to_owned);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                cat.compute_gold_snapshots_sync(as_of_snapshot_id, uf_s.as_deref())
            })
            .await
            .map_err(|e| LakehouseError::BadRequest(format!("Iceberg gold task error: {e}")))?
        })
    }

    fn load_territory_trajectory<'a>(
        &'a self,
        territory_id: &'a str,
        from_year: i32,
        to_year: i32,
    ) -> BoxFuture<'a, LakehouseResult<TerritoryTrajectoryReport>> {
        let cat = self.clone();
        let tid = territory_id.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                cat.load_territory_trajectory_sync(&tid, from_year, to_year)
            })
            .await
            .map_err(|e| LakehouseError::BadRequest(format!("Iceberg trajectory error: {e}")))?
        })
    }

    fn build_iceberg_refs<'a>(
        &'a self,
    ) -> BoxFuture<'a, LakehouseResult<Vec<IcebergTableManifestRef>>> {
        let cat = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || cat.build_iceberg_refs_sync())
                .await
                .map_err(|e| LakehouseError::BadRequest(format!("Iceberg refs error: {e}")))?
        })
    }
}

pub(crate) fn compute_fork_manifest_hash(
    iceberg_tables: &[IcebergTableManifestRef],
    bronze_objects: &[BronzeObjectRef],
    pmtiles_sha256: Option<&str>,
    graph_sha256: Option<&str>,
    vector_collections: &BTreeMap<String, u64>,
) -> (String, String) {
    let bronze_joined: Vec<&str> = bronze_objects.iter().map(|b| b.sha256_hex.as_str()).collect();
    let bronze_root_sha256_hex = sha256_hex(bronze_joined.join(",").as_bytes());
    let tables_part: Vec<String> = iceberg_tables
        .iter()
        .map(|t| format!("{}:{}:{}", t.table_name, t.current_snapshot_id, t.metadata_version))
        .collect();
    let vec_part: Vec<String> = vector_collections
        .iter()
        .map(|(k, v)| format!("{k}:v{v}"))
        .collect();
    let canonical = format!(
        "capiba:lakehouse-fork:v1|bronze={bronze_root_sha256_hex}|tables={}|pmtiles={}|graph={}|vec={}",
        tables_part.join(","),
        pmtiles_sha256.unwrap_or("none"),
        graph_sha256.unwrap_or("none"),
        vec_part.join(",")
    );
    (bronze_root_sha256_hex, sha256_hex(canonical.as_bytes()))
}
