#![forbid(unsafe_code)]

//! Camadas Prata & Ouro — Apache Iceberg v2 (Metadados/Snapshots Bitemporais + JSONL/Parquet-ready)
//! e Agregação Ouro Pure-TCB (`capiba-stoch`: `Bitemporal`, `LPA2v`, `core::diagnose`, `Level1Cue`).
//!
//! Invariantes:
//! - Zero ponto flutuante (`f32`/`f64`) em qualquer célula ou snapshot normativo.
//! - Semântica Codd de 4 estados explícita (`CoddMetricCell`).
//! - Time Travel por `snapshot_id` preservando retificações retroativas.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use capiba_core::sha256::sha256_hex;
use capiba_stoch::core::{
    self as stoch_core, Axis as StochAxis, Bounds as StochBounds, Capacity as StochCapacity,
    ControlTape as StochControlTape, Guards as StochGuards, Instrument as StochInstrument,
    MissingSlot as StochMissingSlot, Params as StochParams, SCALE, Score as StochScore,
    SevenReadings as StochSevenReadings, State as StochState, StepReading as StochStepReading,
    Thresholds as StochThresholds, Trajectory as StochTrajectory,
};
use capiba_stoch::disclosure::{BindingAxisTag, CoddStatusTag, Level1Cue, RegimeTag};
use capiba_stoch::math::CoddValue;
use capiba_stoch::math::governance::Bitemporal;
use capiba_stoch::math::paraconsistent::AnnotatedEvidence;
use capiba_store::ports::BoxFuture;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::bronze::BronzeObjectRef;
use crate::error::{LakehouseError, LakehouseResult};

/// Célula relacional Codd de 4 estados em aritmética inteira (`INT64`, zero float).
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
        absorbed: bool,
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
        /// Evidência favorável (`mu`) / contrária (`lambda`) para `LPA2v` (0..=1_000_000 ppm).
        favorable_ppm: i64,
        unfavorable_ppm: i64,
        /// Entrega em campo / vistoria `S3*` (`ex_post` de `Bitemporal`, `0..=1_000_000`).
        field_delivery_ppm: Option<i64>,
        source_payload_sha256: String,
    },
}

impl SilverRow {
    fn territory_id(&self) -> Option<&str> {
        match self {
            Self::OfficialIndicator { territory_id, .. }
            | Self::BudgetLoa { territory_id, .. }
            | Self::ContractPncp { territory_id, .. }
            | Self::CivicEventPublic { territory_id, .. } => Some(territory_id.as_str()),
            Self::QsaRelation { .. } => None,
        }
    }

    fn uf(&self) -> Option<&str> {
        match self {
            Self::OfficialIndicator { uf, .. }
            | Self::BudgetLoa { uf, .. }
            | Self::ContractPncp { uf, .. }
            | Self::CivicEventPublic { uf, .. } => Some(uf.as_str()),
            Self::QsaRelation { .. } => None,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldTerritorySnapshot {
    pub territory_id: String,
    pub uf: String,
    pub valid_year: i32,
    pub iceberg_snapshot_id: i64,
    pub level1_packed_byte: u8,
    pub s_epi_ppm: Option<i64>,
    pub s_vital_ppm: Option<i64>,
    pub s_gov_ppm: Option<i64>,
    pub bitemporal_responsibility_ppm: Option<i64>,
    pub lpa_mu_ppm: i64,
    pub lpa_lambda_ppm: i64,
    pub lpa_certainty_ppm: i64,
    pub lpa_contradiction_ppm: i64,
    pub lpa_overdetermined: bool,
    pub theta_basin_ppm: Option<i64>,
    pub trajectory_absorbed: bool,
    pub ruin_step: Option<u32>,
    pub inputs_sha256_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrajectoryPoint {
    pub valid_year: i32,
    pub s_epi_ppm: Option<i64>,
    pub s_vital_ppm: Option<i64>,
    pub s_gov_ppm: Option<i64>,
    pub theta_basin_ppm: Option<i64>,
    pub absorbed: bool,
    pub reserve_i64: i64,
    pub bitemporal_responsibility_ppm: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerritoryTrajectoryReport {
    pub territory_id: String,
    pub points: Vec<TrajectoryPoint>,
    pub absorbed: bool,
    pub ruin_step: Option<u32>,
    pub binding_axis: Option<String>,
    pub theta_basin_ppm: Option<i64>,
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

    fn build_iceberg_refs<'a>(&'a self)
        -> BoxFuture<'a, LakehouseResult<Vec<IcebergTableManifestRef>>>;
}

#[derive(Clone, Debug)]
pub struct FileIcebergCatalog {
    root_dir: PathBuf,
    write_lock: Arc<Mutex<()>>,
}

impl FileIcebergCatalog {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn table_dir(&self, table: SilverTable) -> PathBuf {
        self.root_dir
            .join("warehouse")
            .join("capiba")
            .join(table.table_name())
    }

    fn load_table_metadata(&self, table: SilverTable) -> LakehouseResult<IcebergTableMetadata> {
        let meta_dir = self.table_dir(table).join("metadata");
        if !meta_dir.exists() {
            let table_uuid = sha256_hex(format!("capiba:iceberg:{}", table.table_name()).as_bytes());
            return Ok(IcebergTableMetadata {
                format_version: 2,
                table_uuid,
                table_name: String::from(table.table_name()),
                current_snapshot_id: -1,
                metadata_version: 0,
                snapshots: Vec::new(),
            });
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
            let table_uuid = sha256_hex(format!("capiba:iceberg:{}", table.table_name()).as_bytes());
            Ok(IcebergTableMetadata {
                format_version: 2,
                table_uuid,
                table_name: String::from(table.table_name()),
                current_snapshot_id: -1,
                metadata_version: 0,
                snapshots: Vec::new(),
            })
        }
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
        let uf_clean: String = uf
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_uppercase();
        if uf_clean.is_empty() {
            return Err(LakehouseError::BadRequest(String::from("UF inválida para partição Iceberg.")));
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

        let mut jsonl = String::new();
        for row in rows {
            jsonl.push_str(&serde_json::to_string(row)?);
            jsonl.push('\n');
        }
        let file_sha256 = sha256_hex(jsonl.as_bytes());

        let rel_data = PathBuf::from("data")
            .join(format!("uf={uf_clean}"))
            .join(format!("valid_year={valid_year}"))
            .join(format!("snap-{next_snapshot_id}.jsonl"));
        let abs_data = self.table_dir(table).join(&rel_data);
        if let Some(parent) = abs_data.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&abs_data, jsonl.as_bytes())?;

        let data_file = IcebergDataFile {
            relative_path: rel_data.to_string_lossy().replace('\\', "/"),
            uf: uf_clean,
            valid_year,
            record_count: rows.len() as u64,
            sha256_hex: file_sha256,
        };

        let mut summary = BTreeMap::new();
        summary.insert(String::from("operation"), String::from("append"));
        summary.insert(
            String::from("capiba.provenance_sha256"),
            provenance_sha256.to_owned(),
        );
        summary.insert(String::from("capiba.codd_schema"), String::from("v1"));
        summary.insert(String::from("capiba.zero_float"), String::from("true"));
        summary.insert(
            String::from("added-records"),
            rows.len().to_string(),
        );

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

        let meta_dir = self.table_dir(table).join("metadata");
        std::fs::create_dir_all(&meta_dir)?;
        let abs_meta = meta_dir.join(format!("v{next_version}.metadata.json"));
        let tmp_meta = meta_dir.join(format!(".v{next_version}.metadata.tmp"));
        std::fs::write(&tmp_meta, serde_json::to_string_pretty(&meta)?)?;
        std::fs::rename(&tmp_meta, &abs_meta)?;

        Ok(IcebergCommitReceipt {
            table,
            snapshot_id: next_snapshot_id,
            metadata_version: next_version,
            data_file,
        })
    }

    fn read_table_rows(
        &self,
        table: SilverTable,
        as_of_snapshot_id: Option<i64>,
    ) -> LakehouseResult<(i64, Vec<SilverRow>)> {
        let meta = self.load_table_metadata(table)?;
        let mut effective_snap_id = 0_i64;
        let mut rows = Vec::new();
        for snap in &meta.snapshots {
            if let Some(limit_id) = as_of_snapshot_id
                && snap.snapshot_id > limit_id
            {
                continue;
            }
            effective_snap_id = snap.snapshot_id;
            for df in &snap.data_files {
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

    pub fn compute_gold_snapshots_sync(
        &self,
        as_of_snapshot_id: Option<i64>,
        uf_filter: Option<&str>,
    ) -> LakehouseResult<Vec<GoldTerritorySnapshot>> {
        let (ind_snap, ind_rows) =
            self.read_table_rows(SilverTable::OfficialIndicators, as_of_snapshot_id)?;
        let (_loa_snap, loa_rows) =
            self.read_table_rows(SilverTable::BudgetLoaSiconfi, as_of_snapshot_id)?;
        let (_ctr_snap, ctr_rows) =
            self.read_table_rows(SilverTable::ContractsPncp, as_of_snapshot_id)?;
        let (_ev_snap, ev_rows) =
            self.read_table_rows(SilverTable::CivicEventsPublic, as_of_snapshot_id)?;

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
            let mut ind_by_year: BTreeMap<i32, &SilverRow> = BTreeMap::new();
            let mut uf_code = String::from("BR");
            let mut input_hashes: Vec<String> = Vec::new();

            for r in &ind_rows {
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
            for r in &loa_rows {
                if let SilverRow::BudgetLoa {
                    territory_id,
                    uf,
                    fiscal_year,
                    authorized_cents,
                    paid_cents,
                    source_payload_sha256,
                    ..
                } = r
                    && territory_id == &tid
                {
                    if uf_code == "BR" {
                        uf_code = uf.clone();
                    }
                    let e = loa_by_year.entry(*fiscal_year).or_insert((0, 0));
                    e.0 = e.0.saturating_add(*authorized_cents);
                    e.1 = e.1.saturating_add(*paid_cents);
                    input_hashes.push(source_payload_sha256.clone());
                }
            }

            let mut ctr_by_year: BTreeMap<i32, (i64, i64)> = BTreeMap::new();
            for r in &ctr_rows {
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

            let mut fav_max = 0_i64;
            let mut unfav_max = 0_i64;
            let mut ex_post_min: Option<i64> = None;
            let mut max_ev_year: Option<i32> = None;
            for r in &ev_rows {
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
                    fav_max = fav_max.max((*favorable_ppm).clamp(0, SCALE));
                    unfav_max = unfav_max.max((*unfavorable_ppm).clamp(0, SCALE));
                    if let Some(fd) = field_delivery_ppm {
                        let clamped = (*fd).clamp(0, SCALE);
                        ex_post_min = Some(ex_post_min.map_or(clamped, |cur| cur.min(clamped)));
                    }
                    max_ev_year = Some(max_ev_year.map_or(*valid_year, |cur| cur.max(*valid_year)));
                    input_hashes.push(source_payload_sha256.clone());
                }
            }

            let lpa = AnnotatedEvidence::new(fav_max, unfav_max)
                .unwrap_or_else(|_| AnnotatedEvidence::new(0, 0).expect("zero LPA2v"));

            let latest_year = ind_by_year
                .keys()
                .next_back()
                .copied()
                .or_else(|| loa_by_year.keys().next_back().copied())
                .or_else(|| ctr_by_year.keys().next_back().copied())
                .or(max_ev_year)
                .unwrap_or(2025);

            // Constrói trajetória longitudinal para `capiba_stoch::core::diagnose(&Trajectory)`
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
                        (*reserve_i64).max(0),
                    ));
                }
            }

            let diag_view = if !steps.is_empty() {
                let traj = StochTrajectory::seal(&steps);
                Some(stoch_core::diagnose(&traj).observe())
            } else {
                None
            };

            let score_opt = |s: StochScore| -> Option<i64> {
                match s {
                    StochScore::Present(v) => Some(v),
                    StochScore::Missing => None,
                }
            };

            let s_epi_ppm = diag_view.and_then(|d| score_opt(d.s_epi));
            let s_vital_ppm = diag_view.and_then(|d| score_opt(d.s_vital));
            let s_gov_base = diag_view.and_then(|d| score_opt(d.s_gov));
            let theta_basin_ppm = diag_view.and_then(|d| score_opt(d.theta_basin));
            let trajectory_absorbed = diag_view.is_some_and(|d| d.absorbed);
            let ruin_step = diag_view.and_then(|d| d.ruin_step);

            // Operador III (`governance::Bitemporal`): LOA (ex_ante) x Contrato PNCP (kairos) x S3*/Campo (ex_post)
            let ex_ante = loa_by_year.get(&latest_year).and_then(|&(auth, paid)| {
                (auth > 0).then(|| {
                    i64::try_from(
                        (i128::from(paid.max(0)) * i128::from(SCALE)) / i128::from(auth),
                    )
                    .unwrap_or(SCALE)
                    .clamp(0, SCALE)
                })
            });
            let kairos = ctr_by_year.get(&latest_year).and_then(|&(tot, paid)| {
                (tot > 0).then(|| {
                    i64::try_from(
                        (i128::from(paid.max(0)) * i128::from(SCALE)) / i128::from(tot),
                    )
                    .unwrap_or(SCALE)
                    .clamp(0, SCALE)
                })
            });
            let bitemporal_responsibility_ppm = match (ex_ante, kairos, ex_post_min) {
                (Some(a), Some(k), Some(p)) => Bitemporal::new(a, k, p)
                    .ok()
                    .map(Bitemporal::responsibility),
                _ => None,
            };

            let s_gov_ppm = match (s_gov_base, bitemporal_responsibility_ppm) {
                (Some(g), Some(bt)) => Some(g.min(bt)),
                (Some(g), None) => Some(g),
                (None, Some(bt)) => Some(bt),
                (None, None) => None,
            };

            // Deriva Level1Cue via `capiba_stoch::core::step`
            let vital_alert = s_vital_ppm.is_some_and(|v| v < 500_000) || trajectory_absorbed;
            let gov_alert = s_gov_ppm.is_some_and(|v| v < 500_000) || lpa.is_overdetermined();
            let missing_any = s_epi_ppm.is_none() || s_vital_ppm.is_none() || s_gov_ppm.is_none();

            let binding_axis = if vital_alert
                || diag_view.and_then(|d| d.binding_axis) == Some(StochAxis::Vital)
            {
                BindingAxisTag::Vital
            } else if gov_alert
                || diag_view.and_then(|d| d.binding_axis) == Some(StochAxis::Governance)
            {
                BindingAxisTag::Governance
            } else if diag_view.and_then(|d| d.binding_axis) == Some(StochAxis::Epistemic)
                || s_epi_ppm.is_some_and(|v| v < 750_000)
            {
                BindingAxisTag::Epistemic
            } else {
                BindingAxisTag::None
            };

            let codd_status = if missing_any {
                CoddStatusTag::ApplicableUnknown
            } else {
                CoddStatusTag::Known
            };

            let min_present = [s_epi_ppm, s_vital_ppm, s_gov_ppm]
                .into_iter()
                .flatten()
                .min();
            let max_present = [s_epi_ppm, s_vital_ppm, s_gov_ppm]
                .into_iter()
                .flatten()
                .max();
            let (lo_b, hi_b) = match (min_present, max_present) {
                (Some(lo), Some(hi)) => (lo, hi),
                _ => (450_000, 800_000),
            };
            let inst = if missing_any {
                StochInstrument::Incomplete(StochMissingSlot::new(3).expect("T3"))
            } else {
                StochInstrument::Sealed(StochSevenReadings::new([
                    s_epi_ppm.unwrap_or(750_000),
                    s_epi_ppm.unwrap_or(750_000),
                    s_epi_ppm.unwrap_or(750_000),
                    s_vital_ppm.unwrap_or(750_000),
                    s_vital_ppm.unwrap_or(750_000),
                    s_gov_ppm.unwrap_or(750_000),
                    s_gov_ppm.unwrap_or(750_000),
                ]))
            };
            let (tts_ms, ttr_ms) = if vital_alert { (0, 1) } else { (1_000, 100) };
            let regime_tag = StochState::seal(
                StochControlTape::Attested,
                StochBounds::new(lo_b, hi_b, SCALE, 0),
                StochCapacity::new(750_000, 0, SCALE),
                StochGuards::new(inst),
                StochParams::new(
                    tts_ms,
                    ttr_ms,
                    true,
                    vital_alert,
                    gov_alert,
                    false,
                    StochThresholds::new(450_000, 300_000),
                ),
            )
            .and_then(|s| stoch_core::step(&s))
            .map(|r| RegimeTag::from_regime(&r))
            .unwrap_or(RegimeTag::Quarantine);

            let cue = Level1Cue {
                regime: regime_tag,
                binding_axis,
                algedonic: vital_alert,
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

            snapshots_out.push(GoldTerritorySnapshot {
                territory_id: tid,
                uf: uf_code,
                valid_year: latest_year,
                iceberg_snapshot_id: ind_snap,
                level1_packed_byte: cue.pack(),
                s_epi_ppm,
                s_vital_ppm,
                s_gov_ppm,
                bitemporal_responsibility_ppm,
                lpa_mu_ppm: lpa.mu(),
                lpa_lambda_ppm: lpa.lambda(),
                lpa_certainty_ppm: lpa.certainty_degree(),
                lpa_contradiction_ppm: lpa.contradiction_degree(),
                lpa_overdetermined: lpa.is_overdetermined(),
                theta_basin_ppm,
                trajectory_absorbed,
                ruin_step,
                inputs_sha256_hex,
            });
        }

        // Persiste também na camada Ouro em disco para consumo externo (`ForkLocalLineage`)
        let gold_dir = self.root_dir.join("warehouse").join("capiba").join("gold_territory_stoch_snapshots");
        std::fs::create_dir_all(&gold_dir)?;
        std::fs::write(
            gold_dir.join("latest.json"),
            serde_json::to_string_pretty(&snapshots_out)?,
        )?;

        Ok(snapshots_out)
    }

    pub fn load_territory_trajectory_sync(
        &self,
        territory_id: &str,
        from_year: i32,
        to_year: i32,
    ) -> LakehouseResult<TerritoryTrajectoryReport> {
        let (_, ind_rows) = self.read_table_rows(SilverTable::OfficialIndicators, None)?;
        let (_, loa_rows) = self.read_table_rows(SilverTable::BudgetLoaSiconfi, None)?;
        let (_, ctr_rows) = self.read_table_rows(SilverTable::ContractsPncp, None)?;
        let (_, ev_rows) = self.read_table_rows(SilverTable::CivicEventsPublic, None)?;

        let mut points_map: BTreeMap<i32, TrajectoryPoint> = BTreeMap::new();
        for row in ind_rows {
            if let SilverRow::OfficialIndicator {
                territory_id: tid,
                valid_year,
                s_epi_ppm,
                s_vital_ppm,
                s_gov_ppm,
                theta_basin_ppm,
                reserve_i64,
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
                        absorbed,
                        reserve_i64,
                        bitemporal_responsibility_ppm: None,
                    },
                );
            }
        }

        // Enriquece responsabilidade bitemporal por ano quando LOA + PNCP + S3* estiverem presentes
        for (&year, pt) in &mut points_map {
            let loa = loa_rows.iter().find_map(|r| match r {
                SilverRow::BudgetLoa {
                    territory_id: tid,
                    fiscal_year,
                    authorized_cents,
                    paid_cents,
                    ..
                } if tid == territory_id && *fiscal_year == year && *authorized_cents > 0 => Some(
                    i64::try_from(
                        (i128::from((*paid_cents).max(0)) * i128::from(SCALE))
                            / i128::from(*authorized_cents),
                    )
                    .unwrap_or(SCALE)
                    .clamp(0, SCALE),
                ),
                _ => None,
            });
            let ctr = ctr_rows.iter().find_map(|r| match r {
                SilverRow::ContractPncp {
                    territory_id: tid,
                    signed_year,
                    initial_cents,
                    amendments_cents,
                    paid_cents,
                    ..
                } if tid == territory_id
                    && *signed_year == year
                    && initial_cents + amendments_cents > 0 =>
                {
                    let tot = initial_cents + amendments_cents;
                    Some(
                        i64::try_from(
                            (i128::from((*paid_cents).max(0)) * i128::from(SCALE))
                                / i128::from(tot),
                        )
                        .unwrap_or(SCALE)
                        .clamp(0, SCALE),
                    )
                }
                _ => None,
            });
            let ex_post = ev_rows.iter().find_map(|r| match r {
                SilverRow::CivicEventPublic {
                    territory_id: tid,
                    valid_year,
                    field_delivery_ppm: Some(fd),
                    ..
                } if tid == territory_id && *valid_year == year => Some((*fd).clamp(0, SCALE)),
                _ => None,
            });
            if let (Some(a), Some(k), Some(p)) = (loa, ctr, ex_post) {
                pt.bitemporal_responsibility_ppm = Bitemporal::new(a, k, p)
                    .ok()
                    .map(Bitemporal::responsibility);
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
                    p.reserve_i64.max(0),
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
                terminal_reserve_i64: None,
            });
        }

        let view = stoch_core::diagnose(&StochTrajectory::seal(&steps)).observe();
        let score_opt = |s: StochScore| -> Option<i64> {
            match s {
                StochScore::Present(v) => Some(v),
                StochScore::Missing => None,
            }
        };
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
            terminal_reserve_i64: score_opt(view.terminal_reserve),
        })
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

#[cfg(test)]
mod tests {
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
                    absorbed: false,
                    source_payload_sha256: String::from("hash-ind-2024"),
                }],
                "prov-2024",
            )
            .await
            .unwrap();
        assert_eq!(r1.snapshot_id, 1);

        // Snapshot 2: ano 2025 com absorção (ruin_step == 1) + conflito LPA2v + Bitemporal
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
                    absorbed: true,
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

        // Time Travel as_of snapshot 1: ainda não absorvido!
        let gold_t1 = cat.compute_gold_snapshots(Some(1), Some("PE")).await.unwrap();
        assert_eq!(gold_t1.len(), 1);
        assert!(!gold_t1[0].trajectory_absorbed);
        assert_eq!(gold_t1[0].ruin_step, None);

        // Estado atual: absorvido em ruin_step=1, Bitemporal=400_000, LPA2v sobre-determinado
        let gold_now = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
        assert_eq!(gold_now[0].bitemporal_responsibility_ppm, Some(400_000));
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
        assert!(traj.absorbed);
        assert_eq!(traj.ruin_step, Some(1));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
