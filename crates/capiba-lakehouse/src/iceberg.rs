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
    self as stoch_core, Axis as StochAxis, SCALE, Score as StochScore,
    StepReading as StochStepReading, Trajectory as StochTrajectory,
};
use capiba_stoch::disclosure::{BindingAxisTag, CoddStatusTag, Level1Cue, RegimeTag};
use capiba_stoch::math::CoddValue;
use capiba_stoch::math::governance::{Bitemporal, BitemporalPhase};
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

    /// Data de disponibilidade bitemporal (`t_disp`) da linha Silver para cortes point-in-time (`t_cut`, Cap. 88).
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
            // `signed_year` reflete `start_date` (`dataVigenciaInicio`), que em contratos assinados
            // em dezembro inicia legitimamente em `Y+1`; não rejeita vigência futura válida (`P1-4A2`).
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
            validate_silver_row_bitemporal(row)?;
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
        let tmp_meta = meta_dir.join(format!(".v{next_version}.metadata.{}.tmp", std::process::id()));
        std::fs::write(&tmp_meta, serde_json::to_string_pretty(&meta)?)?;
        std::fs::rename(&tmp_meta, &abs_meta)?;

        Ok(IcebergCommitReceipt {
            table,
            snapshot_id: next_snapshot_id,
            metadata_version: next_version,
            data_file,
        })
    }

    /// Consolida todas as partições de uma tabela Prata em um único snapshot multi-arquivo
    /// com `operation = "overwrite"`, alinhando `snapshot_id` entre tabelas e evitando
    /// duplicação de linhas em re-sincronizações completas (`DEC-021`).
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
            let uf_clean: String = uf
                .trim()
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_uppercase();
            let uf_clean = if uf_clean.is_empty() {
                String::from("BR")
            } else {
                uf_clean
            };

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
                .join(format!("snap-{next_snapshot_id}.jsonl"));
            let abs_data = self.table_dir(table).join(&rel_data);
            if let Some(parent) = abs_data.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&abs_data, jsonl.as_bytes())?;

            total_records = total_records.saturating_add(rows.len());
            data_files.push(IcebergDataFile {
                relative_path: rel_data.to_string_lossy().replace('\\', "/"),
                uf: uf_clean,
                valid_year: *valid_year,
                record_count: rows.len() as u64,
                sha256_hex: file_sha256,
            });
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

        let meta_dir = self.table_dir(table).join("metadata");
        std::fs::create_dir_all(&meta_dir)?;
        let abs_meta = meta_dir.join(format!("v{next_version}.metadata.json"));
        let tmp_meta = meta_dir.join(format!(".v{next_version}.metadata.{}.tmp", std::process::id()));
        std::fs::write(&tmp_meta, serde_json::to_string_pretty(&meta)?)?;
        std::fs::rename(&tmp_meta, &abs_meta)?;

        Ok(Some(snap))
    }

    fn read_table_rows(
        &self,
        table: SilverTable,
        as_of_snapshot_id: Option<i64>,
    ) -> LakehouseResult<(i64, Vec<SilverRow>)> {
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
        self.compute_gold_snapshots_sync_as_of(as_of_snapshot_id, uf_filter, None)
    }

    /// Recomputa snapshots Gold com corte bitemporal opcional `recorded_at <= t_cut` (`Cap. 88`, `DEC-138`).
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
                    // Quando RREO Anexo 02 chega sem DCA (`paid_cents = 0, liquidated_cents > 0`), usa o liquidado
                    // encerrado em `Bitemporal::ex_ante` sem colapsar `s_gov_ppm` para `0%`.
                    let eff_paid = if *paid_cents > 0 {
                        *paid_cents
                    } else {
                        (*liquidated_cents).max(0)
                    };
                    let e = loa_by_year.entry(*fiscal_year).or_insert((0, 0));
                    e.0 = e.0.saturating_add((*authorized_cents).max(0));
                    e.1 = e.1.saturating_add(eff_paid.max(0));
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

            let mut ev_lpa_by_year: BTreeMap<i32, (i64, i64)> = BTreeMap::new();
            // Conservador (pior caso) por ano: min(field_delivery_ppm) evita diluição de entregas críticas falhas (`DEC-024`).
            let mut ev_by_year: BTreeMap<i32, i64> = BTreeMap::new();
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

            // Elege safra encerrada (`!is_provisional`) mais recente quando existir (`45:251`),
            // preservando alertas de ruína/colapso já presentes em safra preliminar mais nova.
            let latest_sealed_ind_year = ind_by_year
                .iter()
                .rev()
                .find_map(|(&yr, row)| match row {
                    SilverRow::OfficialIndicator { is_provisional: false, .. } => Some(yr),
                    _ => None,
                });
            let latest_ind_year = latest_sealed_ind_year.or_else(|| ind_by_year.keys().next_back().copied());
            let latest_year = latest_ind_year
                .or_else(|| loa_by_year.keys().next_back().copied())
                .or_else(|| ctr_by_year.keys().next_back().copied())
                .or(max_ev_year)
                .unwrap_or(2025);
            // Janela anual estrita (`DEC-048`): LPA2v considera apenas eventos do ano `latest_year`.
            let (fav_max, unfav_max) = ev_lpa_by_year.get(&latest_year).copied().unwrap_or((0, 0));
            let lpa = AnnotatedEvidence::new(fav_max, unfav_max)
                .unwrap_or_else(|_| AnnotatedEvidence::new(0, 0).expect("zero LPA2v"));
            let ex_post_min = ev_by_year.get(&latest_year).copied();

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

            let score_opt = |s: StochScore| -> Option<i64> {
                match s {
                    StochScore::Present(v) => Some(v),
                    StochScore::Missing => None,
                }
            };
            let cell_opt = |c: CoddMetricCell| -> Option<i64> {
                match c.to_codd() {
                    CoddValue::Known(v) => Some(v.clamp(0, SCALE)),
                    _ => None,
                }
            };

            // Os eixos do snapshot corrente refletem o passo `latest_year` (sem envenenamento por `Score::Missing` de anos anteriores na dobra longitudinal).
            let (mut s_epi_ppm, mut s_vital_ppm, mut s_gov_base, theta_basin_ppm, mut snapshot_is_provisional, snapshot_pop_n, snapshot_n_obs, latest_reserve_brl, theta_basin_source) =
                match ind_by_year.get(&latest_year) {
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
                                capiba_stoch::math::vital::ruined_by_tail(dyn_model, latest_res, 1)
                                    .ok()
                            })
                            .unwrap_or(false)
                    } else {
                        false
                    }
                }
                _ => false,
            };
            // Guarda `45:251`: se safra preliminar mais nova que a selada acusar colapso (< 500k), preserva o pior piso sem otimismo automático.
            for (&yr, row) in ind_by_year.range((latest_year + 1)..) {
                let _ = yr;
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

            // Operador III (`governance::Bitemporal`): LOA (ex_ante) x Contrato PNCP (kairos) x S3*/Campo (ex_post)
            let ex_ante = loa_by_year
                .range(..=latest_year)
                .next_back()
                .and_then(|(_, &(auth, paid))| {
                    (auth > 0 && paid > 0).then(|| {
                        i64::try_from(
                            (i128::from(paid) * i128::from(SCALE)) / i128::from(auth),
                        )
                        .unwrap_or(SCALE)
                        .clamp(0, SCALE)
                    })
                });
            // `kairos` só entra quando há telemetria real de pagamento (`paid > 0`); PNCP sem coleta
            // de pagamentos grava `paid_value_cents = 0` (`A-mark`) e não pode derrubar `s_gov_ppm = 0`.
            let kairos = ctr_by_year.get(&latest_year).and_then(|&(tot, paid)| {
                (tot > 0 && paid > 0).then(|| {
                    i64::try_from(
                        (i128::from(paid) * i128::from(SCALE)) / i128::from(tot),
                    )
                    .unwrap_or(SCALE)
                    .clamp(0, SCALE)
                })
            });
            let bitemporal_parsed = match (ex_ante, kairos, ex_post_min) {
                (Some(a), Some(k), Some(p)) => Bitemporal::new(a, k, p).ok(),
                _ => None,
            };
            let bitemporal_responsibility_ppm =
                bitemporal_parsed.map(Bitemporal::responsibility);
            let bitemporal_binding_phase = bitemporal_parsed
                .and_then(Bitemporal::binding_phase)
                .map(|phase| {
                    String::from(match phase {
                        BitemporalPhase::ExAnte => "ex_ante",
                        BitemporalPhase::Kairos => "kairos",
                        BitemporalPhase::ExPost => "ex_post",
                    })
                });

            // `CAP-49-2` (`DEC-026`): mantém `s_gov_ppm` estritamente igual à coordenada institucional base,
            // desacoplado da responsabilidade bitemporal/execução fiscal (diagnóstico ortogonal separado).
            let s_gov_ppm = s_gov_base;

            // Deriva Level1Cue conforme `DEC-040(a)` (sem AlgedonicHalt retrospectivo) e `DEC-056` (sem clonagem 3->7).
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
            });
        }

        Ok(snapshots_out)
    }

    /// Persiste snapshots Ouro de forma explícita e atômica no ETL (`lakehouse_sync`),
    /// mantendo `compute_gold_snapshots_sync` 100% read-only para rotas HTTP (`@cross-verifier` P1-2).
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

        // Enriquece componentes bitemporais separados (ex_ante, kairos, ex_post) e min por ano (`DEC-024` + paridade Wave 3C `DEC-079`)
        for (&year, pt) in &mut points_map {
            let (loa_auth, loa_paid) = loa_rows
                .iter()
                .filter_map(|r| match r {
                    SilverRow::BudgetLoa {
                        territory_id: tid,
                        fiscal_year,
                        authorized_cents,
                        liquidated_cents,
                        paid_cents,
                        codd_tag,
                        ..
                    } if tid == territory_id && *fiscal_year == year && *codd_tag == 0 => {
                        let eff_paid = if *paid_cents > 0 {
                            *paid_cents
                        } else {
                            (*liquidated_cents).max(0)
                        };
                        Some(((*authorized_cents).max(0), eff_paid.max(0)))
                    }
                    _ => None,
                })
                .fold((0_i64, 0_i64), |acc, x| {
                    (acc.0.saturating_add(x.0), acc.1.saturating_add(x.1))
                });
            let loa = (loa_auth > 0 && loa_paid > 0).then(|| {
                i64::try_from(
                    (i128::from(loa_paid) * i128::from(SCALE)) / i128::from(loa_auth),
                )
                .unwrap_or(SCALE)
                .clamp(0, SCALE)
            });

            let (ctr_tot, ctr_paid) = ctr_rows
                .iter()
                .filter_map(|r| match r {
                    SilverRow::ContractPncp {
                        territory_id: tid,
                        signed_year,
                        initial_cents,
                        amendments_cents,
                        paid_cents,
                        ..
                    } if tid == territory_id && *signed_year == year => Some((
                        initial_cents.saturating_add(*amendments_cents),
                        *paid_cents,
                    )),
                    _ => None,
                })
                .fold((0_i64, 0_i64), |acc, x| {
                    (acc.0.saturating_add(x.0), acc.1.saturating_add(x.1))
                });
            let ctr = (ctr_tot > 0 && ctr_paid > 0).then(|| {
                i64::try_from(
                    (i128::from(ctr_paid) * i128::from(SCALE)) / i128::from(ctr_tot),
                )
                .unwrap_or(SCALE)
                .clamp(0, SCALE)
            });

            // Conservador (pior caso) no ano: `min(field_delivery_ppm)` preserva violações locais de campo sem diluição por média (`DEC-024`).
            let mut ex_post: Option<i64> = None;
            for r in &ev_rows {
                if let SilverRow::CivicEventPublic {
                    territory_id: tid,
                    valid_year,
                    field_delivery_ppm: Some(fd),
                    ..
                } = r
                    && tid == territory_id
                    && *valid_year == year
                {
                    let clamped = (*fd).clamp(0, SCALE);
                    ex_post = Some(ex_post.map_or(clamped, |cur| cur.min(clamped)));
                }
            }
            pt.bitemporal_ex_ante_ppm = loa;
            pt.bitemporal_kairos_ppm = ctr;
            pt.bitemporal_ex_post_ppm = ex_post;
            if let (Some(a), Some(k), Some(p)) = (loa, ctr, ex_post)
                && let Ok(bt) = Bitemporal::new(a, k, p)
            {
                pt.bitemporal_responsibility_ppm = Some(bt.responsibility());
                pt.bitemporal_binding_phase = bt.binding_phase().map(|phase| {
                    String::from(match phase {
                        BitemporalPhase::ExAnte => "ex_ante",
                        BitemporalPhase::Kairos => "kairos",
                        BitemporalPhase::ExPost => "ex_post",
                    })
                });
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
        let score_opt = |s: StochScore| -> Option<i64> {
            match s {
                StochScore::Present(v) => Some(v),
                StochScore::Missing => None,
            }
        };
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

        // Time Travel as_of snapshot 1: ainda não absorvido!
        let gold_t1 = cat.compute_gold_snapshots(Some(1), Some("PE")).await.unwrap();
        assert_eq!(gold_t1.len(), 1);
        assert!(!gold_t1[0].trajectory_absorbed);
        assert_eq!(gold_t1[0].ruin_step, None);

        // Estado atual: absorvido em ruin_step=1, Bitemporal=400_000 (800k, 900k, 400k), LPA2v sobre-determinado
        let gold_now = cat.compute_gold_snapshots(None, Some("PE")).await.unwrap();
        assert_eq!(gold_now[0].bitemporal_ex_ante_ppm, Some(800_000));
        assert_eq!(gold_now[0].bitemporal_kairos_ppm, Some(900_000));
        assert_eq!(gold_now[0].bitemporal_ex_post_ppm, Some(400_000));
        assert_eq!(gold_now[0].bitemporal_responsibility_ppm, Some(400_000));
        assert_eq!(gold_now[0].bitemporal_binding_phase.as_deref(), Some("ex_post"));
        // CAP-49-2: s_gov_ppm permanece desacoplado da sorte moral fiscal (valor base = 780_000, nao 400_000)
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

        // t1: theta_basin_ppm = 0 não rebaixa a tríade nem dispara AlgedonicHalt;
        // gov_alert (s_gov=300k < 500k) com vital saudável (850k) gera InwardAction não-algedônico (DEC-040(a)).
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

        // Ano 2022 incompleto (s_epi/s_gov Missing) + evento campo 2024 vs 2025 completo sem LOA (`reserve_known = false`)
        cat.overwrite_silver_partitions_sync(
            SilverTable::OfficialIndicators,
            &[(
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
            )],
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
        assert_eq!(gold[0].bitemporal_ex_post_ppm, None); // 2024 não vaza para 2025
        let cue = Level1Cue::unpack(gold[0].level1_packed_byte).unwrap();
        assert_ne!(cue.regime, RegimeTag::Quarantine);

        // `compute_gold_snapshots` é estritamente read-only em disco
        let gold_json = dir.join("warehouse/capiba/gold_territory_stoch_snapshots/latest.json");
        assert!(!gold_json.exists());
        cat.save_gold_snapshots_json(&gold).expect("save gold json");
        assert!(gold_json.exists());

        // Reserve desconhecida retorna terminal_reserve_i64 = None (Codd ApplicableUnknown)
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
        let c_abs = Level1Cue::unpack(g_abs.level1_packed_byte).unwrap();
        assert_eq!(c_abs.binding_axis, BindingAxisTag::Vital);
        assert_eq!(c_abs.regime, RegimeTag::AlgedonicHalt);
        assert!(c_abs.algedonic);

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
                paid_cents: 0, // PNCP sem coleta de pagamentos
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
        // 2025 encerrado RREO (`paid = 0, liquidated = 860k`, `codd_tag = 0`) + linha provisória ignorada (`codd_tag = 1`)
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

        // Bitemporalidade (`DEC-079`): rejeita `recorded_at < valid_year` e preserva safra selada sobre preliminar sem colapso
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

        // Trajetória longitudinal ignora codd_tag=1 da LOA provisória e PNCP A-mark (paid=0)
        let traj = cat
            .load_territory_trajectory_sync("br-pe-rreo", 2024, 2026);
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

        // `CAP-47-2` + `DEC-088`: liquidez negativa preservada (sem `.max(0)`) e risco diagnóstico de cauda sem AlgedonicHalt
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

        // Hiato plurianual 2020 -> 2024 sem exercício intermediário não vira max_yoy_drop (`P2-4B2`)
        let t_gap = gold_tail
            .iter()
            .find(|r| r.territory_id == "br-pe-gap")
            .expect("gap gold");
        assert_eq!(t_gap.reserve_brl, Some(400_000));
        assert!(!t_gap.liquidity_tail_ruin_risk);
        assert_eq!(t_gap.trajectory_hiatus_years, 3);
        assert_eq!(t_gap.reserve_history_years_n, 2);

        // DEC-138: corte bitemporal `t_cut` exclui revisões posteriores (`recorded_at > t_cut`) no replay Gold.
        let as_of_2024 = cat
            .compute_gold_snapshots_sync_as_of(None, Some("PE"), Some("2024-12-31T23:59:59Z"))
            .unwrap();
        assert!(
            !as_of_2024.iter().any(|r| r.territory_id == "br-pe-neg"),
            "br-pe-neg (recorded_at 2025-02-01) não deve existir em t_cut 2024-12-31"
        );
        let t_tail_2024 = as_of_2024
            .iter()
            .find(|r| r.territory_id == "br-pe-tail")
            .expect("br-pe-tail presente via safras até 2023");
        assert_eq!(t_tail_2024.valid_year, 2023);
        assert_eq!(t_tail_2024.reserve_brl, Some(400_000));

        let as_of_before = cat
            .compute_gold_snapshots_sync_as_of(None, Some("PE"), Some("2020-01-01T00:00:00Z"))
            .unwrap();
        assert!(
            as_of_before.is_empty(),
            "replay anterior a todas as linhas Silver (`recorded_at >= 2021-02-01`) deve ficar vazio"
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
        let _ = std::fs::remove_dir_all(&dir);
    }
}
