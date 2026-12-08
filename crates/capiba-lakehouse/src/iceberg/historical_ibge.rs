#![forbid(unsafe_code)]

//! Static `IBGE 1989 -> 2017` geographic equivalence bridge over municipal `ibge7` keys.
//!
//! Invariants:
//! - Zero floating-point arithmetic (`f32`/`f64`) anywhere in bridge definitions or series reports.
//! - Zero fractional area proration: every municipal mapping carries static binary link `1` on `ibge7`.
//! - Pre-emancipation municipal years resolve strictly to `CoddStatusTag::NotAskable` via
//!   [`capiba_core::regional::is_pre_emancipation_for_ibge`].
//! - Mesh reorganization between 1989 microregions and 2017 RGIs is explicitly flagged via
//!   `is_exact_1989_to_2017_partition` and `continuity_break_year = Some(2017)`.
//! - Deterministic persistence and SHA-256 verification under `warehouse/capiba/historical_ibge_1989_2017/`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use capiba_core::regional::{emancipation_year_for_ibge, is_pre_emancipation_for_ibge};
use capiba_core::sha256::sha256_hex;
use capiba_stoch::disclosure::CoddStatusTag;
use capiba_stoch::math::CoddValue;
use chrono::Utc;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{LakehouseError, LakehouseResult};

use super::{FileIcebergCatalog, IcebergDataFile, IcebergSnapshot};

pub const HISTORICAL_IBGE_TABLE: &str = "historical_ibge_1989_2017";
pub const IBGE_CONTINUITY_BREAK_YEAR: i64 = 2017;

mod codd_status_serde {
    use super::*;

    pub fn serialize<S>(tag: &CoddStatusTag, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let label = match tag {
            CoddStatusTag::Known => "known",
            CoddStatusTag::ApplicableUnknown => "applicable_unknown",
            CoddStatusTag::Inapplicable => "inapplicable",
            CoddStatusTag::NotAskable => "not_askable",
        };
        serializer.serialize_str(label)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<CoddStatusTag, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct TagVisitor;

        impl<'de> serde::de::Visitor<'de> for TagVisitor {
            type Value = CoddStatusTag;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a CoddStatusTag string or discriminant 0..=3")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                match value.trim().to_ascii_lowercase().as_str() {
                    "known" | "0" => Ok(CoddStatusTag::Known),
                    "applicable_unknown" | "1" => Ok(CoddStatusTag::ApplicableUnknown),
                    "inapplicable" | "2" => Ok(CoddStatusTag::Inapplicable),
                    "not_askable" | "3" => Ok(CoddStatusTag::NotAskable),
                    other => Err(E::custom(format!("unknown CoddStatusTag '{other}'"))),
                }
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                match value {
                    0 => Ok(CoddStatusTag::Known),
                    1 => Ok(CoddStatusTag::ApplicableUnknown),
                    2 => Ok(CoddStatusTag::Inapplicable),
                    3 => Ok(CoddStatusTag::NotAskable),
                    other => Err(E::custom(format!("invalid CoddStatusTag code {other}"))),
                }
            }
        }

        deserializer.deserialize_any(TagVisitor)
    }
}

fn validate_ibge7(raw: &str) -> LakehouseResult<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 7 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LakehouseError::BadRequest(format!(
            "Código ibge7 inválido para ponte histórica: '{raw}'"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_uf(raw: &str) -> LakehouseResult<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .collect::<String>()
        .to_ascii_uppercase();
    if cleaned.len() != 2 {
        return Err(LakehouseError::BadRequest(format!(
            "UF inválida para ponte histórica IBGE: '{raw}'"
        )));
    }
    Ok(cleaned)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ibge1989To2017BridgeEntry {
    pub ibge7: String,
    pub territory_id: String,
    pub municipality_name: String,
    pub uf: String,
    pub microregion_1989_code: String,
    pub microregion_1989_name: String,
    pub mesoregion_1989_code: String,
    pub mesoregion_1989_name: String,
    pub rgi_2017_code: String,
    pub rgi_2017_name: String,
    pub rgint_2017_code: String,
    pub rgint_2017_name: String,
    /// Static binary weight (`1`) over `ibge7` — fractional area proration is forbidden.
    pub binary_link: u8,
    pub emancipation_year: Option<i64>,
    pub is_exact_1989_to_2017_partition: bool,
    pub continuity_break_year: Option<i64>,
}

impl Ibge1989To2017BridgeEntry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ibge7: impl Into<String>,
        territory_id: impl Into<String>,
        municipality_name: impl Into<String>,
        uf: impl Into<String>,
        microregion_1989_code: impl Into<String>,
        microregion_1989_name: impl Into<String>,
        mesoregion_1989_code: impl Into<String>,
        mesoregion_1989_name: impl Into<String>,
        rgi_2017_code: impl Into<String>,
        rgi_2017_name: impl Into<String>,
        rgint_2017_code: impl Into<String>,
        rgint_2017_name: impl Into<String>,
        is_exact_1989_to_2017_partition: bool,
    ) -> LakehouseResult<Self> {
        let ibge7_clean = validate_ibge7(&ibge7.into())?;
        let uf_clean = validate_uf(&uf.into())?;
        let micro_code = microregion_1989_code.into().trim().to_owned();
        let rgi_code = rgi_2017_code.into().trim().to_owned();
        if micro_code.is_empty() || rgi_code.is_empty() {
            return Err(LakehouseError::BadRequest(String::from(
                "Códigos microregion_1989_code e rgi_2017_code não podem ser vazios.",
            )));
        }
        let emancipation_year = emancipation_year_for_ibge(&ibge7_clean);
        let continuity_break_year = if is_exact_1989_to_2017_partition {
            None
        } else {
            Some(IBGE_CONTINUITY_BREAK_YEAR)
        };
        Ok(Self {
            ibge7: ibge7_clean,
            territory_id: territory_id.into().trim().to_owned(),
            municipality_name: municipality_name.into().trim().to_owned(),
            uf: uf_clean,
            microregion_1989_code: micro_code,
            microregion_1989_name: microregion_1989_name.into().trim().to_owned(),
            mesoregion_1989_code: mesoregion_1989_code.into().trim().to_owned(),
            mesoregion_1989_name: mesoregion_1989_name.into().trim().to_owned(),
            rgi_2017_code: rgi_code,
            rgi_2017_name: rgi_2017_name.into().trim().to_owned(),
            rgint_2017_code: rgint_2017_code.into().trim().to_owned(),
            rgint_2017_name: rgint_2017_name.into().trim().to_owned(),
            binary_link: 1,
            emancipation_year,
            is_exact_1989_to_2017_partition,
            continuity_break_year,
        })
    }

    pub fn validate(&self) -> LakehouseResult<()> {
        let _ = validate_ibge7(&self.ibge7)?;
        let _ = validate_uf(&self.uf)?;
        if self.binary_link != 1 {
            return Err(LakehouseError::BadRequest(format!(
                "Vínculo fracionário ou não-unitário proibido na ponte IBGE ({}): binary_link={}",
                self.ibge7, self.binary_link
            )));
        }
        if self.microregion_1989_code.trim().is_empty() || self.rgi_2017_code.trim().is_empty() {
            return Err(LakehouseError::BadRequest(format!(
                "Entrada IBGE '{}' sem código de microrregião 1989 ou RGI 2017.",
                self.ibge7
            )));
        }
        if !self.is_exact_1989_to_2017_partition
            && self.continuity_break_year != Some(IBGE_CONTINUITY_BREAK_YEAR)
        {
            return Err(LakehouseError::BadRequest(format!(
                "Entrada IBGE '{}' sem partição exata deve marcar continuity_break_year = Some(2017).",
                self.ibge7
            )));
        }
        let expected_emanc = emancipation_year_for_ibge(&self.ibge7);
        if expected_emanc.is_some() && self.emancipation_year != expected_emanc {
            return Err(LakehouseError::BadRequest(format!(
                "Ano de emancipação divergente para '{}' (esperado {:?}, recebido {:?}).",
                self.ibge7, expected_emanc, self.emancipation_year
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalBridgeManifest {
    pub schema_version: u32,
    pub table_name: String,
    pub zero_float_policy: bool,
    pub zero_area_proration: bool,
    pub continuity_break_year_default: i64,
    pub record_count: usize,
    pub data_relative_path: String,
    pub data_sha256_hex: String,
    pub table_sha256_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbgeHistoricalBridgeTable {
    pub schema_version: u32,
    pub zero_float_policy: bool,
    pub zero_area_proration: bool,
    pub entries: Vec<Ibge1989To2017BridgeEntry>,
    pub table_sha256_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalSeriesPoint {
    pub valid_year: i64,
    pub regime_mesh: String,
    pub value_i64: Option<i64>,
    #[serde(with = "codd_status_serde")]
    pub codd_status: CoddStatusTag,
    pub binary_linked_municipalities: usize,
    pub known_count: usize,
    pub applicable_unknown_count: usize,
    pub pre_emancipation_not_askable_count: usize,
    pub is_continuity_break_year: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalSeriesReport {
    pub target_code: String,
    pub target_kind: String,
    pub metric_code: String,
    pub microregion_1989_codes: Vec<String>,
    pub rgi_2017_codes: Vec<String>,
    pub is_exact_1989_to_2017_partition: bool,
    pub continuity_break_year: Option<i64>,
    pub zero_float_policy: bool,
    pub zero_area_proration: bool,
    pub points: Vec<HistoricalSeriesPoint>,
    pub bridge_sha256_hex: String,
    pub report_sha256_hex: String,
}

fn compute_bridge_table_sha256(entries: &[Ibge1989To2017BridgeEntry]) -> String {
    let mut lines = Vec::with_capacity(entries.len());
    for e in entries {
        lines.push(format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{:?}|{}|{:?}",
            e.ibge7,
            e.territory_id,
            e.uf,
            e.microregion_1989_code,
            e.mesoregion_1989_code,
            e.rgi_2017_code,
            e.rgint_2017_code,
            e.binary_link,
            e.municipality_name,
            e.emancipation_year,
            e.is_exact_1989_to_2017_partition,
            e.continuity_break_year,
        ));
    }
    let canonical = format!(
        "capiba:historical_ibge_1989_2017:v1|zero_float=true|zero_proration=true|{}",
        lines.join("\n")
    );
    sha256_hex(canonical.as_bytes())
}

fn serialize_entries_jsonl(entries: &[Ibge1989To2017BridgeEntry]) -> LakehouseResult<String> {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&serde_json::to_string(entry)?);
        out.push('\n');
    }
    Ok(out)
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> LakehouseResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    std::fs::write(&tmp_path, bytes)?;
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

impl IbgeHistoricalBridgeTable {
    /// Constructs a validated, deterministically sorted bridge table sealed by SHA-256.
    pub fn from_entries(mut entries: Vec<Ibge1989To2017BridgeEntry>) -> LakehouseResult<Self> {
        let mut seen_ibge7 = BTreeSet::new();
        for entry in &entries {
            entry.validate()?;
            if !seen_ibge7.insert(entry.ibge7.clone()) {
                return Err(LakehouseError::BadRequest(format!(
                    "Entrada duplicada para ibge7 '{}' na ponte histórica IBGE.",
                    entry.ibge7
                )));
            }
        }
        entries.sort_by(|a, b| a.ibge7.cmp(&b.ibge7));
        let table_sha256_hex = compute_bridge_table_sha256(&entries);
        Ok(Self {
            schema_version: 1,
            zero_float_policy: true,
            zero_area_proration: true,
            entries,
            table_sha256_hex,
        })
    }

    /// Reconciles `is_exact_1989_to_2017_partition` and `continuity_break_year` directly from the
    /// static binary partition bijection between `microregion_1989_code` and `rgi_2017_code`.
    pub fn from_entries_reconciling_partitions(
        mut entries: Vec<Ibge1989To2017BridgeEntry>,
    ) -> LakehouseResult<Self> {
        let mut rgis_by_micro: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut micros_by_rgi: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for e in &entries {
            rgis_by_micro
                .entry(e.microregion_1989_code.clone())
                .or_default()
                .insert(e.rgi_2017_code.clone());
            micros_by_rgi
                .entry(e.rgi_2017_code.clone())
                .or_default()
                .insert(e.microregion_1989_code.clone());
        }
        for e in &mut entries {
            let exact = rgis_by_micro
                .get(&e.microregion_1989_code)
                .is_some_and(|s| s.len() == 1)
                && micros_by_rgi
                    .get(&e.rgi_2017_code)
                    .is_some_and(|s| s.len() == 1);
            e.is_exact_1989_to_2017_partition = exact;
            e.continuity_break_year = if exact {
                None
            } else {
                Some(IBGE_CONTINUITY_BREAK_YEAR)
            };
        }
        Self::from_entries(entries)
    }

    #[must_use]
    pub fn table_dir(root_dir: &Path) -> PathBuf {
        root_dir
            .join("warehouse")
            .join("capiba")
            .join(HISTORICAL_IBGE_TABLE)
    }

    #[must_use]
    pub fn entry_for_ibge7(&self, ibge7: &str) -> Option<&Ibge1989To2017BridgeEntry> {
        let trimmed = ibge7.trim();
        self.entries.iter().find(|e| e.ibge7 == trimmed)
    }

    #[must_use]
    pub fn entries_for_rgi_2017(&self, rgi_2017_code: &str) -> Vec<&Ibge1989To2017BridgeEntry> {
        let trimmed = rgi_2017_code.trim();
        self.entries
            .iter()
            .filter(|e| e.rgi_2017_code == trimmed)
            .collect()
    }

    #[must_use]
    pub fn entries_for_microregion_1989(
        &self,
        microregion_1989_code: &str,
    ) -> Vec<&Ibge1989To2017BridgeEntry> {
        let trimmed = microregion_1989_code.trim();
        self.entries
            .iter()
            .filter(|e| e.microregion_1989_code == trimmed)
            .collect()
    }

    #[must_use]
    pub fn is_pre_emancipation(&self, ibge7: &str, valid_year: i64) -> bool {
        is_pre_emancipation_for_ibge(ibge7, valid_year)
    }

    /// Deterministically materializes the bridge table under `warehouse/capiba/historical_ibge_1989_2017/`
    /// sealed with SHA-256 checksums.
    pub fn write_to_lakehouse_root(&self, root_dir: &Path) -> LakehouseResult<HistoricalBridgeManifest> {
        let canonical = Self::from_entries(self.entries.clone())?;
        let dir = Self::table_dir(root_dir);
        let data_rel = String::from("data/bridge_1989_2017.jsonl");
        let data_abs = dir.join(&data_rel);
        let jsonl = serialize_entries_jsonl(&canonical.entries)?;
        let data_sha256_hex = sha256_hex(jsonl.as_bytes());
        atomic_write_bytes(&data_abs, jsonl.as_bytes())?;

        let manifest = HistoricalBridgeManifest {
            schema_version: canonical.schema_version,
            table_name: String::from(HISTORICAL_IBGE_TABLE),
            zero_float_policy: true,
            zero_area_proration: true,
            continuity_break_year_default: IBGE_CONTINUITY_BREAK_YEAR,
            record_count: canonical.entries.len(),
            data_relative_path: data_rel,
            data_sha256_hex,
            table_sha256_hex: canonical.table_sha256_hex,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        atomic_write_bytes(&dir.join("manifest.json"), &manifest_bytes)?;
        Ok(manifest)
    }

    /// Reads and verifies the bridge table from `warehouse/capiba/historical_ibge_1989_2017/`.
    pub fn read_from_lakehouse_root(root_dir: &Path) -> LakehouseResult<Self> {
        let dir = Self::table_dir(root_dir);
        let manifest_path = dir.join("manifest.json");
        if !manifest_path.exists() {
            return Err(LakehouseError::NotFound(format!(
                "Manifesto {} não encontrado em {}",
                HISTORICAL_IBGE_TABLE,
                manifest_path.display()
            )));
        }
        let manifest: HistoricalBridgeManifest =
            serde_json::from_str(&std::fs::read_to_string(&manifest_path)?)?;
        if !manifest.zero_float_policy || !manifest.zero_area_proration {
            return Err(LakehouseError::IntegrityMismatch(String::from(
                "Manifesto histórico IBGE violou invariantes zero_float/zero_area_proration.",
            )));
        }
        let data_path = dir.join(&manifest.data_relative_path);
        if !data_path.exists() {
            return Err(LakehouseError::NotFound(format!(
                "Arquivo da ponte histórica IBGE ausente: {}",
                data_path.display()
            )));
        }
        let raw_bytes = std::fs::read(&data_path)?;
        let actual_data_sha = sha256_hex(&raw_bytes);
        if actual_data_sha != manifest.data_sha256_hex {
            return Err(LakehouseError::IntegrityMismatch(format!(
                "Ponte histórica IBGE adulterada ({}): esperado={}, obtido={actual_data_sha}",
                manifest.data_relative_path, manifest.data_sha256_hex
            )));
        }

        let raw_str = String::from_utf8(raw_bytes).map_err(|e| {
            LakehouseError::IntegrityMismatch(format!(
                "Codificação UTF-8 inválida em {}: {e}",
                manifest.data_relative_path
            ))
        })?;
        let mut entries = Vec::new();
        for line in raw_str.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: Ibge1989To2017BridgeEntry = serde_json::from_str(trimmed)?;
            entries.push(entry);
        }
        let table = Self::from_entries(entries)?;
        if table.table_sha256_hex != manifest.table_sha256_hex {
            return Err(LakehouseError::IntegrityMismatch(format!(
                "Hash da tabela histórica IBGE diverge do manifesto: esperado={}, obtido={}",
                manifest.table_sha256_hex, table.table_sha256_hex
            )));
        }
        if table.entries.len() != manifest.record_count {
            return Err(LakehouseError::IntegrityMismatch(format!(
                "Contagem da ponte histórica IBGE diverge do manifesto: esperado={}, obtido={}",
                manifest.record_count,
                table.entries.len()
            )));
        }
        Ok(table)
    }

    /// Evaluates a single-municipality historical series without float or fractional proration,
    /// enforcing `CoddStatusTag::NotAskable` for every pre-emancipation year.
    pub fn evaluate_municipality_series(
        &self,
        ibge7: &str,
        metric_code: &str,
        observations: &[(i64, CoddValue)],
    ) -> LakehouseResult<HistoricalSeriesReport> {
        let ibge_clean = validate_ibge7(ibge7)?;
        let entry = self.entry_for_ibge7(&ibge_clean).ok_or_else(|| {
            LakehouseError::NotFound(format!(
                "Município ibge7 '{ibge_clean}' ausente na ponte histórica IBGE 1989->2017."
            ))
        })?;
        let tagged: Vec<(&str, i64, CoddValue)> = observations
            .iter()
            .map(|&(year, val)| (entry.ibge7.as_str(), year, val))
            .collect();
        self.evaluate_linked_entries(
            &entry.ibge7,
            "municipality_ibge7",
            metric_code,
            &[entry],
            &tagged,
        )
    }

    /// Evaluates an extensive integer sum series over a 2017 RGI using binary `1` municipal links.
    pub fn evaluate_rgi_2017_series(
        &self,
        rgi_2017_code: &str,
        metric_code: &str,
        observations: &[(&str, i64, CoddValue)],
    ) -> LakehouseResult<HistoricalSeriesReport> {
        let rgi_clean = rgi_2017_code.trim();
        let linked = self.entries_for_rgi_2017(rgi_clean);
        if linked.is_empty() {
            return Err(LakehouseError::NotFound(format!(
                "RGI 2017 '{rgi_clean}' ausente na ponte histórica IBGE."
            )));
        }
        self.evaluate_linked_entries(rgi_clean, "rgi_2017", metric_code, &linked, observations)
    }

    /// Evaluates an extensive integer sum series over a 1989 microregion using binary `1` municipal links.
    pub fn evaluate_microregion_1989_series(
        &self,
        microregion_1989_code: &str,
        metric_code: &str,
        observations: &[(&str, i64, CoddValue)],
    ) -> LakehouseResult<HistoricalSeriesReport> {
        let micro_clean = microregion_1989_code.trim();
        let linked = self.entries_for_microregion_1989(micro_clean);
        if linked.is_empty() {
            return Err(LakehouseError::NotFound(format!(
                "Microrregião 1989 '{micro_clean}' ausente na ponte histórica IBGE."
            )));
        }
        self.evaluate_linked_entries(
            micro_clean,
            "microregion_1989",
            metric_code,
            &linked,
            observations,
        )
    }

    /// Evaluates an exact `i128` ratio-of-sums series over a 2017 RGI using binary `1` municipal links,
    /// excluding pre-emancipation municipalities (`CoddStatusTag::NotAskable`).
    pub fn evaluate_rgi_2017_ratio_series(
        &self,
        rgi_2017_code: &str,
        metric_code: &str,
        scale: i64,
        observations: &[(&str, i64, CoddValue, CoddValue)],
    ) -> LakehouseResult<HistoricalSeriesReport> {
        if scale <= 0 {
            return Err(LakehouseError::BadRequest(String::from(
                "Escala inteira da série histórica deve ser positiva.",
            )));
        }
        let rgi_clean = rgi_2017_code.trim();
        let linked = self.entries_for_rgi_2017(rgi_clean);
        if linked.is_empty() {
            return Err(LakehouseError::NotFound(format!(
                "RGI 2017 '{rgi_clean}' ausente na ponte histórica IBGE."
            )));
        }

        let linked_set: BTreeSet<&str> = linked.iter().map(|e| e.ibge7.as_str()).collect();
        let mut obs_map: BTreeMap<(String, i64), (CoddValue, CoddValue)> = BTreeMap::new();
        let mut years: BTreeSet<i64> = BTreeSet::new();
        for &(ibge, yr, num, den) in observations {
            let trimmed = ibge.trim();
            if linked_set.contains(trimmed) {
                years.insert(yr);
                obs_map.insert((trimmed.to_owned(), yr), (num, den));
            }
        }

        let (micro_codes, rgi_codes, is_exact, continuity_break_year) =
            summarize_partition_status(&linked);

        let mut points = Vec::with_capacity(years.len());
        for yr in years {
            let mut known_count = 0_usize;
            let mut app_unk_count = 0_usize;
            let mut pre_emanc_count = 0_usize;
            let mut num_sum: i128 = 0;
            let mut den_sum: i128 = 0;
            let mut any_inapplicable = false;

            for entry in &linked {
                if is_pre_emancipation_for_ibge(&entry.ibge7, yr) {
                    pre_emanc_count += 1;
                    continue;
                }
                match obs_map.get(&(entry.ibge7.clone(), yr)).copied() {
                    Some((CoddValue::NotAskable, _)) | Some((_, CoddValue::NotAskable)) => {
                        pre_emanc_count += 1;
                    }
                    Some((CoddValue::Inapplicable, _)) | Some((_, CoddValue::Inapplicable)) => {
                        any_inapplicable = true;
                    }
                    Some((CoddValue::Known(n), CoddValue::Known(d))) if d > 0 => {
                        known_count += 1;
                        let w = i128::from(entry.binary_link);
                        num_sum += i128::from(n) * w;
                        den_sum += i128::from(d) * w;
                    }
                    Some((CoddValue::Known(_), CoddValue::Known(_))) => {
                        any_inapplicable = true;
                    }
                    _ => {
                        app_unk_count += 1;
                    }
                }
            }

            let (value_i64, codd_status) = if known_count > 0 && den_sum > 0 {
                let ratio = (num_sum * i128::from(scale)) / den_sum;
                let clamped = i64::try_from(ratio).unwrap_or(i64::MAX);
                (Some(clamped), CoddStatusTag::Known)
            } else if pre_emanc_count == linked.len() {
                (None, CoddStatusTag::NotAskable)
            } else if any_inapplicable && app_unk_count == 0 {
                (None, CoddStatusTag::Inapplicable)
            } else {
                (None, CoddStatusTag::ApplicableUnknown)
            };

            points.push(HistoricalSeriesPoint {
                valid_year: yr,
                regime_mesh: regime_mesh_label(yr),
                value_i64,
                codd_status,
                binary_linked_municipalities: linked.len(),
                known_count,
                applicable_unknown_count: app_unk_count,
                pre_emancipation_not_askable_count: pre_emanc_count,
                is_continuity_break_year: yr == IBGE_CONTINUITY_BREAK_YEAR && !is_exact,
            });
        }

        Ok(build_series_report(
            rgi_clean,
            "rgi_2017",
            metric_code,
            micro_codes,
            rgi_codes,
            is_exact,
            continuity_break_year,
            points,
            &self.table_sha256_hex,
        ))
    }

    fn evaluate_linked_entries(
        &self,
        target_code: &str,
        target_kind: &str,
        metric_code: &str,
        linked: &[&Ibge1989To2017BridgeEntry],
        observations: &[(&str, i64, CoddValue)],
    ) -> LakehouseResult<HistoricalSeriesReport> {
        let linked_set: BTreeSet<&str> = linked.iter().map(|e| e.ibge7.as_str()).collect();
        let mut obs_map: BTreeMap<(String, i64), CoddValue> = BTreeMap::new();
        let mut years: BTreeSet<i64> = BTreeSet::new();
        for &(ibge, yr, val) in observations {
            let trimmed = ibge.trim();
            if linked_set.contains(trimmed) {
                years.insert(yr);
                obs_map.insert((trimmed.to_owned(), yr), val);
            }
        }

        let (micro_codes, rgi_codes, is_exact, continuity_break_year) =
            summarize_partition_status(linked);

        let mut points = Vec::with_capacity(years.len());
        for yr in years {
            let mut known_count = 0_usize;
            let mut app_unk_count = 0_usize;
            let mut pre_emanc_count = 0_usize;
            let mut inapplicable_count = 0_usize;
            let mut sum_i128: i128 = 0;

            for entry in linked {
                if is_pre_emancipation_for_ibge(&entry.ibge7, yr) {
                    pre_emanc_count += 1;
                    continue;
                }
                match obs_map.get(&(entry.ibge7.clone(), yr)).copied() {
                    Some(CoddValue::NotAskable) => {
                        pre_emanc_count += 1;
                    }
                    Some(CoddValue::Inapplicable) => {
                        inapplicable_count += 1;
                    }
                    Some(CoddValue::Known(v)) => {
                        known_count += 1;
                        sum_i128 += i128::from(v) * i128::from(entry.binary_link);
                    }
                    Some(CoddValue::ApplicableUnknown) | None => {
                        app_unk_count += 1;
                    }
                }
            }

            let (value_i64, codd_status) = if known_count > 0 {
                let total = i64::try_from(sum_i128).unwrap_or(i64::MAX);
                (Some(total), CoddStatusTag::Known)
            } else if pre_emanc_count == linked.len() {
                (None, CoddStatusTag::NotAskable)
            } else if inapplicable_count == linked.len() {
                (None, CoddStatusTag::Inapplicable)
            } else {
                (None, CoddStatusTag::ApplicableUnknown)
            };

            points.push(HistoricalSeriesPoint {
                valid_year: yr,
                regime_mesh: regime_mesh_label(yr),
                value_i64,
                codd_status,
                binary_linked_municipalities: linked.len(),
                known_count,
                applicable_unknown_count: app_unk_count,
                pre_emancipation_not_askable_count: pre_emanc_count,
                is_continuity_break_year: yr == IBGE_CONTINUITY_BREAK_YEAR && !is_exact,
            });
        }

        Ok(build_series_report(
            target_code,
            target_kind,
            metric_code,
            micro_codes,
            rgi_codes,
            is_exact,
            continuity_break_year,
            points,
            &self.table_sha256_hex,
        ))
    }
}

fn regime_mesh_label(valid_year: i64) -> String {
    if valid_year < IBGE_CONTINUITY_BREAK_YEAR {
        String::from("ibge_1989_micro")
    } else {
        String::from("ibge_2017_rgi")
    }
}

fn summarize_partition_status(
    linked: &[&Ibge1989To2017BridgeEntry],
) -> (Vec<String>, Vec<String>, bool, Option<i64>) {
    let mut micros = BTreeSet::new();
    let mut rgis = BTreeSet::new();
    let mut all_exact = !linked.is_empty();
    let mut break_year: Option<i64> = None;
    for e in linked {
        micros.insert(e.microregion_1989_code.clone());
        rgis.insert(e.rgi_2017_code.clone());
        if !e.is_exact_1989_to_2017_partition {
            all_exact = false;
            break_year = e.continuity_break_year.or(Some(IBGE_CONTINUITY_BREAK_YEAR));
        }
    }
    if micros.len() > 1 || rgis.len() > 1 {
        all_exact = false;
        break_year = Some(IBGE_CONTINUITY_BREAK_YEAR);
    }
    (
        micros.into_iter().collect(),
        rgis.into_iter().collect(),
        all_exact,
        break_year,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_series_report(
    target_code: &str,
    target_kind: &str,
    metric_code: &str,
    microregion_1989_codes: Vec<String>,
    rgi_2017_codes: Vec<String>,
    is_exact_1989_to_2017_partition: bool,
    continuity_break_year: Option<i64>,
    points: Vec<HistoricalSeriesPoint>,
    bridge_sha256_hex: &str,
) -> HistoricalSeriesReport {
    let pts_digest: Vec<String> = points
        .iter()
        .map(|p| {
            format!(
                "{}:{:?}:{:?}:{}:{}",
                p.valid_year,
                p.value_i64,
                p.codd_status,
                p.known_count,
                p.pre_emancipation_not_askable_count
            )
        })
        .collect();
    let report_sha256_hex = sha256_hex(
        format!(
            "capiba:hist-report:v1|{}|{}|{}|exact={}|break={:?}|bridge={}|pts={}",
            target_kind,
            target_code,
            metric_code,
            is_exact_1989_to_2017_partition,
            continuity_break_year,
            bridge_sha256_hex,
            pts_digest.join(",")
        )
        .as_bytes(),
    );
    HistoricalSeriesReport {
        target_code: target_code.to_owned(),
        target_kind: target_kind.to_owned(),
        metric_code: metric_code.to_owned(),
        microregion_1989_codes,
        rgi_2017_codes,
        is_exact_1989_to_2017_partition,
        continuity_break_year,
        zero_float_policy: true,
        zero_area_proration: true,
        points,
        bridge_sha256_hex: bridge_sha256_hex.to_owned(),
        report_sha256_hex,
    }
}

impl FileIcebergCatalog {
    /// Materializes the static `IBGE 1989 -> 2017` bridge table under
    /// `warehouse/capiba/historical_ibge_1989_2017/` and commits an Iceberg v2 snapshot.
    pub fn materialize_historical_ibge_bridge_sync(
        &self,
        table: &IbgeHistoricalBridgeTable,
        provenance_sha256: &str,
    ) -> LakehouseResult<HistoricalBridgeManifest> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let manifest = table.write_to_lakehouse_root(&self.root_dir)?;
        let mut meta = self.load_table_metadata_by_name(HISTORICAL_IBGE_TABLE)?;
        let parent_id = (meta.current_snapshot_id >= 0).then_some(meta.current_snapshot_id);
        let next_snapshot_id = if meta.current_snapshot_id < 0 {
            1
        } else {
            meta.current_snapshot_id + 1
        };
        let next_version = meta.metadata_version + 1;

        let mut summary = BTreeMap::new();
        summary.insert(String::from("operation"), String::from("overwrite"));
        summary.insert(
            String::from("capiba.provenance_sha256"),
            provenance_sha256.to_owned(),
        );
        summary.insert(String::from("capiba.zero_float"), String::from("true"));
        summary.insert(String::from("capiba.zero_area_proration"), String::from("true"));
        summary.insert(
            String::from("capiba.table_sha256_hex"),
            manifest.table_sha256_hex.clone(),
        );
        summary.insert(
            String::from("added-records"),
            manifest.record_count.to_string(),
        );

        let snap = IcebergSnapshot {
            snapshot_id: next_snapshot_id,
            parent_snapshot_id: parent_id,
            timestamp_ms: Utc::now().timestamp_millis(),
            provenance_sha256: provenance_sha256.to_owned(),
            data_files: vec![IcebergDataFile {
                relative_path: manifest.data_relative_path.clone(),
                uf: String::from("BR"),
                valid_year: IBGE_CONTINUITY_BREAK_YEAR as i32,
                record_count: u64::try_from(manifest.record_count).unwrap_or(u64::MAX),
                sha256_hex: manifest.data_sha256_hex.clone(),
            }],
            summary,
        };
        meta.current_snapshot_id = next_snapshot_id;
        meta.metadata_version = next_version;
        meta.snapshots.push(snap);
        self.persist_table_metadata_by_name(HISTORICAL_IBGE_TABLE, &meta)?;
        Ok(manifest)
    }

    /// Reads and verifies the materialized `IBGE 1989 -> 2017` bridge table from
    /// `warehouse/capiba/historical_ibge_1989_2017/`.
    pub fn load_historical_ibge_bridge_sync(&self) -> LakehouseResult<IbgeHistoricalBridgeTable> {
        IbgeHistoricalBridgeTable::read_from_lakehouse_root(&self.root_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "capiba_hist_ibge_{tag}_{}_{}",
            std::process::id(),
            nanos
        ))
    }

    fn sample_entries() -> Vec<Ibge1989To2017BridgeEntry> {
        vec![
            Ibge1989To2017BridgeEntry::new(
                "2611606",
                "br-pe-recife",
                "Recife",
                "PE",
                "26017",
                "Recife (1989)",
                "2605",
                "Metropolitana do Recife",
                "260001",
                "Recife",
                "2601",
                "Recife",
                true,
            )
            .unwrap(),
            Ibge1989To2017BridgeEntry::new(
                "2609600",
                "br-pe-olinda",
                "Olinda",
                "PE",
                "26017",
                "Recife (1989)",
                "2605",
                "Metropolitana do Recife",
                "260001",
                "Recife",
                "2601",
                "Recife",
                true,
            )
            .unwrap(),
            // Post-2010 emancipated municipality: Mojuí dos Campos (PA), emancipated 2013
            Ibge1989To2017BridgeEntry::new(
                "1504752",
                "br-pa-mojui-dos-campos",
                "Mojuí dos Campos",
                "PA",
                "15002",
                "Santarém (1989)",
                "1501",
                "Baixo Amazonas",
                "150011",
                "Santarém",
                "1505",
                "Santarém",
                false,
            )
            .unwrap(),
            // Post-2020 emancipated municipality: Boa Esperança do Norte (MT), emancipated 2025
            Ibge1989To2017BridgeEntry::new(
                "5101837",
                "br-mt-boa-esperanca-do-norte",
                "Boa Esperança do Norte",
                "MT",
                "51004",
                "Alto Teles Pires (1989)",
                "5101",
                "Norte Mato-Grossense",
                "510010",
                "Sorriso",
                "5105",
                "Sinop",
                false,
            )
            .unwrap(),
        ]
    }

    #[test]
    fn binary_link_enforced_and_pre_emancipation_gets_not_askable() {
        let entries = sample_entries();
        for e in &entries {
            assert_eq!(e.binary_link, 1);
        }

        let mut bad_entry = entries[0].clone();
        bad_entry.binary_link = 0;
        assert!(matches!(
            IbgeHistoricalBridgeTable::from_entries(vec![bad_entry]).unwrap_err(),
            LakehouseError::BadRequest(_)
        ));

        let table = IbgeHistoricalBridgeTable::from_entries(entries).unwrap();
        assert!(table.zero_float_policy);
        assert!(table.zero_area_proration);
        // Sorted deterministically by ibge7
        assert_eq!(table.entries[0].ibge7, "1504752");
        assert_eq!(table.entries[1].ibge7, "2609600");
        assert_eq!(table.entries[2].ibge7, "2611606");
        assert_eq!(table.entries[3].ibge7, "5101837");

        // Pre-emancipation years for Mojuí dos Campos (emancipated 2013) -> NotAskable
        let report_mojui = table
            .evaluate_municipality_series(
                "1504752",
                "populacao_total",
                &[
                    (1991, CoddValue::Known(999)),
                    (2012, CoddValue::Known(14_000)),
                    (2013, CoddValue::Known(15_200)),
                    (2022, CoddValue::Known(23_500)),
                ],
            )
            .unwrap();
        assert!(!report_mojui.is_exact_1989_to_2017_partition);
        assert_eq!(report_mojui.continuity_break_year, Some(2017));
        assert_eq!(report_mojui.points.len(), 4);
        assert_eq!(report_mojui.points[0].valid_year, 1991);
        assert_eq!(report_mojui.points[0].codd_status, CoddStatusTag::NotAskable);
        assert_eq!(report_mojui.points[0].value_i64, None);
        assert_eq!(report_mojui.points[1].valid_year, 2012);
        assert_eq!(report_mojui.points[1].codd_status, CoddStatusTag::NotAskable);
        assert_eq!(report_mojui.points[1].value_i64, None);
        assert_eq!(report_mojui.points[2].valid_year, 2013);
        assert_eq!(report_mojui.points[2].codd_status, CoddStatusTag::Known);
        assert_eq!(report_mojui.points[2].value_i64, Some(15_200));

        // Exact partition for Recife RGI (260001)
        let report_recife = table
            .evaluate_rgi_2017_series(
                "260001",
                "populacao_total",
                &[
                    ("2611606", 2010, CoddValue::Known(1_537_704)),
                    ("2609600", 2010, CoddValue::Known(377_779)),
                    ("2611606", 2022, CoddValue::Known(1_488_920)),
                    ("2609600", 2022, CoddValue::Known(349_976)),
                ],
            )
            .unwrap();
        assert!(report_recife.is_exact_1989_to_2017_partition);
        assert_eq!(report_recife.continuity_break_year, None);
        assert_eq!(report_recife.points[0].regime_mesh, "ibge_1989_micro");
        assert_eq!(report_recife.points[0].value_i64, Some(1_915_483));
        assert_eq!(report_recife.points[1].regime_mesh, "ibge_2017_rgi");
        assert_eq!(report_recife.points[1].value_i64, Some(1_838_896));
    }

    #[test]
    fn reconciling_partitions_detects_split_and_exact_meshes() {
        let e1 = Ibge1989To2017BridgeEntry::new(
            "2600104",
            "br-pe-afogados",
            "Afogados da Ingazeira",
            "PE",
            "26003",
            "Pajeú (1989)",
            "2602",
            "Sertão Pernambucano",
            "260008",
            "Afogados da Ingazeira",
            "2603",
            "Serra Talhada",
            true,
        )
        .unwrap();
        let e2 = Ibge1989To2017BridgeEntry::new(
            "2613909",
            "br-pe-serra-talhada",
            "Serra Talhada",
            "PE",
            "26003",
            "Pajeú (1989)",
            "2602",
            "Sertão Pernambucano",
            "260007",
            "Serra Talhada",
            "2603",
            "Serra Talhada",
            true,
        )
        .unwrap();
        let reconciled =
            IbgeHistoricalBridgeTable::from_entries_reconciling_partitions(vec![e1, e2]).unwrap();
        for e in &reconciled.entries {
            assert!(!e.is_exact_1989_to_2017_partition);
            assert_eq!(e.continuity_break_year, Some(2017));
        }
    }

    #[test]
    fn materializes_deterministically_and_detects_sha256_tampering() {
        let dir = unique_tmp_dir("persist");
        let _ = std::fs::remove_dir_all(&dir);
        let catalog = FileIcebergCatalog::new(dir.clone());

        let entries_a = sample_entries();
        let mut entries_b = entries_a.clone();
        entries_b.reverse();

        let table_a = IbgeHistoricalBridgeTable::from_entries(entries_a).unwrap();
        let table_b = IbgeHistoricalBridgeTable::from_entries(entries_b).unwrap();
        assert_eq!(table_a.table_sha256_hex, table_b.table_sha256_hex);

        let manifest = catalog
            .materialize_historical_ibge_bridge_sync(&table_a, "prov-sha-001")
            .unwrap();
        let expected_path = dir
            .join("warehouse")
            .join("capiba")
            .join("historical_ibge_1989_2017")
            .join("data")
            .join("bridge_1989_2017.jsonl");
        assert!(expected_path.exists());
        assert_eq!(manifest.table_sha256_hex, table_a.table_sha256_hex);

        let loaded = catalog.load_historical_ibge_bridge_sync().unwrap();
        assert_eq!(loaded, table_a);

        // Tamper JSONL and assert IntegrityMismatch
        std::fs::write(&expected_path, b"{\"tampered\":true}\n").unwrap();
        let err = catalog.load_historical_ibge_bridge_sync().unwrap_err();
        assert!(matches!(err, LakehouseError::IntegrityMismatch(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rgi_ratio_series_excludes_pre_emancipation_and_marks_continuity_break() {
        let entries = sample_entries();
        let table = IbgeHistoricalBridgeTable::from_entries(entries).unwrap();
        let report = table
            .evaluate_rgi_2017_ratio_series(
                "510010",
                "cobertura_vacinal",
                1_000_000,
                &[
                    ("5101837", 2017, CoddValue::Known(50), CoddValue::Known(100)),
                    ("5101837", 2025, CoddValue::Known(90), CoddValue::Known(100)),
                ],
            )
            .unwrap();
        assert!(!report.is_exact_1989_to_2017_partition);
        assert_eq!(report.continuity_break_year, Some(2017));
        assert_eq!(report.points[0].valid_year, 2017);
        assert!(report.points[0].is_continuity_break_year);
        assert_eq!(report.points[0].codd_status, CoddStatusTag::NotAskable);
        assert_eq!(report.points[0].value_i64, None);
        assert_eq!(report.points[1].valid_year, 2025);
        assert_eq!(report.points[1].codd_status, CoddStatusTag::Known);
        assert_eq!(report.points[1].value_i64, Some(900_000));
    }
}
