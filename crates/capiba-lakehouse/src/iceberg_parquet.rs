#![forbid(unsafe_code)]

//! Arrow + Apache Parquet columnar serialization for Silver/Gold layers
//! (`feature = "iceberg-arrow"`, strict zero-float policy) and the columnar Vector layer
//! (`ParquetVectorStore`).

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use arrow_array::builder::{
    BooleanBuilder, FixedSizeListBuilder, Float32Builder, Int32Builder, Int64Builder,
    StringBuilder, UInt8Builder, UInt32Builder,
};
use arrow_array::{
    Array, ArrayRef, BooleanArray, FixedSizeListArray, Float32Array, Int32Array, Int64Array,
    RecordBatch, StringArray, UInt8Array, UInt32Array,
};
use arrow_schema::{DataType, Field, Schema};
use capiba_core::cpf::normalize_pt_ascii;
use capiba_core::sha256::sha256_hex;
use capiba_stoch::disclosure::CoddStatusTag;
use capiba_store::ports::BoxFuture;
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;
use serde::{Deserialize, Serialize};

use crate::error::{LakehouseError, LakehouseResult};
use crate::iceberg::{
    CoddMetricCell, GOLD_REGIONAL_ROLLUPS_TABLE, GoldRegionalRollup, GoldRegionalRollupPartitionRef,
    GoldTerritorySnapshot, SilverRow, TERRITORY_SCOPE_CONSORTIUM, TERRITORY_SCOPE_MUNICIPALITY,
    is_consortium_scope_marker, normalize_consortium_uf, sanitize_partition_segment,
};
use crate::vector::{
    EmbeddingSpec, EvidenceProvenanceClass, HybridRetrievalOutcome, HybridSearchItem,
    HybridVectorLakehousePort, InvertedBm25Index, SanitizedVectorChunk, VectorCollection,
    VectorReindexStatus, VectorScopeFilter, l2_normalize, score_hybrid_hits_indexed,
};

fn pq_err(ctx: &str, err: impl std::fmt::Display) -> LakehouseError {
    LakehouseError::BadRequest(format!("Parquet/Arrow ({ctx}): {err}"))
}

const RESPONSES_AND_S3STAR_ALLOWED_PREFIXES: &[&str] = &[
    "s3:",
    "s3star:",
    "equiv:",
    "omission:",
    "resolution_confirmed:",
    "contest_delta_zero:",
];

fn validate_responses_and_s3star_chunk(chunk: &SanitizedVectorChunk) -> LakehouseResult<()> {
    let ref_low = chunk.source_ref_id.trim().to_ascii_lowercase();
    let allowed_prefix = RESPONSES_AND_S3STAR_ALLOWED_PREFIXES
        .iter()
        .any(|prefix| ref_low.starts_with(prefix));
    let verified_provenance = chunk.provenance != EvidenceProvenanceClass::UnverifiedLead;
    if !allowed_prefix || !verified_provenance {
        return Err(LakehouseError::BadRequest(format!(
            "Guarda anti-circularidade (allowlist estrita) em ResponsesAndS3Star rejeitou '{}': requer prefixo auditado (s3:/s3star:/equiv:/omission:/resolution_confirmed:/contest_delta_zero:) e proveniência verificada.",
            chunk.source_ref_id
        )));
    }
    Ok(())
}

fn normalize_filter_key_pt(raw: &str) -> String {
    normalize_pt_ascii(raw)
        .replace(['-', ' '], "_")
        .split('_')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("_")
}

fn parquet_filter_matches(filter: &VectorScopeFilter, chunk: &SanitizedVectorChunk) -> bool {
    if let Some(ref tid) = filter.territory_id {
        let wanted = normalize_filter_key_pt(tid);
        let actual = chunk.territory_id.as_deref().map(normalize_filter_key_pt);
        if actual.as_deref() != Some(wanted.as_str()) {
            return false;
        }
    }
    if !filter.territory_ids.is_empty() {
        let Some(actual) = chunk.territory_id.as_deref().map(normalize_filter_key_pt) else {
            return false;
        };
        if !filter
            .territory_ids
            .iter()
            .any(|t| normalize_filter_key_pt(t) == actual)
        {
            return false;
        }
    }
    if let Some(ref prefix) = filter.source_ref_prefix {
        let ref_low = chunk.source_ref_id.trim().to_ascii_lowercase();
        let pref_low = prefix.trim().to_ascii_lowercase();
        if !ref_low.starts_with(&pref_low) {
            return false;
        }
    }
    if let Some(ref uf) = filter.uf
        && !chunk
            .uf
            .as_deref()
            .is_some_and(|u| u.trim().eq_ignore_ascii_case(uf.trim()))
    {
        return false;
    }
    if let Some(ref dom) = filter.policy_domain_code {
        let wanted_dom = normalize_filter_key_pt(dom);
        let actual_dom = chunk
            .policy_domain_code
            .as_deref()
            .map(normalize_filter_key_pt);
        if actual_dom.as_deref() != Some(wanted_dom.as_str()) {
            return false;
        }
    }
    if let Some(yr) = filter.valid_year
        && chunk.valid_year != Some(yr)
    {
        return false;
    }
    if let Some(min_p) = filter.min_provenance
        && chunk.provenance.trust_rank() < min_p.trust_rank()
    {
        return false;
    }
    true
}

/// Ensures Silver and Gold tables never use `Float16`, `Float32`, or `Float64`.
pub fn verify_zero_float_schema(schema: &Schema) -> LakehouseResult<()> {
    fn check_dt(name: &str, dt: &DataType) -> LakehouseResult<()> {
        match dt {
            DataType::Float16 | DataType::Float32 | DataType::Float64 => {
                Err(LakehouseError::BadRequest(format!(
                    "Violação da política zero-float no schema Iceberg: coluna '{name}' usa {dt:?}."
                )))
            }
            DataType::List(f) | DataType::LargeList(f) | DataType::FixedSizeList(f, _) => {
                check_dt(name, f.data_type())
            }
            DataType::Struct(fields) => {
                for f in fields {
                    check_dt(f.name(), f.data_type())?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    for field in schema.fields() {
        check_dt(field.name(), field.data_type())?;
    }
    Ok(())
}

fn silver_indicators_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new("territory_id", DataType::Utf8, false),
        Field::new("uf", DataType::Utf8, false),
        Field::new("valid_year", DataType::Int32, false),
        Field::new("recorded_at", DataType::Utf8, false),
        Field::new("s_epi_ppm", DataType::Int64, true),
        Field::new("s_epi_codd_tag", DataType::UInt8, false),
        Field::new("s_vital_ppm", DataType::Int64, true),
        Field::new("s_vital_codd_tag", DataType::UInt8, false),
        Field::new("s_gov_ppm", DataType::Int64, true),
        Field::new("s_gov_codd_tag", DataType::UInt8, false),
        Field::new("theta_basin_ppm", DataType::Int64, true),
        Field::new("theta_basin_codd_tag", DataType::UInt8, false),
        Field::new("reserve_i64", DataType::Int64, false),
        Field::new("absorbed", DataType::Boolean, false),
        Field::new("source_payload_sha256", DataType::Utf8, false),
        Field::new("reserve_known", DataType::Boolean, false),
        Field::new("is_provisional", DataType::Boolean, false),
        Field::new("reference_period", DataType::Utf8, true),
        Field::new("population_n", DataType::Int64, true),
        Field::new("n_obs", DataType::Int64, false),
        Field::new("theta_basin_source", DataType::Utf8, true),
    ]))
}

fn gold_snapshots_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new("territory_id", DataType::Utf8, false),
        Field::new("uf", DataType::Utf8, false),
        Field::new("valid_year", DataType::Int32, false),
        Field::new("iceberg_snapshot_id", DataType::Int64, false),
        Field::new("level1_packed_byte", DataType::UInt8, false),
        Field::new("s_epi_ppm", DataType::Int64, true),
        Field::new("s_vital_ppm", DataType::Int64, true),
        Field::new("s_gov_ppm", DataType::Int64, true),
        Field::new("bitemporal_responsibility_ppm", DataType::Int64, true),
        Field::new("bitemporal_ex_ante_ppm", DataType::Int64, true),
        Field::new("bitemporal_kairos_ppm", DataType::Int64, true),
        Field::new("bitemporal_ex_post_ppm", DataType::Int64, true),
        Field::new("lpa_mu_ppm", DataType::Int64, false),
        Field::new("lpa_lambda_ppm", DataType::Int64, false),
        Field::new("lpa_certainty_ppm", DataType::Int64, false),
        Field::new("lpa_contradiction_ppm", DataType::Int64, false),
        Field::new("lpa_overdetermined", DataType::Boolean, false),
        Field::new("theta_basin_ppm", DataType::Int64, true),
        Field::new("trajectory_absorbed", DataType::Boolean, false),
        Field::new("ruin_step", DataType::UInt32, true),
        Field::new("is_provisional", DataType::Boolean, false),
        Field::new("population_n", DataType::Int64, true),
        Field::new("n_obs", DataType::Int64, true),
        Field::new("reserve_brl", DataType::Int64, true),
        Field::new("fiscal_liquidity_deficit", DataType::Boolean, false),
        Field::new("liquidity_tail_ruin_risk", DataType::Boolean, false),
        Field::new("bitemporal_binding_phase", DataType::Utf8, true),
        Field::new("trajectory_hiatus_years", DataType::UInt32, false),
        Field::new("reserve_history_years_n", DataType::Int64, false),
        Field::new("theta_basin_source", DataType::Utf8, true),
        Field::new("inputs_sha256_hex", DataType::Utf8, false),
        Field::new("territory_scope", DataType::Utf8, false),
    ]))
}

fn gold_regional_rollups_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new("mesh_id", DataType::Utf8, false),
        Field::new("territory_id", DataType::Utf8, false),
        Field::new("territory_level", DataType::Utf8, false),
        Field::new("territory_scope", DataType::Utf8, false),
        Field::new("uf", DataType::Utf8, false),
        Field::new("valid_year", DataType::Int32, false),
        Field::new("metric_code", DataType::Utf8, false),
        Field::new("n_total", DataType::Int64, false),
        Field::new("n_known", DataType::Int64, false),
        Field::new("n_applicable_unknown", DataType::Int64, false),
        Field::new("n_inapplicable", DataType::Int64, false),
        Field::new("n_not_askable", DataType::Int64, false),
        Field::new("eligible_universe", DataType::Int64, false),
        Field::new("coverage_ppm", DataType::Int64, false),
        Field::new("num_sum_text", DataType::Utf8, false),
        Field::new("den_sum_text", DataType::Utf8, false),
        Field::new("ratio_ppm", DataType::Int64, true),
        Field::new("ratio_codd_tag", DataType::UInt8, false),
        Field::new("p10_ppm", DataType::Int64, true),
        Field::new("p50_ppm", DataType::Int64, true),
        Field::new("p90_ppm", DataType::Int64, true),
        Field::new("min_ppm", DataType::Int64, true),
        Field::new("max_ppm", DataType::Int64, true),
        Field::new("worst_child_id", DataType::Utf8, true),
        Field::new("best_child_id", DataType::Utf8, true),
        Field::new("intra_regional_leontief_floor_ppm", DataType::Int64, true),
        Field::new("gini_intra_ppm", DataType::Int64, true),
        Field::new("kish_deff_ppm", DataType::Int64, false),
        Field::new("n_eff", DataType::Int64, false),
        Field::new("fde_u8", DataType::UInt8, false),
        Field::new("lpa2v_mu", DataType::Int64, false),
        Field::new("lpa2v_lambda", DataType::Int64, false),
        Field::new("flags_bitmask", DataType::Int64, false),
        Field::new("level1_packed_byte", DataType::UInt8, false),
        Field::new("algedonic_global", DataType::Boolean, false),
        Field::new("algedonic_interior", DataType::Boolean, false),
        Field::new("algedonic_rgi_cluster", DataType::Boolean, false),
        Field::new("is_provisional", DataType::Boolean, false),
        Field::new("consortium_contract_total_cents", DataType::Int64, false),
        Field::new("consortium_contract_paid_cents", DataType::Int64, false),
        Field::new("consortium_contracts_count", DataType::Int64, false),
        Field::new("local_membership_manifest_sha256", DataType::Utf8, false),
        Field::new("synced_frost_manifest_sha256", DataType::Utf8, true),
        Field::new("sync_age_secs", DataType::Int64, true),
        Field::new("hysteresis_streak_epochs", DataType::Int64, false),
        Field::new("data_epoch_sha256", DataType::Utf8, false),
        Field::new("computed_at", DataType::Utf8, false),
    ]))
}

fn write_batch_parquet(batch: &RecordBatch, path: &Path) -> LakehouseResult<u64> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("parquet.tmp");
    {
        let file = File::create(&tmp)?;
        let props = WriterProperties::builder()
            .set_compression(Compression::SNAPPY)
            .build();
        let mut writer = ArrowWriter::try_new(file, batch.schema(), Some(props))
            .map_err(|e| pq_err("writer_new", e))?;
        writer.write(batch).map_err(|e| pq_err("writer_write", e))?;
        writer.close().map_err(|e| pq_err("writer_close", e))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(std::fs::metadata(path)?.len())
}

fn down_str(batch: &RecordBatch, idx: usize) -> LakehouseResult<&StringArray> {
    batch
        .column(idx)
        .as_any()
        .downcast_ref::<StringArray>()
        .ok_or_else(|| pq_err("downcast_utf8", idx))
}

fn down_i32(batch: &RecordBatch, idx: usize) -> LakehouseResult<&Int32Array> {
    batch
        .column(idx)
        .as_any()
        .downcast_ref::<Int32Array>()
        .ok_or_else(|| pq_err("downcast_i32", idx))
}

fn down_i64(batch: &RecordBatch, idx: usize) -> LakehouseResult<&Int64Array> {
    batch
        .column(idx)
        .as_any()
        .downcast_ref::<Int64Array>()
        .ok_or_else(|| pq_err("downcast_i64", idx))
}

fn down_u8(batch: &RecordBatch, idx: usize) -> LakehouseResult<&UInt8Array> {
    batch
        .column(idx)
        .as_any()
        .downcast_ref::<UInt8Array>()
        .ok_or_else(|| pq_err("downcast_u8", idx))
}

fn down_u32(batch: &RecordBatch, idx: usize) -> LakehouseResult<&UInt32Array> {
    batch
        .column(idx)
        .as_any()
        .downcast_ref::<UInt32Array>()
        .ok_or_else(|| pq_err("downcast_u32", idx))
}

fn down_bool(batch: &RecordBatch, idx: usize) -> LakehouseResult<&BooleanArray> {
    batch
        .column(idx)
        .as_any()
        .downcast_ref::<BooleanArray>()
        .ok_or_else(|| pq_err("downcast_bool", idx))
}

fn push_opt_i64(b: &mut Int64Builder, v: Option<i64>) {
    match v {
        Some(n) => b.append_value(n),
        None => b.append_null(),
    }
}

/// Writes [`SilverRow::OfficialIndicator`] rows into strict float-free columnar Parquet.
pub fn write_silver_indicators_parquet(rows: &[SilverRow], path: &Path) -> LakehouseResult<u64> {
    let schema = silver_indicators_schema();
    verify_zero_float_schema(&schema)?;

    let mut territory_id = StringBuilder::new();
    let mut uf = StringBuilder::new();
    let mut valid_year = Int32Builder::new();
    let mut recorded_at = StringBuilder::new();
    let mut s_epi_val = Int64Builder::new();
    let mut s_epi_tag = UInt8Builder::new();
    let mut s_vital_val = Int64Builder::new();
    let mut s_vital_tag = UInt8Builder::new();
    let mut s_gov_val = Int64Builder::new();
    let mut s_gov_tag = UInt8Builder::new();
    let mut theta_val = Int64Builder::new();
    let mut theta_tag = UInt8Builder::new();
    let mut reserve_i64 = Int64Builder::new();
    let mut absorbed = BooleanBuilder::new();
    let mut source_sha = StringBuilder::new();
    let mut reserve_known = BooleanBuilder::new();
    let mut is_provisional = BooleanBuilder::new();
    let mut reference_period = StringBuilder::new();
    let mut population_n = Int64Builder::new();
    let mut n_obs = Int64Builder::new();
    let mut theta_basin_source = StringBuilder::new();

    for row in rows {
        let SilverRow::OfficialIndicator {
            territory_id: tid,
            uf: row_uf,
            valid_year: yr,
            recorded_at: rec,
            s_epi_ppm,
            s_vital_ppm,
            s_gov_ppm,
            theta_basin_ppm,
            reserve_i64: res,
            reserve_known: res_known,
            is_provisional: is_prov,
            reference_period: ref_per,
            population_n: pop_n,
            n_obs: obs_cnt,
            absorbed: abs,
            theta_basin_source: tb_src,
            source_payload_sha256: sha,
        } = row
        else {
            return Err(LakehouseError::BadRequest(String::from(
                "write_silver_indicators_parquet aceita apenas SilverRow::OfficialIndicator.",
            )));
        };
        territory_id.append_value(tid);
        uf.append_value(row_uf);
        valid_year.append_value(*yr);
        recorded_at.append_value(rec);
        push_opt_i64(&mut s_epi_val, s_epi_ppm.value_i64);
        s_epi_tag.append_value(s_epi_ppm.codd_tag);
        push_opt_i64(&mut s_vital_val, s_vital_ppm.value_i64);
        s_vital_tag.append_value(s_vital_ppm.codd_tag);
        push_opt_i64(&mut s_gov_val, s_gov_ppm.value_i64);
        s_gov_tag.append_value(s_gov_ppm.codd_tag);
        push_opt_i64(&mut theta_val, theta_basin_ppm.value_i64);
        theta_tag.append_value(theta_basin_ppm.codd_tag);
        reserve_i64.append_value(*res);
        absorbed.append_value(*abs);
        source_sha.append_value(sha);
        reserve_known.append_value(*res_known);
        is_provisional.append_value(*is_prov);
        match ref_per {
            Some(rp) => reference_period.append_value(rp),
            None => reference_period.append_null(),
        }
        push_opt_i64(&mut population_n, *pop_n);
        n_obs.append_value(*obs_cnt);
        match tb_src {
            Some(src) => theta_basin_source.append_value(src),
            None => theta_basin_source.append_null(),
        }
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(territory_id.finish()),
        Arc::new(uf.finish()),
        Arc::new(valid_year.finish()),
        Arc::new(recorded_at.finish()),
        Arc::new(s_epi_val.finish()),
        Arc::new(s_epi_tag.finish()),
        Arc::new(s_vital_val.finish()),
        Arc::new(s_vital_tag.finish()),
        Arc::new(s_gov_val.finish()),
        Arc::new(s_gov_tag.finish()),
        Arc::new(theta_val.finish()),
        Arc::new(theta_tag.finish()),
        Arc::new(reserve_i64.finish()),
        Arc::new(absorbed.finish()),
        Arc::new(source_sha.finish()),
        Arc::new(reserve_known.finish()),
        Arc::new(is_provisional.finish()),
        Arc::new(reference_period.finish()),
        Arc::new(population_n.finish()),
        Arc::new(n_obs.finish()),
        Arc::new(theta_basin_source.finish()),
    ];
    let batch = RecordBatch::try_new(schema, columns).map_err(|e| pq_err("silver_batch", e))?;
    write_batch_parquet(&batch, path)
}

/// Reads [`SilverRow::OfficialIndicator`] from Parquet while validating the total absence of float columns.
pub fn read_silver_indicators_parquet(path: &Path) -> LakehouseResult<Vec<SilverRow>> {
    let file = File::open(path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).map_err(|e| pq_err("open", e))?;
    verify_zero_float_schema(builder.schema())?;
    let reader = builder.build().map_err(|e| pq_err("build_reader", e))?;

    let mut out = Vec::new();
    for batch_res in reader {
        let batch = batch_res.map_err(|e| pq_err("next_batch", e))?;
        let tid = down_str(&batch, 0)?;
        let uf = down_str(&batch, 1)?;
        let yr = down_i32(&batch, 2)?;
        let rec = down_str(&batch, 3)?;
        let epi_v = down_i64(&batch, 4)?;
        let epi_t = down_u8(&batch, 5)?;
        let vit_v = down_i64(&batch, 6)?;
        let vit_t = down_u8(&batch, 7)?;
        let gov_v = down_i64(&batch, 8)?;
        let gov_t = down_u8(&batch, 9)?;
        let th_v = down_i64(&batch, 10)?;
        let th_t = down_u8(&batch, 11)?;
        let res = down_i64(&batch, 12)?;
        let abs = down_bool(&batch, 13)?;
        let sha = down_str(&batch, 14)?;
        let res_known = down_bool(&batch, 15)?;
        let is_prov = down_bool(&batch, 16)?;
        let ref_per = down_str(&batch, 17)?;
        let pop_n = down_i64(&batch, 18)?;
        let n_obs = down_i64(&batch, 19)?;
        let tb_src = batch
            .schema()
            .index_of("theta_basin_source")
            .ok()
            .map(|idx| down_str(&batch, idx))
            .transpose()?;

        for i in 0..batch.num_rows() {
            out.push(SilverRow::OfficialIndicator {
                territory_id: tid.value(i).to_owned(),
                uf: uf.value(i).to_owned(),
                valid_year: yr.value(i),
                recorded_at: rec.value(i).to_owned(),
                s_epi_ppm: CoddMetricCell {
                    value_i64: epi_v.is_valid(i).then(|| epi_v.value(i)),
                    codd_tag: epi_t.value(i),
                },
                s_vital_ppm: CoddMetricCell {
                    value_i64: vit_v.is_valid(i).then(|| vit_v.value(i)),
                    codd_tag: vit_t.value(i),
                },
                s_gov_ppm: CoddMetricCell {
                    value_i64: gov_v.is_valid(i).then(|| gov_v.value(i)),
                    codd_tag: gov_t.value(i),
                },
                theta_basin_ppm: CoddMetricCell {
                    value_i64: th_v.is_valid(i).then(|| th_v.value(i)),
                    codd_tag: th_t.value(i),
                },
                reserve_i64: res.value(i),
                reserve_known: res_known.value(i),
                is_provisional: is_prov.value(i),
                reference_period: ref_per.is_valid(i).then(|| ref_per.value(i).to_owned()),
                population_n: pop_n.is_valid(i).then(|| pop_n.value(i)),
                n_obs: n_obs.value(i),
                absorbed: abs.value(i),
                theta_basin_source: tb_src
                    .and_then(|arr| arr.is_valid(i).then(|| arr.value(i).to_owned())),
                source_payload_sha256: sha.value(i).to_owned(),
            });
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SilverTerritoryMetricRow {
    pub territory_id: String,
    pub uf: String,
    pub valid_year: i32,
    pub metric_key: String,
    pub metric_value_x10000: i64,
    pub unit: String,
    pub source_name: String,
    #[serde(default)]
    pub is_provisional: bool,
    #[serde(default)]
    pub reference_period: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SilverAmendmentRow {
    pub amendment_id: String,
    pub mandate_id: String,
    pub territory_id: String,
    pub uf: String,
    pub policy_domain_code: String,
    pub fiscal_year: i32,
    pub allocated_cents: i64,
    pub paid_cents: i64,
    pub source_name: String,
}

/// Escreve todos os indicadores territoriais (`territory_indicators`) em Parquet 100% inteiro (`metric_value_x10000`).
pub fn write_silver_territory_metrics_parquet(
    rows: &[SilverTerritoryMetricRow],
    path: &Path,
) -> LakehouseResult<u64> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("territory_id", DataType::Utf8, false),
        Field::new("uf", DataType::Utf8, false),
        Field::new("valid_year", DataType::Int32, false),
        Field::new("metric_key", DataType::Utf8, false),
        Field::new("metric_value_x10000", DataType::Int64, false),
        Field::new("unit", DataType::Utf8, false),
        Field::new("source_name", DataType::Utf8, false),
        Field::new("is_provisional", DataType::Boolean, false),
        Field::new("reference_period", DataType::Utf8, true),
    ]));
    verify_zero_float_schema(&schema)?;

    let mut territory_id = StringBuilder::new();
    let mut uf = StringBuilder::new();
    let mut valid_year = Int32Builder::new();
    let mut metric_key = StringBuilder::new();
    let mut metric_value = Int64Builder::new();
    let mut unit = StringBuilder::new();
    let mut source_name = StringBuilder::new();
    let mut is_provisional = BooleanBuilder::new();
    let mut reference_period = StringBuilder::new();

    for r in rows {
        territory_id.append_value(&r.territory_id);
        uf.append_value(&r.uf);
        valid_year.append_value(r.valid_year);
        metric_key.append_value(&r.metric_key);
        metric_value.append_value(r.metric_value_x10000);
        unit.append_value(&r.unit);
        source_name.append_value(&r.source_name);
        is_provisional.append_value(r.is_provisional);
        match r.reference_period.as_deref() {
            Some(rp) => reference_period.append_value(rp),
            None => reference_period.append_null(),
        }
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(territory_id.finish()),
        Arc::new(uf.finish()),
        Arc::new(valid_year.finish()),
        Arc::new(metric_key.finish()),
        Arc::new(metric_value.finish()),
        Arc::new(unit.finish()),
        Arc::new(source_name.finish()),
        Arc::new(is_provisional.finish()),
        Arc::new(reference_period.finish()),
    ];
    let batch = RecordBatch::try_new(schema, columns).map_err(|e| pq_err("silver_metrics_batch", e))?;
    write_batch_parquet(&batch, path)
}

/// Escreve emendas parlamentares (`parliamentary_amendments`) em Parquet 100% inteiro (centavos).
pub fn write_silver_amendments_parquet(
    rows: &[SilverAmendmentRow],
    path: &Path,
) -> LakehouseResult<u64> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("amendment_id", DataType::Utf8, false),
        Field::new("mandate_id", DataType::Utf8, false),
        Field::new("territory_id", DataType::Utf8, false),
        Field::new("uf", DataType::Utf8, false),
        Field::new("policy_domain_code", DataType::Utf8, false),
        Field::new("fiscal_year", DataType::Int32, false),
        Field::new("allocated_cents", DataType::Int64, false),
        Field::new("paid_cents", DataType::Int64, false),
        Field::new("source_name", DataType::Utf8, false),
    ]));
    verify_zero_float_schema(&schema)?;

    let mut amendment_id = StringBuilder::new();
    let mut mandate_id = StringBuilder::new();
    let mut territory_id = StringBuilder::new();
    let mut uf = StringBuilder::new();
    let mut policy_domain_code = StringBuilder::new();
    let mut fiscal_year = Int32Builder::new();
    let mut allocated_cents = Int64Builder::new();
    let mut paid_cents = Int64Builder::new();
    let mut source_name = StringBuilder::new();

    for r in rows {
        amendment_id.append_value(&r.amendment_id);
        mandate_id.append_value(&r.mandate_id);
        territory_id.append_value(&r.territory_id);
        uf.append_value(&r.uf);
        policy_domain_code.append_value(&r.policy_domain_code);
        fiscal_year.append_value(r.fiscal_year);
        allocated_cents.append_value(r.allocated_cents);
        paid_cents.append_value(r.paid_cents);
        source_name.append_value(&r.source_name);
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(amendment_id.finish()),
        Arc::new(mandate_id.finish()),
        Arc::new(territory_id.finish()),
        Arc::new(uf.finish()),
        Arc::new(policy_domain_code.finish()),
        Arc::new(fiscal_year.finish()),
        Arc::new(allocated_cents.finish()),
        Arc::new(paid_cents.finish()),
        Arc::new(source_name.finish()),
    ];
    let batch = RecordBatch::try_new(schema, columns).map_err(|e| pq_err("silver_amendments_batch", e))?;
    write_batch_parquet(&batch, path)
}

/// Escreve snapshots Ouro (`GoldTerritorySnapshot`) em Parquet 100% inteiro/booleano/texto.
pub fn write_gold_snapshots_parquet(
    rows: &[GoldTerritorySnapshot],
    path: &Path,
) -> LakehouseResult<u64> {
    let schema = gold_snapshots_schema();
    verify_zero_float_schema(&schema)?;

    let mut territory_id = StringBuilder::new();
    let mut uf = StringBuilder::new();
    let mut valid_year = Int32Builder::new();
    let mut snapshot_id = Int64Builder::new();
    let mut level1 = UInt8Builder::new();
    let mut s_epi = Int64Builder::new();
    let mut s_vital = Int64Builder::new();
    let mut s_gov = Int64Builder::new();
    let mut bitemporal = Int64Builder::new();
    let mut bitemp_ex_ante = Int64Builder::new();
    let mut bitemp_kairos = Int64Builder::new();
    let mut bitemp_ex_post = Int64Builder::new();
    let mut mu = Int64Builder::new();
    let mut lambda = Int64Builder::new();
    let mut certainty = Int64Builder::new();
    let mut contradiction = Int64Builder::new();
    let mut overdet = BooleanBuilder::new();
    let mut theta = Int64Builder::new();
    let mut absorbed = BooleanBuilder::new();
    let mut ruin_step = UInt32Builder::new();
    let mut is_provisional = BooleanBuilder::new();
    let mut population_n = Int64Builder::new();
    let mut n_obs = Int64Builder::new();
    let mut reserve_brl = Int64Builder::new();
    let mut fiscal_liquidity_deficit = BooleanBuilder::new();
    let mut liquidity_tail_ruin_risk = BooleanBuilder::new();
    let mut binding_phase = StringBuilder::new();
    let mut trajectory_hiatus_years = UInt32Builder::new();
    let mut reserve_history_years_n = Int64Builder::new();
    let mut theta_basin_source = StringBuilder::new();
    let mut sha = StringBuilder::new();
    let mut territory_scope = StringBuilder::new();

    for r in rows {
        territory_id.append_value(&r.territory_id);
        uf.append_value(&r.uf);
        valid_year.append_value(r.valid_year);
        snapshot_id.append_value(r.iceberg_snapshot_id);
        level1.append_value(r.level1_packed_byte);
        push_opt_i64(&mut s_epi, r.s_epi_ppm);
        push_opt_i64(&mut s_vital, r.s_vital_ppm);
        push_opt_i64(&mut s_gov, r.s_gov_ppm);
        push_opt_i64(&mut bitemporal, r.bitemporal_responsibility_ppm);
        push_opt_i64(&mut bitemp_ex_ante, r.bitemporal_ex_ante_ppm);
        push_opt_i64(&mut bitemp_kairos, r.bitemporal_kairos_ppm);
        push_opt_i64(&mut bitemp_ex_post, r.bitemporal_ex_post_ppm);
        mu.append_value(r.lpa_mu_ppm);
        lambda.append_value(r.lpa_lambda_ppm);
        certainty.append_value(r.lpa_certainty_ppm);
        contradiction.append_value(r.lpa_contradiction_ppm);
        overdet.append_value(r.lpa_overdetermined);
        push_opt_i64(&mut theta, r.theta_basin_ppm);
        absorbed.append_value(r.trajectory_absorbed);
        match r.ruin_step {
            Some(s) => ruin_step.append_value(s),
            None => ruin_step.append_null(),
        }
        is_provisional.append_value(r.is_provisional);
        push_opt_i64(&mut population_n, r.population_n);
        push_opt_i64(&mut n_obs, r.n_obs);
        push_opt_i64(&mut reserve_brl, r.reserve_brl);
        fiscal_liquidity_deficit.append_value(r.fiscal_liquidity_deficit);
        liquidity_tail_ruin_risk.append_value(r.liquidity_tail_ruin_risk);
        match r.bitemporal_binding_phase.as_deref() {
            Some(p) => binding_phase.append_value(p),
            None => binding_phase.append_null(),
        }
        trajectory_hiatus_years.append_value(r.trajectory_hiatus_years);
        reserve_history_years_n.append_value(r.reserve_history_years_n);
        match r.theta_basin_source.as_deref() {
            Some(src) => theta_basin_source.append_value(src),
            None => theta_basin_source.append_null(),
        }
        sha.append_value(&r.inputs_sha256_hex);
        let scope_val = if r.territory_scope.trim().is_empty() {
            if is_consortium_scope_marker(&r.territory_id, None, None) {
                TERRITORY_SCOPE_CONSORTIUM
            } else {
                TERRITORY_SCOPE_MUNICIPALITY
            }
        } else {
            r.territory_scope.as_str()
        };
        territory_scope.append_value(scope_val);
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(territory_id.finish()),
        Arc::new(uf.finish()),
        Arc::new(valid_year.finish()),
        Arc::new(snapshot_id.finish()),
        Arc::new(level1.finish()),
        Arc::new(s_epi.finish()),
        Arc::new(s_vital.finish()),
        Arc::new(s_gov.finish()),
        Arc::new(bitemporal.finish()),
        Arc::new(bitemp_ex_ante.finish()),
        Arc::new(bitemp_kairos.finish()),
        Arc::new(bitemp_ex_post.finish()),
        Arc::new(mu.finish()),
        Arc::new(lambda.finish()),
        Arc::new(certainty.finish()),
        Arc::new(contradiction.finish()),
        Arc::new(overdet.finish()),
        Arc::new(theta.finish()),
        Arc::new(absorbed.finish()),
        Arc::new(ruin_step.finish()),
        Arc::new(is_provisional.finish()),
        Arc::new(population_n.finish()),
        Arc::new(n_obs.finish()),
        Arc::new(reserve_brl.finish()),
        Arc::new(fiscal_liquidity_deficit.finish()),
        Arc::new(liquidity_tail_ruin_risk.finish()),
        Arc::new(binding_phase.finish()),
        Arc::new(trajectory_hiatus_years.finish()),
        Arc::new(reserve_history_years_n.finish()),
        Arc::new(theta_basin_source.finish()),
        Arc::new(sha.finish()),
        Arc::new(territory_scope.finish()),
    ];
    let batch = RecordBatch::try_new(schema, columns).map_err(|e| pq_err("gold_batch", e))?;
    write_batch_parquet(&batch, path)
}

/// Reads [`GoldTerritorySnapshot`] from Parquet while verifying the absence of floats.
pub fn read_gold_snapshots_parquet(path: &Path) -> LakehouseResult<Vec<GoldTerritorySnapshot>> {
    let file = File::open(path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).map_err(|e| pq_err("open", e))?;
    verify_zero_float_schema(builder.schema())?;
    let reader = builder.build().map_err(|e| pq_err("build_reader", e))?;

    let mut out = Vec::new();
    for batch_res in reader {
        let batch = batch_res.map_err(|e| pq_err("next_batch", e))?;
        let schema = batch.schema();
        let tid = down_str(&batch, 0)?;
        let uf = down_str(&batch, 1)?;
        let yr = down_i32(&batch, 2)?;
        let sid = down_i64(&batch, 3)?;
        let l1 = down_u8(&batch, 4)?;
        let epi = down_i64(&batch, 5)?;
        let vit = down_i64(&batch, 6)?;
        let gov = down_i64(&batch, 7)?;
        let bit = down_i64(&batch, 8)?;
        let bit_ante = down_i64(&batch, 9)?;
        let bit_kairos = down_i64(&batch, 10)?;
        let bit_post = down_i64(&batch, 11)?;
        let mu = down_i64(&batch, 12)?;
        let lam = down_i64(&batch, 13)?;
        let cert = down_i64(&batch, 14)?;
        let cont = down_i64(&batch, 15)?;
        let over = down_bool(&batch, 16)?;
        let theta = down_i64(&batch, 17)?;
        let abs = down_bool(&batch, 18)?;
        let ruin = down_u32(&batch, 19)?;
        let is_prov = schema
            .index_of("is_provisional")
            .ok()
            .map(|idx| down_bool(&batch, idx))
            .transpose()?;
        let pop_n = schema
            .index_of("population_n")
            .ok()
            .map(|idx| down_i64(&batch, idx))
            .transpose()?;
        let n_obs = schema
            .index_of("n_obs")
            .ok()
            .map(|idx| down_i64(&batch, idx))
            .transpose()?;
        let res_brl = schema
            .index_of("reserve_brl")
            .ok()
            .map(|idx| down_i64(&batch, idx))
            .transpose()?;
        let fiscal_def = schema
            .index_of("fiscal_liquidity_deficit")
            .ok()
            .map(|idx| down_bool(&batch, idx))
            .transpose()?;
        let tail_ruin = schema
            .index_of("liquidity_tail_ruin_risk")
            .ok()
            .map(|idx| down_bool(&batch, idx))
            .transpose()?;
        let bind_phase = schema
            .index_of("bitemporal_binding_phase")
            .ok()
            .map(|idx| down_str(&batch, idx))
            .transpose()?;
        let hiatus_col = schema
            .index_of("trajectory_hiatus_years")
            .ok()
            .map(|idx| down_u32(&batch, idx))
            .transpose()?;
        let res_hist_col = schema
            .index_of("reserve_history_years_n")
            .ok()
            .map(|idx| down_i64(&batch, idx))
            .transpose()?;
        let tb_src_col = schema
            .index_of("theta_basin_source")
            .ok()
            .map(|idx| down_str(&batch, idx))
            .transpose()?;
        let sha_idx = schema.index_of("inputs_sha256_hex").unwrap_or(20);
        let sha = down_str(&batch, sha_idx)?;
        let scope_col = schema
            .index_of("territory_scope")
            .ok()
            .map(|idx| down_str(&batch, idx))
            .transpose()?;

        for i in 0..batch.num_rows() {
            let tid_s = tid.value(i).to_owned();
            let scope_s = scope_col
                .and_then(|arr| arr.is_valid(i).then(|| arr.value(i).to_owned()))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    if is_consortium_scope_marker(&tid_s, None, None) {
                        String::from(TERRITORY_SCOPE_CONSORTIUM)
                    } else {
                        String::from(TERRITORY_SCOPE_MUNICIPALITY)
                    }
                });
            out.push(GoldTerritorySnapshot {
                territory_id: tid_s,
                uf: uf.value(i).to_owned(),
                territory_scope: scope_s,
                valid_year: yr.value(i),
                iceberg_snapshot_id: sid.value(i),
                level1_packed_byte: l1.value(i),
                s_epi_ppm: epi.is_valid(i).then(|| epi.value(i)),
                s_vital_ppm: vit.is_valid(i).then(|| vit.value(i)),
                s_gov_ppm: gov.is_valid(i).then(|| gov.value(i)),
                bitemporal_responsibility_ppm: bit.is_valid(i).then(|| bit.value(i)),
                bitemporal_ex_ante_ppm: bit_ante.is_valid(i).then(|| bit_ante.value(i)),
                bitemporal_kairos_ppm: bit_kairos.is_valid(i).then(|| bit_kairos.value(i)),
                bitemporal_ex_post_ppm: bit_post.is_valid(i).then(|| bit_post.value(i)),
                lpa_mu_ppm: mu.value(i),
                lpa_lambda_ppm: lam.value(i),
                lpa_certainty_ppm: cert.value(i),
                lpa_contradiction_ppm: cont.value(i),
                lpa_overdetermined: over.value(i),
                theta_basin_ppm: theta.is_valid(i).then(|| theta.value(i)),
                trajectory_absorbed: abs.value(i),
                ruin_step: ruin.is_valid(i).then(|| ruin.value(i)),
                is_provisional: is_prov.is_some_and(|arr| arr.is_valid(i) && arr.value(i)),
                population_n: pop_n.and_then(|arr| arr.is_valid(i).then(|| arr.value(i))),
                n_obs: n_obs.and_then(|arr| arr.is_valid(i).then(|| arr.value(i))),
                reserve_brl: res_brl.and_then(|arr| arr.is_valid(i).then(|| arr.value(i))),
                fiscal_liquidity_deficit: fiscal_def
                    .is_some_and(|arr| arr.is_valid(i) && arr.value(i)),
                liquidity_tail_ruin_risk: tail_ruin
                    .is_some_and(|arr| arr.is_valid(i) && arr.value(i)),
                bitemporal_binding_phase: bind_phase
                    .and_then(|arr| arr.is_valid(i).then(|| arr.value(i).to_owned())),
                trajectory_hiatus_years: hiatus_col
                    .and_then(|arr| arr.is_valid(i).then(|| arr.value(i)))
                    .unwrap_or(0),
                reserve_history_years_n: res_hist_col
                    .and_then(|arr| arr.is_valid(i).then(|| arr.value(i)))
                    .unwrap_or(0),
                theta_basin_source: tb_src_col
                    .and_then(|arr| arr.is_valid(i).then(|| arr.value(i).to_owned())),
                inputs_sha256_hex: sha.value(i).to_owned(),
            });
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ParquetVectorManifest {
    collection: String,
    dataset_version: u64,
    embedding_spec: EmbeddingSpec,
    records_count: usize,
    parquet_file: String,
}

#[derive(Clone, Debug)]
struct ParquetVectorEntry {
    chunk: SanitizedVectorChunk,
    vector: Vec<f32>,
}

#[derive(Clone, Debug)]
struct CachedParquetCollection {
    dataset_version: u64,
    entries: Vec<ParquetVectorEntry>,
    bm25_index: InvertedBm25Index,
}

/// Native columnar Arrow/Parquet vector store (`feature = "iceberg-arrow"`),
/// preserving the 4 stochological locks of [`HybridVectorLakehousePort`].
#[derive(Clone, Debug)]
pub struct ParquetVectorStore {
    root_dir: PathBuf,
    min_cosine_threshold: f32,
    write_lock: Arc<Mutex<()>>,
    cache: Arc<RwLock<HashMap<VectorCollection, Arc<CachedParquetCollection>>>>,
}

impl ParquetVectorStore {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            min_cosine_threshold: 0.30,
            write_lock: Arc::new(Mutex::new(())),
            cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn collection_dir(&self, collection: VectorCollection) -> PathBuf {
        self.root_dir
            .join("vector_parquet")
            .join(collection.as_str())
    }

    fn load_manifest(
        &self,
        collection: VectorCollection,
    ) -> LakehouseResult<Option<ParquetVectorManifest>> {
        let p = self.collection_dir(collection).join("manifest.json");
        if !p.exists() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_str(&std::fs::read_to_string(p)?)?))
    }

    fn provenance_to_u8(p: EvidenceProvenanceClass) -> u8 {
        match p {
            EvidenceProvenanceClass::UnverifiedLead => 0,
            EvidenceProvenanceClass::CorroboratedField => 1,
            EvidenceProvenanceClass::OfficialPrimary => 2,
        }
    }

    fn provenance_from_u8(v: u8) -> EvidenceProvenanceClass {
        match v {
            2 => EvidenceProvenanceClass::OfficialPrimary,
            1 => EvidenceProvenanceClass::CorroboratedField,
            _ => EvidenceProvenanceClass::UnverifiedLead,
        }
    }

    fn vector_schema(dims: i32) -> Arc<Schema> {
        Arc::new(Schema::new(vec![
            Field::new("chunk_id", DataType::Utf8, false),
            Field::new("source_ref_id", DataType::Utf8, false),
            Field::new("source_sha256_hex", DataType::Utf8, false),
            Field::new("territory_id", DataType::Utf8, true),
            Field::new("uf", DataType::Utf8, true),
            Field::new("policy_domain_code", DataType::Utf8, true),
            Field::new("valid_year", DataType::Int32, true),
            Field::new("provenance", DataType::UInt8, false),
            Field::new("text", DataType::Utf8, false),
            Field::new(
                "embedding",
                DataType::FixedSizeList(Arc::new(Field::new("item", DataType::Float32, true)), dims),
                false,
            ),
        ]))
    }

    fn write_entries(
        &self,
        path: &Path,
        dims: u16,
        entries: &[ParquetVectorEntry],
    ) -> LakehouseResult<u64> {
        let schema = Self::vector_schema(i32::from(dims));
        let mut chunk_id = StringBuilder::new();
        let mut source_ref = StringBuilder::new();
        let mut source_sha = StringBuilder::new();
        let mut territory_id = StringBuilder::new();
        let mut uf = StringBuilder::new();
        let mut domain = StringBuilder::new();
        let mut valid_year = Int32Builder::new();
        let mut provenance = UInt8Builder::new();
        let mut text = StringBuilder::new();
        let mut embedding = FixedSizeListBuilder::new(Float32Builder::new(), i32::from(dims));

        for e in entries {
            let c = &e.chunk;
            chunk_id.append_value(&c.chunk_id);
            source_ref.append_value(&c.source_ref_id);
            source_sha.append_value(&c.source_sha256_hex);
            match c.territory_id {
                Some(ref s) => territory_id.append_value(s),
                None => territory_id.append_null(),
            }
            match c.uf {
                Some(ref s) => uf.append_value(s),
                None => uf.append_null(),
            }
            match c.policy_domain_code {
                Some(ref s) => domain.append_value(s),
                None => domain.append_null(),
            }
            match c.valid_year {
                Some(y) => valid_year.append_value(y),
                None => valid_year.append_null(),
            }
            provenance.append_value(Self::provenance_to_u8(c.provenance));
            text.append_value(c.text());
            for &val in &e.vector {
                embedding.values().append_value(val);
            }
            embedding.append(true);
        }

        let columns: Vec<ArrayRef> = vec![
            Arc::new(chunk_id.finish()),
            Arc::new(source_ref.finish()),
            Arc::new(source_sha.finish()),
            Arc::new(territory_id.finish()),
            Arc::new(uf.finish()),
            Arc::new(domain.finish()),
            Arc::new(valid_year.finish()),
            Arc::new(provenance.finish()),
            Arc::new(text.finish()),
            Arc::new(embedding.finish()),
        ];
        let batch =
            RecordBatch::try_new(schema, columns).map_err(|e| pq_err("vector_batch", e))?;
        write_batch_parquet(&batch, path)
    }

    fn load_entries(
        &self,
        collection: VectorCollection,
        manifest: &ParquetVectorManifest,
    ) -> LakehouseResult<Vec<ParquetVectorEntry>> {
        let p = self.collection_dir(collection).join(&manifest.parquet_file);
        if !p.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(p)?;
        let reader = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(|e| pq_err("vec_open", e))?
            .build()
            .map_err(|e| pq_err("vec_reader", e))?;
        let mut out = Vec::new();
        for batch_res in reader {
            let batch = batch_res.map_err(|e| pq_err("vec_batch", e))?;
            let chunk_id = down_str(&batch, 0)?;
            let source_ref = down_str(&batch, 1)?;
            let source_sha = down_str(&batch, 2)?;
            let tid = down_str(&batch, 3)?;
            let uf = down_str(&batch, 4)?;
            let domain = down_str(&batch, 5)?;
            let year = down_i32(&batch, 6)?;
            let prov = down_u8(&batch, 7)?;
            let text = down_str(&batch, 8)?;
            let emb = batch
                .column(9)
                .as_any()
                .downcast_ref::<FixedSizeListArray>()
                .ok_or_else(|| pq_err("downcast_fixed_list", 9))?;

            for i in 0..batch.num_rows() {
                let row_vec_arr = emb.value(i);
                let floats = row_vec_arr
                    .as_any()
                    .downcast_ref::<Float32Array>()
                    .ok_or_else(|| pq_err("downcast_f32", i))?;
                let vector: Vec<f32> = floats.values().to_vec();
                let chunk = SanitizedVectorChunk::from_official_public_text(
                    chunk_id.value(i).to_owned(),
                    source_ref.value(i).to_owned(),
                    source_sha.value(i).to_owned(),
                    tid.is_valid(i).then(|| tid.value(i).to_owned()),
                    uf.is_valid(i).then(|| uf.value(i).to_owned()),
                    domain.is_valid(i).then(|| domain.value(i).to_owned()),
                    year.is_valid(i).then(|| year.value(i)),
                    text.value(i),
                    Self::provenance_from_u8(prov.value(i)),
                )?;
                out.push(ParquetVectorEntry { chunk, vector });
            }
        }
        Ok(out)
    }

    fn load_or_build_cached(
        &self,
        collection: VectorCollection,
        manifest: &ParquetVectorManifest,
    ) -> LakehouseResult<Arc<CachedParquetCollection>> {
        {
            let guard = self
                .cache
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = guard.get(&collection)
                && entry.dataset_version == manifest.dataset_version
            {
                return Ok(Arc::clone(entry));
            }
        }

        let entries = self.load_entries(collection, manifest)?;
        let bm25_index = InvertedBm25Index::build(entries.iter().map(|e| &e.chunk));
        let built = Arc::new(CachedParquetCollection {
            dataset_version: manifest.dataset_version,
            entries,
            bm25_index,
        });

        let mut guard = self
            .cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(collection, Arc::clone(&built));
        Ok(built)
    }

    pub fn upsert_chunks_sync(
        &self,
        collection: VectorCollection,
        spec: &EmbeddingSpec,
        chunks: &[SanitizedVectorChunk],
        vectors: &[Vec<f32>],
    ) -> LakehouseResult<u64> {
        if chunks.len() != vectors.len() {
            return Err(LakehouseError::BadRequest(String::from(
                "chunks.len() deve coincidir com vectors.len().",
            )));
        }
        for v in vectors {
            if v.len() != usize::from(spec.dims) {
                return Err(LakehouseError::EmbeddingSpecMismatch(format!(
                    "Dimensão incorreta: esperado {}, recebido {}",
                    spec.dims,
                    v.len()
                )));
            }
        }

        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let existing = self.load_manifest(collection)?;
        if let Some(ref m) = existing
            && m.embedding_spec.spec_sha256_hex != spec.spec_sha256_hex
        {
            return Err(LakehouseError::EmbeddingSpecMismatch(format!(
                "Coleção Parquet '{}' selada com {}, recebido {}",
                collection.as_str(),
                m.embedding_spec.spec_sha256_hex,
                spec.spec_sha256_hex
            )));
        }

        let mut by_id: BTreeMap<String, ParquetVectorEntry> = if let Some(ref m) = existing {
            self.load_entries(collection, m)?
                .into_iter()
                .map(|e| (e.chunk.chunk_id.clone(), e))
                .collect()
        } else {
            BTreeMap::new()
        };

        for (chunk, vec) in chunks.iter().zip(vectors.iter()) {
            if collection == VectorCollection::ResponsesAndS3Star {
                validate_responses_and_s3star_chunk(chunk)?;
            }
            let mut v_norm = vec.clone();
            if spec.normalized_l2 {
                l2_normalize(&mut v_norm);
            }
            by_id.insert(
                chunk.chunk_id.clone(),
                ParquetVectorEntry {
                    chunk: chunk.clone(),
                    vector: v_norm,
                },
            );
        }

        let next_ver = existing.map_or(1, |m| m.dataset_version + 1);
        let dir = self.collection_dir(collection);
        std::fs::create_dir_all(&dir)?;
        let parquet_file = format!("v{next_ver}.parquet");
        let final_entries: Vec<ParquetVectorEntry> = by_id.into_values().collect();
        self.write_entries(&dir.join(&parquet_file), spec.dims, &final_entries)?;

        let manifest = ParquetVectorManifest {
            collection: String::from(collection.as_str()),
            dataset_version: next_ver,
            embedding_spec: spec.clone(),
            records_count: final_entries.len(),
            parquet_file,
        };
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest)?,
        )?;

        let bm25_index = InvertedBm25Index::build(final_entries.iter().map(|e| &e.chunk));
        let cached = Arc::new(CachedParquetCollection {
            dataset_version: next_ver,
            entries: final_entries,
            bm25_index,
        });
        let mut cache_guard = self
            .cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache_guard.insert(collection, cached);
        Ok(next_ver)
    }

    pub fn hybrid_search_sync(
        &self,
        collection: VectorCollection,
        spec: &EmbeddingSpec,
        query_text: &str,
        query_vector: &[f32],
        filter: &VectorScopeFilter,
        top_k: u16,
    ) -> LakehouseResult<HybridRetrievalOutcome> {
        let Some(manifest) = self.load_manifest(collection)? else {
            return Ok(HybridRetrievalOutcome::NoGroundedEvidence {
                dataset_version: 0,
                codd_status: CoddStatusTag::ApplicableUnknown as u8,
            });
        };
        if manifest.embedding_spec.spec_sha256_hex != spec.spec_sha256_hex {
            return Err(LakehouseError::EmbeddingSpecMismatch(format!(
                "Query EmbeddingSpec ({}) diverge da coleção Parquet '{}' ({})",
                spec.spec_sha256_hex,
                collection.as_str(),
                manifest.embedding_spec.spec_sha256_hex
            )));
        }
        if query_vector.len() != usize::from(spec.dims) {
            return Err(LakehouseError::EmbeddingSpecMismatch(format!(
                "Dimensão do vetor de consulta ({}) difere de {}",
                query_vector.len(),
                spec.dims
            )));
        }

        let mut qv = query_vector.to_vec();
        if spec.normalized_l2 {
            l2_normalize(&mut qv);
        }

        let cached = self.load_or_build_cached(collection, &manifest)?;
        let _prepared_filter = filter.prepare();
        let mut filtered_indices: Vec<usize> = Vec::new();
        let mut filtered_items: Vec<HybridSearchItem<'_>> = Vec::new();
        for (idx, rec) in cached.entries.iter().enumerate() {
            if parquet_filter_matches(filter, &rec.chunk) {
                filtered_indices.push(idx);
                filtered_items.push(HybridSearchItem {
                    chunk: &rec.chunk,
                    vector: &rec.vector,
                });
            }
        }

        if filtered_indices.is_empty() {
            return Ok(HybridRetrievalOutcome::NoGroundedEvidence {
                dataset_version: manifest.dataset_version,
                codd_status: CoddStatusTag::ApplicableUnknown as u8,
            });
        }

        Ok(score_hybrid_hits_indexed(
            &filtered_items,
            &filtered_indices,
            &cached.bm25_index,
            query_text,
            &qv,
            self.min_cosine_threshold,
            manifest.dataset_version,
            &manifest.embedding_spec.spec_sha256_hex,
            top_k,
        ))
    }

    pub fn detect_reindex_needed(
        &self,
        collection: VectorCollection,
        active_spec: &EmbeddingSpec,
    ) -> LakehouseResult<VectorReindexStatus> {
        let existing = self.load_manifest(collection)?;
        Ok(match existing {
            None => VectorReindexStatus {
                collection: String::from(collection.as_str()),
                reindex_required: false,
                stored_spec_sha256: None,
                stored_model_id: None,
                active_spec_sha256: active_spec.spec_sha256_hex.clone(),
                active_model_id: active_spec.model_id.clone(),
                stored_records: 0,
            },
            Some(m) => VectorReindexStatus {
                collection: String::from(collection.as_str()),
                reindex_required: m.embedding_spec.spec_sha256_hex != active_spec.spec_sha256_hex,
                stored_spec_sha256: Some(m.embedding_spec.spec_sha256_hex),
                stored_model_id: Some(m.embedding_spec.model_id),
                active_spec_sha256: active_spec.spec_sha256_hex.clone(),
                active_model_id: active_spec.model_id.clone(),
                stored_records: m.records_count,
            },
        })
    }

    pub fn reindex_collection_sync(
        &self,
        collection: VectorCollection,
        new_spec: &EmbeddingSpec,
        chunks: &[SanitizedVectorChunk],
        vectors: &[Vec<f32>],
    ) -> LakehouseResult<u64> {
        if chunks.len() != vectors.len() {
            return Err(LakehouseError::BadRequest(String::from(
                "chunks.len() deve coincidir com vectors.len().",
            )));
        }
        for v in vectors {
            if v.len() != usize::from(new_spec.dims) {
                return Err(LakehouseError::EmbeddingSpecMismatch(format!(
                    "Dimensão incorreta na reindexação Parquet: esperado {}, recebido {}",
                    new_spec.dims,
                    v.len()
                )));
            }
        }

        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let existing = self.load_manifest(collection)?;
        let next_ver = existing.map_or(1, |m| m.dataset_version + 1);
        let dir = self.collection_dir(collection);
        std::fs::create_dir_all(&dir)?;

        let mut by_id: BTreeMap<String, ParquetVectorEntry> = BTreeMap::new();
        for (chunk, vec) in chunks.iter().zip(vectors.iter()) {
            if collection == VectorCollection::ResponsesAndS3Star {
                validate_responses_and_s3star_chunk(chunk)?;
            }
            let mut v_norm = vec.clone();
            if new_spec.normalized_l2 {
                l2_normalize(&mut v_norm);
            }
            by_id.insert(
                chunk.chunk_id.clone(),
                ParquetVectorEntry {
                    chunk: chunk.clone(),
                    vector: v_norm,
                },
            );
        }

        let parquet_file = format!("v{next_ver}.parquet");
        let final_entries: Vec<ParquetVectorEntry> = by_id.into_values().collect();
        self.write_entries(&dir.join(&parquet_file), new_spec.dims, &final_entries)?;

        let manifest = ParquetVectorManifest {
            collection: String::from(collection.as_str()),
            dataset_version: next_ver,
            embedding_spec: new_spec.clone(),
            records_count: final_entries.len(),
            parquet_file,
        };
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest)?,
        )?;

        let bm25_index = InvertedBm25Index::build(final_entries.iter().map(|e| &e.chunk));
        let cached = Arc::new(CachedParquetCollection {
            dataset_version: next_ver,
            entries: final_entries,
            bm25_index,
        });
        let mut cache_guard = self
            .cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache_guard.insert(collection, cached);
        Ok(next_ver)
    }
}

impl HybridVectorLakehousePort for ParquetVectorStore {
    fn collection_version(&self, collection: VectorCollection) -> LakehouseResult<u64> {
        Ok(self
            .load_manifest(collection)?
            .map_or(0, |m| m.dataset_version))
    }

    fn collection_versions(&self) -> LakehouseResult<BTreeMap<String, u64>> {
        let mut out = BTreeMap::new();
        for col in VectorCollection::ALL {
            let ver = self.collection_version(col)?;
            if ver > 0 {
                out.insert(String::from(col.as_str()), ver);
            }
        }
        Ok(out)
    }

    fn upsert_chunks<'a>(
        &'a self,
        collection: VectorCollection,
        spec: &'a EmbeddingSpec,
        chunks: &'a [SanitizedVectorChunk],
        vectors: &'a [Vec<f32>],
    ) -> BoxFuture<'a, LakehouseResult<u64>> {
        let store = self.clone();
        let spec_c = spec.clone();
        let chunks_c = chunks.to_vec();
        let vecs_c = vectors.to_vec();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                store.upsert_chunks_sync(collection, &spec_c, &chunks_c, &vecs_c)
            })
            .await
            .map_err(|e| LakehouseError::BadRequest(format!("ParquetVector task error: {e}")))?
        })
    }

    fn hybrid_search<'a>(
        &'a self,
        collection: VectorCollection,
        spec: &'a EmbeddingSpec,
        query_text: &'a str,
        query_vector: &'a [f32],
        filter: &'a VectorScopeFilter,
        top_k: u16,
    ) -> BoxFuture<'a, LakehouseResult<HybridRetrievalOutcome>> {
        let store = self.clone();
        let spec_c = spec.clone();
        let qt = query_text.to_owned();
        let qv = query_vector.to_vec();
        let flt = filter.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                store.hybrid_search_sync(collection, &spec_c, &qt, &qv, &flt, top_k)
            })
            .await
            .map_err(|e| LakehouseError::BadRequest(format!("ParquetVector task error: {e}")))?
        })
    }

    fn find_semantic_neighbors<'a>(
        &'a self,
        collection: VectorCollection,
        spec: &'a EmbeddingSpec,
        query_vector: &'a [f32],
        territory_id: &'a str,
        top_k: u16,
    ) -> BoxFuture<'a, LakehouseResult<HybridRetrievalOutcome>> {
        let store = self.clone();
        let spec_c = spec.clone();
        let qv = query_vector.to_vec();
        let filter = VectorScopeFilter {
            territory_id: Some(territory_id.to_owned()),
            ..VectorScopeFilter::default()
        };
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                store.hybrid_search_sync(collection, &spec_c, "", &qv, &filter, top_k)
            })
            .await
            .map_err(|e| LakehouseError::BadRequest(format!("ParquetVector task error: {e}")))?
        })
    }
}

/// Writes [`GoldRegionalRollup`] rows into strict zero-float columnar Parquet.
pub fn write_gold_regional_rollups_parquet(
    rows: &[GoldRegionalRollup],
    path: &Path,
) -> LakehouseResult<u64> {
    let schema = gold_regional_rollups_schema();
    verify_zero_float_schema(&schema)?;

    let mut mesh_id = StringBuilder::new();
    let mut territory_id = StringBuilder::new();
    let mut territory_level = StringBuilder::new();
    let mut territory_scope = StringBuilder::new();
    let mut uf = StringBuilder::new();
    let mut valid_year = Int32Builder::new();
    let mut metric_code = StringBuilder::new();
    let mut n_total = Int64Builder::new();
    let mut n_known = Int64Builder::new();
    let mut n_app_unk = Int64Builder::new();
    let mut n_inapp = Int64Builder::new();
    let mut n_not_ask = Int64Builder::new();
    let mut eligible_universe = Int64Builder::new();
    let mut coverage_ppm = Int64Builder::new();
    let mut num_sum_text = StringBuilder::new();
    let mut den_sum_text = StringBuilder::new();
    let mut ratio_ppm = Int64Builder::new();
    let mut ratio_codd_tag = UInt8Builder::new();
    let mut p10_ppm = Int64Builder::new();
    let mut p50_ppm = Int64Builder::new();
    let mut p90_ppm = Int64Builder::new();
    let mut min_ppm = Int64Builder::new();
    let mut max_ppm = Int64Builder::new();
    let mut worst_child_id = StringBuilder::new();
    let mut best_child_id = StringBuilder::new();
    let mut leontief_floor_ppm = Int64Builder::new();
    let mut gini_intra_ppm = Int64Builder::new();
    let mut kish_deff_ppm = Int64Builder::new();
    let mut n_eff = Int64Builder::new();
    let mut fde_u8 = UInt8Builder::new();
    let mut lpa2v_mu = Int64Builder::new();
    let mut lpa2v_lambda = Int64Builder::new();
    let mut flags_bitmask = Int64Builder::new();
    let mut level1_packed_byte = UInt8Builder::new();
    let mut algedonic_global = BooleanBuilder::new();
    let mut algedonic_interior = BooleanBuilder::new();
    let mut algedonic_rgi_cluster = BooleanBuilder::new();
    let mut is_provisional = BooleanBuilder::new();
    let mut cons_tot_cents = Int64Builder::new();
    let mut cons_paid_cents = Int64Builder::new();
    let mut cons_cnt = Int64Builder::new();
    let mut local_manifest = StringBuilder::new();
    let mut frost_manifest = StringBuilder::new();
    let mut sync_age_secs = Int64Builder::new();
    let mut hysteresis_streak = Int64Builder::new();
    let mut data_epoch_sha = StringBuilder::new();
    let mut computed_at = StringBuilder::new();

    let push_opt_str = |b: &mut StringBuilder, v: Option<&str>| match v {
        Some(s) => b.append_value(s),
        None => b.append_null(),
    };

    for r in rows {
        let is_cons = r.territory_scope == TERRITORY_SCOPE_CONSORTIUM
            || is_consortium_scope_marker(&r.territory_id, Some(&r.territory_level), None);
        let eff_scope = if is_cons {
            TERRITORY_SCOPE_CONSORTIUM
        } else {
            r.territory_scope.as_str()
        };
        let eff_uf = if is_cons {
            normalize_consortium_uf(&r.uf, true, std::slice::from_ref(&r.uf))
        } else {
            r.uf.clone()
        };
        mesh_id.append_value(&r.mesh_id);
        territory_id.append_value(&r.territory_id);
        territory_level.append_value(&r.territory_level);
        territory_scope.append_value(eff_scope);
        uf.append_value(&eff_uf);
        valid_year.append_value(r.valid_year);
        metric_code.append_value(&r.metric_code);
        n_total.append_value(r.n_total);
        n_known.append_value(r.n_known);
        n_app_unk.append_value(r.n_applicable_unknown);
        n_inapp.append_value(r.n_inapplicable);
        n_not_ask.append_value(r.n_not_askable);
        eligible_universe.append_value(r.eligible_universe);
        coverage_ppm.append_value(r.coverage_ppm);
        num_sum_text.append_value(&r.num_sum_text);
        den_sum_text.append_value(&r.den_sum_text);
        push_opt_i64(&mut ratio_ppm, r.ratio_ppm);
        ratio_codd_tag.append_value(r.ratio_codd_tag);
        push_opt_i64(&mut p10_ppm, r.p10_ppm);
        push_opt_i64(&mut p50_ppm, r.p50_ppm);
        push_opt_i64(&mut p90_ppm, r.p90_ppm);
        push_opt_i64(&mut min_ppm, r.min_ppm);
        push_opt_i64(&mut max_ppm, r.max_ppm);
        push_opt_str(&mut worst_child_id, r.worst_child_id.as_deref());
        push_opt_str(&mut best_child_id, r.best_child_id.as_deref());
        push_opt_i64(&mut leontief_floor_ppm, r.intra_regional_leontief_floor_ppm);
        push_opt_i64(&mut gini_intra_ppm, r.gini_intra_ppm);
        kish_deff_ppm.append_value(r.kish_deff_ppm);
        n_eff.append_value(r.n_eff);
        fde_u8.append_value(r.fde_u8);
        lpa2v_mu.append_value(r.lpa2v_mu);
        lpa2v_lambda.append_value(r.lpa2v_lambda);
        flags_bitmask.append_value(r.flags_bitmask);
        level1_packed_byte.append_value(r.level1_packed_byte);
        algedonic_global.append_value(r.algedonic_global);
        algedonic_interior.append_value(r.algedonic_interior);
        algedonic_rgi_cluster.append_value(r.algedonic_rgi_cluster);
        is_provisional.append_value(r.is_provisional);
        cons_tot_cents.append_value(r.consortium_contract_total_cents);
        cons_paid_cents.append_value(r.consortium_contract_paid_cents);
        cons_cnt.append_value(r.consortium_contracts_count);
        local_manifest.append_value(&r.local_membership_manifest_sha256);
        push_opt_str(&mut frost_manifest, r.synced_frost_manifest_sha256.as_deref());
        push_opt_i64(&mut sync_age_secs, r.sync_age_secs);
        hysteresis_streak.append_value(r.hysteresis_streak_epochs);
        data_epoch_sha.append_value(&r.data_epoch_sha256);
        computed_at.append_value(&r.computed_at);
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(mesh_id.finish()),
        Arc::new(territory_id.finish()),
        Arc::new(territory_level.finish()),
        Arc::new(territory_scope.finish()),
        Arc::new(uf.finish()),
        Arc::new(valid_year.finish()),
        Arc::new(metric_code.finish()),
        Arc::new(n_total.finish()),
        Arc::new(n_known.finish()),
        Arc::new(n_app_unk.finish()),
        Arc::new(n_inapp.finish()),
        Arc::new(n_not_ask.finish()),
        Arc::new(eligible_universe.finish()),
        Arc::new(coverage_ppm.finish()),
        Arc::new(num_sum_text.finish()),
        Arc::new(den_sum_text.finish()),
        Arc::new(ratio_ppm.finish()),
        Arc::new(ratio_codd_tag.finish()),
        Arc::new(p10_ppm.finish()),
        Arc::new(p50_ppm.finish()),
        Arc::new(p90_ppm.finish()),
        Arc::new(min_ppm.finish()),
        Arc::new(max_ppm.finish()),
        Arc::new(worst_child_id.finish()),
        Arc::new(best_child_id.finish()),
        Arc::new(leontief_floor_ppm.finish()),
        Arc::new(gini_intra_ppm.finish()),
        Arc::new(kish_deff_ppm.finish()),
        Arc::new(n_eff.finish()),
        Arc::new(fde_u8.finish()),
        Arc::new(lpa2v_mu.finish()),
        Arc::new(lpa2v_lambda.finish()),
        Arc::new(flags_bitmask.finish()),
        Arc::new(level1_packed_byte.finish()),
        Arc::new(algedonic_global.finish()),
        Arc::new(algedonic_interior.finish()),
        Arc::new(algedonic_rgi_cluster.finish()),
        Arc::new(is_provisional.finish()),
        Arc::new(cons_tot_cents.finish()),
        Arc::new(cons_paid_cents.finish()),
        Arc::new(cons_cnt.finish()),
        Arc::new(local_manifest.finish()),
        Arc::new(frost_manifest.finish()),
        Arc::new(sync_age_secs.finish()),
        Arc::new(hysteresis_streak.finish()),
        Arc::new(data_epoch_sha.finish()),
        Arc::new(computed_at.finish()),
    ];
    let batch = RecordBatch::try_new(schema, columns).map_err(|e| pq_err("gold_rollups_batch", e))?;
    write_batch_parquet(&batch, path)
}

/// Reads [`GoldRegionalRollup`] rows from Parquet while enforcing zero-float schema verification.
pub fn read_gold_regional_rollups_parquet(path: &Path) -> LakehouseResult<Vec<GoldRegionalRollup>> {
    let file = File::open(path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).map_err(|e| pq_err("open", e))?;
    verify_zero_float_schema(builder.schema())?;
    let reader = builder.build().map_err(|e| pq_err("build_reader", e))?;

    let mut out = Vec::new();
    for batch_res in reader {
        let batch = batch_res.map_err(|e| pq_err("next_batch", e))?;
        let mesh_id = down_str(&batch, 0)?;
        let territory_id = down_str(&batch, 1)?;
        let territory_level = down_str(&batch, 2)?;
        let territory_scope = down_str(&batch, 3)?;
        let uf = down_str(&batch, 4)?;
        let valid_year = down_i32(&batch, 5)?;
        let metric_code = down_str(&batch, 6)?;
        let n_total = down_i64(&batch, 7)?;
        let n_known = down_i64(&batch, 8)?;
        let n_app_unk = down_i64(&batch, 9)?;
        let n_inapp = down_i64(&batch, 10)?;
        let n_not_ask = down_i64(&batch, 11)?;
        let eligible_universe = down_i64(&batch, 12)?;
        let coverage_ppm = down_i64(&batch, 13)?;
        let num_sum_text = down_str(&batch, 14)?;
        let den_sum_text = down_str(&batch, 15)?;
        let ratio_ppm = down_i64(&batch, 16)?;
        let ratio_codd_tag = down_u8(&batch, 17)?;
        let p10_ppm = down_i64(&batch, 18)?;
        let p50_ppm = down_i64(&batch, 19)?;
        let p90_ppm = down_i64(&batch, 20)?;
        let min_ppm = down_i64(&batch, 21)?;
        let max_ppm = down_i64(&batch, 22)?;
        let worst_child_id = down_str(&batch, 23)?;
        let best_child_id = down_str(&batch, 24)?;
        let leontief_floor = down_i64(&batch, 25)?;
        let gini_intra = down_i64(&batch, 26)?;
        let kish_deff_ppm = down_i64(&batch, 27)?;
        let n_eff = down_i64(&batch, 28)?;
        let fde_u8 = down_u8(&batch, 29)?;
        let lpa2v_mu = down_i64(&batch, 30)?;
        let lpa2v_lambda = down_i64(&batch, 31)?;
        let flags_bitmask = down_i64(&batch, 32)?;
        let level1_packed = down_u8(&batch, 33)?;
        let algedonic_global = down_bool(&batch, 34)?;
        let algedonic_interior = down_bool(&batch, 35)?;
        let algedonic_rgi_cluster = down_bool(&batch, 36)?;
        let is_provisional = down_bool(&batch, 37)?;
        let cons_tot = down_i64(&batch, 38)?;
        let cons_paid = down_i64(&batch, 39)?;
        let cons_cnt = down_i64(&batch, 40)?;
        let local_manifest = down_str(&batch, 41)?;
        let frost_manifest = down_str(&batch, 42)?;
        let sync_age_secs = down_i64(&batch, 43)?;
        let hysteresis_streak = down_i64(&batch, 44)?;
        let data_epoch_sha = down_str(&batch, 45)?;
        let computed_at = down_str(&batch, 46)?;

        for i in 0..batch.num_rows() {
            out.push(GoldRegionalRollup {
                mesh_id: mesh_id.value(i).to_owned(),
                territory_id: territory_id.value(i).to_owned(),
                territory_level: territory_level.value(i).to_owned(),
                territory_scope: territory_scope.value(i).to_owned(),
                uf: uf.value(i).to_owned(),
                valid_year: valid_year.value(i),
                metric_code: metric_code.value(i).to_owned(),
                n_total: n_total.value(i),
                n_known: n_known.value(i),
                n_applicable_unknown: n_app_unk.value(i),
                n_inapplicable: n_inapp.value(i),
                n_not_askable: n_not_ask.value(i),
                eligible_universe: eligible_universe.value(i),
                coverage_ppm: coverage_ppm.value(i),
                num_sum_text: num_sum_text.value(i).to_owned(),
                den_sum_text: den_sum_text.value(i).to_owned(),
                ratio_ppm: ratio_ppm.is_valid(i).then(|| ratio_ppm.value(i)),
                ratio_codd_tag: ratio_codd_tag.value(i),
                p10_ppm: p10_ppm.is_valid(i).then(|| p10_ppm.value(i)),
                p50_ppm: p50_ppm.is_valid(i).then(|| p50_ppm.value(i)),
                p90_ppm: p90_ppm.is_valid(i).then(|| p90_ppm.value(i)),
                min_ppm: min_ppm.is_valid(i).then(|| min_ppm.value(i)),
                max_ppm: max_ppm.is_valid(i).then(|| max_ppm.value(i)),
                worst_child_id: worst_child_id
                    .is_valid(i)
                    .then(|| worst_child_id.value(i).to_owned()),
                best_child_id: best_child_id
                    .is_valid(i)
                    .then(|| best_child_id.value(i).to_owned()),
                intra_regional_leontief_floor_ppm: leontief_floor
                    .is_valid(i)
                    .then(|| leontief_floor.value(i)),
                gini_intra_ppm: gini_intra.is_valid(i).then(|| gini_intra.value(i)),
                kish_deff_ppm: kish_deff_ppm.value(i),
                n_eff: n_eff.value(i),
                fde_u8: fde_u8.value(i),
                lpa2v_mu: lpa2v_mu.value(i),
                lpa2v_lambda: lpa2v_lambda.value(i),
                flags_bitmask: flags_bitmask.value(i),
                level1_packed_byte: level1_packed.value(i),
                algedonic_global: algedonic_global.value(i),
                algedonic_interior: algedonic_interior.value(i),
                algedonic_rgi_cluster: algedonic_rgi_cluster.value(i),
                is_provisional: is_provisional.value(i),
                consortium_contract_total_cents: cons_tot.value(i),
                consortium_contract_paid_cents: cons_paid.value(i),
                consortium_contracts_count: cons_cnt.value(i),
                local_membership_manifest_sha256: local_manifest.value(i).to_owned(),
                synced_frost_manifest_sha256: frost_manifest
                    .is_valid(i)
                    .then(|| frost_manifest.value(i).to_owned()),
                sync_age_secs: sync_age_secs.is_valid(i).then(|| sync_age_secs.value(i)),
                hysteresis_streak_epochs: hysteresis_streak.value(i),
                data_epoch_sha256: data_epoch_sha.value(i).to_owned(),
                computed_at: computed_at.value(i).to_owned(),
            });
        }
    }
    Ok(out)
}

/// Materializes [`GoldRegionalRollup`] rows into partitioned Parquet files:
/// `{root_dir}/warehouse/capiba/gold_regional_rollups/mesh={mesh_id}/valid_year={year}/part.parquet`.
/// Never creates or depends on a monolithic `latest.json`.
pub fn write_partitioned_gold_regional_rollups_parquet(
    root_dir: &Path,
    rows: &[GoldRegionalRollup],
) -> LakehouseResult<Vec<GoldRegionalRollupPartitionRef>> {
    let base_dir = root_dir
        .join("warehouse")
        .join("capiba")
        .join(GOLD_REGIONAL_ROLLUPS_TABLE);

    let mut grouped: BTreeMap<(String, i32), Vec<GoldRegionalRollup>> = BTreeMap::new();
    for r in rows {
        let mesh_seg = sanitize_partition_segment(&r.mesh_id)?;
        grouped
            .entry((mesh_seg, r.valid_year))
            .or_default()
            .push(r.clone());
    }

    let mut refs = Vec::with_capacity(grouped.len());
    for ((mesh_seg, valid_year), part_rows) in grouped {
        let rel = PathBuf::from(format!("mesh={mesh_seg}"))
            .join(format!("valid_year={valid_year}"))
            .join("part.parquet");
        let abs = base_dir.join(&rel);
        let byte_len = write_gold_regional_rollups_parquet(&part_rows, &abs)?;
        let raw_bytes = std::fs::read(&abs)?;
        let sha = sha256_hex(&raw_bytes);
        refs.push(GoldRegionalRollupPartitionRef {
            mesh_id: mesh_seg,
            valid_year,
            relative_path: rel.to_string_lossy().replace('\\', "/"),
            record_count: u64::try_from(part_rows.len()).unwrap_or(u64::MAX),
            byte_len,
            sha256_hex: sha,
        });
    }
    Ok(refs)
}

/// Reads partitioned [`GoldRegionalRollup`] Parquet files (`mesh={mesh_id}/valid_year={year}/part.parquet`),
/// without reading any monolithic `latest.json`.
pub fn read_partitioned_gold_regional_rollups_parquet(
    root_dir: &Path,
    mesh_filter: Option<&str>,
    valid_year_filter: Option<i32>,
) -> LakehouseResult<Vec<GoldRegionalRollup>> {
    let base_dir = root_dir
        .join("warehouse")
        .join("capiba")
        .join(GOLD_REGIONAL_ROLLUPS_TABLE);
    if !base_dir.exists() {
        return Ok(Vec::new());
    }
    let mesh_norm = mesh_filter.map(sanitize_partition_segment).transpose()?;
    let mut mesh_dirs: Vec<(String, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(&base_dir)? {
        let entry = entry?;
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && let Some(mid) = name.strip_prefix("mesh=")
        {
            if let Some(ref mf) = mesh_norm
                && mid != mf
            {
                continue;
            }
            mesh_dirs.push((mid.to_owned(), p));
        }
    }
    mesh_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::new();
    for (_, mdir) in mesh_dirs {
        let mut year_dirs: Vec<(i32, PathBuf)> = Vec::new();
        for entry in std::fs::read_dir(&mdir)? {
            let entry = entry?;
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            if let Some(name) = p.file_name().and_then(|n| n.to_str())
                && let Some(yr_str) = name.strip_prefix("valid_year=")
                && let Ok(yr) = yr_str.parse::<i32>()
            {
                if let Some(yf) = valid_year_filter
                    && yr != yf
                {
                    continue;
                }
                year_dirs.push((yr, p));
            }
        }
        year_dirs.sort_by_key(|(yr, _)| *yr);
        for (_, ydir) in year_dirs {
            let part = ydir.join("part.parquet");
            if part.is_file() {
                out.extend(read_gold_regional_rollups_parquet(&part)?);
            }
        }
    }
    Ok(out)
}


#[cfg(test)]
mod tests {
    use capiba_stoch::math::CoddValue;

    use super::*;

    #[test]
    fn silver_and_gold_parquet_roundtrip_preserves_codd_4state_and_zero_float() {
        let dir = std::env::temp_dir().join(format!("capiba_pq_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let silver_rows = vec![
            SilverRow::OfficialIndicator {
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                valid_year: 2025,
                recorded_at: String::from("2026-01-01T00:00:00Z"),
                s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(750_000)),
                s_vital_ppm: CoddMetricCell::from_codd(CoddValue::ApplicableUnknown),
                s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Inapplicable),
                theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::NotAskable),
                reserve_i64: 1_234,
                reserve_known: true,
                is_provisional: false,
                reference_period: Some(String::from("2025-Q4")),
                population_n: Some(1_500_000),
                n_obs: 4,
                absorbed: false,
                theta_basin_source: Some(String::from("direct_environmental")),
                source_payload_sha256: String::from("a").repeat(64),
            },
        ];
        let silver_path = dir.join("silver.parquet");
        let silver_len = write_silver_indicators_parquet(&silver_rows, &silver_path).unwrap();
        assert!(silver_len > 0);
        let decoded_silver = read_silver_indicators_parquet(&silver_path).unwrap();
        assert_eq!(decoded_silver, silver_rows);

        let gold_rows = vec![GoldTerritorySnapshot {
            territory_id: String::from("br-pe-recife"),
            uf: String::from("PE"),
            territory_scope: String::from(TERRITORY_SCOPE_MUNICIPALITY),
            valid_year: 2025,
            iceberg_snapshot_id: 7,
            level1_packed_byte: 52,
            s_epi_ppm: Some(750_000),
            s_vital_ppm: None,
            s_gov_ppm: Some(810_000),
            bitemporal_responsibility_ppm: Some(690_000),
            bitemporal_ex_ante_ppm: Some(720_000),
            bitemporal_kairos_ppm: Some(800_000),
            bitemporal_ex_post_ppm: Some(690_000),
            lpa_mu_ppm: 700_000,
            lpa_lambda_ppm: 100_000,
            lpa_certainty_ppm: 600_000,
            lpa_contradiction_ppm: 800_000,
            lpa_overdetermined: false,
            theta_basin_ppm: Some(720_000),
            trajectory_absorbed: false,
            ruin_step: None,
            is_provisional: false,
            population_n: Some(1_490_000),
            n_obs: Some(6),
            reserve_brl: Some(-120_000),
            fiscal_liquidity_deficit: true,
            liquidity_tail_ruin_risk: true,
            bitemporal_binding_phase: Some(String::from("ex_post")),
            trajectory_hiatus_years: 2,
            reserve_history_years_n: 4,
            theta_basin_source: Some(String::from("direct_environmental")),
            inputs_sha256_hex: String::from("b").repeat(64),
        }];
        let gold_path = dir.join("gold.parquet");
        let gold_len = write_gold_snapshots_parquet(&gold_rows, &gold_path).unwrap();
        assert!(gold_len > 0);
        let decoded_gold = read_gold_snapshots_parquet(&gold_path).unwrap();
        assert_eq!(decoded_gold, gold_rows);

        let bad_schema = Schema::new(vec![Field::new("bad_score", DataType::Float64, false)]);
        assert!(verify_zero_float_schema(&bad_schema).is_err());

        // Parquet backward compatibility: legacy 24-column schema reads with reserve_brl=None / bools=false
        let batch_full = ParquetRecordBatchReaderBuilder::try_new(File::open(&gold_path).unwrap())
            .unwrap()
            .build()
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let full_schema = batch_full.schema();
        let legacy_indices: Vec<usize> = (0..batch_full.num_columns())
            .filter(|&i| {
                let name = full_schema.field(i).name().as_str();
                name != "reserve_brl"
                    && name != "fiscal_liquidity_deficit"
                    && name != "liquidity_tail_ruin_risk"
                    && name != "bitemporal_binding_phase"
            })
            .collect();
        let legacy_batch = batch_full.project(&legacy_indices).unwrap();
        let legacy_gold_path = dir.join("gold_legacy24.parquet");
        write_batch_parquet(&legacy_batch, &legacy_gold_path).unwrap();
        let decoded_legacy = read_gold_snapshots_parquet(&legacy_gold_path).unwrap();
        assert_eq!(decoded_legacy.len(), 1);
        assert_eq!(decoded_legacy[0].reserve_brl, None);
        assert!(!decoded_legacy[0].fiscal_liquidity_deficit);
        assert!(!decoded_legacy[0].liquidity_tail_ruin_risk);
        assert_eq!(decoded_legacy[0].bitemporal_binding_phase, None);
        assert_eq!(decoded_legacy[0].territory_scope, TERRITORY_SCOPE_MUNICIPALITY);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn gold_regional_rollups_parquet_partitions_by_mesh_and_year_without_latest_json() {
        use crate::CapibaLakehouse;
        use crate::iceberg::{FileIcebergCatalog, GOLD_REGIONAL_ROLLUPS_TABLE, TERRITORY_SCOPE_REGION};

        let dir = std::env::temp_dir().join(format!(
            "capiba_pq_rollups_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cat = FileIcebergCatalog::new(dir.clone());

        let mk_rollup = |mesh: &str, tid: &str, lvl: &str, scope: &str, uf: &str, yr: i32, tot_c: i64| GoldRegionalRollup {
            mesh_id: String::from(mesh),
            territory_id: String::from(tid),
            territory_level: String::from(lvl),
            territory_scope: String::from(scope),
            uf: String::from(uf),
            valid_year: yr,
            metric_code: String::from("saneamento_adequado_pct"),
            n_total: 10,
            n_known: 9,
            n_applicable_unknown: 1,
            n_inapplicable: 0,
            n_not_askable: 0,
            eligible_universe: 10,
            coverage_ppm: 900_000,
            num_sum_text: String::from("450000"),
            den_sum_text: String::from("500000"),
            ratio_ppm: Some(900_000),
            ratio_codd_tag: 0,
            p10_ppm: Some(700_000),
            p50_ppm: Some(880_000),
            p90_ppm: Some(950_000),
            min_ppm: Some(620_000),
            max_ppm: Some(980_000),
            worst_child_id: Some(String::from("br-pe-pior")),
            best_child_id: Some(String::from("br-pe-melhor")),
            intra_regional_leontief_floor_ppm: Some(620_000),
            gini_intra_ppm: Some(120_000),
            kish_deff_ppm: 1_050_000,
            n_eff: 8,
            fde_u8: 1,
            lpa2v_mu: 900_000,
            lpa2v_lambda: 50_000,
            flags_bitmask: 0,
            level1_packed_byte: 12,
            algedonic_global: false,
            algedonic_interior: true,
            algedonic_rgi_cluster: false,
            is_provisional: false,
            consortium_contract_total_cents: tot_c,
            consortium_contract_paid_cents: tot_c / 2,
            consortium_contracts_count: if tot_c > 0 { 2 } else { 0 },
            local_membership_manifest_sha256: String::from("a").repeat(64),
            synced_frost_manifest_sha256: Some(String::from("b").repeat(64)),
            sync_age_secs: Some(60),
            hysteresis_streak_epochs: 1,
            data_epoch_sha256: String::from("c").repeat(64),
            computed_at: String::from("2026-01-01T00:00:00Z"),
        };

        let rollups = vec![
            mk_rollup(
                "rgi_ibge",
                "ter_rgi_recife",
                "immediate_region",
                TERRITORY_SCOPE_REGION,
                "PE",
                2024,
                0,
            ),
            mk_rollup(
                "munic_consortia",
                "ter_cons_inter_sf",
                "intermunicipal_consortium",
                TERRITORY_SCOPE_CONSORTIUM,
                "BR",
                2025,
                4_500_000,
            ),
        ];

        let receipt = cat
            .materialize_gold_regional_rollups_parquet(&rollups, &"f".repeat(64))
            .expect("materialize rollups");
        assert_eq!(receipt.snapshot_id, 1);
        assert_eq!(receipt.partitions.len(), 2);
        assert_eq!(receipt.total_records, 2);

        let base = dir.join("warehouse/capiba").join(GOLD_REGIONAL_ROLLUPS_TABLE);
        assert!(!base.join("latest.json").exists(), "monolithic latest.json must not exist");
        let p1 = base.join("mesh=rgi_ibge/valid_year=2024/part.parquet");
        let p2 = base.join("mesh=munic_consortia/valid_year=2025/part.parquet");
        assert!(p1.is_file());
        assert!(p2.is_file());

        let filtered = cat
            .load_gold_regional_rollups_parquet(Some("munic_consortia"), Some(2025))
            .expect("load filtered partition");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].territory_scope, TERRITORY_SCOPE_CONSORTIUM);
        assert_eq!(filtered[0].uf, "BR");
        assert_eq!(filtered[0].consortium_contract_total_cents, 4_500_000);

        // Fork manifest preserves zero_float_policy and includes gold_regional_rollups
        let lk = CapibaLakehouse::open_local(dir.clone());
        let manifest = lk.build_full_fork_manifest().await.expect("fork manifest");
        assert!(manifest.zero_float_policy);
        assert!(manifest.codd_4state_policy);
        assert!(
            manifest
                .iceberg_tables
                .iter()
                .any(|t| t.table_name == GOLD_REGIONAL_ROLLUPS_TABLE && t.current_snapshot_id == 1)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn parquet_vector_store_persists_and_enforces_4_stoch_locks() {
        use crate::vector::{DeterministicHashEmbedder, EmbeddingPort};

        let dir = std::env::temp_dir().join(format!("capiba_pq_vec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let embedder = DeterministicHashEmbedder::default();
        let store = ParquetVectorStore::new(dir.clone());
        let chunk = SanitizedVectorChunk::from_official_public_text(
            String::from("pq-1"),
            String::from("PNCP:2026-99"),
            String::from("c").repeat(64),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("saude")),
            Some(2026),
            "Contrato hospitalar para abastecimento de medicamentos na rede municipal.",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap();
        let vecs = embedder.embed_batch(&[chunk.text()]).await.unwrap();
        let ver = store
            .upsert_chunks(
                VectorCollection::PncpContracts,
                embedder.spec(),
                &[chunk],
                &vecs,
            )
            .await
            .unwrap();
        assert_eq!(ver, 1);

        // Recreate instance from disk to prove Parquet persistence
        let reopened = ParquetVectorStore::new(dir.clone());
        let qv = embedder.embed_sync("abastecimento medicamentos municipal");
        let out = reopened
            .hybrid_search(
                VectorCollection::PncpContracts,
                embedder.spec(),
                "medicamentos municipal",
                &qv,
                &VectorScopeFilter {
                    territory_id: Some(String::from("br-pe-recife")),
                    ..VectorScopeFilter::default()
                },
                3,
            )
            .await
            .unwrap();
        match out {
            HybridRetrievalOutcome::Hits {
                dataset_version,
                hits,
                ..
            } => {
                assert_eq!(dataset_version, 1);
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].rank_ordinal, 1);
            }
            HybridRetrievalOutcome::NoGroundedEvidence { .. } => panic!("esperava Hit Parquet"),
        }

        // Lock 2: absence of evidence returns NoGroundedEvidence
        let miss = reopened
            .hybrid_search(
                VectorCollection::PncpContracts,
                embedder.spec(),
                "foguete orbital satelite",
                &vec![0.0; usize::from(embedder.spec().dims)],
                &VectorScopeFilter::default(),
                3,
            )
            .await
            .unwrap();
        assert!(matches!(
            miss,
            HybridRetrievalOutcome::NoGroundedEvidence { .. }
        ));

        // Lock 4: EmbeddingSpec mismatch returns an explicit error
        let wrong_spec = EmbeddingSpec::new("other", "other-model", 64, true);
        let err = reopened
            .hybrid_search(
                VectorCollection::PncpContracts,
                &wrong_spec,
                "medicamentos",
                &qv,
                &VectorScopeFilter::default(),
                3,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, LakehouseError::EmbeddingSpecMismatch(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn parquet_vector_store_detects_reindex_and_reindexes_to_new_dims() {
        use crate::vector::{DeterministicHashEmbedder, EmbeddingPort};
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "capiba_pq_reindex_test_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = ParquetVectorStore::new(dir.clone());
        let old_emb = DeterministicHashEmbedder::new(64);
        let c1 = SanitizedVectorChunk::from_official_public_text(
            String::from("pq-r1"),
            String::from("PNCP-R1"),
            capiba_core::sha256::sha256_hex(b"pncp-r1"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("saude")),
            Some(2026),
            "Aquisição de vacinas e insumos clínicos hospitalares",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap();
        let v1 = old_emb.embed_batch(&[c1.text()]).await.unwrap();
        store
            .upsert_chunks(VectorCollection::PncpContracts, old_emb.spec(), std::slice::from_ref(&c1), &v1)
            .await
            .unwrap();

        let new_emb = DeterministicHashEmbedder::new(128);
        let status = store
            .detect_reindex_needed(VectorCollection::PncpContracts, new_emb.spec())
            .unwrap();
        assert!(status.reindex_required);
        assert_eq!(status.stored_records, 1);

        let v2 = new_emb.embed_batch(&[c1.text()]).await.unwrap();
        let ver = store
            .reindex_collection_sync(VectorCollection::PncpContracts, new_emb.spec(), &[c1], &v2)
            .unwrap();
        assert_eq!(ver, 2);

        let qv = new_emb.embed_sync("vacinas insumos clinicos");
        let out = store
            .hybrid_search(
                VectorCollection::PncpContracts,
                new_emb.spec(),
                "vacinas insumos clinicos",
                &qv,
                &VectorScopeFilter::default(),
                3,
            )
            .await
            .unwrap();
        match out {
            HybridRetrievalOutcome::Hits { dataset_version, hits, .. } => {
                assert_eq!(dataset_version, 2);
                assert_eq!(hits.len(), 1);
            }
            other => panic!("esperava Hit após reindexação Parquet, obteve {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn parquet_vector_store_supports_multi_region_and_qd_prefix_filter() {
        use crate::vector::{DeterministicHashEmbedder, EmbeddingPort};
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "capiba_pq_multiregion_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = ParquetVectorStore::new(dir.clone());
        let emb = DeterministicHashEmbedder::new(64);

        let chunks = vec![
            SanitizedVectorChunk::from_official_public_text(
                String::from("pq-qd-1"),
                String::from("qd:2611606:2025-07-01"),
                capiba_core::sha256::sha256_hex(b"pq-qd-1"),
                Some(String::from("br-pe-recife")),
                Some(String::from("PE")),
                Some(String::from("saude")),
                Some(2025),
                "Diário Oficial Recife compra de ambulâncias e desfibriladores.",
                EvidenceProvenanceClass::OfficialPrimary,
            )
            .unwrap(),
            SanitizedVectorChunk::from_official_public_text(
                String::from("pq-qd-2"),
                String::from("qd:2609600:2025-07-02"),
                capiba_core::sha256::sha256_hex(b"pq-qd-2"),
                Some(String::from("br-pe-olinda")),
                Some(String::from("PE")),
                Some(String::from("saude")),
                Some(2025),
                "Diário Oficial Olinda manutenção de ambulâncias e desfibriladores.",
                EvidenceProvenanceClass::OfficialPrimary,
            )
            .unwrap(),
            SanitizedVectorChunk::from_official_public_text(
                String::from("pq-other-1"),
                String::from("pncp:2611606:2025-07-03"),
                capiba_core::sha256::sha256_hex(b"pq-other-1"),
                Some(String::from("br-pe-recife")),
                Some(String::from("PE")),
                Some(String::from("saude")),
                Some(2025),
                "Contrato PNCP ambulâncias e desfibriladores municipais.",
                EvidenceProvenanceClass::OfficialPrimary,
            )
            .unwrap(),
        ];
        let texts: Vec<&str> = chunks.iter().map(SanitizedVectorChunk::text).collect();
        let vecs = emb.embed_batch(&texts).await.unwrap();
        store
            .upsert_chunks(VectorCollection::PublicDocuments, emb.spec(), &chunks, &vecs)
            .await
            .unwrap();

        let query = "ambulancias desfibriladores";
        let qv = emb.embed_sync(query);
        let filter = VectorScopeFilter {
            territory_ids: vec![
                String::from("br-pe-recife"),
                String::from("br-pe-olinda"),
            ],
            source_ref_prefix: Some(String::from("qd:")),
            ..VectorScopeFilter::default()
        };
        let out = store
            .hybrid_search(
                VectorCollection::PublicDocuments,
                emb.spec(),
                query,
                &qv,
                &filter,
                5,
            )
            .await
            .unwrap();
        match out {
            HybridRetrievalOutcome::Hits { hits, .. } => {
                assert_eq!(hits.len(), 2);
                assert!(hits.iter().all(|h| h.ref_id.starts_with("qd:")));
            }
            other => panic!("esperava 2 Hits Parquet multi-região qd:, obteve {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn parquet_vector_enforces_s3star_allowlist_and_pt_accented_filters() {
        use crate::vector::EmbeddingPort;
        let dir = std::env::temp_dir().join(format!("capiba_pq_vec_guard_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = ParquetVectorStore::new(dir.clone());
        let emb = crate::vector::DeterministicHashEmbedder::new(256);

        let bad_prefix = SanitizedVectorChunk::from_official_public_text(
            String::from("bad-1"),
            String::from("pncp:1234"),
            capiba_core::sha256::sha256_hex(b"bad-1"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("saude")),
            Some(2025),
            "Texto sem s3star",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap();
        let bad_vec = emb.embed_batch(&[bad_prefix.text()]).await.unwrap();
        let err = store
            .upsert_chunks(
                VectorCollection::ResponsesAndS3Star,
                emb.spec(),
                &[bad_prefix],
                &bad_vec,
            )
            .await
            .expect_err("must reject non-allowlisted ResponsesAndS3Star prefix");
        assert!(format!("{err}").contains("allowlist estrita"));

        let unverified = SanitizedVectorChunk::from_official_public_text(
            String::from("bad-2"),
            String::from("s3star:recife:1"),
            capiba_core::sha256::sha256_hex(b"bad-2"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("saude")),
            Some(2025),
            "Lead não verificado",
            EvidenceProvenanceClass::UnverifiedLead,
        )
        .unwrap();
        let unv_vec = emb.embed_batch(&[unverified.text()]).await.unwrap();
        store
            .upsert_chunks(
                VectorCollection::ResponsesAndS3Star,
                emb.spec(),
                &[unverified],
                &unv_vec,
            )
            .await
            .expect_err("must reject UnverifiedLead in ResponsesAndS3Star");

        let ok_chunk = SanitizedVectorChunk::from_official_public_text(
            String::from("ok-1"),
            String::from("s3star:recife:saude:2025"),
            capiba_core::sha256::sha256_hex(b"ok-1"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("saude")),
            Some(2025),
            "Relatório auditado de atenção primária e medicamentos em saúde.",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap();
        let ok_vec = emb.embed_batch(&[ok_chunk.text()]).await.unwrap();
        store
            .upsert_chunks(
                VectorCollection::ResponsesAndS3Star,
                emb.spec(),
                &[ok_chunk],
                &ok_vec,
            )
            .await
            .expect("valid s3star upsert");

        let query = "atenção primária saúde medicamentos";
        let qv = emb.embed_sync(query);
        let accented_filter = VectorScopeFilter {
            policy_domain_code: Some(String::from("Saúde")),
            min_provenance: Some(EvidenceProvenanceClass::OfficialPrimary),
            ..VectorScopeFilter::default()
        };
        let out = store
            .hybrid_search(
                VectorCollection::ResponsesAndS3Star,
                emb.spec(),
                query,
                &qv,
                &accented_filter,
                5,
            )
            .await
            .unwrap();
        match out {
            HybridRetrievalOutcome::Hits { hits, .. } => {
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].ref_id, "s3star:recife:saude:2025");
            }
            other => panic!("esperava Hit com filtro PT acentuado, obteve {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
