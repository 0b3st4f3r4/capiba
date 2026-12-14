#![forbid(unsafe_code)]

//! Sincronizador real do Lakehouse Público Estocológico (DEC-002 Parte 1).
//!
//! Materializa a partir do banco OLTP (SQLite ou PostgreSQL via [`CivicSqlDb`]) e das malhas GeoJSON locais:
//! 1. **Bronze CAS** (`bronze.rs`): snapshots imutáveis de proveniência e metadados por eixo/fonte;
//! 2. **Silver & Gold Iceberg/Parquet** (`iceberg.rs`, `iceberg_parquet.rs`): tabelas
//!    particionadas zero-float (`OfficialIndicators`, `BudgetLoaSiconfi`, `ContractsPncp`,
//!    `QsaRelations`, `CivicEventsPublic`) + agregação Ouro Pure-TCB (`GoldTerritorySnapshot`);
//! 3. **Geo / PMTiles v3** (`geo.rs`): arquivo MVT/PMTiles em `<lakehouse_dir>/geo/capiba_br_territories.pmtiles`
//!    (e espelho em `<lakehouse_dir>/tiles/br.pmtiles`) pronto para `GET /api/tiles/br.pmtiles`;
//! 4. **Índice Vetorial Híbrido** (`vector.rs` + `ParquetVectorStore`): chunks obrigatoriamente
//!    sanitizados via [`SanitizedSummary`] (ECA/LGPD) para territórios, sinais, contratos, LOA e S3*.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use capiba_core::capital::{
    ContractAuditInput, ObservabilityStatus, PaidDisbursementState,
    effective_high_value_silence_cents_with_params, evaluate_contract_audit_with_params,
};
use capiba_core::privacy::sanitize_signal_text;
use capiba_core::regional::is_pre_emancipation_for_ibge;
use capiba_core::reputation::{
    LoaFunctionExecution, OfficialOutcomeInput, PNE_IDEB_EARLY_YEARS_TARGET_X10,
    PNE_IDEB_LATE_YEARS_TARGET_X10, SusCirHospitalContext, compute_loa_material_floor,
    compute_official_outcome_index_with_cir,
};
use capiba_core::sha256::sha256_hex;
use capiba_lakehouse::CapibaLakehouse;
use capiba_lakehouse::diagnostics::{
    BinaryCalibrationSample, ContractDiagnosticInput,
    build_gold_diagnostics_report_with_params, save_gold_diagnostics_report,
};
use capiba_lakehouse::geo::GeoTerritoryFeature;
use capiba_lakehouse::graph::{
    CivicGraphPort, CsrCivicGraph, extract_multi_issuer_sanctions_as_of, has_active_sanction_as_of,
};
use capiba_lakehouse::iceberg::historical_ibge::{
    Ibge1989To2017BridgeEntry, IbgeHistoricalBridgeTable,
};
use capiba_lakehouse::iceberg::{
    CoddMetricCell, GoldRegionalRollup, SilverRow, SilverTable,
    build_gold_regional_rollups_from_snapshots,
};
use capiba_lakehouse::iceberg_parquet::{
    ParquetVectorStore, SilverAmendmentRow, SilverTerritoryMetricRow,
    write_gold_snapshots_parquet, write_silver_amendments_parquet,
    write_silver_indicators_parquet, write_silver_territory_metrics_parquet,
};
use capiba_lakehouse::vector::{
    DeterministicHashEmbedder, EmbeddingPort, EvidenceProvenanceClass, HttpEmbeddingAdapter,
    HttpEmbeddingDialect, HybridVectorLakehousePort, SanitizedVectorChunk, VectorCollection,
    resolve_local_embedding_profile,
};
use capiba_core::civic_stoch::CoddValue;
#[cfg(feature = "postgres")]
use capiba_store::ports::TerritoryStorePort;
#[cfg(feature = "postgres")]
use capiba_store::postgres_adapter::PostgresCivicStore;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
#[cfg(feature = "sqlite")]
use capiba_store::reputation_repo::{
    refresh_all_territory_stoch_snapshots, refresh_territory_stoch_snapshots_batch,
};
use capiba_store::sql_db::CivicSqlDb;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::csv::digits_only;
use crate::connectors::contextual_point_layers::evaluate_contextual_point_layers_for_lakehouse_async;
use crate::connectors::ibge::load_ibge_regions_2017_snapshot;
use crate::connectors::ombudsman_transparency::{
    collect_qd_gazette_chunks_from_bronze, collect_qd_indicator_fallback_chunks_from_db,
    load_mun_ibge_uf_map_async,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LakehouseSyncReport {
    pub lakehouse_dir: String,
    pub bronze_objects_written: usize,
    pub bronze_objects_total: usize,
    pub silver_rows_written: usize,
    pub gold_snapshots_count: usize,
    #[serde(default)]
    pub gold_regional_rollups_count: usize,
    pub parquet_files_written: usize,
    pub pmtiles_features_count: usize,
    pub pmtiles_byte_len: u64,
    pub pmtiles_path: String,
    pub pmtiles_tiles_alias_path: String,
    pub vector_chunks_upserted: usize,
    pub vector_collections_updated: Vec<String>,
    pub graph_nodes_count: usize,
    #[serde(default)]
    pub splitting_clusters_count: usize,
    #[serde(default)]
    pub spot_checks_count: usize,
    #[serde(default)]
    pub contextual_points_extracted: usize,
    #[serde(default)]
    pub contextual_layers_evaluated: usize,
    #[serde(default)]
    pub historical_ibge_bridge_entries: usize,
    #[serde(default)]
    pub qd_gazettes_indexed: usize,
    pub manifest_sha256_hex: String,
}

fn map_lk_err(err: capiba_lakehouse::error::LakehouseError) -> StoreError {
    match err {
        capiba_lakehouse::error::LakehouseError::Privacy(v) => StoreError::Privacy(v),
        capiba_lakehouse::error::LakehouseError::Store(s) => s,
        other => StoreError::BadRequest(other.to_string()),
    }
}

/// Resolve o diretório raiz do Lakehouse seguindo a mesma convenção de `AppState`
/// (`CAPIBA_LAKEHOUSE_DIR` ou `<db_dir>/lakehouse`).
#[must_use]
pub fn default_lakehouse_dir(db_path: &Path) -> PathBuf {
    if let Some(env_dir) = capiba_store::env_file::get_env_var("CAPIBA_LAKEHOUSE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("lakehouse"))
        .unwrap_or_else(|| PathBuf::from("data/lakehouse"))
}

fn build_embedder_from_env() -> Box<dyn EmbeddingPort> {
    if let Some(emb_url) = capiba_store::env_file::get_env_var("CAPIBA_EMBEDDING_URL")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    {
        let prov = capiba_store::env_file::get_env_var("CAPIBA_EMBEDDING_PROVIDER")
            .unwrap_or_else(|| String::from("ollama"));
        let model = capiba_store::env_file::get_env_var("CAPIBA_EMBEDDING_MODEL")
            .unwrap_or_else(|| String::from("nomic-embed-text"));
        let dims = capiba_store::env_file::get_env_var("CAPIBA_EMBEDDING_DIMS")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(768);
        let dialect = match prov.to_ascii_lowercase().as_str() {
            "gemini" => HttpEmbeddingDialect::Gemini,
            "openai" | "lmstudio" => HttpEmbeddingDialect::OpenAiCompatible,
            _ => HttpEmbeddingDialect::Ollama,
        };
        let api_key = capiba_store::env_file::get_env_var("CAPIBA_EMBEDDING_API_KEY");
        if let Ok(adapter) =
            HttpEmbeddingAdapter::new(dialect, &prov, &model, emb_url, api_key, dims)
        {
            return Box::new(adapter);
        }
    } else if let Some(profile_name) = capiba_store::env_file::get_env_var("CAPIBA_EMBEDDING_PROFILE")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        && let Some(profile) = resolve_local_embedding_profile(&profile_name)
    {
        let model = capiba_store::env_file::get_env_var("CAPIBA_EMBEDDING_MODEL")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| String::from(profile.model_id));
        let dims = capiba_store::env_file::get_env_var("CAPIBA_EMBEDDING_DIMS")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(profile.dims);
        if let Ok(adapter) = HttpEmbeddingAdapter::new(
            profile.dialect,
            profile.provider_id,
            &model,
            String::from(profile.default_url),
            None,
            dims,
        ) {
            return Box::new(adapter);
        }
    }
    Box::new(DeterministicHashEmbedder::default())
}

fn extract_uf(
    territory_id: &str,
    parent_id: Option<&str>,
    uf_code_opt: Option<&str>,
    metadata_json: Option<&str>,
) -> String {
    if let Some(uf) = uf_code_opt
        .map(str::trim)
        .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
    {
        return uf.to_ascii_uppercase();
    }
    if let Some(meta_raw) = metadata_json
        && let Ok(v) = serde_json::from_str::<Value>(meta_raw)
        && let Some(uf) = v
            .get("uf")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
    {
        return uf.to_ascii_uppercase();
    }
    if let Some(pid) = parent_id
        && let Some(uf) = pid.strip_prefix("br-")
        && uf.len() == 2
        && uf.chars().all(|c| c.is_ascii_alphabetic())
    {
        return uf.to_ascii_uppercase();
    }
    if let Some(rest) = territory_id.strip_prefix("br-")
        && let Some(seg) = rest.split('-').next()
        && seg.len() == 2
        && seg.chars().all(|c| c.is_ascii_alphabetic())
    {
        return seg.to_ascii_uppercase();
    }
    String::from("BR")
}

fn parse_year_prefix(raw: &str) -> i32 {
    raw.get(0..4)
        .and_then(|y| y.parse::<i32>().ok())
        .filter(|y| (1990..=2100).contains(y))
        .unwrap_or(2025)
}

fn format_brl_human(cents: i64) -> String {
    let abs_cents = cents.max(0);
    if abs_cents >= 100_000_000 {
        let milhoes = abs_cents / 100_000_000;
        let dec = (abs_cents % 100_000_000) / 10_000_000;
        format!("R$ {milhoes},{dec} milhoes")
    } else if abs_cents >= 100_000 {
        let mil = abs_cents / 100_000;
        format!("R$ {mil} mil")
    } else {
        let reais = abs_cents / 100;
        format!("R$ {reais} reais")
    }
}

struct ChunkInput<'a> {
    chunk_id: String,
    source_ref_id: String,
    source_sha256_hex: String,
    territory_id: Option<String>,
    uf: Option<String>,
    policy_domain_code: Option<String>,
    valid_year: Option<i32>,
    raw_text: &'a str,
    provenance: EvidenceProvenanceClass,
}

fn sanitize_to_chunk(input: ChunkInput<'_>) -> Option<SanitizedVectorChunk> {
    let summary = sanitize_signal_text(input.raw_text).ok()?;
    Some(SanitizedVectorChunk::from_sanitized_summary(
        input.chunk_id,
        input.source_ref_id,
        input.source_sha256_hex,
        input.territory_id,
        input.uf,
        input.policy_domain_code,
        input.valid_year,
        &summary,
        input.provenance,
    ))
}

fn append_partitioned_silver(
    iceberg: &capiba_lakehouse::iceberg::FileIcebergCatalog,
    table: SilverTable,
    rows: &[SilverRow],
    partition_key_fn: impl Fn(&SilverRow) -> (String, i32),
) -> StoreResult<usize> {
    if rows.is_empty() {
        return Ok(0);
    }

    let mut by_part: BTreeMap<(String, i32), Vec<SilverRow>> = BTreeMap::new();
    for row in rows {
        let key = partition_key_fn(row);
        by_part.entry(key).or_default().push(row.clone());
    }

    let canonical_pairs: Vec<(&(String, i32), &Vec<SilverRow>)> = by_part.iter().collect();
    let canonical_bytes = serde_json::to_vec(&canonical_pairs)
        .map_err(|e| StoreError::BadRequest(format!("Erro serializando Silver {table:?}: {e}")))?;
    let table_prov_sha = sha256_hex(&canonical_bytes);

    if iceberg
        .latest_provenance_sha256(table)
        .map_err(map_lk_err)?
        .as_deref()
        == Some(table_prov_sha.as_str())
    {
        return Ok(0);
    }

    let partitions: Vec<((String, i32), Vec<SilverRow>)> = by_part.into_iter().collect();
    let written: usize = partitions.iter().map(|(_, r)| r.len()).sum();
    let _ = iceberg
        .overwrite_silver_partitions_sync(table, &partitions, &table_prov_sha)
        .map_err(map_lk_err)?;
    Ok(written)
}

fn extract_ring_from_coords(coords: &Value) -> Option<Vec<(i64, i64)>> {
    let arr = coords.as_array()?;
    let mut ring = Vec::with_capacity(arr.len());
    for pt in arr {
        let pair = pt.as_array()?;
        if pair.len() < 2 {
            continue;
        }
        let lon = pair[0].as_f64()?;
        let lat = pair[1].as_f64()?;
        if !lon.is_finite() || !lat.is_finite() {
            continue;
        }
        let lat_micro = (lat * 1_000_000.0).round() as i64;
        let lon_micro = (lon * 1_000_000.0).round() as i64;
        ring.push((lat_micro, lon_micro));
    }
    (ring.len() >= 3).then_some(ring)
}

fn extract_ring_from_geometry(geom: &Value) -> Option<Vec<(i64, i64)>> {
    let gtype = geom.get("type")?.as_str()?;
    let coords = geom.get("coordinates")?;
    match gtype {
        "Polygon" => {
            let outer = coords.as_array()?.first()?;
            extract_ring_from_coords(outer)
        }
        "MultiPolygon" => {
            let mut best: Option<Vec<(i64, i64)>> = None;
            for poly in coords.as_array()? {
                if let Some(outer) = poly.as_array().and_then(|p| p.first())
                    && let Some(ring) = extract_ring_from_coords(outer)
                    && best.as_ref().is_none_or(|b| ring.len() > b.len())
                {
                    best = Some(ring);
                }
            }
            best
        }
        _ => None,
    }
}

fn collect_features_from_geojson_value(
    val: &Value,
    default_id: Option<&str>,
    terr_meta: &HashMap<String, (String, String, u8)>,
    out: &mut Vec<GeoTerritoryFeature>,
    seen_ids: &mut HashSet<String>,
) {
    if let Some(layers) = val.get("layers").and_then(Value::as_object) {
        for layer_val in layers.values() {
            collect_features_from_geojson_value(layer_val, None, terr_meta, out, seen_ids);
        }
    }

    let vtype = val.get("type").and_then(Value::as_str).unwrap_or("");
    if vtype == "FeatureCollection"
        && let Some(features) = val.get("features").and_then(Value::as_array)
    {
        for feat in features {
            collect_features_from_geojson_value(feat, default_id, terr_meta, out, seen_ids);
        }
        return;
    }

    if vtype == "Feature"
        && let Some(geom) = val.get("geometry")
        && let Some(ring) = extract_ring_from_geometry(geom)
    {
        let props = val.get("properties");
        let tid = props
            .and_then(|p| p.get("id").or_else(|| p.get("territory_id")))
            .and_then(Value::as_str)
            .or_else(|| val.get("id").and_then(Value::as_str))
            .or(default_id)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let Some(tid) = tid else {
            return;
        };
        if !seen_ids.insert(tid.clone()) {
            return;
        }
        let (fallback_name, fallback_level, l1) = terr_meta
            .get(&tid)
            .cloned()
            .unwrap_or_else(|| (tid.clone(), String::from("municipality"), 0));
        let name = props
            .and_then(|p| p.get("name").or_else(|| p.get("nome")))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or(fallback_name);
        let level = props
            .and_then(|p| p.get("level"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or(fallback_level);

        out.push(GeoTerritoryFeature::from_ring(tid, name, level, ring, l1));
    }
}

fn scan_geojson_dir(
    dir: &Path,
    use_filename_as_default_id: bool,
    terr_meta: &HashMap<String, (String, String, u8)>,
    out: &mut Vec<GeoTerritoryFeature>,
    seen_ids: &mut HashSet<String>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("geojson"))
        .collect();
    paths.sort();

    for path in paths {
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let stem_id = if use_filename_as_default_id {
            path.file_stem().and_then(|s| s.to_str())
        } else {
            None
        };
        collect_features_from_geojson_value(&val, stem_id, terr_meta, out, seen_ids);
    }
}

fn json_str_or_num(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_owned())
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_ibge_localidades_bridge_entries(
    raw: &str,
    tid_by_ibge: &HashMap<String, (String, String, String)>,
) -> Vec<Ibge1989To2017BridgeEntry> {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(ibge7) = json_str_or_num(item.get("id")).map(|s| digits_only(&s)) else {
            continue;
        };
        if ibge7.len() != 7 {
            continue;
        }
        let Some(micro_code) = json_str_or_num(item.pointer("/microrregiao/id")) else {
            continue;
        };
        let micro_name = json_str_or_num(item.pointer("/microrregiao/nome")).unwrap_or_default();
        let meso_code = json_str_or_num(item.pointer("/microrregiao/mesorregiao/id"))
            .unwrap_or_default();
        let meso_name = json_str_or_num(item.pointer("/microrregiao/mesorregiao/nome"))
            .unwrap_or_default();
        let Some(rgi_code) = json_str_or_num(item.pointer("/regiao-imediata/id")) else {
            continue;
        };
        let rgi_name =
            json_str_or_num(item.pointer("/regiao-imediata/nome")).unwrap_or_default();
        let rgint_code =
            json_str_or_num(item.pointer("/regiao-imediata/regiao-intermediaria/id"))
                .unwrap_or_default();
        let rgint_name =
            json_str_or_num(item.pointer("/regiao-imediata/regiao-intermediaria/nome"))
                .unwrap_or_default();
        let (tid, mun_name, uf) = tid_by_ibge.get(&ibge7).cloned().unwrap_or_else(|| {
            let name = json_str_or_num(item.get("nome")).unwrap_or_else(|| ibge7.clone());
            let uf = json_str_or_num(item.pointer("/microrregiao/mesorregiao/UF/sigla"))
                .or_else(|| {
                    json_str_or_num(
                        item.pointer("/regiao-imediata/regiao-intermediaria/UF/sigla"),
                    )
                })
                .unwrap_or_else(|| String::from("BR"));
            (format!("br-{}-{ibge7}", uf.to_ascii_lowercase()), name, uf)
        });
        if let Ok(entry) = Ibge1989To2017BridgeEntry::new(
            ibge7,
            tid,
            mun_name,
            uf,
            micro_code,
            micro_name,
            meso_code,
            meso_name,
            rgi_code,
            rgi_name,
            rgint_code,
            rgint_name,
            false,
        ) {
            out.push(entry);
        }
    }
    out
}

fn parse_explicit_bridge_entries(
    raw: &str,
    tid_by_ibge: &HashMap<String, (String, String, String)>,
) -> Vec<Ibge1989To2017BridgeEntry> {
    let parsed: Vec<Ibge1989To2017BridgeEntry> =
        if let Ok(entries) = serde_json::from_str::<Vec<Ibge1989To2017BridgeEntry>>(raw) {
            entries
        } else if let Ok(table) = serde_json::from_str::<IbgeHistoricalBridgeTable>(raw) {
            table.entries
        } else {
            let mut jsonl = Vec::new();
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                if let Ok(entry) = serde_json::from_str::<Ibge1989To2017BridgeEntry>(t) {
                    jsonl.push(entry);
                }
            }
            jsonl
        };
    parsed
        .into_iter()
        .filter_map(|e| {
            let (tid, mname, uf) = tid_by_ibge
                .get(&e.ibge7)
                .cloned()
                .unwrap_or((e.territory_id, e.municipality_name, e.uf));
            Ibge1989To2017BridgeEntry::new(
                e.ibge7,
                tid,
                mname,
                uf,
                e.microregion_1989_code,
                e.microregion_1989_name,
                e.mesoregion_1989_code,
                e.mesoregion_1989_name,
                e.rgi_2017_code,
                e.rgi_2017_name,
                e.rgint_2017_code,
                e.rgint_2017_name,
                e.is_exact_1989_to_2017_partition,
            )
            .ok()
        })
        .collect()
}

/// Builds and materializes the static `IBGE 1989 -> 2017` bridge table under
/// `warehouse/capiba/historical_ibge_1989_2017/` without ever writing `IBGE 1989` to SQL OLTP.
async fn build_and_materialize_historical_ibge_bridge(
    db: &CivicSqlDb,
    static_dir: &Path,
    iceberg: &capiba_lakehouse::iceberg::FileIcebergCatalog,
) -> StoreResult<usize> {
    // Strictly read-only SQL queries on `territories` and `territory_closure` (`ibge_2017`).
    let mun_rows = db
        .query_rows_async(
            "SELECT id, name, ibge_code, parent_id, metadata_json
             FROM territories
             WHERE level = 'municipality' AND ibge_code IS NOT NULL
             ORDER BY id ASC",
            &[],
        )
        .await?;

    let mut tid_by_ibge: HashMap<String, (String, String, String)> =
        HashMap::with_capacity(mun_rows.len());
    let mut mun_meta_rows: Vec<(String, String, String, String, String)> = Vec::new();
    for r in &mun_rows {
        let tid = r.get_string(0)?;
        let name = r.get_string(1)?;
        let ibge7 = digits_only(&r.get_string(2)?);
        if ibge7.len() != 7 {
            continue;
        }
        let pid = r.get_opt_string(3)?;
        let meta = r.get_opt_string(4)?.unwrap_or_default();
        let uf = extract_uf(&tid, pid.as_deref(), None, Some(&meta));
        tid_by_ibge.insert(ibge7.clone(), (tid.clone(), name.clone(), uf.clone()));
        mun_meta_rows.push((ibge7, tid, name, uf, meta));
    }

    let closure_rows = db
        .query_rows_async(
            "SELECT tc.descendant_id, t.level, COALESCE(t.ibge_code, ''), t.name
             FROM territory_closure tc
             JOIN territories t ON t.id = tc.ancestor_id
             WHERE tc.mesh_id = 'ibge_2017'
               AND tc.ancestor_id != tc.descendant_id",
            &[],
        )
        .await
        .unwrap_or_default();
    let mut rgi_by_tid: HashMap<String, (String, String)> = HashMap::new();
    let mut rgint_by_tid: HashMap<String, (String, String)> = HashMap::new();
    for r in &closure_rows {
        let desc = r.get_string(0)?;
        let lvl = r.get_string(1)?;
        let code = r.get_string(2)?;
        let name = r.get_string(3)?;
        if !code.trim().is_empty() {
            if lvl == "immediate_region" {
                rgi_by_tid.insert(desc, (code.trim().to_owned(), name));
            } else if lvl == "intermediate_region" {
                rgint_by_tid.insert(desc, (code.trim().to_owned(), name));
            }
        }
    }

    let mut rgi_2017_by_ibge: HashMap<String, (String, String, String, String)> = HashMap::new();
    if let Some(entries_2017) = load_ibge_regions_2017_snapshot(static_dir) {
        for e in entries_2017 {
            rgi_2017_by_ibge.insert(
                e.municipality_ibge,
                (
                    e.immediate_ibge,
                    e.immediate_name,
                    e.intermediate_ibge,
                    e.intermediate_name,
                ),
            );
        }
    }

    let mut entries_by_ibge: BTreeMap<String, Ibge1989To2017BridgeEntry> = BTreeMap::new();

    for fname in ["ibge_1989_2017_bridge.json", "ibge_1989_2017_bridge.jsonl"] {
        let path = static_dir.join(fname);
        if path.is_file()
            && let Ok(raw) = std::fs::read_to_string(&path)
        {
            for entry in parse_explicit_bridge_entries(&raw, &tid_by_ibge) {
                entries_by_ibge.entry(entry.ibge7.clone()).or_insert(entry);
            }
        }
    }

    for fname in ["ibge_localidades_municipios.json", "ibge_municipios.json"] {
        let path = static_dir.join(fname);
        if path.is_file()
            && let Ok(raw) = std::fs::read_to_string(&path)
        {
            for entry in parse_ibge_localidades_bridge_entries(&raw, &tid_by_ibge) {
                entries_by_ibge.entry(entry.ibge7.clone()).or_insert(entry);
            }
        }
    }

    // Read-only fallback from municipal `metadata_json` + SQL `ibge_2017` closure / `ibge_regions_2017.json`.
    for (ibge7, tid, name, uf, meta_raw) in mun_meta_rows {
        if entries_by_ibge.contains_key(&ibge7) {
            continue;
        }
        let Ok(meta_val) = serde_json::from_str::<Value>(&meta_raw) else {
            continue;
        };
        let Some(micro_code) = json_str_or_num(
            meta_val
                .get("microregion_1989_code")
                .or_else(|| meta_val.get("microrregiao_1989_code"))
                .or_else(|| meta_val.pointer("/microrregiao/id")),
        ) else {
            continue;
        };
        let micro_name = json_str_or_num(
            meta_val
                .get("microregion_1989_name")
                .or_else(|| meta_val.get("microrregiao_1989_name"))
                .or_else(|| meta_val.pointer("/microrregiao/nome")),
        )
        .unwrap_or_default();
        let meso_code = json_str_or_num(
            meta_val
                .get("mesoregion_1989_code")
                .or_else(|| meta_val.get("mesorregiao_1989_code"))
                .or_else(|| meta_val.pointer("/microrregiao/mesorregiao/id")),
        )
        .unwrap_or_default();
        let meso_name = json_str_or_num(
            meta_val
                .get("mesoregion_1989_name")
                .or_else(|| meta_val.get("mesorregiao_1989_name"))
                .or_else(|| meta_val.pointer("/microrregiao/mesorregiao/nome")),
        )
        .unwrap_or_default();

        let (rgi_code, rgi_name, rgint_code, rgint_name) =
            if let Some(rc) = json_str_or_num(
                meta_val
                    .get("rgi_2017_code")
                    .or_else(|| meta_val.pointer("/regiao-imediata/id")),
            ) {
                let rn = json_str_or_num(
                    meta_val
                        .get("rgi_2017_name")
                        .or_else(|| meta_val.pointer("/regiao-imediata/nome")),
                )
                .unwrap_or_default();
                let ic = json_str_or_num(
                    meta_val
                        .get("rgint_2017_code")
                        .or_else(|| meta_val.pointer("/regiao-imediata/regiao-intermediaria/id")),
                )
                .unwrap_or_default();
                let iname = json_str_or_num(
                    meta_val
                        .get("rgint_2017_name")
                        .or_else(|| meta_val.pointer("/regiao-imediata/regiao-intermediaria/nome")),
                )
                .unwrap_or_default();
                (rc, rn, ic, iname)
            } else if let Some((rc, rn)) = rgi_by_tid.get(&tid) {
                let (ic, iname) = rgint_by_tid.get(&tid).cloned().unwrap_or_default();
                (rc.clone(), rn.clone(), ic, iname)
            } else if let Some((rc, rn, ic, iname)) = rgi_2017_by_ibge.get(&ibge7) {
                (rc.clone(), rn.clone(), ic.clone(), iname.clone())
            } else {
                continue;
            };

        if let Ok(entry) = Ibge1989To2017BridgeEntry::new(
            ibge7.clone(),
            tid,
            name,
            uf,
            micro_code,
            micro_name,
            meso_code,
            meso_name,
            rgi_code,
            rgi_name,
            rgint_code,
            rgint_name,
            false,
        ) {
            entries_by_ibge.insert(ibge7, entry);
        }
    }

    let entries: Vec<Ibge1989To2017BridgeEntry> = entries_by_ibge.into_values().collect();
    let table = IbgeHistoricalBridgeTable::from_entries_reconciling_partitions(entries)
        .map_err(map_lk_err)?;
    let prov_sha = sha256_hex(table.table_sha256_hex.as_bytes());
    let manifest = iceberg
        .materialize_historical_ibge_bridge_sync(&table, &prov_sha)
        .map_err(map_lk_err)?;
    Ok(manifest.record_count)
}

// 5.570 municípios brasileiros (IBGE) + margem operacional; clamp [1, 10_000] protege contra OOM em cargas nacionais.
const DEFAULT_SYNC_SNAPSHOT_LIMIT: usize = 5_600;
const MAX_SYNC_SNAPSHOT_LIMIT: usize = 10_000;

async fn ensure_snapshots_populated(db: &CivicSqlDb) -> StoreResult<()> {
    let missing_mun_count: i64 = db
        .query_opt_async(
            "SELECT COUNT(*)
             FROM territories t
             WHERE t.level = 'municipality'
               AND NOT EXISTS (SELECT 1 FROM territory_stoch_snapshots s WHERE s.territory_id = t.id)",
            &[],
        )
        .await
        .ok()
        .flatten()
        .and_then(|r| r.get_i64(0).ok())
        .unwrap_or(0);
    if missing_mun_count == 0 {
        return Ok(());
    }

    let mun_count: i64 = db
        .query_opt_async(
            "SELECT COUNT(*) FROM territories WHERE level = 'municipality'",
            &[],
        )
        .await
        .ok()
        .flatten()
        .and_then(|r| r.get_i64(0).ok())
        .unwrap_or(0);
    if mun_count <= 250 {
        if db.is_postgres() {
            #[cfg(feature = "postgres")]
            if let Some(pool) = db.pg_pool()
                && !db.is_read_only()
            {
                let pg_store = PostgresCivicStore::from_pool(pool.clone(), false);
                let _ = pg_store.refresh_all_snapshots(None).await?;
            }
        } else {
            #[cfg(feature = "sqlite")]
            {
                let db_clone = db.clone();
                tokio::task::spawn_blocking(move || -> StoreResult<()> {
                    db_clone.with_sqlite_conn(|conn| {
                        let _ = refresh_all_territory_stoch_snapshots(conn, None)?;
                        Ok(())
                    })
                })
                .await
                .map_err(|e| StoreError::BadRequest(format!("Erro ao atualizar snapshots: {e}")))??;
            }
            #[cfg(not(feature = "sqlite"))]
            {
                return Err(StoreError::BadRequest(String::from(
                    "Backend SQLite requer --features sqlite.",
                )));
            }
        }
    } else {
        let limit = capiba_store::env_file::get_env_var("CAPIBA_LAKEHOUSE_SYNC_SNAPSHOT_LIMIT")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_SYNC_SNAPSHOT_LIMIT)
            .clamp(1, MAX_SYNC_SNAPSHOT_LIMIT);
        let sql = format!(
            "SELECT DISTINCT t.id
             FROM territories t
             WHERE t.level = 'municipality'
               AND NOT EXISTS (SELECT 1 FROM territory_stoch_snapshots s WHERE s.territory_id = t.id)
               AND (
                   EXISTS (SELECT 1 FROM territory_data_provenance p WHERE p.territory_id = t.id AND p.status = 'ingested')
                   OR EXISTS (SELECT 1 FROM public_contracts pc WHERE pc.territory_id = t.id)
                   OR EXISTS (SELECT 1 FROM algedonic_signals s WHERE s.territory_id = t.id)
               )
             ORDER BY t.id ASC LIMIT {limit}"
        );
        let rows = db.query_rows_async(&sql, &[]).await?;
        let mut ids = Vec::with_capacity(rows.len());
        for r in &rows {
            ids.push(r.get_string(0)?);
        }
        if db.is_postgres() {
            #[cfg(feature = "postgres")]
            if let Some(pool) = db.pg_pool()
                && !db.is_read_only()
            {
                let pg_store = PostgresCivicStore::from_pool(pool.clone(), false);
                for tid in &ids {
                    pg_store.refresh_territory_snapshot(tid).await?;
                }
            }
        } else {
            #[cfg(feature = "sqlite")]
            {
                let db_clone = db.clone();
                tokio::task::spawn_blocking(move || -> StoreResult<()> {
                    db_clone.with_sqlite_conn(|conn| {
                        refresh_territory_stoch_snapshots_batch(conn, &ids)?;
                        Ok(())
                    })
                })
                .await
                .map_err(|e| StoreError::BadRequest(format!("Erro ao atualizar snapshots: {e}")))??;
            }
            #[cfg(not(feature = "sqlite"))]
            {
                let _ = ids;
                return Err(StoreError::BadRequest(String::from(
                    "Backend SQLite requer --features sqlite.",
                )));
            }
        }
    }
    Ok(())
}

/// Sincroniza integralmente o Lakehouse local (Bronze CAS, Silver/Gold Iceberg + Parquet,
/// PMTiles v3 e Índice Vetorial Híbrido sanitizado) a partir de [`CivicSqlDb`] (SQLite ou PostgreSQL).
pub async fn sync_lakehouse_from_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    lakehouse_dir: Option<&Path>,
) -> StoreResult<LakehouseSyncReport> {
    let target_dir = lakehouse_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_lakehouse_dir(Path::new("data/capiba_brasil.db")));
    let embedder = build_embedder_from_env();
    sync_lakehouse_from_db_with_embedder(db, static_dir, &target_dir, None, embedder.as_ref())
        .await
}

/// Sincroniza integralmente o Lakehouse local (Bronze CAS, Silver/Gold Iceberg + Parquet,
/// PMTiles v3 e Índice Vetorial Híbrido sanitizado) usando o embedder configurado no ambiente
/// ou [`DeterministicHashEmbedder`] determinístico por padrão.
#[cfg(feature = "sqlite")]
pub async fn sync_lakehouse(
    db_path: &Path,
    static_dir: &Path,
    lakehouse_dir: Option<&Path>,
) -> StoreResult<LakehouseSyncReport> {
    let target_dir = lakehouse_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_lakehouse_dir(db_path));
    let embedder = build_embedder_from_env();
    sync_lakehouse_with_embedder(db_path, static_dir, &target_dir, embedder.as_ref()).await
}

/// Sincroniza integralmente o Lakehouse local utilizando um [`EmbeddingPort`] explícito.
#[cfg(feature = "sqlite")]
pub async fn sync_lakehouse_with_embedder(
    db_path: &Path,
    static_dir: &Path,
    lakehouse_dir: &Path,
    embedder: &dyn EmbeddingPort,
) -> StoreResult<LakehouseSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    let geojson_cache = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("geojson-cache"));
    sync_lakehouse_from_db_with_embedder(
        &db,
        static_dir,
        lakehouse_dir,
        geojson_cache.as_deref(),
        embedder,
    )
    .await
}

/// Sincroniza integralmente o Lakehouse local a partir de [`CivicSqlDb`] utilizando um
/// [`EmbeddingPort`] explícito.
pub async fn sync_lakehouse_from_db_with_embedder(
    db: &CivicSqlDb,
    static_dir: &Path,
    lakehouse_dir: &Path,
    geojson_cache_dir: Option<&Path>,
    embedder: &dyn EmbeddingPort,
) -> StoreResult<LakehouseSyncReport> {
    ensure_snapshots_populated(db).await?;

    let lakehouse = CapibaLakehouse::open_from_env(lakehouse_dir.to_path_buf())
        .map_err(|e| StoreError::BadRequest(e.to_string()))?;
    let now = utc_now_iso();

    // -------------------------------------------------------------------------
    // 1. Camada Bronze CAS (metadados/snapshots imutáveis endereçados por SHA-256)
    // -------------------------------------------------------------------------
    let mut bronze_written = 0usize;
    let mut bronze_sha_by_axis: HashMap<String, String> = HashMap::new();
    type ProvTuple = (String, String, Option<i32>, bool);
    let mut prov_by_tid: HashMap<String, Vec<ProvTuple>> = HashMap::new();

    {
        struct ProvRow {
            tid: String,
            axis: String,
            src: String,
            label: String,
            status: String,
            yr: Option<i32>,
            cnt: i64,
            psha: String,
            chk: String,
            is_truncated: bool,
        }
        let raw_rows = db
            .query_rows_async(
                "SELECT territory_id, axis_code, source_code, source_label, status,
                        reference_year, records_count, COALESCE(payload_sha256, ''), checked_at,
                        COALESCE(is_truncated, 0)
                 FROM territory_data_provenance
                 ORDER BY axis_code ASC, source_code ASC, territory_id ASC",
                &[],
            )
            .await?;
        let mut rows = Vec::with_capacity(raw_rows.len());
        for r in &raw_rows {
            let tid = r.get_string(0)?;
            let src = r.get_string(2)?;
            let status = r.get_string(4)?;
            let yr = r.get_opt_i32(5)?;
            let is_truncated = r.get_i64(9)? != 0;
            prov_by_tid
                .entry(tid.clone())
                .or_default()
                .push((src.clone(), status.clone(), yr, is_truncated));
            rows.push(ProvRow {
                tid,
                axis: r.get_string(1)?,
                src,
                label: r.get_string(3)?,
                status,
                yr,
                cnt: r.get_i64(6)?,
                psha: r.get_string(7)?,
                chk: r.get_string(8)?,
                is_truncated,
            });
        }

        let mut grouped: BTreeMap<(String, String), Vec<Value>> = BTreeMap::new();
        for row in rows {
            grouped.entry((row.axis, row.src)).or_default().push(json!({
                "territory_id": row.tid,
                "source_label": row.label,
                "status": row.status,
                "reference_year": row.yr,
                "records_count": row.cnt,
                "payload_sha256": row.psha,
                "checked_at": row.chk,
                "is_truncated": row.is_truncated,
            }));
        }
        for ((axis, src), items) in grouped {
            let payload = serde_json::to_vec(&json!({
                "axis": axis,
                "source_code": src,
                "records": items,
            }))
            .map_err(|e| StoreError::BadRequest(format!("Erro JSON Bronze provenance: {e}")))?;
            let obj = lakehouse
                .bronze
                .put_immutable_sync(&axis, &src, &payload)
                .map_err(map_lk_err)?;
            bronze_written += 1;
            bronze_sha_by_axis.entry(axis).or_insert(obj.sha256_hex);
        }
    }

    // Snapshot Bronze consolidado de territórios + snapshots estocológicos
    let snap_bronze_sha = {
        let raw_rows = db
            .query_rows_async(
                "SELECT t.id, t.name, t.level, s.level1_packed_byte, s.reputation_verdict,
                        s.leontief_floor_ppm, s.s_epi_ppm, s.s_vital_ppm, s.s_gov_ppm
                 FROM territories t
                 LEFT JOIN territory_stoch_snapshots s ON s.territory_id = t.id
                 WHERE s.territory_id IS NOT NULL
                    OR EXISTS (SELECT 1 FROM territory_indicators ti WHERE ti.territory_id = t.id)
                 ORDER BY t.id ASC",
                &[],
            )
            .await?;
        let mut rows = Vec::with_capacity(raw_rows.len());
        for r in &raw_rows {
            rows.push(json!({
                "territory_id": r.get_string(0)?,
                "name": r.get_string(1)?,
                "level": r.get_string(2)?,
                "level1_packed_byte": r.get_opt_i64(3)?,
                "verdict": r.get_opt_string(4)?,
                "leontief_floor_ppm": r.get_opt_i64(5)?,
                "s_epi_ppm": r.get_opt_i64(6)?,
                "s_vital_ppm": r.get_opt_i64(7)?,
                "s_gov_ppm": r.get_opt_i64(8)?,
            }));
        }
        let payload = serde_json::to_vec(&json!({
            "kind": "territories_stoch_snapshots",
            "rows": rows,
        }))
        .map_err(|e| StoreError::BadRequest(format!("Erro JSON Bronze snapshots: {e}")))?;
        let obj = lakehouse
            .bronze
            .put_immutable_sync("A", "territories_stoch_snapshots", &payload)
            .map_err(map_lk_err)?;
        bronze_written += 1;
        obj.sha256_hex
    };

    // -------------------------------------------------------------------------
    // 2. Camadas Silver & Gold (Iceberg v2 + Apache Parquet zero-float)
    // -------------------------------------------------------------------------
    let mut silver_rows_written = 0usize;
    let mut parquet_files_written = 0usize;

    // 2.0 Pré-carrega LOA e indicadores por (território, ano) para multi-ano, reserva real e Theta externo (`DEC-024`, `DEC-039(b)`)
    let loa_raw_rows = db
        .query_rows_async(
            "SELECT b.territory_id, t.parent_id, t.metadata_json, b.fiscal_year, b.updated_at,
                    b.authorized_cents, b.committed_cents, b.liquidated_cents, b.paid_cents,
                    COALESCE(b.budget_basis, 'dca_committed'), COALESCE(b.loa_function_code, b.policy_domain_code),
                    COALESCE(b.is_provisional, 0)
             FROM budget_execution_loa b
             JOIN territories t ON t.id = b.territory_id
             ORDER BY b.territory_id ASC, b.fiscal_year ASC, b.policy_domain_code ASC",
            &[],
        )
        .await?;
    // `(auth_total, comm_total, eff_paid_total, loa_auth_only, loa_comm_only, has_loa_authorized_basis, any_provisional, has_measured_exec)`
    type LoaYearAgg = (i64, i64, i64, i64, i64, bool, bool, bool);
    let mut loa_by_tid_year: BTreeMap<(String, i32), LoaYearAgg> = BTreeMap::new();
    let mut loa_funcs_by_tid_year: BTreeMap<(String, i32), Vec<LoaFunctionExecution>> =
        BTreeMap::new();
    let mut loa_updated_at_by_tid_year: BTreeMap<(String, i32), String> = BTreeMap::new();
    let mut latest_loa_auth_by_tid: BTreeMap<String, (i32, i64)> = BTreeMap::new();
    for r in &loa_raw_rows {
        let tid = r.get_string(0)?;
        let yr = r.get_i32(3)?;
        let upd = r.get_opt_string(4)?.unwrap_or_default();
        if !upd.trim().is_empty() {
            loa_updated_at_by_tid_year
                .entry((tid.clone(), yr))
                .and_modify(|cur| {
                    if upd.as_str() > cur.as_str() {
                        *cur = upd.clone();
                    }
                })
                .or_insert(upd);
        }
        let auth = r.get_i64(5)?;
        let comm = r.get_i64(6)?;
        let liq = r.get_i64(7)?;
        let paid = r.get_i64(8)?;
        let basis = r.get_string(9)?;
        let fn_code = r.get_string(10)?;
        let is_prov = r.get_i64(11)? != 0;
        let e = loa_by_tid_year
            .entry((tid.clone(), yr))
            .or_insert((0, 0, 0, 0, 0, false, false, false));
        e.6 |= is_prov;
        if basis == "loa_authorized" && paid <= 0 && liq <= 0 {
            e.5 = true;
            continue;
        }
        let (eff_paid, eff_basis) =
            capiba_store::official_index::effective_loa_row_execution(&basis, paid, liq);
        e.0 = e.0.saturating_add(auth.max(0));
        e.1 = e.1.saturating_add(comm.max(0));
        e.2 = e.2.saturating_add(eff_paid.max(0));
        if eff_basis != "dca_committed" {
            e.3 = e.3.saturating_add(auth.max(0));
            e.4 = e.4.saturating_add(comm.max(0));
            e.5 = true;
        }
        e.7 |= paid > 0 || liq > 0;
        loa_funcs_by_tid_year
            .entry((tid.clone(), yr))
            .or_default()
            .push(LoaFunctionExecution {
                is_vital: capiba_store::official_index::is_vital_loa_function(&fn_code),
                code: fn_code,
                authorized_cents: auth.max(0),
                paid_cents: eff_paid.max(0),
            });
    }
    for ((tid, yr), &(auth, _, _, _, _, _, _, _)) in &loa_by_tid_year {
        latest_loa_auth_by_tid
            .entry(tid.clone())
            .and_modify(|cur| {
                if *yr > cur.0 {
                    *cur = (*yr, auth);
                }
            })
            .or_insert((*yr, auth));
    }

    let sync_now_iso = utc_now_iso();
    let ensure_recorded_at = |raw: &str, ev_yr: i32| -> String {
        if ev_yr > 0 && parse_year_prefix(raw) < ev_yr {
            sync_now_iso.clone()
        } else {
            raw.to_owned()
        }
    };

    let has_ind_codd_tag = db
        .query_rows_async("SELECT codd_tag FROM territory_indicators LIMIT 1", &[])
        .await
        .is_ok();
    let ind_sql = if has_ind_codd_tag {
        "SELECT ti.territory_id, t.parent_id, t.metadata_json, t.level, ti.reference_year,
                ti.metric_key, ti.metric_value_x10000, ti.unit, ti.source_name,
                COALESCE(ti.is_provisional, 0), ti.reference_period, COALESCE(ti.updated_at, ''),
                COALESCE(ti.codd_tag, 0)
         FROM territory_indicators ti
         JOIN territories t ON t.id = ti.territory_id
         ORDER BY ti.territory_id ASC, ti.reference_year ASC, COALESCE(ti.updated_at, '') ASC, ti.metric_key ASC"
    } else {
        "SELECT ti.territory_id, t.parent_id, t.metadata_json, t.level, ti.reference_year,
                ti.metric_key, ti.metric_value_x10000, ti.unit, ti.source_name,
                COALESCE(ti.is_provisional, 0), ti.reference_period, COALESCE(ti.updated_at, ''),
                0
         FROM territory_indicators ti
         JOIN territories t ON t.id = ti.territory_id
         ORDER BY ti.territory_id ASC, ti.reference_year ASC, COALESCE(ti.updated_at, '') ASC, ti.metric_key ASC"
    };
    let raw_ind_rows = db.query_rows_async(ind_sql, &[]).await?;
    let mut silver_metric_rows: Vec<SilverTerritoryMetricRow> = Vec::with_capacity(raw_ind_rows.len());
    type YearMetricItem = (String, i64, bool, Option<String>, u8);
    let mut ind_by_tid_year: BTreeMap<(String, i32), Vec<YearMetricItem>> = BTreeMap::new();
    let mut ind_updated_at_by_tid_year: BTreeMap<(String, i32), String> = BTreeMap::new();
    // Estritamente municípios (`t.level == "municipality"`), deduplicado por `territory_id` (`@cross-verifier` P1-3).
    let mut uf_saneamento_by_year: HashMap<(String, i32), BTreeMap<String, i64>> = HashMap::new();
    type UfMunPopMortKey = (String, i32, String);
    type PopMortPair = (Option<i64>, Option<i64>);
    let mut uf_mun_pop_mort_by_year: HashMap<UfMunPopMortKey, PopMortPair> = HashMap::new();
    let mut latest_pop_by_tid: HashMap<String, (i32, i64)> = HashMap::new();
    for r in raw_ind_rows {
        let tid = r.get_string(0)?;
        let pid = r.get_opt_string(1)?;
        let meta = r.get_opt_string(2)?;
        let level = r.get_string(3)?;
        let yr = r.get_i32(4)?;
        let key = r.get_string(5)?;
        let val_x10000 = r.get_i64(6)?;
        let unit = r.get_string(7)?;
        let src = r.get_string(8)?;
        let is_prov = r.get_i64(9)? != 0;
        let ref_per = r.get_opt_string(10)?;
        let updated_at = r.get_string(11)?;
        let codd_tag = u8::try_from(r.get_i64(12)?.clamp(0, 3)).unwrap_or(0);
        if !updated_at.trim().is_empty() {
            ind_updated_at_by_tid_year
                .entry((tid.clone(), yr))
                .and_modify(|cur| {
                    if updated_at.as_str() > cur.as_str() {
                        *cur = updated_at.clone();
                    }
                })
                .or_insert(updated_at);
        }
        let uf = extract_uf(&tid, pid.as_deref(), None, meta.as_deref());
        if codd_tag == 0 && level == "municipality" && key == "saneamento_adequado_pct" && val_x10000 >= 0 {
            uf_saneamento_by_year
                .entry((uf.clone(), yr))
                .or_default()
                .insert(tid.clone(), val_x10000);
        }
        if codd_tag == 0 && level == "municipality" {
            if key == "populacao_total" && val_x10000 > 0 {
                let entry = uf_mun_pop_mort_by_year
                    .entry((uf.clone(), yr, tid.clone()))
                    .or_insert((None, None));
                entry.0 = Some((val_x10000 + 5_000) / 10_000);
            } else if key == "taxa_mortalidade_infantil" && val_x10000 >= 0 {
                let entry = uf_mun_pop_mort_by_year
                    .entry((uf.clone(), yr, tid.clone()))
                    .or_insert((None, None));
                entry.1 = Some(val_x10000);
            }
        }
        if codd_tag == 0 && key == "populacao_total" && val_x10000 > 0 {
            let pop = (val_x10000 + 5_000) / 10_000;
            latest_pop_by_tid
                .entry(tid.clone())
                .and_modify(|cur| {
                    if yr >= cur.0 {
                        *cur = (yr, pop);
                    }
                })
                .or_insert((yr, pop));
        }
        ind_by_tid_year.entry((tid.clone(), yr)).or_default().push((
            key.clone(),
            val_x10000,
            is_prov,
            ref_per.clone(),
            codd_tag,
        ));
        if codd_tag == 0 {
            silver_metric_rows.push(SilverTerritoryMetricRow {
                uf,
                territory_id: tid,
                valid_year: yr,
                metric_key: key,
                metric_value_x10000: val_x10000,
                unit,
                source_name: src,
                is_provisional: is_prov,
                reference_period: ref_per,
            });
        }
    }

    // 2a. Silver: OfficialIndicators multi-ano (sem theta=leontief_floor e sem reserve=v_struct/v_op)
    let official_rows: Vec<SilverRow> = {
        let raw_rows = db
            .query_rows_async(
                "SELECT t.id, t.parent_id, t.metadata_json, s.uf_code,
                        s.s_epi_ppm, s.s_vital_ppm, s.s_gov_ppm,
                        COALESCE(s.critical_vital_alert, 0),
                        COALESCE(t.created_at, ''),
                        COALESCE(
                            (SELECT MAX(ti.reference_year) FROM territory_indicators ti WHERE ti.territory_id = t.id),
                            (SELECT MAX(p.reference_year) FROM territory_data_provenance p WHERE p.territory_id = t.id),
                            2025
                        ) AS ref_year,
                        s.territory_id IS NOT NULL AS has_snapshot,
                        t.ibge_code
                 FROM territories t
                 LEFT JOIN territory_stoch_snapshots s ON s.territory_id = t.id
                 WHERE s.territory_id IS NOT NULL
                    OR EXISTS (SELECT 1 FROM territory_indicators ti WHERE ti.territory_id = t.id)
                    OR EXISTS (SELECT 1 FROM territory_data_provenance p WHERE p.territory_id = t.id AND p.status = 'ingested')
                 ORDER BY t.id ASC",
                &[],
            )
            .await?;

        let raw_terr_parents = db
            .query_rows_async("SELECT id, parent_id FROM territories", &[])
            .await?;
        let mut parent_by_tid: HashMap<String, Option<String>> =
            HashMap::with_capacity(raw_terr_parents.len());
        for r in &raw_terr_parents {
            parent_by_tid.insert(r.get_string(0)?, r.get_opt_string(1)?);
        }
        let active_fac_filter = if let Ok(cols) = db
            .query_rows_async(
                "SELECT 1 FROM pragma_table_info('public_facilities') WHERE name = 'metadata_json' LIMIT 1",
                &[],
            )
            .await
        {
            if cols.is_empty() {
                "1=1"
            } else {
                "(facility_type NOT IN ('school', 'daycare') OR COALESCE(CASE WHEN json_valid(metadata_json) THEN json_extract(metadata_json, '$.operational_status') END, 'ativa') NOT IN ('paralisada', 'extinta'))"
            }
        } else {
            let pg_has_meta = db
                .query_rows_async(
                    "SELECT 1 FROM information_schema.columns WHERE table_name = 'public_facilities' AND column_name = 'metadata_json' LIMIT 1",
                    &[],
                )
                .await
                .is_ok_and(|r| !r.is_empty());
            if pg_has_meta {
                "(facility_type NOT IN ('school', 'daycare') OR COALESCE(CASE WHEN metadata_json ~ '^\\s*\\{' THEN (metadata_json::jsonb ->> 'operational_status') END, 'ativa') NOT IN ('paralisada', 'extinta'))"
            } else {
                "1=1"
            }
        };
        let fac_sql = format!(
            "SELECT territory_id,
                    COALESCE(SUM(CASE WHEN facility_type IN ('ubs', 'caps', 'hospital_or_upa') THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN facility_type IN ('school', 'daycare') THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN facility_type IN ('cultural_space', 'sports_space') THEN 1 ELSE 0 END), 0)
             FROM public_facilities
             WHERE {active_fac_filter}
             GROUP BY territory_id"
        );
        let raw_fac_rows = db.query_rows_async(&fac_sql, &[]).await?;
        let mut fac_counts_by_tid: HashMap<String, (i64, i64, i64)> = HashMap::new();
        for r in &raw_fac_rows {
            let ftid = r.get_string(0)?;
            let dc = r.get_i64(1)?;
            let ds = r.get_i64(2)?;
            let dcult = r.get_i64(3)?;
            if dc == 0 && ds == 0 && dcult == 0 {
                continue;
            }
            let mut cur_opt = Some(ftid);
            let mut visited: HashSet<String> = HashSet::new();
            for _ in 0..16 {
                let Some(cur) = cur_opt.take() else {
                    break;
                };
                if !visited.insert(cur.clone()) {
                    break;
                }
                let entry = fac_counts_by_tid.entry(cur.clone()).or_insert((0, 0, 0));
                entry.0 = entry.0.saturating_add(dc);
                entry.1 = entry.1.saturating_add(ds);
                entry.2 = entry.2.saturating_add(dcult);
                cur_opt = parent_by_tid.get(&cur).and_then(|p| p.clone());
            }
        }

        let is_triad_metric = |k: &str| -> bool {
            matches!(
                k,
                "ideb_anos_iniciais"
                    | "ideb_anos_finais"
                    | "meta_ideb_anos_iniciais"
                    | "meta_ideb_anos_finais"
                    | "taxa_mortalidade_infantil"
                    | "saneamento_adequado_pct"
                    | "taxa_alfabetizacao_pct"
            )
        };

        let max_carry_forward_years = |metric_key: &str| -> i32 {
            if metric_key.starts_with("focos_queimada_")
                || metric_key.starts_with("queimadas_")
                || metric_key.starts_with("s2id_")
            {
                1
            } else {
                3
            }
        };

        let compute_external_theta = |tid: &str, uf: &str, yr: i32| -> (Option<i64>, Option<String>) {
            // Busca indicador climático/queimadas as-of dentro da janela finita `max_carry_forward_years`
            // preservando o pior choque no intervalo via `.min(...)` (`DEC-111`, `DEC-127`).
            let mut explicit_theta: Option<i64> = None;
            for ((t, y), items) in
                ind_by_tid_year.range((tid.to_owned(), yr.saturating_sub(3))..=(tid.to_owned(), yr))
            {
                if t != tid {
                    continue;
                }
                for (k, v, _, _, codd_tag) in items {
                    if *codd_tag != 0 || *v < 0 || yr.saturating_sub(*y) > max_carry_forward_years(k) {
                        continue;
                    }
                    let cand = if k == "focos_queimada_anomalia_ppm" {
                        let anom_ppm = (v / 10_000).clamp(0, 1_000_000);
                        Some(1_000_000 - anom_ppm)
                    } else if matches!(
                        k.as_str(),
                        "queimadas_anomalia_pct" | "inpe_queimadas_anomalia_pct"
                    ) {
                        let anom_ppm = (*v).clamp(0, 1_000_000);
                        Some(1_000_000 - anom_ppm)
                    } else if matches!(
                        k.as_str(),
                        "queimadas_risco_fogo_medio"
                            | "queimadas_risco_fogo_multisat_medio"
                            | "queimadas_risco_fogo_pico_anual"
                            | "queimadas_risco_fogo_multisat_pico_anual"
                    ) {
                        // `ipea_inpe.rs` grava `indice_0_1` em escala `x10000` -> `v * 100` ppm.
                        let risk_ppm = (v.saturating_mul(100)).clamp(0, 1_000_000);
                        Some(1_000_000 - risk_ppm)
                    } else {
                        None
                    };
                    if let Some(c) = cand {
                        explicit_theta = Some(explicit_theta.map_or(c, |cur| cur.min(c)));
                    }
                }
            }
            if explicit_theta.is_some() {
                return (explicit_theta, Some(String::from("direct_environmental")));
            }
            for src_yr in (yr.saturating_sub(3)..=yr).rev() {
                if let Some(peers) = uf_saneamento_by_year.get(&(uf.to_owned(), src_yr)) {
                    let mut vals: Vec<i64> = peers
                        .iter()
                        .filter(|(other_tid, _)| other_tid.as_str() != tid)
                        .map(|(_, v)| (*v).clamp(0, 1_000_000))
                        .collect();
                    if vals.len() >= 3 {
                        vals.sort_unstable();
                        let mid = vals.len() / 2;
                        let med = if vals.len() % 2 == 1 {
                            vals[mid]
                        } else {
                            (vals[mid - 1] + vals[mid]) / 2
                        };
                        let tag = if src_yr == yr {
                            String::from("uf_sanitation_proxy")
                        } else {
                            format!("uf_sanitation_proxy_as_of_{src_yr}")
                        };
                        return (Some(med), Some(tag));
                    }
                }
            }
            (None, None)
        };

        struct YearAxesComputed {
            s_epi_ppm: Option<i64>,
            s_vital_ppm: Option<i64>,
            s_gov_ppm: Option<i64>,
            s_epi_missing_tag: u8,
            s_vital_missing_tag: u8,
            s_gov_missing_tag: u8,
            any_prov: bool,
            ref_period: Option<String>,
            pop_n: Option<i64>,
            n_obs: i64,
            reserve_brl: Option<i64>,
        }
        let mut cir_groups_by_mun: HashMap<String, Vec<String>> = HashMap::new();
        let mut muns_by_cir_group: HashMap<String, Vec<String>> = HashMap::new();
        let cir_link_rows = db
            .query_rows_async(
                "SELECT DISTINCT tc.ancestor_id, tc.descendant_id
                 FROM territory_closure tc
                 LEFT JOIN territory_meshes tm ON tm.mesh_id = tc.mesh_id
                 JOIN territories desc_t ON desc_t.id = tc.descendant_id
                 WHERE tc.depth >= 1
                   AND (tc.mesh_id = 'sus_cir' OR tm.mesh_kind = 'sus_cir')
                   AND tc.ancestor_id != tc.descendant_id
                   AND desc_t.level = 'municipality'
                 UNION
                 SELECT DISTINCT m.parent_territory_id, m.child_territory_id
                 FROM territory_memberships m
                 LEFT JOIN territory_meshes tm ON tm.mesh_id = m.mesh_id
                 JOIN territories desc_t ON desc_t.id = m.child_territory_id
                 WHERE (m.mesh_id = 'sus_cir' OR tm.mesh_kind = 'sus_cir')
                   AND m.parent_territory_id != m.child_territory_id
                   AND desc_t.level = 'municipality'",
                &[],
            )
            .await?;
        for r in &cir_link_rows {
            let cir_id = r.get_string(0)?;
            let mun_id = r.get_string(1)?;
            cir_groups_by_mun
                .entry(mun_id.clone())
                .or_default()
                .push(cir_id.clone());
            muns_by_cir_group.entry(cir_id).or_default().push(mun_id);
        }

        let latest_pop_and_beds_asof = |target_tid: &str, yr: i32| -> (Option<i64>, Option<i64>) {
            let mut m_pop: Option<i64> = None;
            let mut m_beds: Option<i64> = None;
            let mut m_beds_fallback: Option<i64> = None;
            for ((t, _), items) in
                ind_by_tid_year.range((target_tid.to_owned(), i32::MIN)..=(target_tid.to_owned(), yr))
            {
                if t != target_tid {
                    continue;
                }
                for (k, v, _, _, codd_tag) in items {
                    if *codd_tag == 0 {
                        if k == "populacao_total" && *v > 0 {
                            m_pop = Some((*v + 5_000) / 10_000);
                        } else if k == "cnes_leitos_sus" && *v >= 0 {
                            m_beds = Some((*v + 5_000) / 10_000);
                        } else if k == "leitos_sus" && *v >= 0 {
                            m_beds_fallback = Some((*v + 5_000) / 10_000);
                        }
                    } else if k == "populacao_total" {
                        m_pop = None;
                    } else if k == "cnes_leitos_sus" {
                        m_beds = None;
                    } else if k == "leitos_sus" {
                        m_beds_fallback = None;
                    }
                }
            }
            (m_pop, m_beds.or(m_beds_fallback))
        };

        // Composição as-of `y <= yr` evita falsos `Score::Missing` em fontes assíncronas reais (`@cross-verifier` P0).
        let compute_year_axes = |tid: &str, uf: &str, yr: i32| -> YearAxesComputed {
            let mut latest_by_key: BTreeMap<&str, (i64, bool, Option<&str>, i32)> = BTreeMap::new();
            let mut missing_tags_by_key: BTreeMap<&str, u8> = BTreeMap::new();
            let mut mort_rows_asof: Vec<(String, i64, i64)> = Vec::new();
            for ((t, y), items) in
                ind_by_tid_year.range((tid.to_owned(), i32::MIN)..=(tid.to_owned(), yr))
            {
                if t != tid {
                    continue;
                }
                for (k, v, is_prov, rp, codd_tag) in items {
                    if *codd_tag == 0 {
                        if *v >= 0 || k == "siconfi_rgf05_caixa_liquida_brl" {
                            latest_by_key.insert(k.as_str(), (*v, *is_prov, rp.as_deref(), *y));
                            missing_tags_by_key.remove(k.as_str());
                            if matches!(
                                k.as_str(),
                                "taxa_mortalidade_infantil"
                                    | "sinasc_nascidos_vivos"
                                    | "nascidos_vivos"
                                    | "registro_civil_nascidos_vivos"
                            ) {
                                mort_rows_asof.push((k.clone(), *v, i64::from(*y)));
                            }
                        }
                    } else {
                        latest_by_key.remove(k.as_str());
                        missing_tags_by_key.insert(k.as_str(), *codd_tag);
                    }
                }
            }
            let merge_missing_tag = |keys: &[&str]| -> u8 {
                let mut best = 1_u8;
                for k in keys {
                    if let Some(&tag) = missing_tags_by_key.get(k) {
                        if tag == 3 {
                            return 3;
                        }
                        if tag == 2 {
                            best = 2;
                        }
                    }
                }
                best
            };
            let s_epi_missing_tag = merge_missing_tag(&[
                "ideb_anos_iniciais",
                "ideb_anos_finais",
                "taxa_alfabetizacao_pct",
            ]);
            let s_vital_missing_tag = merge_missing_tag(&[
                "taxa_mortalidade_infantil",
                "saneamento_adequado_pct",
                "cnes_leitos_sus",
                "cnes_equipes_esf",
            ]);
            let s_gov_missing_tag = merge_missing_tag(&["emendas_cgu_transf_especial_pago_brl"]);

            // Prioridade para reserva líquida: SICONFI RGF-05 Caixa Líquida (assinado, permite negativo),
            // depois DCA Anexo I-AB (`caixa - passivo_circulante` no mesmo ano); NUNCA `(loa_auth - loa_comm)`.
            let rgf05_reserve_brl = latest_by_key
                .get("siconfi_rgf05_caixa_liquida_brl")
                .map(|&(v_x10k, _, _, _)| (v_x10k + v_x10k.signum() * 5_000) / 10_000);
            let dca_reserve_brl = match (
                latest_by_key.get("siconfi_dca_caixa_equivalentes_brl"),
                latest_by_key.get("siconfi_dca_passivo_circulante_brl"),
            ) {
                (Some(&(caixa_x10k, _, _, c_yr)), Some(&(passivo_x10k, _, _, p_yr)))
                    if c_yr == p_yr =>
                {
                    let diff = caixa_x10k.saturating_sub(passivo_x10k);
                    Some((diff + diff.signum() * 5_000) / 10_000)
                }
                _ => None,
            };
            let reserve_brl = rgf05_reserve_brl.or(dca_reserve_brl);
            let any_prov = latest_by_key
                .iter()
                .filter(|(k, _)| is_triad_metric(k))
                .any(|(_, (_, p, _, _))| *p);
            let ref_period = latest_by_key
                .values()
                .filter_map(|(_, _, rp, _)| *rp)
                .next_back()
                .map(str::to_owned);
            let get_tenth = |k: &str| latest_by_key.get(k).map(|(v, _, _, _)| (v + 500) / 1_000);
            let get_cent = |k: &str| latest_by_key.get(k).map(|(v, _, _, _)| (v + 50) / 100);
            let target_ai = latest_by_key
                .get("meta_ideb_anos_iniciais")
                .filter(|&&(v, _, _, _)| v >= 10_000)
                .map(|(v, _, _, _)| (v + 500) / 1_000)
                .or(Some(PNE_IDEB_EARLY_YEARS_TARGET_X10));
            let target_af = latest_by_key
                .get("meta_ideb_anos_finais")
                .filter(|&&(v, _, _, _)| v >= 10_000)
                .map(|(v, _, _, _)| (v + 500) / 1_000)
                .or(Some(PNE_IDEB_LATE_YEARS_TARGET_X10));
            let loa_exec_ppm = loa_by_tid_year
                .range((tid.to_owned(), i32::MIN)..=(tid.to_owned(), yr))
                .filter(|((t, _), _)| t == tid)
                .max_by_key(|&((_, loa_yr), &(_, _, _, _, _, _, is_prov, has_exec))| {
                    (!is_prov && has_exec, has_exec, loa_yr)
                })
                .and_then(|((t, loa_yr), &(auth, _, eff_paid, _, _, has_loa_auth, is_prov, _))| {
                    if is_prov || auth <= 0 || (has_loa_auth && eff_paid <= 0) {
                        return None;
                    }
                    let tot = i64::try_from(
                        (i128::from(eff_paid.max(0)) * 1_000_000) / i128::from(auth),
                    )
                    .unwrap_or(1_000_000)
                    .clamp(0, 1_000_000);
                    let mv = loa_funcs_by_tid_year
                        .get(&(t.clone(), *loa_yr))
                        .and_then(|fns| compute_loa_material_floor(fns).material_vital_floor_ppm);
                    Some(match mv {
                        Some(mv_ppm) => tot.min(mv_ppm),
                        None => tot,
                    })
                });
            let live_births_n = latest_by_key
                .get("sinasc_nascidos_vivos")
                .or_else(|| latest_by_key.get("nascidos_vivos"))
                .or_else(|| latest_by_key.get("registro_civil_nascidos_vivos"))
                .map(|(v, _, _, _)| (v + 5_000) / 10_000)
                .filter(|&n| n >= 0);
            let pop_n = latest_by_key
                .get("populacao_total")
                .filter(|&&(v, _, _, _)| v > 0)
                .map(|(v, _, _, _)| (v + 5_000) / 10_000);
            let pop_total_denom = pop_n.filter(|&p| p >= 100);
            let pop_youth = latest_by_key
                .get("populacao_0_17")
                .map(|(v, _, _, _)| (v + 5_000) / 10_000)
                .filter(|&p| p >= 100);

            let mut prov_status_asof: HashMap<&str, (&str, bool)> = HashMap::new();
            let mut ingested_sources: u32 = 0;
            let mut measured_zero_sources: u32 = 0;
            let mut inapplicable_sources: u32 = 0;
            let mut entity_omissions_verified: u32 = 0;
            let mut pending_connectors: u32 = 0;
            let mut unavailable_sources: u32 = 0;
            let mut truncated_audited: u32 = 0;
            if let Some(entries) = prov_by_tid.get(tid) {
                for (src, status, ref_yr, is_trunc) in entries {
                    if !ref_yr.is_none_or(|y| y <= yr) {
                        continue;
                    }
                    prov_status_asof.insert(src.as_str(), (status.as_str(), *is_trunc));
                    match status.as_str() {
                        "ingested" => {
                            ingested_sources = ingested_sources.saturating_add(1);
                            if *is_trunc {
                                truncated_audited = truncated_audited.saturating_add(1);
                            }
                        }
                        "measured_zero" => {
                            measured_zero_sources = measured_zero_sources.saturating_add(1);
                            if *is_trunc {
                                truncated_audited = truncated_audited.saturating_add(1);
                            }
                        }
                        "inapplicable" => {
                            inapplicable_sources = inapplicable_sources.saturating_add(1);
                        }
                        "entity_omission_verified" => {
                            entity_omissions_verified = entity_omissions_verified.saturating_add(1);
                        }
                        "connector_pending" => {
                            pending_connectors = pending_connectors.saturating_add(1);
                        }
                        "source_unavailable" | "unavailable" => {
                            unavailable_sources = unavailable_sources.saturating_add(1);
                        }
                        _ => {}
                    }
                }
            }
            let is_source_audited_untruncated = |src: &str| -> bool {
                prov_status_asof.get(src).is_some_and(|&(st, trunc)| {
                    matches!(st, "ingested" | "measured_zero") && !trunc
                })
            };
            let (cnes_count, school_count, cultural_count) =
                fac_counts_by_tid.get(tid).copied().unwrap_or((0, 0, 0));
            let cnes_per_100k_x100 = if let Some(pop) = pop_total_denom
                && is_source_audited_untruncated("cnes_datasus")
            {
                Some((i128::from(cnes_count.max(0)) * 10_000_000 / i128::from(pop)) as i64)
            } else {
                None
            };
            let schools_per_10k_youth_x100 = if let Some(youth) = pop_youth
                && is_source_audited_untruncated("inep_censo_escolar")
            {
                Some((i128::from(school_count.max(0)) * 1_000_000 / i128::from(youth)) as i64)
            } else {
                None
            };
            let cultural_sports_per_100k_x100 = if let Some(pop) = pop_total_denom
                && is_source_audited_untruncated("mapas_culturais")
            {
                Some((i128::from(cultural_count.max(0)) * 10_000_000 / i128::from(pop)) as i64)
            } else {
                None
            };

            let esf_teams_n = latest_by_key
                .get("cnes_equipes_esf")
                .or_else(|| latest_by_key.get("esf_equipes"))
                .or_else(|| latest_by_key.get("equipes_esf"))
                .map(|(v, _, _, _)| (v + 5_000) / 10_000)
                .filter(|&n| n >= 0);
            let sus_beds_n = latest_by_key
                .get("cnes_leitos_sus")
                .or_else(|| latest_by_key.get("leitos_sus"))
                .map(|(v, _, _, _)| (v + 5_000) / 10_000)
                .filter(|&n| n >= 0);
            let amb_hours_x10000 = latest_by_key
                .get("cnes_carga_horaria_amb_h")
                .map(|(v, _, _, _)| *v)
                .filter(|&v| v >= 0);
            let enrolled_students_basic_n = latest_by_key
                .get("inep_matriculas_basica")
                .or_else(|| latest_by_key.get("qt_mat_bas"))
                .map(|(v, _, _, _)| (v + 5_000) / 10_000)
                .filter(|&n| n >= 0);

            let esf_teams_per_10k_x100 = match (esf_teams_n, pop_n) {
                (Some(esf), Some(pop)) if pop > 0 => {
                    i64::try_from((i128::from(esf) * 1_000_000) / i128::from(pop)).ok()
                }
                _ => None,
            };
            let sus_beds_per_1k_x100 = match (sus_beds_n, pop_n) {
                (Some(beds), Some(pop)) if pop > 0 => {
                    i64::try_from((i128::from(beds) * 100_000) / i128::from(pop)).ok()
                }
                _ => None,
            };
            let cnes_ambulatory_hours_per_10k_x100 = match (amb_hours_x10000, pop_n) {
                (Some(amb), Some(pop)) if pop > 0 => {
                    i64::try_from((i128::from(amb) * 100) / i128::from(pop)).ok()
                }
                _ => None,
            };
            let enrolled_per_100_youth_x100 = match (enrolled_students_basic_n, pop_youth) {
                (Some(enr), Some(y)) if y > 0 => {
                    i64::try_from((i128::from(enr) * 10_000) / i128::from(y)).ok()
                }
                _ => None,
            };

            let small_births = live_births_n.is_some_and(|b| b < 100);
            let infant_mortality_smoothed_x100 = if small_births {
                mort_rows_asof.sort_by_key(|a| std::cmp::Reverse(a.2));
                let series =
                    capiba_store::official_index::extract_mortality_multiyear_series(&mort_rows_asof);
                let peer_prior = if series.len() >= 3 {
                    let peers: Vec<(Option<i64>, i64)> = uf_mun_pop_mort_by_year
                        .iter()
                        .filter_map(|((p_uf, p_yr, p_tid), &(p_pop, p_mort))| {
                            (p_uf == uf && *p_yr <= yr && p_tid != tid)
                                .then_some(p_mort.map(|m| (p_pop, m)))
                                .flatten()
                        })
                        .collect();
                    capiba_store::official_index::select_peer_mortality_prior_x100(pop_n, &peers)
                } else {
                    None
                };
                capiba_store::official_index::empirical_bayes_infant_mortality_x100(
                    &series,
                    peer_prior,
                    100,
                )
            } else {
                None
            };

            let siconfi_loa_delayed_small_mun = pop_n.is_some_and(|p| p < 20_000)
                && prov_status_asof.get("siconfi_loa").is_some_and(|&(st, _)| {
                    matches!(
                        st,
                        "source_unavailable" | "unavailable" | "entity_omission_verified"
                    )
                });
            let capacity_constrained_gaps = u32::from(siconfi_loa_delayed_small_mun);

            let pncp_transparency_ppm =
                is_source_audited_untruncated("pncp_contracts").then_some(1_000_000);
            let audited_ok_total = ingested_sources
                .saturating_add(measured_zero_sources)
                .saturating_add(inapplicable_sources);
            let audited_ok = audited_ok_total.saturating_sub(truncated_audited);
            // Parity with `official_index.rs`: include truncated + unavailable portals in `prov_denom`.
            let prov_denom = audited_ok_total
                .saturating_add(entity_omissions_verified)
                .saturating_add(unavailable_sources);
            let official_provenance_coverage_ppm = if prov_denom >= 3 {
                Some((i64::from(audited_ok).saturating_mul(1_000_000)) / i64::from(prov_denom))
            } else {
                None
            };
            let has_loa_ingested = u32::from(loa_exec_ppm.is_some());
            let cir_ctx = if let Some(cir_ids) = cir_groups_by_mun.get(tid) {
                let mut best_cir_beds_per_1k_x100: Option<i64> = None;
                for cir_id in cir_ids {
                    let mut cir_beds_sum = 0_i64;
                    let mut cir_pop_sum = 0_i64;
                    let mut other_or_cir_reported_beds = false;
                    if let Some(members) = muns_by_cir_group.get(cir_id) {
                        for m_tid in members {
                            let (m_pop, m_beds) = latest_pop_and_beds_asof(m_tid, yr);
                            if let Some(p) = m_pop.filter(|&p| p > 0) {
                                cir_pop_sum = cir_pop_sum.saturating_add(p);
                            }
                            if let Some(b) = m_beds {
                                cir_beds_sum = cir_beds_sum.saturating_add(b);
                                if m_tid != tid {
                                    other_or_cir_reported_beds = true;
                                }
                            }
                        }
                    }
                    if (!other_or_cir_reported_beds && cir_beds_sum == 0) || cir_pop_sum <= 0 {
                        let (c_pop, c_beds) = latest_pop_and_beds_asof(cir_id, yr);
                        if !other_or_cir_reported_beds
                            && cir_beds_sum == 0
                            && let Some(b) = c_beds
                        {
                            cir_beds_sum = b;
                            other_or_cir_reported_beds = true;
                        }
                        if cir_pop_sum <= 0
                            && let Some(p) = c_pop.filter(|&p| p > 0)
                        {
                            cir_pop_sum = p;
                        }
                    }
                    if (cir_beds_sum > 0 || other_or_cir_reported_beds)
                        && cir_pop_sum > 0
                        && let Ok(rate_x100) = i64::try_from(
                            (i128::from(cir_beds_sum) * 100_000) / i128::from(cir_pop_sum),
                        )
                    {
                        best_cir_beds_per_1k_x100 = Some(
                            best_cir_beds_per_1k_x100.map_or(rate_x100, |prev| prev.max(rate_x100)),
                        );
                    }
                }
                SusCirHospitalContext {
                    population_total: pop_n,
                    sus_cir_pactuated: !cir_ids.is_empty(),
                    cir_sus_beds_per_1k_x100: best_cir_beds_per_1k_x100,
                }
            } else {
                SusCirHospitalContext {
                    population_total: pop_n,
                    sus_cir_pactuated: false,
                    cir_sus_beds_per_1k_x100: None,
                }
            };
            let score = compute_official_outcome_index_with_cir(
                &OfficialOutcomeInput {
                    ideb_anos_iniciais_x10: get_tenth("ideb_anos_iniciais"),
                    ideb_anos_finais_x10: get_tenth("ideb_anos_finais"),
                    ideb_anos_iniciais_target_x10: target_ai,
                    ideb_anos_finais_target_x10: target_af,
                    infant_mortality_x100: get_cent("taxa_mortalidade_infantil"),
                    infant_mortality_smoothed_x100,
                    small_live_births_lt_100: small_births,
                    sanitation_pct_x10: get_tenth("saneamento_adequado_pct"),
                    literacy_pct_x10: get_tenth("taxa_alfabetizacao_pct"),
                    loa_execution_ppm: loa_exec_ppm,
                    cnes_per_100k_x100,
                    esf_teams_per_10k_x100,
                    sus_beds_per_1k_x100,
                    cnes_ambulatory_hours_per_10k_x100,
                    schools_per_10k_youth_x100,
                    enrolled_per_100_youth_x100,
                    official_provenance_coverage_ppm,
                    pncp_transparency_ppm,
                    cultural_sports_per_100k_x100,
                    ingested_sources: ingested_sources.max(has_loa_ingested),
                    entity_omissions_verified,
                    pending_connectors,
                    unavailable_sources,
                    measured_zero_sources,
                    inapplicable_sources,
                    capacity_constrained_gaps,
                },
                &cir_ctx,
            );
            YearAxesComputed {
                s_epi_ppm: score.s_epi_ppm,
                s_vital_ppm: score.s_vital_ppm,
                s_gov_ppm: score.s_gov_ppm,
                s_epi_missing_tag,
                s_vital_missing_tag,
                s_gov_missing_tag,
                any_prov,
                ref_period,
                pop_n,
                n_obs: latest_by_key.len() as i64,
                reserve_brl,
            }
        };

        let mut out = Vec::with_capacity(raw_rows.len());
        for r in &raw_rows {
            let tid = r.get_string(0)?;
            let parent_id = r.get_opt_string(1)?;
            let meta_json = r.get_opt_string(2)?;
            let uf_opt = r.get_opt_string(3)?;
            let snap_epi = r.get_opt_i64(4)?;
            let snap_vital = r.get_opt_i64(5)?;
            let snap_gov = r.get_opt_i64(6)?;
            let _snap_critical = r.get_i64(7)? != 0;
            let fallback_created_at = r.get_string(8)?;
            let default_latest_yr = r.get_i32(9)?;
            let has_snapshot = r.get_i64(10)? != 0;
            let ibge_opt = r.get_opt_string(11)?;
            let ibge7_clean = ibge_opt
                .as_deref()
                .map(digits_only)
                .filter(|s| s.len() == 7);

            let uf = extract_uf(
                &tid,
                parent_id.as_deref(),
                uf_opt.as_deref(),
                meta_json.as_deref(),
            );
            let mut years: BTreeSet<i32> = BTreeSet::new();
            for ((t, yr), items) in
                ind_by_tid_year.range((tid.clone(), i32::MIN)..=(tid.clone(), i32::MAX))
            {
                if t == &tid && items.iter().any(|(k, _, _, _, _)| is_triad_metric(k)) {
                    years.insert(*yr);
                }
            }
            for ((t, yr), &(_, _, _, _, _, _, is_prov, has_exec)) in &loa_by_tid_year {
                if t == &tid && !is_prov && has_exec {
                    years.insert(*yr);
                }
            }
            if has_snapshot {
                years.insert(default_latest_yr);
            }
            if years.is_empty() {
                years.insert(default_latest_yr);
            }
            let latest_yr = *years.iter().next_back().unwrap_or(&default_latest_yr);

            let to_cell = |v: Option<i64>, missing_tag: u8| CoddMetricCell {
                value_i64: v,
                codd_tag: if v.is_some() { 0 } else { missing_tag },
            };

            for yr in years {
                let raw_recorded_at = ind_updated_at_by_tid_year
                    .get(&(tid.clone(), yr))
                    .or_else(|| loa_updated_at_by_tid_year.get(&(tid.clone(), yr)))
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(fallback_created_at.as_str());
                let year_recorded_at = ensure_recorded_at(raw_recorded_at, yr);
                let is_pre_emanc = ibge7_clean
                    .as_deref()
                    .is_some_and(|ibge7| is_pre_emancipation_for_ibge(ibge7, i64::from(yr)));
                if is_pre_emanc {
                    let not_askable = CoddMetricCell::from_codd(CoddValue::NotAskable);
                    out.push(SilverRow::OfficialIndicator {
                        territory_id: tid.clone(),
                        uf: uf.clone(),
                        valid_year: yr,
                        recorded_at: year_recorded_at,
                        s_epi_ppm: not_askable,
                        s_vital_ppm: not_askable,
                        s_gov_ppm: not_askable,
                        theta_basin_ppm: not_askable,
                        reserve_i64: 0,
                        reserve_known: false,
                        is_provisional: false,
                        reference_period: None,
                        population_n: None,
                        n_obs: 0,
                        absorbed: false,
                        theta_basin_source: None,
                        source_payload_sha256: snap_bronze_sha.clone(),
                    });
                    continue;
                }
                let axes = compute_year_axes(&tid, &uf, yr);
                let (s_epi, s_vital, s_gov) = if yr == latest_yr && has_snapshot {
                    (
                        axes.s_epi_ppm.or(snap_epi),
                        axes.s_vital_ppm.or(snap_vital),
                        axes.s_gov_ppm.or(snap_gov),
                    )
                } else {
                    (axes.s_epi_ppm, axes.s_vital_ppm, axes.s_gov_ppm)
                };
                // Indicadores anuais retrospectivos (censo/SNIS/CNES) não são barreiras absorventes (`DEC-040(a)`, `Cap. 38`);
                // marcar `<50%` como `absorbed` travaria `AlgedonicHalt` perpetuamente e apagaria `s_vital` em `diagnose`.
                let absorbed = false;
                let (theta, theta_basin_source) = compute_external_theta(&tid, &uf, yr);
                let (reserve_i64, reserve_known) = match axes.reserve_brl {
                    Some(brl) => (brl, true),
                    None => (0, false),
                };
                out.push(SilverRow::OfficialIndicator {
                    territory_id: tid.clone(),
                    uf: uf.clone(),
                    valid_year: yr,
                    recorded_at: year_recorded_at,
                    s_epi_ppm: to_cell(s_epi, axes.s_epi_missing_tag),
                    s_vital_ppm: to_cell(s_vital, axes.s_vital_missing_tag),
                    s_gov_ppm: to_cell(s_gov, axes.s_gov_missing_tag),
                    theta_basin_ppm: to_cell(theta, 1),
                    reserve_i64,
                    reserve_known,
                    is_provisional: axes.any_prov,
                    reference_period: axes.ref_period,
                    population_n: axes.pop_n,
                    n_obs: axes.n_obs,
                    absorbed,
                    theta_basin_source,
                    source_payload_sha256: snap_bronze_sha.clone(),
                });
            }
        }
        out
    };

    silver_rows_written += append_partitioned_silver(
        &lakehouse.iceberg,
        SilverTable::OfficialIndicators,
        &official_rows,
        |row| match row {
            SilverRow::OfficialIndicator { uf, valid_year, .. } => (uf.clone(), *valid_year),
            _ => (String::from("BR"), 2025),
        },
    )?;

    // 2b. Silver: BudgetLoaSiconfi (Bronze Eixo "A" com provenance_sha256 real — DEC-024)
    let mut loa_rows: Vec<SilverRow> = Vec::with_capacity(loa_raw_rows.len());
    for r in &loa_raw_rows {
        let tid = r.get_string(0)?;
        let pid = r.get_opt_string(1)?;
        let meta = r.get_opt_string(2)?;
        let yr = r.get_i32(3)?;
        let updated_at = r.get_string(4)?;
        let auth = r.get_i64(5)?;
        let comm = r.get_i64(6)?;
        let liq = r.get_i64(7)?;
        let paid = r.get_i64(8)?;
        let basis = r.get_string(9)?;
        let is_prov = r.get_i64(11)? != 0;
        // Provisório B1..B5 ou RREO sem pago nem liquidado é marcado `codd_tag = 1` (A-mark),
        // preservando linha no Bronze/Silver sem derrubar `Bitemporal::ex_ante` no Gold para 0%.
        let loa_codd_tag = if is_prov || (basis == "loa_authorized" && paid <= 0 && liq <= 0) {
            1
        } else {
            0
        };
        loa_rows.push(SilverRow::BudgetLoa {
            uf: extract_uf(&tid, pid.as_deref(), None, meta.as_deref()),
            territory_id: tid,
            fiscal_year: yr,
            recorded_at: ensure_recorded_at(&updated_at, yr),
            authorized_cents: auth,
            committed_cents: comm,
            liquidated_cents: liq,
            paid_cents: paid,
            codd_tag: loa_codd_tag,
            source_payload_sha256: snap_bronze_sha.clone(),
        });
    }

    if !loa_rows.is_empty() {
        let loa_payload = serde_json::to_vec(&loa_rows)
            .map_err(|e| StoreError::BadRequest(format!("Erro JSON Bronze LOA: {e}")))?;
        let bronze_loa_obj = lakehouse
            .bronze
            .put_immutable_sync("A", "budget_execution_loa", &loa_payload)
            .map_err(map_lk_err)?;
        bronze_written += 1;
        for row in &mut loa_rows {
            if let SilverRow::BudgetLoa {
                source_payload_sha256,
                ..
            } = row
            {
                *source_payload_sha256 = bronze_loa_obj.sha256_hex.clone();
            }
        }
        silver_rows_written += append_partitioned_silver(
            &lakehouse.iceberg,
            SilverTable::BudgetLoaSiconfi,
            &loa_rows,
            |row| match row {
                SilverRow::BudgetLoa {
                    uf, fiscal_year, ..
                } => (uf.clone(), *fiscal_year),
                _ => (String::from("BR"), 2025),
            },
        )?;
    }

    // 2c. Silver: ContractsPncp (Bronze Eixo "A" — Dinheiro Público Real + `authority_unit_id` para DEC-024 e DEC-036(a))
    let mut contract_rows: Vec<SilverRow> = {
        let raw_rows = db
            .query_rows_async(
                "SELECT pc.id, pc.territory_id, t.parent_id, t.metadata_json, pc.start_date,
                        pc.updated_at, c.cnpj, pc.authority_unit_id, pc.policy_domain_code,
                        pc.initial_value_cents, pc.amendments_value_cents, pc.paid_value_cents
                 FROM public_contracts pc
                 JOIN contractors c ON c.id = pc.contractor_id
                 JOIN territories t ON t.id = pc.territory_id
                 ORDER BY pc.id ASC",
                &[],
            )
            .await?;
        let mut out = Vec::with_capacity(raw_rows.len());
        for r in &raw_rows {
            let cid = r.get_string(0)?;
            let tid = r.get_string(1)?;
            let pid = r.get_opt_string(2)?;
            let meta = r.get_opt_string(3)?;
            let start_date = r.get_string(4)?;
            let updated_at = r.get_string(5)?;
            let cnpj = r.get_string(6)?;
            let auth_id = r.get_string(7)?;
            let dom = r.get_string(8)?;
            let init_c = r.get_i64(9)?;
            let amend_c = r.get_i64(10)?;
            let paid_c = r.get_i64(11)?;
            out.push(SilverRow::ContractPncp {
                contract_id: cid,
                uf: extract_uf(&tid, pid.as_deref(), None, meta.as_deref()),
                territory_id: tid,
                signed_year: parse_year_prefix(&start_date),
                recorded_at: updated_at,
                contractor_cnpj: cnpj,
                authority_unit_id: auth_id,
                loa_domain_code: dom,
                initial_cents: init_c,
                amendments_cents: amend_c,
                paid_cents: paid_c,
                source_payload_sha256: snap_bronze_sha.clone(),
            });
        }
        out
    };

    if !contract_rows.is_empty() {
        let ctr_payload = serde_json::to_vec(&contract_rows)
            .map_err(|e| StoreError::BadRequest(format!("Erro JSON Bronze contratos: {e}")))?;
        let bronze_ctr_obj = lakehouse
            .bronze
            .put_immutable_sync("A", "public_contracts", &ctr_payload)
            .map_err(map_lk_err)?;
        bronze_written += 1;
        for row in &mut contract_rows {
            if let SilverRow::ContractPncp {
                source_payload_sha256,
                ..
            } = row
            {
                *source_payload_sha256 = bronze_ctr_obj.sha256_hex.clone();
            }
        }
        silver_rows_written += append_partitioned_silver(
            &lakehouse.iceberg,
            SilverTable::ContractsPncp,
            &contract_rows,
            |row| match row {
                SilverRow::ContractPncp {
                    uf, signed_year, ..
                } => (uf.clone(), *signed_year),
                _ => (String::from("BR"), 2025),
            },
        )?;
    }

    // 2d. Silver: QsaRelations (Bronze Eixo "A" — Zero-PII: usa apenas `partner_doc_hash`)
    let qsa_rows: Vec<SilverRow> = {
        let bronze_a_sha = bronze_sha_by_axis
            .get("A")
            .cloned()
            .unwrap_or_else(|| snap_bronze_sha.clone());
        let raw_rows = db
            .query_rows_async(
                "SELECT c.cnpj, q.partner_doc_hash, q.role_description, q.reference_year
                 FROM contractor_partners_qsa q
                 JOIN contractors c ON c.id = q.contractor_id
                 ORDER BY c.cnpj ASC, q.partner_doc_hash ASC, q.reference_year ASC",
                &[],
            )
            .await?;
        let mut out = Vec::with_capacity(raw_rows.len());
        for r in &raw_rows {
            out.push(SilverRow::QsaRelation {
                contractor_cnpj: r.get_string(0)?,
                partner_key: r.get_string(1)?,
                role_code: r.get_string(2)?,
                ref_year: r.get_i32(3)?,
                recorded_at: now.clone(),
                source_payload_sha256: bronze_a_sha.clone(),
            });
        }
        out
    };

    if !qsa_rows.is_empty() {
        silver_rows_written += append_partitioned_silver(
            &lakehouse.iceberg,
            SilverTable::QsaRelations,
            &qsa_rows,
            |row| match row {
                SilverRow::QsaRelation { ref_year, .. } => (String::from("BR"), *ref_year),
                _ => (String::from("BR"), 2025),
            },
        )?;
    }

    // 2e. Silver: CivicEventsPublic (sinais algedônicos + vistorias S3*)
    let mut civic_rows: Vec<SilverRow> = Vec::new();
    {
        let bronze_d_sha = bronze_sha_by_axis
            .get("D")
            .cloned()
            .unwrap_or_else(|| snap_bronze_sha.clone());
        let sig_rows = db
            .query_rows_async(
                "SELECT s.id, s.territory_id, t.parent_id, t.metadata_json, s.created_at,
                        s.trust_tier, s.severity
                 FROM algedonic_signals s
                 JOIN territories t ON t.id = s.territory_id
                 WHERE s.trust_tier != 'flagged_anomaly'
                 ORDER BY s.id ASC",
                &[],
            )
            .await?;
        for r in &sig_rows {
            let id = r.get_string(0)?;
            let tid = r.get_string(1)?;
            let pid = r.get_opt_string(2)?;
            let meta = r.get_opt_string(3)?;
            let created_at = r.get_string(4)?;
            let tier = r.get_string(5)?;
            let sev = r.get_i64(6)?;
            let (fav, unfav) = match tier.as_str() {
                "resolved_confirmed" => (850_000, 100_000),
                "corroborated" | "alert_ready" | "dispatched" => {
                    (750_000, (sev * 100_000).clamp(100_000, 500_000))
                }
                "escalated" => (300_000, 750_000),
                _ => (500_000, 200_000),
            };
            let sig_yr = parse_year_prefix(&created_at);
            civic_rows.push(SilverRow::CivicEventPublic {
                event_id: format!("sig:{id}"),
                uf: extract_uf(&tid, pid.as_deref(), None, meta.as_deref()),
                territory_id: tid,
                valid_year: sig_yr,
                recorded_at: ensure_recorded_at(&created_at, sig_yr),
                favorable_ppm: fav,
                unfavorable_ppm: unfav,
                field_delivery_ppm: (tier == "resolved_confirmed").then_some(850_000),
                source_payload_sha256: bronze_d_sha.clone(),
            });
        }

        let s3_rows = db
            .query_rows_async(
                "SELECT f.id, f.territory_id, t.parent_id, t.metadata_json, f.created_at, f.finding_status
                 FROM field_audits_s3star f
                 JOIN territories t ON t.id = f.territory_id
                 ORDER BY f.id ASC",
                &[],
            )
            .await?;
        for r in &s3_rows {
            let id = r.get_string(0)?;
            let tid = r.get_string(1)?;
            let pid = r.get_opt_string(2)?;
            let meta = r.get_opt_string(3)?;
            let created_at = r.get_string(4)?;
            let status = r.get_string(5)?;
            let (fav, unfav, field_ppm) = match status.as_str() {
                "regular_verified" => (900_000, 100_000, 900_000),
                "irregularity_found" => (100_000, 850_000, 150_000),
                _ => (100_000, 900_000, 0),
            };
            let s3_yr = parse_year_prefix(&created_at);
            civic_rows.push(SilverRow::CivicEventPublic {
                event_id: format!("s3:{id}"),
                uf: extract_uf(&tid, pid.as_deref(), None, meta.as_deref()),
                territory_id: tid,
                valid_year: s3_yr,
                recorded_at: ensure_recorded_at(&created_at, s3_yr),
                favorable_ppm: fav,
                unfavorable_ppm: unfav,
                field_delivery_ppm: Some(field_ppm),
                source_payload_sha256: bronze_d_sha.clone(),
            });
        }
    }

    if !civic_rows.is_empty() {
        silver_rows_written += append_partitioned_silver(
            &lakehouse.iceberg,
            SilverTable::CivicEventsPublic,
            &civic_rows,
            |row| match row {
                SilverRow::CivicEventPublic { uf, valid_year, .. } => (uf.clone(), *valid_year),
                _ => (String::from("BR"), 2025),
            },
        )?;
    }

    // 2f. Silver extra zero-float (Bronze de Indicadores Territoriais + Emendas Parlamentares)
    if !silver_metric_rows.is_empty() {
        let ind_payload = serde_json::to_vec(&silver_metric_rows)
            .map_err(|e| StoreError::BadRequest(format!("Erro JSON Bronze indicadores: {e}")))?;
        let _ = lakehouse
            .bronze
            .put_immutable_sync("C", "territory_indicators_summary", &ind_payload)
            .map_err(map_lk_err)?;
        bronze_written += 1;
    }

    let silver_amendment_rows: Vec<SilverAmendmentRow> = {
        let raw_rows = db
            .query_rows_async(
                "SELECT pa.id, pa.mandate_id, pa.territory_id, t.parent_id, t.metadata_json,
                        pa.policy_domain_code, pa.fiscal_year, pa.allocated_cents, pa.paid_cents,
                        pa.source_name
                 FROM parliamentary_amendments pa
                 JOIN territories t ON t.id = pa.territory_id
                 ORDER BY pa.id ASC",
                &[],
            )
            .await?;
        let mut out = Vec::with_capacity(raw_rows.len());
        for r in &raw_rows {
            let aid = r.get_string(0)?;
            let mid = r.get_string(1)?;
            let tid = r.get_string(2)?;
            let pid = r.get_opt_string(3)?;
            let meta = r.get_opt_string(4)?;
            let dom = r.get_string(5)?;
            let yr = r.get_i32(6)?;
            let alloc = r.get_i64(7)?;
            let paid = r.get_i64(8)?;
            let src = r.get_string(9)?;
            out.push(SilverAmendmentRow {
                amendment_id: aid,
                mandate_id: mid,
                uf: extract_uf(&tid, pid.as_deref(), None, meta.as_deref()),
                territory_id: tid,
                policy_domain_code: dom,
                fiscal_year: yr,
                allocated_cents: alloc,
                paid_cents: paid,
                source_name: src,
            });
        }
        out
    };
    if !silver_amendment_rows.is_empty() {
        let am_payload = serde_json::to_vec(&silver_amendment_rows)
            .map_err(|e| StoreError::BadRequest(format!("Erro JSON Bronze emendas: {e}")))?;
        let _ = lakehouse
            .bronze
            .put_immutable_sync("A", "parliamentary_amendments", &am_payload)
            .map_err(map_lk_err)?;
        bronze_written += 1;
    }

    // Bronze CAS: Sanções multi-emissor (CGU, PGFN-SIDA, TCU) cruzadas (Zero-PII PJ), Rede Física agregada e Mandatos
    {
        let sanc_rows = db
            .query_rows_async(
                "SELECT id, cnpj, legal_name, COALESCE(metadata_json, '{}')
                 FROM contractors
                 WHERE COALESCE(metadata_json, '{}') LIKE '%cgu_sanctioned%'
                    OR COALESCE(metadata_json, '{}') LIKE '%pgfn_sanctions%'
                    OR COALESCE(metadata_json, '{}') LIKE '%pgfn_divida_ativa%'
                    OR COALESCE(metadata_json, '{}') LIKE '%tcu_sanctions%'
                    OR COALESCE(metadata_json, '{}') LIKE '%tcu_certidoes%'
                 ORDER BY id ASC",
                &[],
            )
            .await?;
        if !sanc_rows.is_empty() {
            let mut items = Vec::with_capacity(sanc_rows.len());
            for r in &sanc_rows {
                items.push(json!({
                    "contractor_id": r.get_string(0)?,
                    "cnpj": r.get_string(1)?,
                    "legal_name": r.get_string(2)?,
                    "metadata_json": r.get_string(3)?,
                }));
            }
            let payload = serde_json::to_vec(&items)
                .map_err(|e| StoreError::BadRequest(format!("Erro JSON Bronze CGU Sanções: {e}")))?;
            let _ = lakehouse
                .bronze
                .put_immutable_sync("A", "cgu_sanctions_matches", &payload)
                .map_err(map_lk_err)?;
            bronze_written += 1;
        }

        let fac_rows = db
            .query_rows_async(
                "SELECT pf.territory_id, pf.facility_type, pf.managing_sphere, COUNT(*)
                 FROM public_facilities pf
                 GROUP BY pf.territory_id, pf.facility_type, pf.managing_sphere
                 ORDER BY pf.territory_id ASC, pf.facility_type ASC",
                &[],
            )
            .await?;
        if !fac_rows.is_empty() {
            let mut items = Vec::with_capacity(fac_rows.len());
            for r in &fac_rows {
                items.push(json!({
                    "territory_id": r.get_string(0)?,
                    "facility_type": r.get_string(1)?,
                    "managing_sphere": r.get_string(2)?,
                    "count": r.get_i64(3)?,
                }));
            }
            let payload = serde_json::to_vec(&items)
                .map_err(|e| StoreError::BadRequest(format!("Erro JSON Bronze equipamentos: {e}")))?;
            let _ = lakehouse
                .bronze
                .put_immutable_sync("B", "public_facilities_summary", &payload)
                .map_err(map_lk_err)?;
            bronze_written += 1;
        }

        let mand_rows = db
            .query_rows_async(
                "SELECT id, holder_name, role_title, party_acronym, election_year, term_status, status
                 FROM mandates ORDER BY id ASC",
                &[],
            )
            .await?;
        if !mand_rows.is_empty() {
            let mut items = Vec::with_capacity(mand_rows.len());
            for r in &mand_rows {
                items.push(json!({
                    "id": r.get_string(0)?,
                    "holder_name": r.get_string(1)?,
                    "role_title": r.get_string(2)?,
                    "party_acronym": r.get_opt_string(3)?,
                    "election_year": r.get_opt_i32(4)?,
                    "term_status": r.get_string(5)?,
                    "status": r.get_string(6)?,
                }));
            }
            let payload = serde_json::to_vec(&items)
                .map_err(|e| StoreError::BadRequest(format!("Erro JSON Bronze mandatos: {e}")))?;
            let _ = lakehouse
                .bronze
                .put_immutable_sync("D", "mandates", &payload)
                .map_err(map_lk_err)?;
            bronze_written += 1;
        }
    }

    // 2g. Gold Pure-TCB + Apache Parquet colunar zero-float
    let gold_snapshots = lakehouse
        .iceberg
        .compute_gold_snapshots_sync(None, None)
        .map_err(map_lk_err)?;
    lakehouse
        .iceberg
        .save_gold_snapshots_json(&gold_snapshots)
        .map_err(map_lk_err)?;

    {
        if !official_rows.is_empty() {
            let p = lakehouse_dir
                .join("warehouse")
                .join("capiba")
                .join("silver_official_indicators")
                .join("latest.parquet");
            let _ = write_silver_indicators_parquet(&official_rows, &p).map_err(map_lk_err)?;
            parquet_files_written += 1;
        }
        if !silver_metric_rows.is_empty() {
            let p = lakehouse_dir
                .join("warehouse")
                .join("capiba")
                .join("silver_territory_indicators")
                .join("latest.parquet");
            let _ = write_silver_territory_metrics_parquet(&silver_metric_rows, &p)
                .map_err(map_lk_err)?;
            parquet_files_written += 1;
        }
        if !silver_amendment_rows.is_empty() {
            let p = lakehouse_dir
                .join("warehouse")
                .join("capiba")
                .join("silver_parliamentary_amendments")
                .join("latest.parquet");
            let _ = write_silver_amendments_parquet(&silver_amendment_rows, &p)
                .map_err(map_lk_err)?;
            parquet_files_written += 1;
        }
        if !gold_snapshots.is_empty() {
            let p = lakehouse_dir
                .join("warehouse")
                .join("capiba")
                .join("gold_territory_stoch_snapshots")
                .join("latest.parquet");
            let _ = write_gold_snapshots_parquet(&gold_snapshots, &p).map_err(map_lk_err)?;
            parquet_files_written += 1;
            let part_paths = lakehouse
                .iceberg
                .save_gold_snapshots_partitioned_parquet(&gold_snapshots)
                .map_err(map_lk_err)?;
            parquet_files_written += part_paths.len();
        }
    }

    let mut regional_rollups: Vec<GoldRegionalRollup> = {
        let db_reg = db.clone();
        let lk_iceberg_reg = lakehouse.iceberg.clone();
        tokio::task::spawn_blocking(move || {
            lk_iceberg_reg.compute_gold_regional_rollups_from_sql(&db_reg, None, None)
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro ao calcular gold_regional_rollups: {e}")))?
        .map_err(map_lk_err)?
    };
    {
        let mut seen_rollup_keys: std::collections::BTreeSet<(String, String, i32, String)> =
            regional_rollups
                .iter()
                .map(|r| {
                    (
                        r.mesh_id.clone(),
                        r.territory_id.clone(),
                        r.valid_year,
                        r.metric_code.clone(),
                    )
                })
                .collect();
        let closure_rows = db
            .query_rows_async(
                "SELECT tc.mesh_id, tc.ancestor_id, COALESCE(t.level, 'region'), tc.descendant_id
                 FROM territory_closure tc
                 LEFT JOIN territories t ON t.id = tc.ancestor_id
                 WHERE tc.ancestor_id != tc.descendant_id
                 ORDER BY tc.mesh_id ASC, tc.ancestor_id ASC, tc.descendant_id ASC",
                &[],
            )
            .await?;
        let mut by_mesh: std::collections::BTreeMap<
            String,
            std::collections::BTreeMap<String, (String, std::collections::BTreeSet<String>)>,
        > = std::collections::BTreeMap::new();
        for r in &closure_rows {
            let mid = r.get_string(0)?;
            let anc = r.get_string(1)?;
            let lvl = r.get_string(2)?;
            let desc = r.get_string(3)?;
            let entry = by_mesh
                .entry(mid)
                .or_default()
                .entry(anc)
                .or_insert_with(|| (lvl, std::collections::BTreeSet::new()));
            entry.1.insert(desc);
        }
        if !by_mesh.is_empty() {
            let (_, silver_ctr_rows) = lakehouse
                .iceberg
                .read_table_rows(SilverTable::ContractsPncp, None)
                .map_err(map_lk_err)?;
            for (mesh_id, reg_map) in by_mesh {
                let regions: Vec<(String, String, Vec<String>)> = reg_map
                    .into_iter()
                    .map(|(rid, (lvl, leaves))| (rid, lvl, leaves.into_iter().collect()))
                    .collect();
                for row in build_gold_regional_rollups_from_snapshots(
                    &mesh_id,
                    &regions,
                    &gold_snapshots,
                    &silver_ctr_rows,
                ) {
                    let key = (
                        row.mesh_id.clone(),
                        row.territory_id.clone(),
                        row.valid_year,
                        row.metric_code.clone(),
                    );
                    if seen_rollup_keys.insert(key) {
                        regional_rollups.push(row);
                    }
                }
            }
        }
        if !regional_rollups.is_empty() {
            let payload = serde_json::to_vec(&regional_rollups).map_err(|e| {
                StoreError::BadRequest(format!("Erro JSON gold_regional_rollups: {e}"))
            })?;
            let prov_sha = sha256_hex(&payload);
            let receipt = lakehouse
                .iceberg
                .materialize_gold_regional_rollups_parquet(&regional_rollups, &prov_sha)
                .map_err(map_lk_err)?;
            parquet_files_written += receipt.partitions.len();
        }
    }

    // 2i. Ponte histórica estática IBGE 1989 -> 2017 (nunca gravada no SQL OLTP)
    let historical_ibge_bridge_entries =
        build_and_materialize_historical_ibge_bridge(db, static_dir, &lakehouse.iceberg).await?;

    // -------------------------------------------------------------------------
    // 3. Camada Geoespacial (PMTiles v3 em geo/ e alias em tiles/br.pmtiles)
    // -------------------------------------------------------------------------
    let mut terr_meta: HashMap<String, (String, String, u8)> = HashMap::new();
    let mut centroid_candidates: Vec<(String, String, String, f64, f64, u8)> = Vec::new();
    {
        let raw_rows = db
            .query_rows_async(
                "SELECT t.id, t.name, t.level, t.centroid_lat, t.centroid_lon,
                        COALESCE(s.level1_packed_byte, 0)
                 FROM territories t
                 LEFT JOIN territory_stoch_snapshots s ON s.territory_id = t.id
                 WHERE t.level IN ('state', 'municipality', 'rpa_or_district')
                 ORDER BY t.id ASC",
                &[],
            )
            .await?;
        for r in &raw_rows {
            let tid = r.get_string(0)?;
            let name = r.get_string(1)?;
            let level = r.get_string(2)?;
            let lat_opt = r.get_opt_f64(3)?;
            let lon_opt = r.get_opt_f64(4)?;
            let l1_i64 = r.get_i64(5)?;
            let l1 = u8::try_from(l1_i64.clamp(0, 255)).unwrap_or(0);
            terr_meta.insert(tid.clone(), (name.clone(), level.clone(), l1));
            if let (Some(lat), Some(lon)) = (lat_opt, lon_opt)
                && lat.is_finite()
                && lon.is_finite()
            {
                centroid_candidates.push((tid, name, level, lat, lon, l1));
            }
        }
    }

    let mut geo_features: Vec<GeoTerritoryFeature> = Vec::new();
    let mut seen_geo_ids: HashSet<String> = HashSet::new();

    if let Some(cache_dir) = geojson_cache_dir {
        scan_geojson_dir(
            cache_dir,
            true,
            &terr_meta,
            &mut geo_features,
            &mut seen_geo_ids,
        );
    } else if let Some(parent_dir) = lakehouse_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        scan_geojson_dir(
            &parent_dir.join("geojson-cache"),
            true,
            &terr_meta,
            &mut geo_features,
            &mut seen_geo_ids,
        );
    }
    scan_geojson_dir(
        &static_dir.join("municipalities"),
        true,
        &terr_meta,
        &mut geo_features,
        &mut seen_geo_ids,
    );
    let recife_rpas_path = static_dir.join("recife_rpas.geojson");
    if let Ok(raw) = std::fs::read_to_string(&recife_rpas_path)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
    {
        collect_features_from_geojson_value(&val, None, &terr_meta, &mut geo_features, &mut seen_geo_ids);
    }
    scan_geojson_dir(
        &static_dir.join("states"),
        false,
        &terr_meta,
        &mut geo_features,
        &mut seen_geo_ids,
    );

    // Fallback determinístico para territórios ativos com centroide real sem polígono em disco
    for (tid, name, level, lat, lon, l1) in centroid_candidates {
        if !seen_geo_ids.insert(tid.clone()) {
            continue;
        }
        let c_lat = (lat * 1_000_000.0).round() as i64;
        let c_lon = (lon * 1_000_000.0).round() as i64;
        let d = 25_000_i64;
        let ring = vec![
            (c_lat - d, c_lon - d),
            (c_lat - d, c_lon + d),
            (c_lat + d, c_lon + d),
            (c_lat + d, c_lon - d),
        ];
        geo_features.push(GeoTerritoryFeature::from_ring(tid, name, level, ring, l1));
    }

    let pmtiles_meta = lakehouse
        .geo
        .build_pmtiles_archive_sync(&geo_features)
        .map_err(map_lk_err)?;
    let primary_pmtiles_path = lakehouse.geo.pmtiles_path();
    let tiles_dir = lakehouse_dir.join("tiles");
    std::fs::create_dir_all(&tiles_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar dir tiles: {e}")))?;
    let tiles_alias_path = tiles_dir.join("br.pmtiles");
    std::fs::copy(&primary_pmtiles_path, &tiles_alias_path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao copiar br.pmtiles: {e}")))?;

    // 3b. Camadas Vetoriais Contextuais Ponto-em-Polígono (Classe ii, ZERO rateio por área)
    let contextual_eval =
        evaluate_contextual_point_layers_for_lakehouse_async(db, lakehouse_dir, static_dir)
            .await?;

    // -------------------------------------------------------------------------
    // 4. Camada Vetorial Híbrida (chunks obrigatoriamente via SanitizedSummary)
    // -------------------------------------------------------------------------
    let mut chunks_by_col: BTreeMap<VectorCollection, Vec<SanitizedVectorChunk>> = BTreeMap::new();

    // 4a. PublicDocuments: territórios + proveniência oficial ingerida
    {
        let raw_rows = db
            .query_rows_async(
                "SELECT t.id, t.name, t.level, t.parent_id, t.metadata_json,
                        COALESCE(s.reputation_verdict, 'pending_quorum'),
                        (SELECT COUNT(*) FROM territory_indicators ti WHERE ti.territory_id = t.id),
                        (SELECT COUNT(*) FROM territory_data_provenance p WHERE p.territory_id = t.id AND p.status = 'ingested')
                 FROM territories t
                 LEFT JOIN territory_stoch_snapshots s ON s.territory_id = t.id
                 WHERE s.territory_id IS NOT NULL
                    OR EXISTS (SELECT 1 FROM territory_indicators ti WHERE ti.territory_id = t.id)
                    OR EXISTS (SELECT 1 FROM territory_data_provenance p WHERE p.territory_id = t.id AND p.status = 'ingested')
                 ORDER BY t.id ASC",
                &[],
            )
            .await?;
        for r in &raw_rows {
            let tid = r.get_string(0)?;
            let name = r.get_string(1)?;
            let level = r.get_string(2)?;
            let pid = r.get_opt_string(3)?;
            let meta = r.get_opt_string(4)?;
            let verdict = r.get_string(5)?;
            let ind_cnt = r.get_i64(6)?;
            let prov_cnt = r.get_i64(7)?;
            let uf = extract_uf(&tid, pid.as_deref(), None, meta.as_deref());
            let raw = format!(
                "Territorio {name} ({uf}, nivel {level}): regime {verdict}, com {ind_cnt} indicadores oficiais e {prov_cnt} fontes de proveniencia ingeridas."
            );
            let sha = sha256_hex(raw.as_bytes());
            if let Some(chunk) = sanitize_to_chunk(ChunkInput {
                chunk_id: format!("terr:{tid}"),
                source_ref_id: format!("TERR:{tid}"),
                source_sha256_hex: sha,
                territory_id: Some(tid),
                uf: Some(uf),
                policy_domain_code: None,
                valid_year: Some(2025),
                raw_text: &raw,
                provenance: EvidenceProvenanceClass::OfficialPrimary,
            }) {
                chunks_by_col
                    .entry(VectorCollection::PublicDocuments)
                    .or_default()
                    .push(chunk);
            }
        }

        let provs = db
            .query_rows_async(
                "SELECT p.territory_id, t.name, t.parent_id, t.metadata_json,
                        p.axis_code, p.source_code, p.source_label, p.status,
                        p.reference_year, p.records_count, COALESCE(p.payload_sha256, '')
                 FROM territory_data_provenance p
                 JOIN territories t ON t.id = p.territory_id
                 WHERE p.status IN ('ingested', 'measured_zero', 'entity_omission_verified')
                 ORDER BY p.territory_id ASC, p.axis_code ASC, p.source_code ASC",
                &[],
            )
            .await?;
        for r in &provs {
            let tid = r.get_string(0)?;
            let tname = r.get_string(1)?;
            let pid = r.get_opt_string(2)?;
            let meta = r.get_opt_string(3)?;
            let axis = r.get_string(4)?;
            let src = r.get_string(5)?;
            let label = r.get_string(6)?;
            let status = r.get_string(7)?;
            let yr = r.get_opt_i32(8)?;
            let cnt = r.get_i64(9)?;
            let psha = r.get_string(10)?;
            let uf = extract_uf(&tid, pid.as_deref(), None, meta.as_deref());
            let yr_txt = yr.map(|y| y.to_string()).unwrap_or_else(|| String::from("atual"));
            let raw = format!(
                "Fonte oficial {label} (eixo {axis}, ano {yr_txt}) para {tname} ({uf}): situacao {status} com {cnt} registros auditados."
            );
            let sha = if psha.len() == 64 {
                psha
            } else {
                sha256_hex(raw.as_bytes())
            };
            if let Some(chunk) = sanitize_to_chunk(ChunkInput {
                chunk_id: format!("prov:{tid}:{src}"),
                source_ref_id: format!("PROV:{tid}:{src}"),
                source_sha256_hex: sha,
                territory_id: Some(tid),
                uf: Some(uf),
                policy_domain_code: None,
                valid_year: yr,
                raw_text: &raw,
                provenance: EvidenceProvenanceClass::OfficialPrimary,
            }) {
                chunks_by_col
                    .entry(VectorCollection::PublicDocuments)
                    .or_default()
                    .push(chunk);
            }
        }
    }

    // 4a-qd. Gazetas Querido Diário (Bronze CAS `bronze/F/querido_diario_gazettes/` + fallback `territory_indicators`)
    // obrigatoriamente sanitizadas por `sanitize_prompt_text` + `sanitize_signal_text` -> `PublicDocuments`
    let qd_gazettes_indexed = {
        let mun_by_ibge = load_mun_ibge_uf_map_async(db).await?;
        let mut qd_chunks =
            collect_qd_gazette_chunks_from_bronze(lakehouse.bronze.as_ref(), &mun_by_ibge)
                .await?;
        let covered_tids: HashSet<String> = qd_chunks
            .iter()
            .filter_map(|c| c.territory_id.clone())
            .collect();
        let fallback_chunks =
            collect_qd_indicator_fallback_chunks_from_db(db, &mun_by_ibge, &covered_tids)
                .await?;
        qd_chunks.extend(fallback_chunks);
        let cnt = qd_chunks.len();
        if cnt > 0 {
            chunks_by_col
                .entry(VectorCollection::PublicDocuments)
                .or_default()
                .extend(qd_chunks);
        }
        cnt
    };

    // 4b. PncpContracts: contratos públicos com objeto e empresa sanitizados
    {
        let raw_rows = db
            .query_rows_async(
                "SELECT pc.id, pc.contract_number, pc.territory_id, t.name, t.parent_id, t.metadata_json,
                        pc.policy_domain_code, pc.object_summary, pc.initial_value_cents,
                        pc.amendments_value_cents, pc.paid_value_cents, pc.start_date, pc.status,
                        c.legal_name
                 FROM public_contracts pc
                 JOIN contractors c ON c.id = pc.contractor_id
                 JOIN territories t ON t.id = pc.territory_id
                 ORDER BY pc.id ASC",
                &[],
            )
            .await?;
        for r in &raw_rows {
            let cid = r.get_string(0)?;
            let num = r.get_string(1)?;
            let tid = r.get_string(2)?;
            let tname = r.get_string(3)?;
            let pid = r.get_opt_string(4)?;
            let meta = r.get_opt_string(5)?;
            let dom = r.get_string(6)?;
            let obj = r.get_string(7)?;
            let init_c = r.get_i64(8)?;
            let amend_c = r.get_i64(9)?;
            let paid_c = r.get_i64(10)?;
            let start = r.get_string(11)?;
            let status = r.get_string(12)?;
            let legal = r.get_string(13)?;
            let uf = extract_uf(&tid, pid.as_deref(), None, meta.as_deref());
            let yr = parse_year_prefix(&start);
            let total_txt = format_brl_human(init_c.saturating_add(amend_c));
            let paid_txt = format_brl_human(paid_c);
            let raw = format!(
                "Contrato publico em {tname} ({uf}, dominio {dom}, situacao {status}): {obj}. Contratada: {legal}. Valor total {total_txt}, pago {paid_txt}."
            );
            let sha = sha256_hex(format!("{cid}|{num}|{raw}").as_bytes());
            if let Some(chunk) = sanitize_to_chunk(ChunkInput {
                chunk_id: format!("ctr:{cid}"),
                source_ref_id: format!("CTR:{num}"),
                source_sha256_hex: sha,
                territory_id: Some(tid),
                uf: Some(uf),
                policy_domain_code: Some(dom),
                valid_year: Some(yr),
                raw_text: &raw,
                provenance: EvidenceProvenanceClass::OfficialPrimary,
            }) {
                chunks_by_col
                    .entry(VectorCollection::PncpContracts)
                    .or_default()
                    .push(chunk);
            }
        }
    }

    // 4c. SanitizedSignals: sinais públicos coletivos já validados por ECA/LGPD,
    // excluindo logged, retracted, flagged_anomaly, mediated_institutional, embargoed_pending_guarantor, auto_escalated_168h e small_cell.
    {
        let terr_rows = db
            .query_rows_async("SELECT id, parent_id, level FROM territories", &[])
            .await?;
        let mut children_by_parent: HashMap<String, Vec<String>> = HashMap::new();
        let mut level_by_tid: HashMap<String, String> = HashMap::new();
        for r in &terr_rows {
            let tid = r.get_string(0)?;
            if let Some(pid) = r.get_opt_string(1)? {
                children_by_parent.entry(pid).or_default().push(tid.clone());
            }
            level_by_tid.insert(tid, r.get_string(2)?);
        }

        let pop_rows = db
            .query_rows_async(
                "SELECT territory_id, metric_value_x10000
                 FROM territory_indicators
                 WHERE metric_key = 'populacao_total'
                 ORDER BY reference_year DESC",
                &[],
            )
            .await?;
        let mut pop_by_tid: HashMap<String, i64> = HashMap::new();
        for r in &pop_rows {
            let tid = r.get_string(0)?;
            let pop = (r.get_i64(1)? / 10_000).max(0);
            pop_by_tid.entry(tid).or_insert(pop);
        }

        let eligible_count_rows = db
            .query_rows_async(
                "SELECT territory_id, COUNT(*)
                 FROM algedonic_signals
                 WHERE trust_tier NOT IN ('logged', 'carcara_collected', 'flagged_anomaly', 'retracted')
                   AND COALESCE(embargo_status, 'none') NOT IN ('embargoed_pending_guarantor', 'auto_escalated_168h')
                 GROUP BY territory_id",
                &[],
            )
            .await?;
        let mut eligible_direct_by_tid: HashMap<String, i64> = HashMap::new();
        for r in &eligible_count_rows {
            eligible_direct_by_tid.insert(r.get_string(0)?, r.get_i64(1)?);
        }

        let mut suppressed_by_tid: HashMap<String, bool> = HashMap::new();
        let raw_rows = db
            .query_rows_async(
                "SELECT s.id, s.protocol_code, s.territory_id, t.name, t.parent_id, t.metadata_json,
                        s.policy_domain_code, s.summary, s.trust_tier, s.severity, s.created_at
                 FROM algedonic_signals s
                 JOIN territories t ON t.id = s.territory_id
                 WHERE s.trust_tier IN (
                     'corroborated', 'alert_ready', 'dispatched',
                     'response_under_review', 'resolved_confirmed', 'reopened', 'escalated'
                 )
                   AND COALESCE(s.embargo_status, 'none') NOT IN ('embargoed_pending_guarantor', 'auto_escalated_168h')
                 ORDER BY s.id ASC",
                &[],
            )
            .await?;
        for r in &raw_rows {
            let sid = r.get_string(0)?;
            let proto = r.get_string(1)?;
            let tid = r.get_string(2)?;
            let is_small_cell = *suppressed_by_tid.entry(tid.clone()).or_insert_with(|| {
                let mut k_eligible = 0_i64;
                let mut visited: HashSet<String> = HashSet::new();
                let mut queue: std::collections::VecDeque<(String, usize)> =
                    std::collections::VecDeque::new();
                queue.push_back((tid.clone(), 0));
                visited.insert(tid.clone());
                while let Some((cur, depth)) = queue.pop_front() {
                    k_eligible += eligible_direct_by_tid.get(&cur).copied().unwrap_or(0);
                    if depth < 16
                        && let Some(children) = children_by_parent.get(&cur)
                    {
                        for child in children {
                            if visited.insert(child.clone()) {
                                queue.push_back((child.clone(), depth + 1));
                            }
                        }
                    }
                }
                let pop_opt = pop_by_tid.get(&tid).copied();
                let level = level_by_tid.get(&tid).map(String::as_str);
                capiba_core::privacy::requires_small_cell_suppression_for_level(
                    pop_opt,
                    k_eligible,
                    level,
                )
            });
            if is_small_cell {
                continue;
            }
            let tname = r.get_string(3)?;
            let pid = r.get_opt_string(4)?;
            let meta = r.get_opt_string(5)?;
            let dom = r.get_string(6)?;
            let summary = r.get_string(7)?;
            let tier = r.get_string(8)?;
            let sev = r.get_i64(9)?;
            let created_at = r.get_string(10)?;
            let uf = extract_uf(&tid, pid.as_deref(), None, meta.as_deref());
            let yr = parse_year_prefix(&created_at);
            let prov = match tier.as_str() {
                "corroborated" | "alert_ready" | "dispatched" | "response_under_review"
                | "resolved_confirmed" | "reopened" | "escalated" => {
                    EvidenceProvenanceClass::CorroboratedField
                }
                _ => continue,
            };
            let raw = format!(
                "Sinal algedonico em {tname} ({uf}, dominio {dom}, severidade {sev}, nivel {tier}): {summary}"
            );
            let sha = sha256_hex(format!("{sid}|{proto}|{raw}").as_bytes());
            if let Some(chunk) = sanitize_to_chunk(ChunkInput {
                chunk_id: format!("sig:{sid}"),
                source_ref_id: format!("SIG:{proto}"),
                source_sha256_hex: sha,
                territory_id: Some(tid),
                uf: Some(uf),
                policy_domain_code: Some(dom),
                valid_year: Some(yr),
                raw_text: &raw,
                provenance: prov,
            }) {
                chunks_by_col
                    .entry(VectorCollection::SanitizedSignals)
                    .or_default()
                    .push(chunk);
            }
        }
    }

    // 4d. LegalLoaCorpus: execução orçamentária da LOA
    {
        let raw_rows = db
            .query_rows_async(
                "SELECT b.territory_id, t.name, t.parent_id, t.metadata_json,
                        b.policy_domain_code, b.fiscal_year, b.loa_function_code,
                        b.authorized_cents, b.paid_cents, b.source_name
                 FROM budget_execution_loa b
                 JOIN territories t ON t.id = b.territory_id
                 ORDER BY b.territory_id ASC, b.fiscal_year ASC, b.policy_domain_code ASC",
                &[],
            )
            .await?;
        for r in &raw_rows {
            let tid = r.get_string(0)?;
            let tname = r.get_string(1)?;
            let pid = r.get_opt_string(2)?;
            let meta = r.get_opt_string(3)?;
            let dom = r.get_string(4)?;
            let yr = r.get_i32(5)?;
            let func_code = r.get_string(6)?;
            let auth_c = r.get_i64(7)?;
            let paid_c = r.get_i64(8)?;
            let src_name = r.get_string(9)?;
            let uf = extract_uf(&tid, pid.as_deref(), None, meta.as_deref());
            let raw = format!(
                "Execucao orcamentaria LOA em {tname} ({uf}, funcao {func_code}, dominio {dom}, exercicio {yr}, fonte {src_name}): autorizado {}, pago {}.",
                format_brl_human(auth_c),
                format_brl_human(paid_c),
            );
            let sha = sha256_hex(raw.as_bytes());
            if let Some(chunk) = sanitize_to_chunk(ChunkInput {
                chunk_id: format!("loa:{tid}:{dom}:{yr}"),
                source_ref_id: format!("LOA:{tid}:{dom}:{yr}"),
                source_sha256_hex: sha,
                territory_id: Some(tid),
                uf: Some(uf),
                policy_domain_code: Some(dom),
                valid_year: Some(yr),
                raw_text: &raw,
                provenance: EvidenceProvenanceClass::OfficialPrimary,
            }) {
                chunks_by_col
                    .entry(VectorCollection::LegalLoaCorpus)
                    .or_default()
                    .push(chunk);
            }
        }
    }

    // 4e. ResponsesAndS3Star: vistorias comunitárias S3*
    {
        let raw_rows = db
            .query_rows_async(
                "SELECT f.id, f.territory_id, t.name, t.parent_id, t.metadata_json,
                        f.finding_status, f.summary, f.created_at, COALESCE(f.evidence_hash, '')
                 FROM field_audits_s3star f
                 JOIN territories t ON t.id = f.territory_id
                 ORDER BY f.id ASC",
                &[],
            )
            .await?;
        for r in &raw_rows {
            let fid = r.get_string(0)?;
            let tid = r.get_string(1)?;
            let tname = r.get_string(2)?;
            let pid = r.get_opt_string(3)?;
            let meta = r.get_opt_string(4)?;
            let status = r.get_string(5)?;
            let summary = r.get_string(6)?;
            let created_at = r.get_string(7)?;
            let ev_hash = r.get_string(8)?;
            let uf = extract_uf(&tid, pid.as_deref(), None, meta.as_deref());
            let yr = parse_year_prefix(&created_at);
            let raw = format!(
                "Vistoria comunitaria S3 em {tname} ({uf}, situacao {status}): {summary}"
            );
            let sha = if ev_hash.len() == 64 {
                ev_hash
            } else {
                sha256_hex(raw.as_bytes())
            };
            if let Some(chunk) = sanitize_to_chunk(ChunkInput {
                chunk_id: format!("s3:{fid}"),
                source_ref_id: format!("S3:{fid}"),
                source_sha256_hex: sha,
                territory_id: Some(tid),
                uf: Some(uf),
                policy_domain_code: None,
                valid_year: Some(yr),
                raw_text: &raw,
                provenance: EvidenceProvenanceClass::CorroboratedField,
            }) {
                chunks_by_col
                    .entry(VectorCollection::ResponsesAndS3Star)
                    .or_default()
                    .push(chunk);
            }
        }
    }

    // 4f. Enriquecimento Vetorial: Emendas Parlamentares -> LegalLoaCorpus
    {
        let raw_rows = db
            .query_rows_async(
                "SELECT pa.id, pa.territory_id, t.name, t.parent_id, t.metadata_json,
                        pa.policy_domain_code, pa.fiscal_year, pa.allocated_cents, pa.paid_cents,
                        pa.purpose, m.holder_name, m.role_title
                 FROM parliamentary_amendments pa
                 JOIN territories t ON t.id = pa.territory_id
                 JOIN mandates m ON m.id = pa.mandate_id
                 ORDER BY pa.id ASC",
                &[],
            )
            .await?;
        for r in &raw_rows {
            let amid = r.get_string(0)?;
            let tid = r.get_string(1)?;
            let tname = r.get_string(2)?;
            let pid = r.get_opt_string(3)?;
            let meta = r.get_opt_string(4)?;
            let dom = r.get_string(5)?;
            let yr = r.get_i32(6)?;
            let alloc_c = r.get_i64(7)?;
            let paid_c = r.get_i64(8)?;
            let purpose = r.get_string(9)?;
            let holder = r.get_string(10)?;
            let role = r.get_string(11)?;
            let uf = extract_uf(&tid, pid.as_deref(), None, meta.as_deref());
            let clean_purpose: String = purpose
                .chars()
                .map(|c| if c.is_ascii_digit() { ' ' } else { c })
                .collect();
            let raw = format!(
                "Emenda parlamentar em {tname} ({uf}, dominio {dom}, exercicio {yr}) de {holder} ({role}): alocado {}, pago {}. Objeto: {}",
                format_brl_human(alloc_c),
                format_brl_human(paid_c),
                clean_purpose.split_whitespace().collect::<Vec<_>>().join(" "),
            );
            let sha = sha256_hex(format!("{amid}|{raw}").as_bytes());
            if let Some(chunk) = sanitize_to_chunk(ChunkInput {
                chunk_id: format!("amend:{amid}"),
                source_ref_id: format!("AMEND:{amid}"),
                source_sha256_hex: sha,
                territory_id: Some(tid),
                uf: Some(uf),
                policy_domain_code: Some(dom),
                valid_year: Some(yr),
                raw_text: &raw,
                provenance: EvidenceProvenanceClass::OfficialPrimary,
            }) {
                chunks_by_col
                    .entry(VectorCollection::LegalLoaCorpus)
                    .or_default()
                    .push(chunk);
            }
        }
    }

    // 4g. Enriquecimento Vetorial: Alertas de Sanções Multi-Emissor (CGU, PGFN-SIDA, TCU) -> PncpContracts
    {
        let raw_rows = db
            .query_rows_async(
                "SELECT DISTINCT c.id, c.legal_name, c.metadata_json, pc.territory_id,
                        t.name, t.parent_id, t.metadata_json, c.cnpj
                 FROM contractors c
                 JOIN public_contracts pc ON pc.contractor_id = c.id
                 JOIN territories t ON t.id = pc.territory_id
                 WHERE COALESCE(c.metadata_json, '{}') LIKE '%cgu_sanctioned%'
                    OR COALESCE(c.metadata_json, '{}') LIKE '%pgfn_sanctions%'
                    OR COALESCE(c.metadata_json, '{}') LIKE '%pgfn_divida_ativa%'
                    OR COALESCE(c.metadata_json, '{}') LIKE '%tcu_sanctions%'
                    OR COALESCE(c.metadata_json, '{}') LIKE '%tcu_certidoes%'
                 ORDER BY c.id ASC, pc.territory_id ASC",
                &[],
            )
            .await?;
        let today_iso = utc_now_iso();
        let today_ymd = today_iso.get(..10).unwrap_or("2026-01-01");
        for r in &raw_rows {
            let cid = r.get_string(0)?;
            let legal = r.get_string(1)?;
            let cmeta = r.get_string(2)?;
            let tid = r.get_string(3)?;
            let tname = r.get_string(4)?;
            let pid = r.get_opt_string(5)?;
            let tmeta = r.get_opt_string(6)?;
            let cnpj = r.get_string(7)?;
            let meta_val: Value = serde_json::from_str(&cmeta).unwrap_or(Value::Null);
            if !has_active_sanction_as_of(&meta_val, today_ymd) {
                continue;
            }
            let uf = extract_uf(&tid, pid.as_deref(), None, tmeta.as_deref());
            let active_sanctions = extract_multi_issuer_sanctions_as_of(&meta_val, &cnpj, today_ymd);
            let reg_txt = if active_sanctions.is_empty() {
                String::from("CEIS/CNEP/CEPIM")
            } else {
                active_sanctions
                    .iter()
                    .take(3)
                    .map(|(_, label, _)| label.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            let raw = format!(
                "Alerta antifraude ({reg_txt}) para contratada {legal} com contrato em {tname} ({uf})."
            );
            let sha = sha256_hex(format!("{cid}|{tid}|{raw}").as_bytes());
            if let Some(chunk) = sanitize_to_chunk(ChunkInput {
                chunk_id: format!("sanc:{cid}:{tid}"),
                source_ref_id: format!("SANC:{cid}"),
                source_sha256_hex: sha,
                territory_id: Some(tid),
                uf: Some(uf),
                policy_domain_code: Some(String::from("orcamento_integridade_administracao")),
                valid_year: Some(2026),
                raw_text: &raw,
                provenance: EvidenceProvenanceClass::OfficialPrimary,
            }) {
                chunks_by_col
                    .entry(VectorCollection::PncpContracts)
                    .or_default()
                    .push(chunk);
            }
        }
    }

    // 4h. Enriquecimento Vetorial: Rede Física Agregada, Mandatos e Indicadores Nacionais -> PublicDocuments
    {
        let fac_rows = db
            .query_rows_async(
                "SELECT CASE WHEN t.level = 'neighborhood' AND t.parent_id IS NOT NULL THEN t.parent_id ELSE t.id END AS mun_id,
                        pf.facility_type, COUNT(*)
                 FROM public_facilities pf
                 JOIN territories t ON t.id = pf.territory_id
                 GROUP BY mun_id, pf.facility_type
                 ORDER BY mun_id ASC, pf.facility_type ASC",
                &[],
            )
            .await?;
        let mut fac_by_mun: BTreeMap<String, Vec<(String, i64)>> = BTreeMap::new();
        for r in &fac_rows {
            fac_by_mun
                .entry(r.get_string(0)?)
                .or_default()
                .push((r.get_string(1)?, r.get_i64(2)?));
        }

        let terr_info_rows = db
            .query_rows_async(
                "SELECT id, name, parent_id, metadata_json FROM territories
                 WHERE level IN ('country', 'state', 'municipality')",
                &[],
            )
            .await?;
        let mut terr_info: HashMap<String, (String, String)> = HashMap::with_capacity(terr_info_rows.len());
        for r in &terr_info_rows {
            let tid = r.get_string(0)?;
            let name = r.get_string(1)?;
            let pid = r.get_opt_string(2)?;
            let meta = r.get_opt_string(3)?;
            let uf = extract_uf(&tid, pid.as_deref(), None, meta.as_deref());
            terr_info.insert(tid, (name, uf));
        }

        for (tid, pairs) in fac_by_mun {
            let Some((tname, uf)) = terr_info.get(&tid) else {
                continue;
            };
            let total: i64 = pairs.iter().map(|(_, c)| *c).sum();
            let breakdown: String = pairs
                .iter()
                .map(|(ft, c)| format!("{ft}: {c}"))
                .collect::<Vec<_>>()
                .join(", ");
            let raw = format!(
                "Rede fisica publica cadastrada em {tname} ({uf}): {total} equipamentos ({breakdown})."
            );
            let sha = sha256_hex(raw.as_bytes());
            if let Some(chunk) = sanitize_to_chunk(ChunkInput {
                chunk_id: format!("facsum:{tid}"),
                source_ref_id: format!("FACSUM:{tid}"),
                source_sha256_hex: sha,
                territory_id: Some(tid),
                uf: Some(uf.clone()),
                policy_domain_code: None,
                valid_year: Some(2025),
                raw_text: &raw,
                provenance: EvidenceProvenanceClass::OfficialPrimary,
            }) {
                chunks_by_col
                    .entry(VectorCollection::PublicDocuments)
                    .or_default()
                    .push(chunk);
            }
        }

        let mand_rows = db
            .query_rows_async(
                "SELECT at.territory_id, m.holder_name, m.role_title, COALESCE(m.party_acronym, 'S/P')
                 FROM mandates m
                 JOIN authority_territories at ON at.authority_unit_id = m.authority_unit_id
                 WHERE m.status = 'active'
                 ORDER BY at.territory_id ASC, m.holder_name ASC",
                &[],
            )
            .await?;
        let mut mand_by_tid: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for r in &mand_rows {
            let tid = r.get_string(0)?;
            let list = mand_by_tid.entry(tid).or_default();
            if list.len() < 12 {
                list.push(format!(
                    "{} ({}, {})",
                    r.get_string(1)?,
                    r.get_string(2)?,
                    r.get_string(3)?
                ));
            }
        }
        for (tid, holders) in mand_by_tid {
            let Some((tname, uf)) = terr_info.get(&tid) else {
                continue;
            };
            let raw = format!(
                "Mandatos eletivos ativos vinculados a {tname} ({uf}): {}.",
                holders.join("; ")
            );
            let sha = sha256_hex(raw.as_bytes());
            if let Some(chunk) = sanitize_to_chunk(ChunkInput {
                chunk_id: format!("mand:{tid}"),
                source_ref_id: format!("MAND:{tid}"),
                source_sha256_hex: sha,
                territory_id: Some(tid),
                uf: Some(uf.clone()),
                policy_domain_code: None,
                valid_year: Some(2026),
                raw_text: &raw,
                provenance: EvidenceProvenanceClass::OfficialPrimary,
            }) {
                chunks_by_col
                    .entry(VectorCollection::PublicDocuments)
                    .or_default()
                    .push(chunk);
            }
        }

        let mut ind_by_tid: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in &silver_metric_rows {
            if !terr_info.contains_key(&row.territory_id) {
                continue;
            }
            let list = ind_by_tid.entry(row.territory_id.clone()).or_default();
            if list.len() < 14 {
                let int_part = row.metric_value_x10000 / 10_000;
                let frac_part = (row.metric_value_x10000.abs() % 10_000) / 100;
                list.push(format!("{}={}.{:02} {}", row.metric_key, int_part, frac_part, row.unit));
            }
        }
        for (tid, metrics) in ind_by_tid {
            let Some((tname, uf)) = terr_info.get(&tid) else {
                continue;
            };
            let raw = format!(
                "Indicadores oficiais de {tname} ({uf}): {}.",
                metrics.join("; ")
            );
            let sha = sha256_hex(raw.as_bytes());
            if let Some(chunk) = sanitize_to_chunk(ChunkInput {
                chunk_id: format!("inds:{tid}"),
                source_ref_id: format!("INDS:{tid}"),
                source_sha256_hex: sha,
                territory_id: Some(tid),
                uf: Some(uf.clone()),
                policy_domain_code: None,
                valid_year: Some(2026),
                raw_text: &raw,
                provenance: EvidenceProvenanceClass::OfficialPrimary,
            }) {
                chunks_by_col
                    .entry(VectorCollection::PublicDocuments)
                    .or_default()
                    .push(chunk);
            }
        }
    }

    let mut vector_chunks_upserted = 0usize;
    let mut vector_collections_updated = Vec::new();
    let parquet_vec = ParquetVectorStore::new(lakehouse_dir.to_path_buf());

    for (collection, chunks) in chunks_by_col {
        if chunks.is_empty() {
            continue;
        }
        let texts: Vec<&str> = chunks.iter().map(SanitizedVectorChunk::text).collect();
        let vectors = embedder.embed_batch(&texts).await.map_err(map_lk_err)?;
        let _ver = lakehouse
            .vector
            .upsert_chunks(collection, embedder.spec(), &chunks, &vectors)
            .await
            .map_err(map_lk_err)?;
        let _ = parquet_vec
            .upsert_chunks_sync(collection, embedder.spec(), &chunks, &vectors)
            .map_err(map_lk_err)?;
        vector_chunks_upserted += chunks.len();
        vector_collections_updated.push(String::from(collection.as_str()));
    }

    // 2h. Gold Diagnostics zero-float: spot-checks S3*, fracionamento, bunching e Brier Murphy (`DEC-036(a)`, `DEC-037(c)`)
    let loaded_policy = capiba_store::policy_config::load_default_policy_params()?;
    let diag_report = {
        let territory_threshold = |tid: &str| -> i64 {
            let loa_auth = latest_loa_auth_by_tid.get(tid).map(|(_, a)| *a);
            let pop_n = latest_pop_by_tid.get(tid).map(|(_, p)| *p);
            effective_high_value_silence_cents_with_params(
                loa_auth,
                pop_n,
                &loaded_policy.params.capital,
            )
            .0
        };
        let diag_contracts: Vec<ContractDiagnosticInput> = contract_rows
            .iter()
            .filter_map(|row| match row {
                SilverRow::ContractPncp {
                    contract_id,
                    territory_id,
                    uf,
                    signed_year,
                    contractor_cnpj,
                    authority_unit_id,
                    loa_domain_code,
                    initial_cents,
                    amendments_cents,
                    ..
                } => Some(ContractDiagnosticInput {
                    contract_id: contract_id.clone(),
                    territory_id: territory_id.clone(),
                    uf: uf.clone(),
                    contractor_cnpj: contractor_cnpj.clone(),
                    authority_unit_id: authority_unit_id.clone(),
                    policy_domain_code: loa_domain_code.clone(),
                    fiscal_year: *signed_year,
                    total_value_cents: initial_cents.saturating_add(*amendments_cents),
                    silence_threshold_cents: territory_threshold(territory_id),
                }),
                _ => None,
            })
            .collect();

        let cal_rows = db
            .query_rows_async(
                "SELECT f.finding_status, pc.initial_value_cents, pc.amendments_value_cents,
                        pc.paid_value_cents, f.territory_id, COALESCE(c.metadata_json, '{}'),
                        (SELECT COUNT(*) FROM algedonic_signals s
                         WHERE s.facility_id IN (SELECT cf.facility_id FROM contract_facilities cf WHERE cf.contract_id = pc.id)
                           AND s.trust_tier != 'flagged_anomaly'
                           AND s.created_at <= f.created_at),
                        (SELECT COUNT(*) FROM algedonic_signals s
                         WHERE s.facility_id IN (SELECT cf.facility_id FROM contract_facilities cf WHERE cf.contract_id = pc.id)
                           AND s.trust_tier IN ('corroborated', 'alert_ready', 'dispatched', 'response_under_review', 'escalated')
                           AND s.created_at <= f.created_at),
                        (SELECT COUNT(DISTINCT s.facility_id) FROM algedonic_signals s
                         WHERE s.facility_id IN (SELECT cf.facility_id FROM contract_facilities cf WHERE cf.contract_id = pc.id)
                           AND s.trust_tier IN ('corroborated', 'alert_ready', 'dispatched', 'response_under_review', 'escalated')
                           AND s.created_at <= f.created_at),
                        f.created_at,
                        pc.id,
                        COALESCE(pc.updated_at, ''),
                        COALESCE(pc.source_name, '')
                 FROM field_audits_s3star f
                 JOIN public_contracts pc ON pc.id = f.contract_id
                 JOIN contractors c ON c.id = pc.contractor_id
                 WHERE f.finding_status IN ('regular_verified', 'irregularity_found', 'access_denied')
                 ORDER BY f.id ASC",
                &[],
            )
            .await?;
        let cp_rows = db
            .query_rows_async(
                "SELECT COALESCE(created_at, ''), COALESCE(merkle_root, '')
                 FROM ledger_checkpoints
                 ORDER BY seq_end ASC",
                &[],
            )
            .await
            .unwrap_or_default();
        let norm_iso_19 = |raw: &str| -> String {
            let t = raw.trim();
            t.get(..19).unwrap_or(t).replace(' ', "T")
        };
        let mut checkpoints: Vec<(String, String)> = Vec::with_capacity(cp_rows.len());
        for cr in &cp_rows {
            let ca = cr.get_string(0)?;
            let mr = cr.get_string(1)?;
            let root16 = mr.trim().get(..16).unwrap_or(mr.trim()).to_owned();
            if !root16.is_empty() {
                checkpoints.push((norm_iso_19(&ca), root16));
            }
        }
        // Ancora constante por mês calendário `ym` usando o último checkpoint selado ANTES
        // da abertura do mês (`cym < ym`), preservando reprodutibilidade e zero lookahead (`P1-4C1`).
        let anchor_ym_epoch = |ym: &str| -> String {
            let found_root = checkpoints
                .iter()
                .rev()
                .find(|(ca_norm, _)| ca_norm.get(..7).is_some_and(|cym| cym < ym))
                .map(|(_, r)| r.as_str());
            match found_root {
                Some(r) => format!("{ym}|{r}"),
                None => String::from(ym),
            }
        };
        let cal_today_iso = utc_now_iso();
        let cal_today_ymd = cal_today_iso.get(..10).filter(|s| s.is_ascii()).unwrap_or("2026-01-01");
        let mut cal_samples: Vec<BinaryCalibrationSample> = Vec::with_capacity(cal_rows.len());
        let mut seen_cal_contract_ym: std::collections::HashSet<(String, String)> =
            std::collections::HashSet::new();
        let mut lookahead_excluded_n = 0usize;
        for r in &cal_rows {
            let status = r.get_string(0)?;
            let initial_cents = r.get_i64(1)?;
            let amendments_cents = r.get_i64(2)?;
            let paid_cents = r.get_i64(3)?;
            let tid = r.get_string(4)?;
            let cmeta = r.get_string(5)?;
            let total_signals = r.get_i64(6)?;
            let corroborated_signals = r.get_i64(7)?;
            let affected_facilities = r.get_i64(8)?;
            let audit_created_at = r.get_string(9)?;
            let contract_id = r.get_string(10)?;
            let pc_updated_at = r.get_string(11)?;
            let pc_source_name = r.get_string(12)?;
            // P1-3B3 / P1-4C1: normaliza ambos os timestamps ISO-19 com `'T'` antes de comparar.
            let pc_norm = norm_iso_19(&pc_updated_at);
            let audit_norm = norm_iso_19(&audit_created_at);
            if !pc_norm.is_empty() && !audit_norm.is_empty() && pc_norm > audit_norm {
                lookahead_excluded_n += 1;
                continue;
            }
            let audit_ymd = audit_created_at
                .trim()
                .get(..10)
                .filter(|s| s.is_ascii())
                .unwrap_or(cal_today_ymd);
            let audit_ym = audit_ymd.get(..7).unwrap_or("2026-01");
            if !seen_cal_contract_ym.insert((contract_id.clone(), String::from(audit_ym))) {
                continue;
            }
            let thr = territory_threshold(&tid);
            let disb_state =
                if paid_cents == 0 && pc_source_name.to_ascii_lowercase().contains("pncp") {
                    PaidDisbursementState::UnknownSourceOmitted
                } else {
                    PaidDisbursementState::Measured
                };
            // Previsão binária ex-ante determinística (`SCALE` vs `0`) sem pesos sintéticos (`DEC-037(c)`, `CAP-48-3`).
            let ex_ante = evaluate_contract_audit_with_params(
                ContractAuditInput {
                    initial_value_cents: initial_cents,
                    amendments_value_cents: amendments_cents,
                    paid_value_cents: paid_cents,
                    total_signals,
                    corroborated_signals,
                    affected_facilities,
                    field_audits_count: 0,
                    field_audit_irregularities: 0,
                },
                thr,
                disb_state,
                false,
                &loaded_policy.params.capital,
            );
            let cmeta_val: Value = serde_json::from_str(&cmeta).unwrap_or(Value::Null);
            let ex_ante_alert = matches!(ex_ante.observability_status, ObservabilityStatus::DivergenceAlert)
                || has_active_sanction_as_of(&cmeta_val, audit_ymd);
            let spot_key_curr = anchor_ym_epoch(audit_ym);
            let is_spot_check = ex_ante.total_value_cents > 0
                && ex_ante.total_value_cents < thr
                && !ex_ante_alert
                && capiba_core::capital::is_s3star_random_spot_check(
                    &contract_id,
                    &tid,
                    &spot_key_curr,
                    loaded_policy.params.lakehouse_diagnostics.spot_check_rate_ppm,
                );
            cal_samples.push(BinaryCalibrationSample {
                forecast_ppm: if ex_ante_alert {
                    capiba_core::reputation::SCALE
                } else {
                    0
                },
                observed_positive: matches!(
                    status.as_str(),
                    "irregularity_found" | "access_denied"
                ),
                is_spot_check,
            });
        }
        let report_ym = now.get(..7).unwrap_or("2026-01");
        let epoch_key = anchor_ym_epoch(report_ym);
        let mut rep = build_gold_diagnostics_report_with_params(
            &diag_contracts,
            &epoch_key,
            &cal_samples,
            lookahead_excluded_n,
            &loaded_policy.params,
        );
        if let Some(ref mut brier) = rep.s3star_brier {
            brier.spot_check_reconstructed_ex_post = true;
        }
        save_gold_diagnostics_report(lakehouse_dir, &rep).map_err(map_lk_err)?;
        rep
    };

    // -------------------------------------------------------------------------
    // 5. Grafo CSR & Manifesto completo do Fork Pacífico
    // -------------------------------------------------------------------------
    let db_graph = db.clone();
    let lk_graph = lakehouse.graph.clone();
    let snap_path = CsrCivicGraph::default_snapshot_path(lakehouse.root_dir());
    let graph_stats = tokio::task::spawn_blocking(move || {
        let stats = lk_graph.rebuild_from_sql(&db_graph)?;
        let _ = lk_graph.save_binary_snapshot(&snap_path);
        Ok::<_, capiba_lakehouse::error::LakehouseError>(stats)
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro ao reconstruir grafo CSR: {e}")))?
    .map_err(map_lk_err)?;
    let manifest = lakehouse
        .build_full_fork_manifest()
        .await
        .map_err(map_lk_err)?;

    Ok(LakehouseSyncReport {
        lakehouse_dir: lakehouse_dir.display().to_string(),
        bronze_objects_written: bronze_written,
        bronze_objects_total: manifest.bronze_objects_count,
        silver_rows_written,
        gold_snapshots_count: gold_snapshots.len(),
        gold_regional_rollups_count: regional_rollups.len(),
        parquet_files_written,
        pmtiles_features_count: pmtiles_meta.feature_count,
        pmtiles_byte_len: pmtiles_meta.byte_len,
        pmtiles_path: primary_pmtiles_path.display().to_string(),
        pmtiles_tiles_alias_path: tiles_alias_path.display().to_string(),
        vector_chunks_upserted,
        vector_collections_updated,
        graph_nodes_count: graph_stats.node_count,
        splitting_clusters_count: diag_report.splitting_clusters.len(),
        spot_checks_count: diag_report.spot_checks.len(),
        contextual_points_extracted: contextual_eval.points_extracted,
        contextual_layers_evaluated: contextual_eval.layers_evaluated,
        historical_ibge_bridge_entries,
        qd_gazettes_indexed,
        manifest_sha256_hex: manifest.manifest_sha256_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_to_chunk_blocks_pii_and_accepts_public_summary() {
        let blocked = sanitize_to_chunk(ChunkInput {
            chunk_id: String::from("pii-1"),
            source_ref_id: String::from("SIG:1"),
            source_sha256_hex: String::from("a").repeat(64),
            territory_id: Some(String::from("br-pe-recife")),
            uf: Some(String::from("PE")),
            policy_domain_code: Some(String::from("saude")),
            valid_year: Some(2026),
            raw_text: "Paciente CPF 529.982.247-25 aguardando medicamento.",
            provenance: EvidenceProvenanceClass::UnverifiedLead,
        });
        assert!(blocked.is_none());

        let allowed = sanitize_to_chunk(ChunkInput {
            chunk_id: String::from("ok-1"),
            source_ref_id: String::from("CTR:CT-001"),
            source_sha256_hex: String::from("b").repeat(64),
            territory_id: Some(String::from("br-pe-recife")),
            uf: Some(String::from("PE")),
            policy_domain_code: Some(String::from("educacao")),
            valid_year: Some(2026),
            raw_text: "Contrato municipal para fornecimento de merenda escolar em creches.",
            provenance: EvidenceProvenanceClass::OfficialPrimary,
        })
        .expect("sanitized chunk");
        assert!(allowed.text().contains("merenda escolar"));
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sync_lakehouse_runs_end_to_end_on_offline_fixture() {
        let tmp = std::env::temp_dir().join(format!("capiba_etl_lk_sync_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let db = tmp.join("capiba.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db, &stat).expect("offline fixture");

        let rep = sync_lakehouse(&db, &stat, None)
            .await
            .expect("sync_lakehouse");
        assert!(rep.bronze_objects_total > 0);
        assert!(rep.silver_rows_written > 0);
        assert!(rep.gold_snapshots_count > 0);
        assert!(rep.parquet_files_written >= 2);
        assert!(rep.pmtiles_features_count > 0);
        assert!(PathBuf::from(&rep.pmtiles_path).exists());
        assert!(PathBuf::from(&rep.pmtiles_tiles_alias_path).exists());
        assert!(rep.vector_chunks_upserted > 0);
        assert_eq!(rep.manifest_sha256_hex.len(), 64);

        let lk_root = PathBuf::from(&rep.lakehouse_dir);
        assert!(lk_root.join("warehouse/capiba/gold_diagnostics/latest.json").exists());
        assert!(lk_root.join("bronze/A/budget_execution_loa").exists());
        assert!(lk_root.join("bronze/A/public_contracts").exists());

        // Multi-ano + theta externo real (não copia leontief_floor) + reserve_known + preservação dos eixos disponíveis no Gold
        let lk = CapibaLakehouse::open_local(lk_root);
        let mult_traj = lk
            .iceberg
            .load_territory_trajectory_sync("br-pe-recife", 2020, 2030)
            .expect("recife trajectory");
        assert!(!mult_traj.points.is_empty());
        let gold_pe_fixture = lk
            .iceberg
            .compute_gold_snapshots_sync(None, Some("PE"))
            .expect("gold pe fixture");
        let recife_gold_fixture = gold_pe_fixture
            .iter()
            .find(|g| g.territory_id == "br-pe-recife")
            .expect("recife gold fixture");
        assert!(recife_gold_fixture.s_vital_ppm.is_some());
        assert!(recife_gold_fixture.s_gov_ppm.is_some());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sync_lakehouse_materializes_multiyear_trajectories_external_theta_and_splitting_diagnostics() {
        let tmp = std::env::temp_dir().join(format!("capiba_etl_lk_wave1c_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let db_path = tmp.join("capiba.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat).expect("offline fixture");

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        db.in_transaction(|tx| {
            // Série multi-ano 2023 e 2024 além do ano mais recente, + queimadas_risco_fogo_medio real (ipea_inpe.rs)
            // + subdistrito (`level = 'neighborhood'`) para garantir isolamento do LOO municipal.
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, centroid_lat, centroid_lon, metadata_json, created_at)
                 VALUES ('br-pe-recife-rpa-test', 'br-pe-recife', 'neighborhood', 'RPA Test', -8.06, -34.88, '{\"uf\":\"PE\"}', '2024-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, is_provisional, reference_period, updated_at)
                 VALUES
                    ('br-pe-recife', 'ideb_anos_iniciais', 51000, 'nota', 2023, 'INEP', 0, '2023-final', '2024-01-01T00:00:00Z'),
                    ('br-pe-recife', 'queimadas_risco_fogo_medio', 1200, 'indice_0_1', 2023, 'INPE', 0, NULL, '2024-01-01T00:00:00Z'),
                    ('br-pe-recife', 'ideb_anos_iniciais', 54000, 'nota', 2024, 'INEP', 1, '2024-prelim', '2025-01-01T00:00:00Z'),
                    ('br-pe-recife-rpa-test', 'saneamento_adequado_pct', 990000, '%', 2023, 'SNIS', 0, NULL, '2024-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, committed_cents, liquidated_cents, paid_cents, budget_basis, source_name, updated_at)
                 VALUES
                    ('br-pe-recife', 'educacao', 2023, '12', 100000000, 75000000, 70000000, 70000000, 'loa_authorized', 'SICONFI', '2024-01-01T00:00:00Z')",
                &[],
            )?;
            // Dois contratos abaixo do corte S3* na mesma janela/órgão/empresa -> cluster de fracionamento
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, amendments_value_cents, paid_value_cents, start_date, status, source_name, updated_at)
                 VALUES
                    ('pc-split-1', 'CT-SP-1', (SELECT id FROM contractors LIMIT 1), (SELECT id FROM authority_units LIMIT 1), 'br-pe-recife', 'educacao', 'Lote fracionado 1', 30000000, 0, 10000000, '2026-02-01', 'active', 'PNCP', '2026-02-01T00:00:00Z'),
                    ('pc-split-2', 'CT-SP-2', (SELECT id FROM contractors LIMIT 1), (SELECT id FROM authority_units LIMIT 1), 'br-pe-recife', 'educacao', 'Lote fracionado 2', 30000000, 0, 10000000, '2026-03-01', 'active', 'PNCP', '2026-03-01T00:00:00Z')",
                &[],
            )?;
            // Contrato regular (20M < corte, 75% pago) com 2 equipamentos vinculados SEM sinais ex-ante,
            // mais 1 sinal pós-vistoria (created_at > f.created_at) e 1 sinal alheio em Recife:
            // não pode fabricar DivergenceAlert em `cal_rows` (`@cross-verifier` #121).
            tx.execute(
                "INSERT INTO public_facilities (id, territory_id, facility_type, managing_sphere, policy_domain_code, managing_authority_id, name, source_name, updated_at)
                 VALUES
                    ('fac-cal-1', 'br-pe-recife', 'school', 'municipal', 'educacao', (SELECT id FROM authority_units LIMIT 1), 'Escola Teste 1', 'INEP', '2026-01-01T00:00:00Z'),
                    ('fac-cal-2', 'br-pe-recife', 'school', 'municipal', 'educacao', (SELECT id FROM authority_units LIMIT 1), 'Escola Teste 2', 'INEP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, amendments_value_cents, paid_value_cents, start_date, status, source_name, updated_at)
                 VALUES ('pc-reg-2fac', 'CT-REG-2F', (SELECT id FROM contractors LIMIT 1), (SELECT id FROM authority_units LIMIT 1), 'br-pe-recife', 'educacao', 'Reforma 2 escolas', 20000000, 0, 15000000, '2026-02-01', 'active', 'PNCP', '2026-02-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contract_facilities (contract_id, facility_id)
                 VALUES ('pc-reg-2fac', 'fac-cal-1'), ('pc-reg-2fac', 'fac-cal-2')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO algedonic_signals (id, protocol_code, territory_id, policy_domain_code, demand_nature, federative_sphere, primary_authority_unit_id, current_escalation_stage, severity, summary, reporter_pseudonym_hash, trust_tier, algedonic_score_x100, facility_id, created_at, updated_at)
                 VALUES
                    ('sig-cal-post', 'CAP-CAL-POST', 'br-pe-recife', 'educacao', 'service_or_infrastructure_gap', 'municipal', (SELECT id FROM authority_units LIMIT 1), 1, 3, 'Sinal posterior a vistoria', 'rep-cal-1', 'corroborated', 300, 'fac-cal-1', '2026-04-01T00:00:00Z', '2026-04-01T00:00:00Z'),
                    ('sig-cal-other', 'CAP-CAL-OTH', 'br-pe-recife', 'educacao', 'service_or_infrastructure_gap', 'municipal', (SELECT id FROM authority_units LIMIT 1), 1, 3, 'Sinal em unidade nao vinculada', 'rep-cal-2', 'alert_ready', 300, NULL, '2026-03-01T00:00:00Z', '2026-03-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO field_audits_s3star (id, territory_id, contract_id, finding_status, summary, created_at, evidence_hash)
                 VALUES
                    ('s3-cal-1', 'br-pe-recife', 'pc-split-1', 'irregularity_found', 'Divergência identificada em vistoria', '2026-03-10T00:00:00Z', ?1),
                    ('s3-cal-reg', 'br-pe-recife', 'pc-reg-2fac', 'regular_verified', 'Duas escolas entregues regularmente', '2026-03-10T00:00:00Z', ?2)",
                &[
                    capiba_store::sql_db::SqlParam::from("c".repeat(64)),
                    capiba_store::sql_db::SqlParam::from("d".repeat(64)),
                ],
            )?;
            Ok(())
        })
        .expect("seed multiyear wave1c");

        let rep = sync_lakehouse(&db_path, &stat, None).await.expect("sync wave1c");
        assert!(rep.splitting_clusters_count >= 1);

        let lk = CapibaLakehouse::open_local(PathBuf::from(&rep.lakehouse_dir));
        let traj = lk
            .iceberg
            .load_territory_trajectory_sync("br-pe-recife", 2020, 2030)
            .expect("load traj");
        assert!(traj.points.len() >= 2);
        let p2023 = traj.points.iter().find(|p| p.valid_year == 2023).expect("2023 point");
        // theta externo (INPE risco_fogo 0.12 -> 120_000 ppm risco -> theta = 880_000 ppm);
        // sem RGF-05 ou DCA I-AB em 2023, LOA autorizada/empenhada NÃO é usada como caixa (`reserve_known = false`).
        assert_eq!(p2023.theta_basin_ppm, Some(880_000));
        assert_eq!(p2023.reserve_i64, 0);
        assert!(!p2023.reserve_known);
        assert_eq!(p2023.bitemporal_ex_ante_ppm, Some(700_000));

        // Gold snapshot de Recife não deve ser envenenado para Quarantine por anos anteriores parciais
        let gold_pe = lk
            .iceberg
            .compute_gold_snapshots_sync(None, Some("PE"))
            .expect("gold PE");
        let recife_gold = gold_pe
            .iter()
            .find(|g| g.territory_id == "br-pe-recife")
            .expect("recife gold");
        assert!(recife_gold.s_epi_ppm.is_some());
        assert!(recife_gold.s_vital_ppm.is_some());
        assert!(recife_gold.s_gov_ppm.is_some());
        assert_eq!(
            (recife_gold.level1_packed_byte >> 6) & 0b11,
            0,
            "br-pe-recife com IDEB + saneamento + LOA deve manter CoddStatusTag::Known (bits 6..8 == 0)"
        );
        assert_ne!(
            recife_gold.level1_packed_byte & 0b111,
            3,
            "br-pe-recife não pode cair em RegimeTag::Quarantine (3)"
        );

        let diag = capiba_lakehouse::diagnostics::load_gold_diagnostics_report(lk.root_dir())
            .expect("load diag")
            .expect("diag exists");
        assert!(!diag.splitting_clusters.is_empty());
        assert!(
            diag.s3star_brier
                .as_ref()
                .is_some_and(|b| b.sample_n >= 2 && b.binary_alert_regime)
        );
        // Prova direta da query S3* ex-ante: `pc-reg-2fac` (2 facilidades sem sinal pré-vistoria) tem contagem 0/0/0 (sem falso DivergenceAlert)
        let reg_counts = db
            .query_opt_async(
                "SELECT
                    (SELECT COUNT(*) FROM algedonic_signals s
                     WHERE s.facility_id IN (SELECT cf.facility_id FROM contract_facilities cf WHERE cf.contract_id = pc.id)
                       AND s.trust_tier != 'flagged_anomaly'
                       AND s.created_at <= f.created_at),
                    (SELECT COUNT(*) FROM algedonic_signals s
                     WHERE s.facility_id IN (SELECT cf.facility_id FROM contract_facilities cf WHERE cf.contract_id = pc.id)
                       AND s.trust_tier IN ('corroborated', 'alert_ready', 'dispatched', 'response_under_review', 'escalated')
                       AND s.created_at <= f.created_at),
                    (SELECT COUNT(DISTINCT s.facility_id) FROM algedonic_signals s
                     WHERE s.facility_id IN (SELECT cf.facility_id FROM contract_facilities cf WHERE cf.contract_id = pc.id)
                       AND s.trust_tier IN ('corroborated', 'alert_ready', 'dispatched', 'response_under_review', 'escalated')
                       AND s.created_at <= f.created_at)
                 FROM field_audits_s3star f
                 JOIN public_contracts pc ON pc.id = f.contract_id
                 WHERE f.id = 's3-cal-reg'",
                &[],
            )
            .await
            .expect("query reg_counts")
            .expect("s3-cal-reg row");
        assert_eq!(reg_counts.get_i64(0).unwrap(), 0);
        assert_eq!(reg_counts.get_i64(1).unwrap(), 0);
        assert_eq!(reg_counts.get_i64(2).unwrap(), 0);
        assert!(
            std::fs::read_dir(lk.root_dir().join("warehouse/capiba/gold_diagnostics/epochs"))
                .expect("epochs dir")
                .count()
                >= 1
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sync_lakehouse_enriches_amendments_facilities_mandates_sanctions_and_indicators() {
        let tmp = std::env::temp_dir().join(format!("capiba_etl_lk_enrich_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let db_path = tmp.join("capiba.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat).expect("offline fixture");

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        db.in_transaction(|tx| {
            tx.execute(
                "UPDATE contractors SET metadata_json = ?1
                 WHERE id = (SELECT id FROM contractors LIMIT 1)",
                &[capiba_store::sql_db::SqlParam::from(
                    r#"{"cgu_sanctioned":true,"cgu_sanctions_count":1,"cgu_sanctions":[{"registry":"CEIS","code":"1002","category":"Impedimento","fine_cents":50000}]}"#,
                )],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('br-pe-recife', 'capag_nota_score', 30000, 'nota_1_4', 2026, 'CAPAG', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO parliamentary_amendments (id, mandate_id, territory_id, policy_domain_code, fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at)
                 VALUES ('am-lk-test-1', (SELECT id FROM mandates LIMIT 1), 'br-pe-recife', 'educacao', 2025, 25000000, 10000000, 'Equipamentos escolares Recife', 'TransfereGov', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("enrich fixture");

        let rep = sync_lakehouse(&db_path, &stat, None)
            .await
            .expect("sync_lakehouse");
        assert!(rep.parquet_files_written >= 4);
        assert!(PathBuf::from(&rep.lakehouse_dir)
            .join("warehouse/capiba/silver_territory_indicators/latest.parquet")
            .exists());
        assert!(PathBuf::from(&rep.lakehouse_dir)
            .join("warehouse/capiba/silver_parliamentary_amendments/latest.parquet")
            .exists());
        assert!(rep.bronze_objects_total >= 5);

        let lk = CapibaLakehouse::open_local(PathBuf::from(&rep.lakehouse_dir));
        let stats = lk.graph.rebuild_from_sql(&db).expect("rebuild csr");
        assert!(stats.node_count > 0);
        let risk = lk
            .graph
            .analyze_entity_neighborhood(
                capiba_lakehouse::graph::GraphEntityKind::Territory,
                "br-pe-recife",
                4,
            )
            .expect("risk report");
        assert!(!risk.sanctioned_entities.is_empty());
        assert!(!risk.amendment_to_contractor_chains.is_empty());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn dca_committed_emits_reserve_unknown_and_trajectory_prevents_lookahead_or_operator_jump() {
        let tmp = std::env::temp_dir().join(format!("capiba_etl_lk_wave2a_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let db_path = tmp.join("capiba.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat).expect("offline fixture");

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, metadata_json, created_at)
                 VALUES ('br-pe-wave2a-test', NULL, 'municipality', 'Wave 2A Test', '{\"uf\":\"PE\"}', '2023-01-01T00:00:00Z')",
                &[],
            )?;
            // População registrada APENAS em 2025: não pode vazar via lookahead para 2023
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, is_provisional, updated_at)
                 VALUES
                    ('br-pe-wave2a-test', 'ideb_anos_iniciais', 50000, 'nota', 2023, 'INEP', 0, '2023-12-01T00:00:00Z'),
                    ('br-pe-wave2a-test', 'ideb_anos_iniciais', 50000, 'nota', 2024, 'INEP', 0, '2024-12-01T00:00:00Z'),
                    ('br-pe-wave2a-test', 'populacao_total', 320000000, 'hab', 2025, 'IBGE', 0, '2025-06-01T00:00:00Z')",
                &[],
            )?;
            // DCA comprometido (auth == comm) em 2023 e 2024: nunca deve fabricar reserve_known = true
            tx.execute(
                "INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, committed_cents, liquidated_cents, paid_cents, budget_basis, source_name, updated_at)
                 VALUES
                    ('br-pe-wave2a-test', 'educacao', 2023, '12', 50000000, 50000000, 40000000, 40000000, 'dca_committed', 'SICONFI', '2024-01-01T00:00:00Z'),
                    ('br-pe-wave2a-test', 'educacao', 2024, '12', 50000000, 50000000, 40000000, 40000000, 'dca_committed', 'SICONFI', '2025-01-01T00:00:00Z')",
                &[],
            )?;
            // Excede 250 municípios para preservar snapshots pré-existentes no teste de fallback por eixo
            for i in 0..255 {
                let d_id = format!("br-zz-dummy-{i}");
                let d_name = format!("Dummy {i}");
                tx.execute(
                    "INSERT INTO territories (id, parent_id, level, name, metadata_json, created_at)
                     VALUES (?1, NULL, 'municipality', ?2, '{\"uf\":\"ZZ\"}', '2023-01-01T00:00:00Z')",
                    &[
                        capiba_store::sql_db::SqlParam::from(d_id.as_str()),
                        capiba_store::sql_db::SqlParam::from(d_name.as_str()),
                    ],
                )?;
            }
            // Snapshot com s_gov_ppm muito inferior (ex.: 150_000) não pode causar salto de operador em 2024/2025
            // enquanto snap_vital (600_000) resgata o eixo ausente em 2025 via fallback por eixo
            tx.execute(
                "INSERT INTO territory_stoch_snapshots (territory_id, territory_name, territory_level, uf_code, level1_packed_byte, reputation_verdict, s_epi_ppm, s_vital_ppm, s_gov_ppm, leontief_floor_ppm, critical_vital_alert, computed_at)
                 VALUES ('br-pe-wave2a-test', 'Wave 2A Test', 'municipality', 'PE', 0, 'Em Alerta', 500000, 600000, 150000, 150000, 0, '2025-07-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed wave2a");

        let rep = sync_lakehouse(&db_path, &stat, None)
            .await
            .expect("sync wave2a");
        let lk = CapibaLakehouse::open_local(PathBuf::from(&rep.lakehouse_dir));
        let traj = lk
            .iceberg
            .load_territory_trajectory_sync("br-pe-wave2a-test", 2020, 2030)
            .expect("load traj");
        let p2023 = traj.points.iter().find(|p| p.valid_year == 2023).expect("2023");
        let p2024 = traj.points.iter().find(|p| p.valid_year == 2024).expect("2024");
        let p2025 = traj.points.iter().find(|p| p.valid_year == 2025).expect("2025");

        let silver_ind_rows = capiba_lakehouse::iceberg_parquet::read_silver_indicators_parquet(
            &lk.root_dir()
                .join("warehouse/capiba/silver_official_indicators/latest.parquet"),
        )
        .expect("read silver_official_indicators parquet");
        let pop_for_year = |yr: i32| -> Option<i64> {
            silver_ind_rows.iter().find_map(|row| match row {
                capiba_lakehouse::iceberg::SilverRow::OfficialIndicator {
                    territory_id,
                    valid_year,
                    population_n,
                    ..
                } if territory_id == "br-pe-wave2a-test" && *valid_year == yr => *population_n,
                _ => None,
            })
        };

        assert!(!p2023.reserve_known);
        assert_eq!(p2023.reserve_i64, 0);
        assert!(!p2024.reserve_known);
        assert_eq!(p2024.reserve_i64, 0);

        assert_eq!(pop_for_year(2023), None, "2025 pop must not leak back to 2023");
        assert_eq!(pop_for_year(2024), None, "2025 pop must not leak back to 2024");
        assert_eq!(pop_for_year(2025), Some(32_000));

        assert_eq!(
            p2023.s_gov_ppm,
            Some(800_000),
            "LOA 40M/50M em 2023 deve resultar em s_gov_ppm = 800_000"
        );
        assert_eq!(
            p2024.s_gov_ppm,
            Some(800_000),
            "unchanged indicators/LOA must produce homogeneous s_gov_ppm without snapshot jump"
        );
        assert_eq!(
            p2025.s_gov_ppm,
            Some(800_000),
            "latest_yr 2025 must carry homogeneous as-of LOA (800_000) instead of snapshot jump (150_000)"
        );
        assert_ne!(p2025.s_gov_ppm, Some(150_000));
        assert_eq!(
            p2025.s_vital_ppm,
            Some(600_000),
            "per-axis fallback must rescue missing vital axis on latest_yr without spurious Quarantine"
        );

        // Omissão verificada em territory_data_provenance deve reduzir s_gov_ppm no histórico
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, reference_year, records_count, checked_at)
                 VALUES ('br-pe-wave2a-test', 'A', 'pncp_contracts', 'PNCP', 'entity_omission_verified', 2024, 0, '2024-06-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("insert omission provenance");
        let rep_om = sync_lakehouse(&db_path, &stat, None)
            .await
            .expect("sync wave2a omission");
        let lk_om = CapibaLakehouse::open_local(PathBuf::from(&rep_om.lakehouse_dir));
        let traj_om = lk_om
            .iceberg
            .load_territory_trajectory_sync("br-pe-wave2a-test", 2020, 2030)
            .expect("load traj omission");
        let p2023_om = traj_om.points.iter().find(|p| p.valid_year == 2023).expect("2023 om");
        let p2024_om = traj_om.points.iter().find(|p| p.valid_year == 2024).expect("2024 om");
        assert_eq!(p2023_om.s_gov_ppm, Some(800_000), "omissão de 2024 não pode vazar retroativamente para 2023");
        assert!(
            p2024_om.s_gov_ppm.is_some_and(|v| v < 800_000),
            "entity_omission_verified em 2024 deve reduzir s_gov_ppm em 2024: got {:?}",
            p2024_om.s_gov_ppm
        );

        // Wave 3A: DEC-014 parity em Gold Parquet (95% LOA total mas 20% em função vital >=5% derruba s_gov_ppm)
        // + PGFN/TCU sanções incluídas no Bronze e nos chunks vetoriais sem depender de `cgu_sanctioned`.
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, paid_cents, source_name, budget_basis, updated_at)
                 VALUES
                    ('br-pe-wave2a-test', 'orcamento_integridade_administracao', 2025, '04', 90000000, 90000000, 'SICONFI', 'loa_authorized', '2025-12-01T00:00:00Z'),
                    ('br-pe-wave2a-test', 'saude', 2025, '10', 10000000, 2000000, 'SICONFI', 'loa_authorized', '2025-12-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
                 VALUES ('auth-w3a', 'Prefeitura Teste', 'executive', 'executive_head', 'municipal', '2025-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at)
                 VALUES ('ctr-pgfn-w3a', '12345678000199', 'Fornecedor PGFN Ltda', 'PNCP', '{\"pgfn_sanctions\":[{\"registry\":\"SIDA\",\"code\":\"INS-1\",\"situacao\":\"ATIVA\"}]}', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, amendments_value_cents, paid_value_cents, start_date, status, source_name, updated_at)
                 VALUES ('pc-pgfn-w3a', 'CT-PGFN-01', 'ctr-pgfn-w3a', 'auth-w3a', 'br-pe-wave2a-test', 'saude', 'Insumos médicos', 500000, 0, 500000, '2025-02-01', 'active', 'PNCP', '2025-02-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed dec014 & pgfn sanction");

        let rep_w3a = sync_lakehouse(&db_path, &stat, None)
            .await
            .expect("sync w3a");
        let lk_w3a = CapibaLakehouse::open_local(PathBuf::from(&rep_w3a.lakehouse_dir));
        let traj_w3a = lk_w3a
            .iceberg
            .load_territory_trajectory_sync("br-pe-wave2a-test", 2020, 2030)
            .expect("load traj w3a");
        let p2025_w3a = traj_w3a.points.iter().find(|p| p.valid_year == 2025).expect("2025 w3a");
        assert!(
            p2025_w3a.s_gov_ppm.is_some_and(|v| v <= 200_000),
            "DEC-014 vital LOA 20% must cap Gold s_gov_ppm at <=200k even with 95% total execution: got {:?}",
            p2025_w3a.s_gov_ppm
        );

        let emb = capiba_lakehouse::vector::DeterministicHashEmbedder::default();
        let qvecs = capiba_lakehouse::vector::EmbeddingPort::embed_batch(
            &emb,
            &["antifraude Fornecedor PGFN Ltda PGFN SIDA"],
        )
        .await
        .expect("embed");
        let outcome = ParquetVectorStore::new(lk_w3a.root_dir().to_path_buf())
            .hybrid_search_sync(
                capiba_lakehouse::vector::VectorCollection::PncpContracts,
                capiba_lakehouse::vector::EmbeddingPort::spec(&emb),
                "antifraude Fornecedor PGFN Ltda PGFN SIDA",
                &qvecs[0],
                &capiba_lakehouse::vector::VectorScopeFilter {
                    territory_id: Some(String::from("br-pe-wave2a-test")),
                    ..Default::default()
                },
                50,
            )
            .expect("search vector");
        let hits = match outcome {
            capiba_lakehouse::vector::HybridRetrievalOutcome::Hits { hits, .. } => hits,
            other => panic!("expected vector hits for PGFN sanction, got {other:?}"),
        };
        assert!(
            hits.iter().any(|c| c.ref_id == "SANC:ctr-pgfn-w3a"),
            "PGFN-only contractor must emit sanction vector chunk without cgu_sanctioned: {hits:?}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn postgres_sync_lakehouse_from_db_works() {
        let require_pg = std::env::var("CAPIBA_REQUIRE_PG_TESTS").as_deref() == Ok("1");
        let pg_url = match std::env::var("CAPIBA_TEST_POSTGRES_URL") {
            Ok(v) if !v.trim().is_empty() => v,
            _ if require_pg => {
                panic!("CAPIBA_REQUIRE_PG_TESTS=1 exige CAPIBA_TEST_POSTGRES_URL definida");
            }
            _ => return,
        };

        use capiba_store::sql_db::SqlParam;

        let db = CivicSqlDb::connect_postgres(&pg_url).expect("connect pg");
        db.init_schema_async().await.expect("init pg schema");

        let pool = db.pg_pool().expect("pg pool");
        let client = pool.get().await.expect("pg client");
        client
            .batch_execute(
                "TRUNCATE TABLE federation_applied_events, federation_peer_cursors, federation_outbox_events,
                 federation_peers, algedonic_notifications, temporal_vault_seals,
                 s3star_witness_attestations, field_audits_s3star, contract_facilities,
                 public_contracts, contractor_partners_qsa, contractors, parliamentary_amendments,
                 mandates, community_org_rehab_states, equivocation_certificates, signal_community_attestations,
                 consumed_capabilities, authority_events, signal_corroborations,
                 signal_authority_targets, algedonic_signals, community_orgs,
                 territory_stoch_snapshots, territory_data_provenance, territory_indicators,
                 budget_execution_loa, authority_territories, authority_units, public_facilities,
                 competence_routing_rules, ledger_checkpoints, audit_ledger, territories
                 RESTART IDENTITY CASCADE;",
            )
            .await
            .expect("truncate pg lakehouse test");
        drop(client);

        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, centroid_lat, centroid_lon, metadata_json, created_at)
                 VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', -8.0476, -34.8770, '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('br-pe-recife', 'populacao_total', 14889200000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, reference_year, records_count, checked_at)
                 VALUES ('br-pe-recife', 'A', 'ibge_censo', 'IBGE Censo 2022', 'ingested', 2022, 1, '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at)
                 VALUES ('sec-recife-lk', 'Secretaria Municipal Recife', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, 1, '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                 VALUES ('sec-recife-lk', 'br-pe-recife', 'primary')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at)
                 VALUES ('ctr-lk-1', '12.345.678/0001-99', 'Construtora Capiba LTDA', 'Capiba Obras', 'empresa_privada', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
                 VALUES ('ctr-lk-1', 'Ana Cidadã', 'hash-ana-1', 'Sócia', 2025, 'RFB')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, amendments_value_cents, paid_value_cents, start_date, status, source_name, updated_at)
                 VALUES ('pc-lk-1', 'CT-LK-01', 'ctr-lk-1', 'sec-recife-lk', 'br-pe-recife', 'educacao', 'Reforma de creches municipais', 20000000, 0, 5000000, '2026-01-10', 'active', 'PNCP', '2026-01-10T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, committed_cents, liquidated_cents, paid_cents, source_name, updated_at)
                 VALUES ('br-pe-recife', 'educacao', 2026, '12', 100000000, 50000000, 40000000, 30000000, 'SICONFI', '2026-01-10T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO algedonic_signals (id, protocol_code, territory_id, policy_domain_code, demand_nature, federative_sphere, primary_authority_unit_id, current_escalation_stage, severity, summary, reporter_pseudonym_hash, trust_tier, algedonic_score_x100, created_at, updated_at)
                 VALUES ('sig-lk-1', 'CAP-LK-1', 'br-pe-recife', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-recife-lk', 1, 3, 'Creche sem abastecimento de agua', 'rep-hash-1', 'corroborated', 300, '2026-01-15T00:00:00Z', '2026-01-15T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO field_audits_s3star (id, territory_id, contract_id, finding_status, summary, created_at, evidence_hash)
                 VALUES ('s3-lk-1', 'br-pe-recife', 'pc-lk-1', 'regular_verified', 'Obra em andamento regular', '2026-01-20T00:00:00Z', ?1)",
                &[SqlParam::from("a".repeat(64))],
            )?;
            Ok(())
        })
        .expect("seed pg lakehouse");

        let tmp = std::env::temp_dir().join(format!("capiba_pg_lk_sync_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let static_dir = tmp.join("static");
        let lk_dir = tmp.join("lakehouse");
        std::fs::create_dir_all(&static_dir).expect("mkdir static");

        let rep = sync_lakehouse_from_db(&db, &static_dir, Some(&lk_dir))
            .await
            .expect("sync_lakehouse_from_db pg");
        assert!(rep.bronze_objects_total > 0);
        assert!(rep.silver_rows_written > 0);
        assert!(rep.gold_snapshots_count > 0);
        assert!(rep.parquet_files_written >= 2);
        assert!(rep.pmtiles_features_count > 0);
        assert!(rep.vector_chunks_upserted > 0);
        assert!(rep.graph_nodes_count >= 4);
        assert_eq!(rep.manifest_sha256_hex.len(), 64);
        assert!(lk_dir.join("warehouse/capiba/gold_diagnostics/latest.json").exists());
        assert!(lk_dir.join("bronze/A/budget_execution_loa").exists());
        assert!(lk_dir.join("bronze/A/public_contracts").exists());

        let lk = CapibaLakehouse::open_local(lk_dir);
        let mult_traj = lk
            .iceberg
            .load_territory_trajectory_sync("br-pe-recife", 2020, 2030)
            .expect("recife trajectory");
        assert!(!mult_traj.points.is_empty());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn expired_cgu_sanction_emits_no_vector_alert_or_brier_flag() {
        let tmp = std::env::temp_dir().join(format!("capiba_etl_sanc_exp_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let db_path = tmp.join("capiba.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat).expect("offline fixture");

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        let expired_meta = r#"{"cgu_sanctioned":true,"cgu_sanctions_count":1,"cgu_sanctions":[{"registry":"CEIS","code":"EXP-1","category":"Impedimento cumprido","end_date":"2020-12-31","fine_cents":50000}]}"#;
        db.in_transaction(|tx| {
            tx.execute(
                "UPDATE contractors SET metadata_json = ?1
                 WHERE id = (SELECT id FROM contractors LIMIT 1)",
                &[capiba_store::sql_db::SqlParam::from(expired_meta)],
            )?;
            tx.execute(
                "UPDATE public_contracts SET initial_value_cents = 500_000, amendments_value_cents = 0, paid_value_cents = 500_000, updated_at = '2026-01-10T00:00:00Z'",
                &[],
            )?;
            tx.execute(
                "INSERT INTO field_audits_s3star (id, territory_id, contract_id, finding_status, summary, created_at, evidence_hash)
                 VALUES ('s3-exp-test', 'br-pe-recife', (SELECT id FROM public_contracts LIMIT 1), 'regular_verified', 'Entrega comprovada em campo', '2026-01-20T00:00:00Z', ?1)",
                &[capiba_store::sql_db::SqlParam::from("b".repeat(64))],
            )?;
            Ok(())
        })
        .expect("seed expired sanction");

        let rep = sync_lakehouse(&db_path, &stat, None)
            .await
            .expect("sync_lakehouse");
        let lk = CapibaLakehouse::open_local(PathBuf::from(&rep.lakehouse_dir));
        let stats = lk.graph.rebuild_from_sql(&db).expect("rebuild");
        let risk = lk
            .graph
            .analyze_entity_neighborhood(
                capiba_lakehouse::graph::GraphEntityKind::Territory,
                "br-pe-recife",
                4,
            )
            .expect("risk");
        assert_eq!(risk.linked_sanction_stock_cents, 0);
        assert!(risk.sanctioned_entities.is_empty());
        assert!(stats.node_count > 0);

        let emb = DeterministicHashEmbedder::default();
        let qvecs = emb
            .embed_batch(&["Alerta antifraude CGU"])
            .await
            .expect("embed");
        let outcome = lk
            .vector
            .hybrid_search(
                VectorCollection::PncpContracts,
                emb.spec(),
                "Alerta antifraude CGU",
                &qvecs[0],
                &capiba_lakehouse::vector::VectorScopeFilter::default(),
                5,
            )
            .await
            .expect("vec search");
        if let capiba_lakehouse::vector::HybridRetrievalOutcome::Hits { hits, .. } = outcome {
            assert!(
                !hits.iter().any(|h| h.ref_id.starts_with("CGU-SANC:")),
                "expired sanction must not emit CGU-SANC vector alert: {hits:?}"
            );
        }

        let gold_diag = std::fs::read_to_string(
            PathBuf::from(&rep.lakehouse_dir).join("warehouse/capiba/gold_diagnostics/latest.json"),
        )
        .expect("gold diagnostics json");
        let diag_val: Value = serde_json::from_str(&gold_diag).expect("parse gold diag");
        let brier = &diag_val["s3star_brier"];
        assert_eq!(
            brier["sample_n"].as_u64(),
            Some(1),
            "expected 1 sample in s3star_brier: {diag_val}"
        );
        assert_eq!(brier["verification_bias_warning"].as_bool(), Some(true));
        assert_eq!(brier["lookahead_excluded_n"].as_u64(), Some(0));

        // P1-3B3: Contrato atualizado APÓS a auditoria S3* deve ser excluído (`lookahead_excluded_n >= 1`)
        // e PGFN root8/futuro não pode vazar como alerta ex-ante em auditoria de 2024.
        db.in_transaction(|tx| {
            tx.execute(
                "UPDATE public_contracts SET updated_at = '2026-06-01T00:00:00Z'
                 WHERE id = (SELECT contract_id FROM field_audits_s3star WHERE id = 's3-exp-test')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at)
                 VALUES ('ctr-pgfn-2024', '98765432000188', 'Empresa Hist 2024', 'PNCP',
                         '{\"pgfn_divida_ativa\":{\"match_scope\":\"cnpj_root_8\",\"inscricoes_count\":2,\"total_consolidado_brl\":250000.0,\"ref_period\":\"2026-Q3\"}}',
                         '2024-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, amendments_value_cents, paid_value_cents, start_date, status, source_name, updated_at)
                 VALUES ('pc-hist-2024', 'CT-2024-01', 'ctr-pgfn-2024', (SELECT id FROM authority_units LIMIT 1), 'br-pe-recife', 'educacao', 'Obra 2024', 500000, 0, 500000, '2024-02-01', 'active', 'PNCP', '2024-03-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO field_audits_s3star (id, territory_id, contract_id, finding_status, summary, created_at, evidence_hash)
                 VALUES ('s3-hist-2024', 'br-pe-recife', 'pc-hist-2024', 'regular_verified', 'Obra regular em 2024', '2024-04-01T00:00:00Z', ?1)",
                &[capiba_store::sql_db::SqlParam::from("e".repeat(64))],
            )?;
            Ok(())
        })
        .expect("seed lookahead and pgfn root8");

        let rep2 = sync_lakehouse(&db_path, &stat, None)
            .await
            .expect("sync_lakehouse 2");
        let gold_diag2 = std::fs::read_to_string(
            PathBuf::from(&rep2.lakehouse_dir).join("warehouse/capiba/gold_diagnostics/latest.json"),
        )
        .expect("gold diagnostics 2");
        let diag_val2: Value = serde_json::from_str(&gold_diag2).expect("parse gold diag 2");
        let brier2 = &diag_val2["s3star_brier"];
        assert_eq!(brier2["lookahead_excluded_n"].as_u64(), Some(1));
        assert_eq!(brier2["sample_n"].as_u64(), Some(1));
        assert_eq!(brier2["brier_ppm"].as_i64(), Some(0), "root8 PGFN 2026 must not false-trigger ex-ante alert on 2024 audit");
        // P1-3B3: Brier check ok
        assert_eq!(brier["brier_ppm"].as_i64(), Some(0));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn retrospective_vital_recovery_is_not_locked_absorbed_and_rreo_liquidated_fallback() {
        let tmp = std::env::temp_dir().join(format!("capiba_sync_3c_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let stat = tmp.join("static");
        std::fs::create_dir_all(&stat).unwrap();
        let db_path = tmp.join("capiba_sync_3c.sqlite");
        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        db.init_schema_async().await.expect("init schema");

        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, name, level, parent_id, metadata_json, created_at)
                 VALUES ('br-pe', 'Pernambuco', 'state', NULL, '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z'),
                        ('br-pe-rec', 'Recife Teste', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z'),
                        ('br-pe-crossyr', 'Teste Passivo Ausente', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2024-01-01T00:00:00Z')",
                &[],
            )?;
            // Em 2022 saneamento < 50% (crítico retrospectivo); em 2025 recuperou para 82%! Plus DCA I-AB liquidez em 2025.
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('br-pe-rec', 'saneamento_adequado_pct', 350000, '%', 2022, 'SNIS', '2023-01-01T00:00:00Z'),
                        ('br-pe-rec', 'taxa_alfabetizacao_pct', 900000, '%', 2022, 'IBGE', '2023-01-01T00:00:00Z'),
                        ('br-pe-rec', 'saneamento_adequado_pct', 820000, '%', 2025, 'SNIS', '2026-01-01T00:00:00Z'),
                        ('br-pe-rec', 'taxa_alfabetizacao_pct', 900000, '%', 2025, 'IBGE', '2026-01-01T00:00:00Z'),
                        ('br-pe-rec', 'siconfi_dca_caixa_equivalentes_brl', 250000000, 'BRL', 2025, 'SICONFI', '2026-02-01T00:00:00Z'),
                        ('br-pe-rec', 'siconfi_dca_passivo_circulante_brl', 50000000, 'BRL', 2025, 'SICONFI', '2026-02-01T00:00:00Z'),
                        ('br-pe-crossyr', 'saneamento_adequado_pct', 820000, '%', 2025, 'SNIS', '2026-01-01T00:00:00Z'),
                        ('br-pe-crossyr', 'taxa_alfabetizacao_pct', 900000, '%', 2025, 'IBGE', '2026-01-01T00:00:00Z'),
                        ('br-pe-crossyr', 'siconfi_dca_passivo_circulante_brl', 10000000, 'BRL', 2022, 'SICONFI', '2023-02-01T00:00:00Z'),
                        ('br-pe-crossyr', 'siconfi_dca_caixa_equivalentes_brl', 100000000, 'BRL', 2025, 'SICONFI', '2026-02-01T00:00:00Z')",
                &[],
            )?;
            // 2022 DCA + 2025 encerrado RREO sem DCA (`paid_cents=0, liquidated_cents=85%`), + 2026-B1 provisório (`liquidated=10%`)
            tx.execute(
                "INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, committed_cents, liquidated_cents, paid_cents, source_name, is_provisional, budget_basis, updated_at)
                 VALUES ('br-pe-rec', 'educacao', 2022, '12', 10000000, 9000000, 8500000, 8500000, 'SICONFI', 0, 'dca_committed', '2023-02-01T00:00:00Z'),
                        ('br-pe-rec', 'educacao', 2025, '12', 10000000, 9000000, 8500000, 0, 'SICONFI', 0, 'loa_authorized', '2026-02-01T00:00:00Z'),
                        ('br-pe-rec', 'educacao', 2026, '12', 10000000, 1500000, 1000000, 0, 'SICONFI', 1, 'loa_authorized', '2026-04-01T00:00:00Z'),
                        ('br-pe-crossyr', 'educacao', 2025, '12', 10000000, 9000000, 8500000, 0, 'SICONFI', 0, 'loa_authorized', '2026-02-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed 3c");

        let rep = sync_lakehouse(&db_path, &stat, None)
            .await
            .expect("sync 3c");
        let lk = CapibaLakehouse::open_local(PathBuf::from(&rep.lakehouse_dir));
        let gold = lk
            .iceberg
            .compute_gold_snapshots_sync(None, Some("PE"))
            .expect("gold 3c");
        let row = gold
            .iter()
            .find(|r| r.territory_id == "br-pe-rec")
            .expect("rec row");
        assert_eq!(row.s_vital_ppm, Some(820_000), "C1: saneamento recuperado em 2025 reflete 82% sem ser mascarado");
        assert_eq!(row.s_gov_ppm, Some(850_000), "C2a: 2025 RREO sem DCA deve usar liquidated 85%, não 0% de paid ou B1");
        assert!(!row.trajectory_absorbed);
        let cue = capiba_core::civic_stoch::Level1Cue::unpack(row.level1_packed_byte).unwrap();
        assert!(!cue.algedonic, "C1: DEC-040(a) não pode travar AlgedonicHalt em município recuperado");

        let traj = lk
            .iceberg
            .load_territory_trajectory_sync("br-pe-rec", 2020, 2030)
            .expect("traj 3c");
        assert!(!traj.absorbed);
        assert_eq!(traj.binding_axis.as_deref(), Some("vital"), "C1: eixo vital preservado no diagnóstico longitudinal");
        // DCA I-AB (25k - 5k = 20k BRL) sobrepõe folga LOA (10k/100 = 100) em 2025 (`DEC-067`).
        assert_eq!(traj.terminal_reserve_i64, Some(20_000));

        // P1-4A2 / P1-4A3: `t.created_at = 2024` com indicador 2025 normaliza recorded_at sem falha, e passivo 2022 != caixa 2025 não usa LOA como caixa (`reserve_known = false`).
        let traj_cross = lk
            .iceberg
            .load_territory_trajectory_sync("br-pe-crossyr", 2020, 2030)
            .expect("traj crossyr");
        assert_eq!(traj_cross.terminal_reserve_i64, None);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn wave7a_signed_loa_overcommit_multisat_theta_and_proxy_carry_forward_work() {
        let tmp = std::env::temp_dir().join(format!("capiba_sync_7a_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let stat = tmp.join("static");
        std::fs::create_dir_all(&stat).unwrap();
        let db_path = tmp.join("capiba_sync_7a.sqlite");
        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        db.init_schema_async().await.expect("init schema");

        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, name, level, parent_id, metadata_json, created_at)
                 VALUES ('br-pe', 'Pernambuco', 'state', NULL, '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z'),
                        ('br-pe-over', 'Overcommit', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z'),
                        ('br-pe-p1', 'Peer 1', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z'),
                        ('br-pe-p2', 'Peer 2', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z'),
                        ('br-pe-p3', 'Peer 3', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            // Peers em 2023 -> mediana 700_000 para br-pe-over em 2025 via carry-forward (`uf_sanitation_proxy_as_of_2023`).
            // Em 2025, `siconfi_rgf05_caixa_liquida_brl` negativo (`-50_000` BRL) deve sobreviver sem clamp `*v >= 0`.
            // Em 2026, br-pe-over recebe multisat_medio (0.60 -> theta 400k) e pico_anual (0.85 -> theta 150k, mínimo vence!).
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('br-pe-p1', 'saneamento_adequado_pct', 600000, '%', 2023, 'SNIS', '2024-01-01T00:00:00Z'),
                        ('br-pe-p2', 'saneamento_adequado_pct', 700000, '%', 2023, 'SNIS', '2024-01-01T00:00:00Z'),
                        ('br-pe-p3', 'saneamento_adequado_pct', 800000, '%', 2023, 'SNIS', '2024-01-01T00:00:00Z'),
                        ('br-pe-over', 'taxa_alfabetizacao_pct', 900000, '%', 2025, 'IBGE', '2026-01-01T00:00:00Z'),
                        ('br-pe-over', 'siconfi_rgf05_caixa_liquida_brl', -500000000, 'BRL', 2025, 'SICONFI', '2026-01-01T00:00:00Z'),
                        ('br-pe-over', 'taxa_alfabetizacao_pct', 900000, '%', 2026, 'IBGE', '2026-01-01T00:00:00Z'),
                        ('br-pe-over', 'queimadas_risco_fogo_multisat_medio', 6000, 'indice_0_1', 2026, 'INPE', '2026-02-01T00:00:00Z'),
                        ('br-pe-over', 'queimadas_risco_fogo_pico_anual', 8500, 'indice_0_1', 2026, 'INPE', '2026-02-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, committed_cents, liquidated_cents, paid_cents, source_name, is_provisional, budget_basis, updated_at)
                 VALUES ('br-pe-over', 'educacao', 2025, '12', 10000000, 15000000, 8000000, 8000000, 'SICONFI', 0, 'loa_authorized', '2026-01-01T00:00:00Z'),
                        ('br-pe-over', 'educacao', 2026, '12', 10000000, 9000000, 8500000, 8500000, 'SICONFI', 0, 'loa_authorized', '2026-06-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed 7a");

        let rep = sync_lakehouse(&db_path, &stat, None)
            .await
            .expect("sync 7a");
        let lk = CapibaLakehouse::open_local(PathBuf::from(&rep.lakehouse_dir));
        let gold = lk
            .iceberg
            .compute_gold_snapshots_sync(None, Some("PE"))
            .expect("gold 7a");
        let row = gold
            .iter()
            .find(|r| r.territory_id == "br-pe-over")
            .expect("over row");
        assert_eq!(row.theta_basin_ppm, Some(150_000), "worst risk (pico_anual 85% -> 150k slack) must win via min");
        assert_eq!(row.theta_basin_source.as_deref(), Some("direct_environmental"));

        let traj = lk
            .iceberg
            .load_territory_trajectory_sync("br-pe-over", 2025, 2026)
            .expect("traj 7a");
        assert_eq!(traj.points.len(), 2);
        let p2025 = traj.points.iter().find(|p| p.valid_year == 2025).expect("2025");
        assert_eq!(p2025.reserve_i64, -50_000, "negative SICONFI RGF-05 caixa liquida must surface without >= 0 clamp");
        assert_eq!(p2025.theta_basin_ppm, Some(700_000));
        assert_eq!(p2025.theta_basin_source.as_deref(), Some("uf_sanitation_proxy_as_of_2023"));
        assert_eq!(traj.theta_basin_source.as_deref(), Some("mixed"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn gold_regional_rollups_export_preserves_transversal_meshes_and_interstate_consortia() {
        let tmp = std::env::temp_dir().join(format!("capiba_sync_reg_rollup_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let stat = tmp.join("static");
        std::fs::create_dir_all(&stat).unwrap();
        let db_path = tmp.join("capiba_reg.sqlite");
        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        db.init_schema_async().await.expect("init schema");

        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, name, level, parent_id, metadata_json, created_at)
                 VALUES ('br-pe', 'Pernambuco', 'state', NULL, '{\"uf\":\"PE\"}', '2025-01-01T00:00:00Z'),
                        ('br-pb', 'Paraiba', 'state', NULL, '{\"uf\":\"PB\"}', '2025-01-01T00:00:00Z'),
                        ('br-pe-petrolina', 'Petrolina', 'municipality', 'br-pe', '{\"uf\":\"PE\",\"ibge_code\":\"2611101\"}', '2025-01-01T00:00:00Z'),
                        ('br-ba-juazeiro', 'Juazeiro', 'municipality', NULL, '{\"uf\":\"BA\",\"ibge_code\":\"2918407\"}', '2025-01-01T00:00:00Z'),
                        ('br-rm-ride-petrolina-juazeiro', 'RIDE Petrolina-Juazeiro', 'metropolitan_region', NULL, '{\"mesh_id\":\"rm_ride\"}', '2025-01-01T00:00:00Z'),
                        ('br-cir-petrolina', 'CIR Petrolina', 'health_region', 'br-pe', '{\"uf\":\"PE\",\"mesh_id\":\"sus_cir\"}', '2025-01-01T00:00:00Z'),
                        ('consortium:c-inter-1', 'Consorcio Intermunicipal Sao Francisco', 'intermunicipal_consortium', NULL, '{\"territory_scope\":\"consortium\",\"ufs\":[\"PE\",\"BA\"]}', '2025-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_meshes (mesh_id, mesh_kind, vintage_year, valid_from, is_exact_partition, source_name, created_at)
                 VALUES ('rm_ride', 'official_transversal', 2025, '2025-01-01', 1, 'IBGE', '2025-01-01T00:00:00Z'),
                        ('sus_cir', 'official_transversal', 2025, '2025-01-01', 1, 'DATASUS', '2025-01-01T00:00:00Z'),
                        ('munic_consortia', 'intermunicipal_consortium', 2025, '2025-01-01', 0, 'IBGE', '2025-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_closure (mesh_id, ancestor_id, descendant_id, depth)
                 VALUES ('rm_ride', 'br-rm-ride-petrolina-juazeiro', 'br-pe-petrolina', 1),
                        ('rm_ride', 'br-rm-ride-petrolina-juazeiro', 'br-ba-juazeiro', 1),
                        ('sus_cir', 'br-cir-petrolina', 'br-pe-petrolina', 1),
                        ('munic_consortia', 'consortium:c-inter-1', 'br-pe-petrolina', 1),
                        ('munic_consortia', 'consortium:c-inter-1', 'br-ba-juazeiro', 1)",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('br-pe-petrolina', 'saneamento_adequado_pct', 820000, '%', 2025, 'SNIS', '2025-06-01T00:00:00Z'),
                        ('br-ba-juazeiro', 'saneamento_adequado_pct', 780000, '%', 2025, 'SNIS', '2025-06-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, policy_domain_code, created_at)
                 VALUES ('c-inter-1', 'Consorcio Intermunicipal SF', 'executive', 'public_consortium', 'intermunicipal', 'saude', '2025-06-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, cnpj_root_8, legal_name, source_name, created_at)
                 VALUES ('ctr-reg-1', '12345678000199', '12345678', 'Empresa Regional LTDA', 'PNCP', '2025-06-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, amendments_value_cents, paid_value_cents, start_date, status, source_name, updated_at)
                 VALUES ('pc-cons-1', '001/2025', 'ctr-reg-1', 'c-inter-1', 'consortium:c-inter-1', 'saude', 'Compra compartilhada', 15000000, 0, 7500000, '2025-03-01', 'active', 'PNCP', '2025-06-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_rollup_snapshots (mesh_id, territory_id, territory_level, valid_year, metric_code, n_total, n_known, n_applicable_unknown, n_inapplicable, n_not_askable, eligible_universe, coverage_ppm, num_sum_text, den_sum_text, ratio_ppm, ratio_codd_tag, flags_bitmask, level1_packed_byte, computed_at)
                 VALUES ('rm_ride', 'br-rm-ride-petrolina-juazeiro', 'metropolitan_region', 2025, 'saneamento_adequado_pct', 2, 2, 0, 0, 0, 2, 1000000, '1600000', '2000000', 800000, 0, 0, 2, '2025-06-01T00:00:00Z'),
                        ('munic_consortia', 'consortium:c-inter-1', 'intermunicipal_consortium', 2025, 'consortium_hub_capture_ratio_ppm', 2, 2, 0, 0, 0, 2, 1000000, '350000', '1000000', 350000, 0, 0, 1, '2025-06-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed regional rollups");

        let rep = sync_lakehouse(&db_path, &stat, None)
            .await
            .expect("sync_lakehouse regional");
        assert!(rep.gold_regional_rollups_count >= 3);

        let lk_dir = PathBuf::from(&rep.lakehouse_dir);
        assert!(
            lk_dir
                .join("warehouse/capiba/gold_regional_rollups/mesh=rm_ride/valid_year=2025/part.parquet")
                .exists(),
            "deve materializar particao Parquet rm_ride/valid_year=2025"
        );
        assert!(
            lk_dir
                .join("warehouse/capiba/gold_regional_rollups/mesh=munic_consortia/valid_year=2025/part.parquet")
                .exists(),
            "deve materializar particao Parquet munic_consortia/valid_year=2025"
        );

        let lk = CapibaLakehouse::open_local(lk_dir);
        let consortia_rows = lk
            .iceberg
            .load_gold_regional_rollups_parquet(Some("munic_consortia"), Some(2025))
            .expect("load munic_consortia parquet");
        assert!(
            consortia_rows
                .iter()
                .any(|r| r.territory_id == "consortium:c-inter-1"
                    && r.territory_scope == "consortium"
                    && r.uf == "BR"),
            "consorcio interestadual deve preservar territory_scope='consortium' e uf='BR'"
        );

        let cir_rows = lk
            .iceberg
            .load_gold_regional_rollups_parquet(Some("sus_cir"), None)
            .expect("load sus_cir parquet");
        assert!(
            cir_rows
                .iter()
                .any(|r| r.territory_id == "br-cir-petrolina" && r.mesh_id == "sus_cir"),
            "sus_cir sem rollup precomputado deve ser derivado via build_gold_regional_rollups_from_snapshots"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn phase3_sync_materializes_contextual_points_ibge_bridge_and_qd_public_documents() {
        use capiba_lakehouse::bronze::LocalFsBronzeCas;
        use capiba_lakehouse::contextual_layers::{
            CivicPointKind, ContextualLayerKind, ContextualPolygonFeature,
            LocalContextualLayersStore,
        };
        use capiba_lakehouse::vector::{HybridRetrievalOutcome, VectorScopeFilter};
        use capiba_core::civic_stoch::CoddStatusTag;

        let tmp = std::env::temp_dir().join(format!(
            "capiba_phase3_lk_sync_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let stat = tmp.join("static");
        let lk_dir = tmp.join("lakehouse");
        std::fs::create_dir_all(&stat).unwrap();
        let db_path = tmp.join("phase3.sqlite");
        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        db.init_schema_async().await.expect("init schema");

        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                 VALUES
                    ('br', NULL, 'country', 'Brasil', '0', '{}', '2025-01-01T00:00:00Z'),
                    ('br-pe', 'br', 'state', 'Pernambuco', '26', '{\"uf\":\"PE\"}', '2025-01-01T00:00:00Z'),
                    ('br-pa', 'br', 'state', 'Pará', '15', '{\"uf\":\"PA\"}', '2025-01-01T00:00:00Z'),
                    ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{\"uf\":\"PE\"}', '2025-01-01T00:00:00Z'),
                    ('br-pa-mojui-dos-campos', 'br-pa', 'municipality', 'Mojuí dos Campos', '1504752', '{\"uf\":\"PA\"}', '2025-01-01T00:00:00Z')",
                &[],
            )?;
            // Pre-emancipation 2012 indicator for Mojuí dos Campos (emancipated 2013) + 2022 indicator
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES
                    ('br-pe-recife', 'saneamento_adequado_pct', 820000, '%', 2022, 'SNIS', '2023-01-01T00:00:00Z'),
                    ('br-pa-mojui-dos-campos', 'saneamento_adequado_pct', 450000, '%', 2012, 'SNIS', '2013-01-01T00:00:00Z'),
                    ('br-pa-mojui-dos-campos', 'saneamento_adequado_pct', 550000, '%', 2022, 'SNIS', '2023-01-01T00:00:00Z')",
                &[],
            )?;
            // Real facilities with lat/lon + 1 missing coords (never synthesized)
            tx.execute(
                "INSERT INTO public_facilities (id, territory_id, facility_type, managing_sphere, name, lat, lon, source_name, metadata_json, updated_at)
                 VALUES
                    ('fac-cnes-rec-1', 'br-pe-recife', 'ubs', 'municipal', 'UBS Recife Centro', -8.0578, -34.8858, 'CNES / DataSUS', '{}', '2025-01-01T00:00:00Z'),
                    ('fac-inep-rec-1', 'br-pe-recife', 'school', 'municipal', 'Escola Recife', -8.0600, -34.8870, 'INEP Censo Escolar', '{}', '2025-01-01T00:00:00Z'),
                    ('fac-suas-rec-1', 'br-pe-recife', 'cras', 'municipal', 'CRAS Recife', -8.0615, -34.8885, 'CadSUAS / MDS', '{}', '2025-01-01T00:00:00Z'),
                    ('fac-inep-null-1', 'br-pe-recife', 'school', 'municipal', 'Escola Sem Coordenada', NULL, NULL, 'INEP Censo Escolar', '{}', '2025-01-01T00:00:00Z'),
                    ('fac-snisb-rec-1', 'br-pe-recife', 'other', 'state', 'Barragem Dois Irmãos', -8.0120, -34.9440, 'ANA / SNIRH — SNISB Barragens', '{}', '2025-01-01T00:00:00Z'),
                    ('fac-senappen-rec-1', 'br-pe-recife', 'security_unit', 'state', 'Unidade Custodia Recife', -8.0810, -34.9610, 'SENAPPEN SISDEPEN', '{}', '2025-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed phase3");

        // Static IBGE 1989 -> 2017 bridge fixture (never written to SQL OLTP)
        let bridge_json = serde_json::json!([
            {
                "ibge7": "2611606",
                "territory_id": "br-pe-recife",
                "municipality_name": "Recife",
                "uf": "PE",
                "microregion_1989_code": "26017",
                "microregion_1989_name": "Recife (1989)",
                "mesoregion_1989_code": "2605",
                "mesoregion_1989_name": "Metropolitana do Recife",
                "rgi_2017_code": "260001",
                "rgi_2017_name": "Recife",
                "rgint_2017_code": "2601",
                "rgint_2017_name": "Recife",
                "binary_link": 1,
                "emancipation_year": null,
                "is_exact_1989_to_2017_partition": true,
                "continuity_break_year": null
            },
            {
                "ibge7": "1504752",
                "territory_id": "br-pa-mojui-dos-campos",
                "municipality_name": "Mojuí dos Campos",
                "uf": "PA",
                "microregion_1989_code": "15002",
                "microregion_1989_name": "Santarém (1989)",
                "mesoregion_1989_code": "1501",
                "mesoregion_1989_name": "Baixo Amazonas",
                "rgi_2017_code": "150011",
                "rgi_2017_name": "Santarém",
                "rgint_2017_code": "1505",
                "rgint_2017_name": "Santarém",
                "binary_link": 1,
                "emancipation_year": 2013,
                "is_exact_1989_to_2017_partition": false,
                "continuity_break_year": 2017
            }
        ]);
        std::fs::write(
            stat.join("ibge_1989_2017_bridge.json"),
            serde_json::to_vec_pretty(&bridge_json).unwrap(),
        )
        .unwrap();

        // Class (ii) contextual polygon layer (WatershedBasin) under geo/contextual_layers/
        let ctx_store = LocalContextualLayersStore::new(lk_dir.clone());
        let capibaribe_basin = ContextualPolygonFeature::from_ring(
            "basin-capibaribe",
            ContextualLayerKind::WatershedBasin,
            "Bacia do Capibaribe",
            "ANA-OTTO-391",
            vec![
                (-8_070_000, -34_900_000),
                (-8_070_000, -34_870_000),
                (-8_050_000, -34_870_000),
                (-8_050_000, -34_900_000),
            ],
        );
        ctx_store
            .save_layer_features(ContextualLayerKind::WatershedBasin, &[capibaribe_basin])
            .unwrap();

        // Archive Querido Diário gazettes in bronze/F/querido_diario_gazettes/ (1 clean, 1 PII)
        let cas = LocalFsBronzeCas::new(lk_dir.clone());
        let qd_payload = serde_json::json!({
            "total_gazettes": 2,
            "gazettes": [
                {
                    "territory_id": "2611606",
                    "date": "2025-06-15",
                    "edition": "112",
                    "url": "https://data.queridodiario.ok.org.br/2611606/2025-06-15/ed112.pdf",
                    "excerpts": [
                        "Diario Oficial do Recife decreta licitacao para saneamento basico e drenagem urbana."
                    ]
                },
                {
                    "territory_id": "2611606",
                    "date": "2025-06-16",
                    "edition": "113",
                    "url": "https://data.queridodiario.ok.org.br/2611606/2025-06-16/ed113.pdf",
                    "excerpts": [
                        "Portaria pessoal CPF 123.456.789-00 telefone (81) 98888-7777."
                    ]
                }
            ]
        });
        crate::connectors::ombudsman_transparency::archive_querido_diario_gazettes_to_bronze(
            &cas,
            "2611606",
            &serde_json::to_vec(&qd_payload).unwrap(),
        )
        .unwrap();

        let emb = DeterministicHashEmbedder::default();
        let rep = sync_lakehouse_from_db_with_embedder(&db, &stat, &lk_dir, None, &emb)
            .await
            .expect("sync phase3");

        // 1. Contextual point layers assertions
        assert_eq!(rep.contextual_points_extracted, 5);
        assert_eq!(rep.contextual_layers_evaluated, 1);
        let ctx_report = ctx_store
            .load_persisted_report(ContextualLayerKind::WatershedBasin)
            .expect("persisted contextual report");
        assert!(ctx_report.area_proration_prohibited);
        assert_eq!(ctx_report.points_evaluated, 5);
        assert_eq!(ctx_report.matched_points_total, 3);
        assert_eq!(
            ctx_report
                .counts_by_point_kind
                .get(&CivicPointKind::PublicFacilityCnes),
            Some(&1)
        );
        assert_eq!(
            ctx_report
                .counts_by_point_kind
                .get(&CivicPointKind::PublicFacilityInep),
            Some(&1)
        );
        assert_eq!(
            ctx_report
                .counts_by_point_kind
                .get(&CivicPointKind::PublicFacilitySuas),
            Some(&1)
        );

        // 2. IBGE 1989 -> 2017 materialization assertions + zero 1989 in SQL OLTP
        assert_eq!(rep.historical_ibge_bridge_entries, 2);
        let lk = CapibaLakehouse::open_local(lk_dir.clone());
        let bridge = lk
            .iceberg
            .load_historical_ibge_bridge_sync()
            .expect("load historical ibge bridge");
        assert_eq!(bridge.entries.len(), 2);
        assert!(bridge.zero_float_policy);
        assert!(bridge.zero_area_proration);
        let mojui_series = bridge
            .evaluate_municipality_series(
                "1504752",
                "saneamento_adequado_pct",
                &[
                    (2012, CoddValue::Known(450_000)),
                    (2013, CoddValue::Known(500_000)),
                ],
            )
            .unwrap();
        assert_eq!(mojui_series.points[0].codd_status, CoddStatusTag::NotAskable);
        assert_eq!(mojui_series.points[0].value_i64, None);
        assert_eq!(mojui_series.points[1].codd_status, CoddStatusTag::Known);
        assert_eq!(mojui_series.points[1].value_i64, Some(500_000));

        // Silver OfficialIndicators also marks pre-emancipation 2012 as NotAskable (codd_tag = 3)
        let silver_rows = capiba_lakehouse::iceberg_parquet::read_silver_indicators_parquet(
            &lk_dir.join("warehouse/capiba/silver_official_indicators/latest.parquet"),
        )
        .unwrap();
        let mojui_2012_vital_tag = silver_rows.iter().find_map(|r| match r {
            capiba_lakehouse::iceberg::SilverRow::OfficialIndicator {
                territory_id,
                valid_year,
                s_vital_ppm,
                ..
            } if territory_id == "br-pa-mojui-dos-campos" && *valid_year == 2012 => {
                Some(s_vital_ppm.codd_tag)
            }
            _ => None,
        });
        assert_eq!(mojui_2012_vital_tag, Some(3));

        // Ensure SQL OLTP has zero 1989 bridge tables or meshes
        let has_1989_sql = db
            .query_opt_async(
                "SELECT 1 FROM territory_meshes WHERE mesh_id LIKE '%1989%' LIMIT 1",
                &[],
            )
            .await
            .unwrap();
        assert!(has_1989_sql.is_none());

        // 3. Querido Diário PublicDocuments vector indexing assertions
        assert_eq!(rep.qd_gazettes_indexed, 1);
        let qv = emb
            .embed_batch(&["saneamento basico drenagem urbana"])
            .await
            .unwrap();
        let vec_out = lk
            .vector
            .hybrid_search(
                VectorCollection::PublicDocuments,
                emb.spec(),
                "saneamento basico drenagem urbana",
                &qv[0],
                &VectorScopeFilter {
                    territory_id: Some(String::from("br-pe-recife")),
                    uf: Some(String::from("PE")),
                    valid_year: Some(2025),
                    source_ref_prefix: Some(String::from("qd:2611606:2025-06-15:")),
                    ..Default::default()
                },
                10,
            )
            .await
            .unwrap();
        match vec_out {
            HybridRetrievalOutcome::Hits { hits, .. } => {
                assert_eq!(hits.len(), 1);
                assert!(hits[0].ref_id.starts_with("qd:2611606:2025-06-15:"));
                assert_eq!(hits[0].territory_id.as_deref(), Some("br-pe-recife"));
                assert!(!hits[0].excerpt.contains("123.456.789-00"));
            }
            other => panic!("expected QD PublicDocuments hit, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn lakehouse_sync_preserves_bitemporal_recorded_at_excludes_inactive_schools_cnes_eb_and_imark() {
        let tmp = std::env::temp_dir().join(format!("capiba_sync_f2_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let stat = tmp.join("static");
        std::fs::create_dir_all(&stat).unwrap();
        let db_path = tmp.join("capiba_sync_f2.sqlite");
        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        db.init_schema_async().await.expect("init schema");

        db.in_transaction(|tx| {
            capiba_store::territory_repo::ensure_territory_indicators_codd_tag_db(tx)?;
            tx.execute(
                "INSERT INTO territories (id, name, level, parent_id, metadata_json, created_at)
                 VALUES ('br-pe', 'Pernambuco', 'state', NULL, '{\"uf\":\"PE\"}', '2020-01-01T00:00:00Z'),
                        ('br-pe-small', 'Pequeno PE', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2020-01-01T00:00:00Z'),
                        ('br-pe-imark', 'Imark PE', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2020-01-01T00:00:00Z')",
                &[],
            )?;
            // Historical snapshots table carries today's computed_at (`2026-12-09`), which MUST NOT overwrite historical `recorded_at`.
            tx.execute(
                "INSERT INTO territory_stoch_snapshots (
                    territory_id, territory_name, territory_level, uf_code,
                    level1_packed_byte, reputation_verdict, leontief_floor_ppm,
                    official_score_ppm, computed_at
                 ) VALUES (
                    'br-pe-small', 'Pequeno PE', 'municipality', 'PE',
                    0, 'unknown', 0, 0, '2026-12-09T12:00:00Z'
                 )",
                &[],
            )?;
            // Seed active vs paralisada/extinta schools: only 1 active school should remain (< 10k youth -> low schools_per_10k_youth).
            tx.execute(
                "INSERT INTO public_facilities (id, territory_id, facility_type, managing_sphere, name, source_name, metadata_json, updated_at)
                 VALUES ('s-act', 'br-pe-small', 'school', 'municipal', 'Escola Ativa', 'INEP', '{\"operational_status\":\"ativa\"}', '2023-06-01T00:00:00Z'),
                        ('s-par', 'br-pe-small', 'school', 'municipal', 'Escola Paralisada', 'INEP', '{\"operational_status\":\"paralisada\"}', '2023-06-01T00:00:00Z'),
                        ('s-ext', 'br-pe-small', 'daycare', 'municipal', 'Creche Extinta', 'INEP', '{\"operational_status\":\"extinta\"}', '2023-06-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, reference_year, records_count, is_truncated, checked_at)
                 VALUES ('br-pe-small', 'B', 'inep_censo_escolar', 'INEP', 'ingested', 2023, 3, 0, '2024-02-01T00:00:00Z'),
                        ('br-pe-small', 'B', 'cnes_datasus', 'CNES', 'ingested', 2023, 2, 0, '2024-02-01T00:00:00Z'),
                        ('br-pe-small', 'C', 'siconfi_rgf', 'SICONFI', 'source_unavailable', 2023, 0, 0, '2024-02-01T00:00:00Z')",
                &[],
            )?;
            // Year 2023: real CNES capacity + small births (<100) smoothed infant mortality; year 2024: I-mark on literacy!
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, codd_tag, updated_at)
                 VALUES ('br-pe-small', 'populacao_total', 100000000, 'hab', 2022, 'IBGE', 0, '2023-01-10T00:00:00Z'),
                        ('br-pe-small', 'populacao_0_17', 100000000, 'hab', 2022, 'IBGE', 0, '2023-01-10T00:00:00Z'),
                        ('br-pe-small', 'sinasc_nascidos_vivos', 200000, 'n', 2021, 'SINASC', 0, '2022-05-01T00:00:00Z'),
                        ('br-pe-small', 'taxa_mortalidade_infantil', 500000, 'por_mil', 2021, 'SIM', 0, '2022-05-01T00:00:00Z'),
                        ('br-pe-small', 'sinasc_nascidos_vivos', 200000, 'n', 2022, 'SINASC', 0, '2023-05-01T00:00:00Z'),
                        ('br-pe-small', 'taxa_mortalidade_infantil', 500000, 'por_mil', 2022, 'SIM', 0, '2023-05-01T00:00:00Z'),
                        ('br-pe-small', 'sinasc_nascidos_vivos', 200000, 'n', 2023, 'SINASC', 0, '2024-05-01T00:00:00Z'),
                        ('br-pe-small', 'taxa_mortalidade_infantil', 500000, 'por_mil', 2023, 'SIM', 0, '2024-05-01T00:00:00Z'),
                        ('br-pe-small', 'cnes_leitos_sus', 500000, 'leitos', 2023, 'CNES', 0, '2024-02-01T00:00:00Z'),
                        ('br-pe-small', 'cnes_equipes_esf', 100000, 'equipes', 2023, 'CNES', 0, '2024-02-01T00:00:00Z'),
                        ('br-pe-small', 'saneamento_adequado_pct', 900000, '%', 2023, 'SNIS', 0, '2024-05-01T00:00:00Z'),
                        ('br-pe-small', 'ideb_anos_iniciais', 60000, 'nota', 2023, 'INEP', 0, '2024-05-01T00:00:00Z'),
                        ('br-pe-small', 'taxa_alfabetizacao_pct', 900000, '%', 2023, 'IBGE', 0, '2024-05-01T00:00:00Z'),
                        ('br-pe-imark', 'ideb_anos_iniciais', 0, 'nota', 2024, 'INEP', 2, '2025-05-01T00:00:00Z'),
                        ('br-pe-imark', 'taxa_alfabetizacao_pct', 0, '%', 2024, 'IBGE', 2, '2025-05-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed f2");

        let rep = sync_lakehouse(&db_path, &stat, None)
            .await
            .expect("sync f2");
        let lk = CapibaLakehouse::open_local(PathBuf::from(&rep.lakehouse_dir));
        let (_, silver_rows) = lk
            .iceberg
            .read_table_rows(SilverTable::OfficialIndicators, None)
            .expect("load silver");
        let y2023 = silver_rows
            .iter()
            .find_map(|r| match r {
                SilverRow::OfficialIndicator {
                    territory_id,
                    valid_year: 2023,
                    recorded_at,
                    s_vital_ppm,
                    s_epi_ppm,
                    ..
                } if territory_id == "br-pe-small" => {
                    Some((recorded_at.clone(), *s_vital_ppm, *s_epi_ppm))
                }
                _ => None,
            })
            .expect("y2023 silver row");
        // Bitemporal recorded_at preserves source ti.updated_at (`2024-05-01...`), NOT snapshot computed_at (`2026-12-09`)!
        assert_eq!(y2023.0, "2024-05-01T00:00:00Z");
        // With active schools only (1/10k youth -> 100_x100 <= 2.0/10k -> low s_epi) AND CNES + smoothed infant mortality active:
        assert_eq!(y2023.2.codd_tag, 0);
        assert!(y2023.2.value_i64.is_some());
        assert_eq!(y2023.1.codd_tag, 0);
        assert!(y2023.1.value_i64.is_some());

        // Year 2024 on br-pe-imark has I-mark (`codd_tag = 2`) on literacy/IDEB -> preserved as `codd_tag = 2` (NOT `1` ApplicableUnknown)
        let (y2024_epi_tag, y2024_gov_tag) = silver_rows
            .iter()
            .find_map(|r| match r {
                SilverRow::OfficialIndicator {
                    territory_id,
                    valid_year: 2024,
                    s_epi_ppm,
                    s_gov_ppm,
                    ..
                } if territory_id == "br-pe-imark" => Some((s_epi_ppm.codd_tag, s_gov_ppm.codd_tag)),
                _ => None,
            })
            .expect("y2024 br-pe-imark silver row");
        assert_eq!(y2024_epi_tag, 2);
        assert_eq!(y2024_gov_tag, 1);

        // Bitemporal replay as of 2024-12-31 must include year 2023!
        let gold_tcut = lk
            .iceberg
            .compute_gold_snapshots_sync_as_of(None, Some("PE"), Some("2024-12-31T23:59:59Z"))
            .expect("as-of t_cut");
        assert!(
            gold_tcut.iter().any(|g| g.territory_id == "br-pe-small"),
            "bitemporal t_cut=2024-12-31 must find 2023 row recorded in 2024-05-01"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn vec_sanitized_signals_excludes_auto_escalated_168h_from_k_eligible_and_index() {
        use capiba_lakehouse::vector::{HybridRetrievalOutcome, VectorScopeFilter};

        let tmp = std::env::temp_dir().join(format!(
            "capiba_sync_vec_embargo_168h_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let stat = tmp.join("static");
        std::fs::create_dir_all(&stat).unwrap();
        let db_path = tmp.join("vec_embargo.sqlite");
        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        db.init_schema_async().await.expect("init schema");

        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, name, level, parent_id, metadata_json, created_at)
                 VALUES ('br-pe', 'Pernambuco', 'state', NULL, '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z'),
                        ('br-pe-ktest', 'Cidade K-Test', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z'),
                        ('br-pe-full', 'Cidade Full-Test', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('br-pe-ktest', 'populacao_total', 500000000, 'hab', 2025, 'IBGE', '2026-01-01T00:00:00Z'),
                        ('br-pe-full', 'populacao_total', 500000000, 'hab', 2025, 'IBGE', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
                 VALUES ('au-ktest', 'Secretaria Saude', 'executive', 'secretariat_or_ministry', 'municipal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            // br-pe-ktest: 3 normal corroborated + 3 auto_escalated_168h => k_eligible MUST be 3 (<5), so small_cell suppresses ALL 6!
            for idx in 1..=3 {
                tx.execute(
                    "INSERT INTO algedonic_signals (
                        id, protocol_code, territory_id, policy_domain_code, demand_nature,
                        federative_sphere, primary_authority_unit_id, severity, algedonic_score_x100,
                        summary, reporter_pseudonym_hash, trust_tier, embargo_status, created_at, updated_at
                     ) VALUES (?1, ?2, 'br-pe-ktest', 'saude', 'service_or_infrastructure_gap', 'municipal', 'au-ktest', 4, 400, ?3, ?4, 'corroborated', 'none', '2026-02-01T00:00:00Z', '2026-02-01T00:00:00Z')",
                    &[
                        capiba_store::sql_db::SqlParam::from(format!("sig-k-norm-{idx}")),
                        capiba_store::sql_db::SqlParam::from(format!("CAP-K-NORM-{idx}")),
                        capiba_store::sql_db::SqlParam::from(format!("Falta de insumos na unidade basica ktest {idx}")),
                        capiba_store::sql_db::SqlParam::from(format!("rep-k-norm-{idx}")),
                    ],
                )?;
            }
            for idx in 1..=3 {
                tx.execute(
                    "INSERT INTO algedonic_signals (
                        id, protocol_code, territory_id, policy_domain_code, demand_nature,
                        federative_sphere, primary_authority_unit_id, severity, algedonic_score_x100,
                        summary, reporter_pseudonym_hash, trust_tier, embargo_status, created_at, updated_at
                     ) VALUES (?1, ?2, 'br-pe-ktest', 'saude', 'service_or_infrastructure_gap', 'municipal', 'au-ktest', 5, 800, ?3, ?4, 'escalated', 'auto_escalated_168h', '2026-02-01T00:00:00Z', '2026-02-01T00:00:00Z')",
                    &[
                        capiba_store::sql_db::SqlParam::from(format!("sig-k-emb-{idx}")),
                        capiba_store::sql_db::SqlParam::from(format!("CAP-K-EMB-{idx}")),
                        capiba_store::sql_db::SqlParam::from(format!("Relato sensivel embargado 168h ktest {idx}")),
                        capiba_store::sql_db::SqlParam::from(format!("rep-k-emb-{idx}")),
                    ],
                )?;
            }
            // br-pe-full: 5 normal corroborated (k_eligible=5 >= 5) + 1 auto_escalated_168h => ONLY the 5 normal signals may enter vec_sanitized_signals!
            for idx in 1..=5 {
                tx.execute(
                    "INSERT INTO algedonic_signals (
                        id, protocol_code, territory_id, policy_domain_code, demand_nature,
                        federative_sphere, primary_authority_unit_id, severity, algedonic_score_x100,
                        summary, reporter_pseudonym_hash, trust_tier, embargo_status, created_at, updated_at
                     ) VALUES (?1, ?2, 'br-pe-full', 'saude', 'service_or_infrastructure_gap', 'municipal', 'au-ktest', 4, 400, ?3, ?4, 'corroborated', 'none', '2026-02-01T00:00:00Z', '2026-02-01T00:00:00Z')",
                    &[
                        capiba_store::sql_db::SqlParam::from(format!("sig-f-norm-{idx}")),
                        capiba_store::sql_db::SqlParam::from(format!("CAP-F-NORM-{idx}")),
                        capiba_store::sql_db::SqlParam::from(format!("Falta de agua na escola fulltest {idx}")),
                        capiba_store::sql_db::SqlParam::from(format!("rep-f-norm-{idx}")),
                    ],
                )?;
            }
            tx.execute(
                "INSERT INTO algedonic_signals (
                    id, protocol_code, territory_id, policy_domain_code, demand_nature,
                    federative_sphere, primary_authority_unit_id, severity, algedonic_score_x100,
                    summary, reporter_pseudonym_hash, trust_tier, embargo_status, created_at, updated_at
                 ) VALUES ('sig-f-emb-1', 'CAP-F-EMB-1', 'br-pe-full', 'saude', 'service_or_infrastructure_gap', 'municipal', 'au-ktest', 5, 900, 'Segredo embargado 168h fulltest', 'rep-f-emb-1', 'escalated', 'auto_escalated_168h', '2026-02-01T00:00:00Z', '2026-02-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed vec embargo");

        let emb = DeterministicHashEmbedder::default();
        let lk_dir = tmp.join("lakehouse");
        let _rep = sync_lakehouse_from_db_with_embedder(&db, &stat, &lk_dir, None, &emb)
            .await
            .expect("sync vec embargo");
        let lk = CapibaLakehouse::open_local(lk_dir);

        // 1. br-pe-ktest must have ZERO hits (k_eligible = 3 < 5 after excluding auto_escalated_168h)
        let q_ktest = emb.embed_batch(&["insumos unidade basica ktest"]).await.unwrap();
        let out_ktest = lk
            .vector
            .hybrid_search(
                VectorCollection::SanitizedSignals,
                emb.spec(),
                "insumos unidade basica ktest",
                &q_ktest[0],
                &VectorScopeFilter {
                    territory_id: Some(String::from("br-pe-ktest")),
                    ..Default::default()
                },
                20,
            )
            .await
            .unwrap();
        if let HybridRetrievalOutcome::Hits { hits, .. } = out_ktest {
            assert!(
                hits.is_empty(),
                "auto_escalated_168h must NOT inflate k_eligible in vec_sanitized_signals: {hits:?}"
            );
        }

        // 2. br-pe-full must index the 5 normal signals and NEVER index sig-f-emb-1 (auto_escalated_168h)
        let q_full = emb.embed_batch(&["embargado 168h fulltest agua escola"]).await.unwrap();
        let out_full = lk
            .vector
            .hybrid_search(
                VectorCollection::SanitizedSignals,
                emb.spec(),
                "embargado 168h fulltest agua escola",
                &q_full[0],
                &VectorScopeFilter {
                    territory_id: Some(String::from("br-pe-full")),
                    ..Default::default()
                },
                20,
            )
            .await
            .unwrap();
        match out_full {
            HybridRetrievalOutcome::Hits { hits, .. } => {
                assert_eq!(hits.len(), 5, "expected only 5 non-embargoed signals: {hits:?}");
                assert!(
                    !hits.iter().any(|h| h.ref_id == "SIG:CAP-F-EMB-1" || h.excerpt.contains("Segredo embargado")),
                    "auto_escalated_168h signal must never enter vec_sanitized_signals: {hits:?}"
                );
            }
            other => panic!("expected hits for br-pe-full, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn gold_sync_hydrates_sus_cir_hospital_context_for_small_municipality_lt_20k() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_sync_sus_cir_lt20k_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let stat = tmp.join("static");
        std::fs::create_dir_all(&stat).unwrap();
        let db_path = tmp.join("sus_cir_gold.sqlite");
        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        db.init_schema_async().await.expect("init schema");

        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, name, level, parent_id, metadata_json, created_at)
                 VALUES ('br-pe', 'Pernambuco', 'state', NULL, '{\"uf\":\"PE\"}', '2025-01-01T00:00:00Z'),
                        ('br-pe-mun-small', 'Mun Pequeno CIR', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2025-01-01T00:00:00Z'),
                        ('br-pe-mun-no-cir', 'Mun Pequeno Sem CIR', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2025-01-01T00:00:00Z'),
                        ('br-pe-mun-hub', 'Mun Polo CIR', 'municipality', 'br-pe', '{\"uf\":\"PE\"}', '2025-01-01T00:00:00Z'),
                        ('cir-pe-agreste', 'CIR Agreste', 'health_region', NULL, '{\"uf\":\"PE\",\"mesh_id\":\"sus_cir\"}', '2025-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_meshes (mesh_id, mesh_kind, vintage_year, valid_from, is_exact_partition, source_name, created_at)
                 VALUES ('sus_cir', 'sus_cir', 2025, '2025-01-01', 0, 'DATASUS CIR', '2025-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_closure (mesh_id, ancestor_id, descendant_id, depth)
                 VALUES ('sus_cir', 'cir-pe-agreste', 'br-pe-mun-small', 1),
                        ('sus_cir', 'cir-pe-agreste', 'br-pe-mun-hub', 1)",
                &[],
            )?;
            // Small municipality < 20k (10_000 hab) has 0 local SUS beds (`cnes_leitos_sus = 0`),
            // while hub (90_000 hab) has 250 SUS beds => regional CIR density = 250 / 100k = 2.50/1k (250_x100 -> 1_000_000 ppm!).
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('br-pe-mun-small', 'populacao_total', 100000000, 'hab', 2025, 'IBGE', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-small', 'cnes_leitos_sus', 0, 'leitos', 2025, 'CNES', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-small', 'cnes_equipes_esf', 30000, 'equipes', 2025, 'CNES', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-small', 'saneamento_adequado_pct', 900000, '%', 2025, 'SNIS', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-small', 'taxa_mortalidade_infantil', 100000, 'por_mil', 2025, 'SIM', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-small', 'taxa_alfabetizacao_pct', 920000, '%', 2025, 'IBGE', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-no-cir', 'populacao_total', 100000000, 'hab', 2025, 'IBGE', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-no-cir', 'cnes_leitos_sus', 0, 'leitos', 2025, 'CNES', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-no-cir', 'cnes_equipes_esf', 30000, 'equipes', 2025, 'CNES', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-no-cir', 'saneamento_adequado_pct', 900000, '%', 2025, 'SNIS', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-no-cir', 'taxa_mortalidade_infantil', 100000, 'por_mil', 2025, 'SIM', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-no-cir', 'taxa_alfabetizacao_pct', 920000, '%', 2025, 'IBGE', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-hub', 'populacao_total', 900000000, 'hab', 2025, 'IBGE', '2026-01-01T00:00:00Z'),
                        ('br-pe-mun-hub', 'cnes_leitos_sus', 2500000, 'leitos', 2025, 'CNES', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed sus_cir lt 20k");

        let rep = sync_lakehouse(&db_path, &stat, None)
            .await
            .expect("sync sus_cir");
        let lk = CapibaLakehouse::open_local(PathBuf::from(&rep.lakehouse_dir));
        let gold = lk
            .iceberg
            .compute_gold_snapshots_sync(None, Some("PE"))
            .expect("gold sus_cir");
        let row = gold
            .iter()
            .find(|r| r.territory_id == "br-pe-mun-small")
            .expect("small mun gold row");
        assert_eq!(
            row.s_vital_ppm,
            Some(750_000),
            "municipality < 20k with pactuated sus_cir hospital network must use CIR beds (750k from mort=10.0) instead of local 0 collapse: {row:?}"
        );
        let cue = capiba_core::civic_stoch::Level1Cue::unpack(row.level1_packed_byte).unwrap();
        assert!(
            !cue.algedonic,
            "municipality < 20k covered by sus_cir must not trigger algedonic vital collapse"
        );

        let row_no_cir = gold
            .iter()
            .find(|r| r.territory_id == "br-pe-mun-no-cir")
            .expect("unpactuated small mun gold row");
        assert_eq!(
            row_no_cir.s_vital_ppm,
            Some(0),
            "control municipality < 20k WITHOUT sus_cir and 0 local beds must still report s_vital=0: {row_no_cir:?}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
