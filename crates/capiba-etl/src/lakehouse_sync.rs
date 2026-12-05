#![forbid(unsafe_code)]

//! Sincronizador real do Lakehouse Público Estocológico (DEC-002 Parte 1).
//!
//! Materializa a partir do SQLite e das malhas GeoJSON locais:
//! 1. **Bronze CAS** (`bronze.rs`): snapshots imutáveis de proveniência e metadados por eixo/fonte;
//! 2. **Silver & Gold Iceberg/Parquet** (`iceberg.rs`, `iceberg_parquet.rs`): tabelas
//!    particionadas zero-float (`OfficialIndicators`, `BudgetLoaSiconfi`, `ContractsPncp`,
//!    `QsaRelations`, `CivicEventsPublic`) + agregação Ouro Pure-TCB (`GoldTerritorySnapshot`);
//! 3. **Geo / PMTiles v3** (`geo.rs`): arquivo MVT/PMTiles em `<lakehouse_dir>/geo/capiba_br_territories.pmtiles`
//!    (e espelho em `<lakehouse_dir>/tiles/br.pmtiles`) pronto para `GET /api/tiles/br.pmtiles`;
//! 4. **Índice Vetorial Híbrido** (`vector.rs` + `ParquetVectorStore`): chunks obrigatoriamente
//!    sanitizados via [`SanitizedSummary`] (ECA/LGPD) para territórios, sinais, contratos, LOA e S3*.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use capiba_core::privacy::sanitize_signal_text;
use capiba_core::sha256::sha256_hex;
use capiba_lakehouse::CapibaLakehouse;
use capiba_lakehouse::geo::GeoTerritoryFeature;
use capiba_lakehouse::graph::CivicGraphPort;
use capiba_lakehouse::iceberg::{CoddMetricCell, SilverRow, SilverTable};
use capiba_lakehouse::iceberg_parquet::{
    ParquetVectorStore, write_gold_snapshots_parquet, write_silver_indicators_parquet,
};
use capiba_lakehouse::vector::{
    DeterministicHashEmbedder, EmbeddingPort, EvidenceProvenanceClass, HttpEmbeddingAdapter,
    HttpEmbeddingDialect, HybridVectorLakehousePort, SanitizedVectorChunk, VectorCollection,
};
use capiba_store::db::{Connection, open_connection};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::reputation_repo::{
    refresh_all_territory_stoch_snapshots, refresh_territory_stoch_snapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LakehouseSyncReport {
    pub lakehouse_dir: String,
    pub bronze_objects_written: usize,
    pub bronze_objects_total: usize,
    pub silver_rows_written: usize,
    pub gold_snapshots_count: usize,
    pub parquet_files_written: usize,
    pub pmtiles_features_count: usize,
    pub pmtiles_byte_len: u64,
    pub pmtiles_path: String,
    pub pmtiles_tiles_alias_path: String,
    pub vector_chunks_upserted: usize,
    pub vector_collections_updated: Vec<String>,
    pub graph_nodes_count: usize,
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

    let total_parts = by_part.len();
    let mut written = 0usize;
    for (idx, ((uf, year), part_rows)) in by_part.into_iter().enumerate() {
        let prov = if idx + 1 == total_parts {
            table_prov_sha.clone()
        } else {
            format!("{table_prov_sha}:part:{idx}")
        };
        iceberg
            .append_silver_rows_sync(table, &uf, year, &part_rows, &prov)
            .map_err(map_lk_err)?;
        written += part_rows.len();
    }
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

fn ensure_snapshots_populated(conn: &Connection) -> StoreResult<()> {
    let snap_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM territory_stoch_snapshots", [], |r| {
            r.get(0)
        })
        .unwrap_or(0);
    if snap_count > 0 {
        return Ok(());
    }

    let mun_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM territories WHERE level = 'municipality'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if mun_count <= 250 {
        let _ = refresh_all_territory_stoch_snapshots(conn, None)?;
    } else {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT t.id
             FROM territories t
             WHERE t.level = 'municipality'
               AND (
                   EXISTS (SELECT 1 FROM territory_data_provenance p WHERE p.territory_id = t.id AND p.status = 'ingested')
                   OR EXISTS (SELECT 1 FROM public_contracts pc WHERE pc.territory_id = t.id)
                   OR EXISTS (SELECT 1 FROM algedonic_signals s WHERE s.territory_id = t.id)
               )
             ORDER BY t.id ASC
             LIMIT 300",
        )?;
        let ids: Vec<String> = stmt
            .query_map([], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        for tid in ids {
            refresh_territory_stoch_snapshot(conn, &tid)?;
        }
    }
    Ok(())
}

/// Sincroniza integralmente o Lakehouse local (Bronze CAS, Silver/Gold Iceberg + Parquet,
/// PMTiles v3 e Índice Vetorial Híbrido sanitizado) usando o embedder configurado no ambiente
/// ou [`DeterministicHashEmbedder`] determinístico por padrão.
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
pub async fn sync_lakehouse_with_embedder(
    db_path: &Path,
    static_dir: &Path,
    lakehouse_dir: &Path,
    embedder: &dyn EmbeddingPort,
) -> StoreResult<LakehouseSyncReport> {
    let conn = open_connection(db_path)?;
    ensure_snapshots_populated(&conn)?;

    let lakehouse = CapibaLakehouse::open_local(lakehouse_dir.to_path_buf());
    let now = utc_now_iso();

    // -------------------------------------------------------------------------
    // 1. Camada Bronze CAS (metadados/snapshots imutáveis endereçados por SHA-256)
    // -------------------------------------------------------------------------
    let mut bronze_written = 0usize;
    let mut bronze_sha_by_axis: HashMap<String, String> = HashMap::new();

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
        }
        let mut stmt = conn.prepare(
            "SELECT territory_id, axis_code, source_code, source_label, status,
                    reference_year, records_count, COALESCE(payload_sha256, ''), checked_at
             FROM territory_data_provenance
             ORDER BY axis_code ASC, source_code ASC, territory_id ASC",
        )?;
        let rows: Vec<ProvRow> = stmt
            .query_map([], |r| {
                Ok(ProvRow {
                    tid: r.get(0)?,
                    axis: r.get(1)?,
                    src: r.get(2)?,
                    label: r.get(3)?,
                    status: r.get(4)?,
                    yr: r.get(5)?,
                    cnt: r.get(6)?,
                    psha: r.get(7)?,
                    chk: r.get(8)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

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
        let mut stmt = conn.prepare(
            "SELECT t.id, t.name, t.level, s.level1_packed_byte, s.reputation_verdict,
                    s.leontief_floor_ppm, s.s_epi_ppm, s.s_vital_ppm, s.s_gov_ppm
             FROM territories t
             LEFT JOIN territory_stoch_snapshots s ON s.territory_id = t.id
             WHERE s.territory_id IS NOT NULL
                OR EXISTS (SELECT 1 FROM territory_indicators ti WHERE ti.territory_id = t.id)
             ORDER BY t.id ASC",
        )?;
        let rows: Vec<Value> = stmt
            .query_map([], |r| {
                Ok(json!({
                    "territory_id": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "level": r.get::<_, String>(2)?,
                    "level1_packed_byte": r.get::<_, Option<i64>>(3)?,
                    "verdict": r.get::<_, Option<String>>(4)?,
                    "leontief_floor_ppm": r.get::<_, Option<i64>>(5)?,
                    "s_epi_ppm": r.get::<_, Option<i64>>(6)?,
                    "s_vital_ppm": r.get::<_, Option<i64>>(7)?,
                    "s_gov_ppm": r.get::<_, Option<i64>>(8)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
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

    // 2a. Silver: OfficialIndicators
    let official_rows: Vec<SilverRow> = {
        let mut stmt = conn.prepare(
            "SELECT t.id, t.parent_id, t.metadata_json, s.uf_code,
                    s.s_epi_ppm, s.s_vital_ppm, s.s_gov_ppm, s.leontief_floor_ppm,
                    s.v_struct_ppm, s.v_op_ppm, COALESCE(s.critical_vital_alert, 0),
                    COALESCE(s.computed_at, t.created_at),
                    COALESCE(
                        (SELECT MAX(ti.reference_year) FROM territory_indicators ti WHERE ti.territory_id = t.id),
                        (SELECT MAX(p.reference_year) FROM territory_data_provenance p WHERE p.territory_id = t.id),
                        2025
                    ) AS ref_year
             FROM territories t
             LEFT JOIN territory_stoch_snapshots s ON s.territory_id = t.id
             WHERE s.territory_id IS NOT NULL
                OR EXISTS (SELECT 1 FROM territory_indicators ti WHERE ti.territory_id = t.id)
                OR EXISTS (SELECT 1 FROM territory_data_provenance p WHERE p.territory_id = t.id AND p.status = 'ingested')
             ORDER BY t.id ASC",
        )?;
        stmt.query_map([], |r| {
            let tid: String = r.get(0)?;
            let parent_id: Option<String> = r.get(1)?;
            let meta_json: Option<String> = r.get(2)?;
            let uf_opt: Option<String> = r.get(3)?;
            let s_epi: Option<i64> = r.get(4)?;
            let s_vital: Option<i64> = r.get(5)?;
            let s_gov: Option<i64> = r.get(6)?;
            let theta: Option<i64> = r.get(7)?;
            let v_struct: Option<i64> = r.get(8)?;
            let v_op: Option<i64> = r.get(9)?;
            let critical: i64 = r.get(10)?;
            let recorded_at: String = r.get(11)?;
            let valid_year: i32 = r.get(12)?;

            let to_cell = |v: Option<i64>| CoddMetricCell {
                value_i64: v,
                codd_tag: if v.is_some() { 0 } else { 1 },
            };
            let uf = extract_uf(
                &tid,
                parent_id.as_deref(),
                uf_opt.as_deref(),
                meta_json.as_deref(),
            );
            Ok(SilverRow::OfficialIndicator {
                territory_id: tid,
                uf,
                valid_year,
                recorded_at,
                s_epi_ppm: to_cell(s_epi),
                s_vital_ppm: to_cell(s_vital),
                s_gov_ppm: to_cell(s_gov),
                theta_basin_ppm: to_cell(theta),
                reserve_i64: v_struct.or(v_op).unwrap_or(0).max(0),
                absorbed: critical != 0,
                source_payload_sha256: snap_bronze_sha.clone(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?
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

    // 2b. Silver: BudgetLoaSiconfi
    let loa_rows: Vec<SilverRow> = {
        let bronze_loa_sha = bronze_sha_by_axis
            .get("B")
            .cloned()
            .unwrap_or_else(|| snap_bronze_sha.clone());
        let mut stmt = conn.prepare(
            "SELECT b.territory_id, t.parent_id, t.metadata_json, b.fiscal_year, b.updated_at,
                    b.authorized_cents, b.committed_cents, b.liquidated_cents, b.paid_cents
             FROM budget_execution_loa b
             JOIN territories t ON t.id = b.territory_id
             ORDER BY b.territory_id ASC, b.fiscal_year ASC, b.policy_domain_code ASC",
        )?;
        stmt.query_map([], |r| {
            let tid: String = r.get(0)?;
            let pid: Option<String> = r.get(1)?;
            let meta: Option<String> = r.get(2)?;
            let yr: i32 = r.get(3)?;
            let updated_at: String = r.get(4)?;
            let auth: i64 = r.get(5)?;
            let comm: i64 = r.get(6)?;
            let liq: i64 = r.get(7)?;
            let paid: i64 = r.get(8)?;
            Ok(SilverRow::BudgetLoa {
                uf: extract_uf(&tid, pid.as_deref(), None, meta.as_deref()),
                territory_id: tid,
                fiscal_year: yr,
                recorded_at: updated_at,
                authorized_cents: auth,
                committed_cents: comm,
                liquidated_cents: liq,
                paid_cents: paid,
                codd_tag: 0,
                source_payload_sha256: bronze_loa_sha.clone(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?
    };

    if !loa_rows.is_empty() {
        let loa_payload = serde_json::to_vec(&loa_rows)
            .map_err(|e| StoreError::BadRequest(format!("Erro JSON Bronze LOA: {e}")))?;
        let _ = lakehouse
            .bronze
            .put_immutable_sync("B", "budget_execution_loa", &loa_payload)
            .map_err(map_lk_err)?;
        bronze_written += 1;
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

    // 2c. Silver: ContractsPncp
    let contract_rows: Vec<SilverRow> = {
        let bronze_c_sha = bronze_sha_by_axis
            .get("C")
            .cloned()
            .unwrap_or_else(|| snap_bronze_sha.clone());
        let mut stmt = conn.prepare(
            "SELECT pc.id, pc.territory_id, t.parent_id, t.metadata_json, pc.start_date,
                    pc.updated_at, c.cnpj, pc.policy_domain_code,
                    pc.initial_value_cents, pc.amendments_value_cents, pc.paid_value_cents
             FROM public_contracts pc
             JOIN contractors c ON c.id = pc.contractor_id
             JOIN territories t ON t.id = pc.territory_id
             ORDER BY pc.id ASC",
        )?;
        stmt.query_map([], |r| {
            let cid: String = r.get(0)?;
            let tid: String = r.get(1)?;
            let pid: Option<String> = r.get(2)?;
            let meta: Option<String> = r.get(3)?;
            let start_date: String = r.get(4)?;
            let updated_at: String = r.get(5)?;
            let cnpj: String = r.get(6)?;
            let dom: String = r.get(7)?;
            let init_c: i64 = r.get(8)?;
            let amend_c: i64 = r.get(9)?;
            let paid_c: i64 = r.get(10)?;
            Ok(SilverRow::ContractPncp {
                contract_id: cid,
                uf: extract_uf(&tid, pid.as_deref(), None, meta.as_deref()),
                territory_id: tid,
                signed_year: parse_year_prefix(&start_date),
                recorded_at: updated_at,
                contractor_cnpj: cnpj,
                loa_domain_code: dom,
                initial_cents: init_c,
                amendments_cents: amend_c,
                paid_cents: paid_c,
                source_payload_sha256: bronze_c_sha.clone(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?
    };

    if !contract_rows.is_empty() {
        let ctr_payload = serde_json::to_vec(&contract_rows)
            .map_err(|e| StoreError::BadRequest(format!("Erro JSON Bronze contratos: {e}")))?;
        let _ = lakehouse
            .bronze
            .put_immutable_sync("C", "public_contracts", &ctr_payload)
            .map_err(map_lk_err)?;
        bronze_written += 1;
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

    // 2d. Silver: QsaRelations (Zero-PII: usa apenas `partner_doc_hash`)
    let qsa_rows: Vec<SilverRow> = {
        let bronze_c_sha = bronze_sha_by_axis
            .get("C")
            .cloned()
            .unwrap_or_else(|| snap_bronze_sha.clone());
        let mut stmt = conn.prepare(
            "SELECT c.cnpj, q.partner_doc_hash, q.role_description, q.reference_year
             FROM contractor_partners_qsa q
             JOIN contractors c ON c.id = q.contractor_id
             ORDER BY c.cnpj ASC, q.partner_doc_hash ASC, q.reference_year ASC",
        )?;
        stmt.query_map([], |r| {
            Ok(SilverRow::QsaRelation {
                contractor_cnpj: r.get(0)?,
                partner_key: r.get(1)?,
                role_code: r.get(2)?,
                ref_year: r.get(3)?,
                recorded_at: now.clone(),
                source_payload_sha256: bronze_c_sha.clone(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?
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
        let mut sig_stmt = conn.prepare(
            "SELECT s.id, s.territory_id, t.parent_id, t.metadata_json, s.created_at,
                    s.trust_tier, s.severity
             FROM algedonic_signals s
             JOIN territories t ON t.id = s.territory_id
             WHERE s.trust_tier != 'flagged_anomaly'
             ORDER BY s.id ASC",
        )?;
        let sigs = sig_stmt
            .query_map([], |r| {
                let id: String = r.get(0)?;
                let tid: String = r.get(1)?;
                let pid: Option<String> = r.get(2)?;
                let meta: Option<String> = r.get(3)?;
                let created_at: String = r.get(4)?;
                let tier: String = r.get(5)?;
                let sev: i64 = r.get(6)?;
                let (fav, unfav) = match tier.as_str() {
                    "resolved_confirmed" => (850_000, 100_000),
                    "corroborated" | "alert_ready" | "dispatched" => {
                        (750_000, (sev * 100_000).clamp(100_000, 500_000))
                    }
                    "escalated" => (300_000, 750_000),
                    _ => (500_000, 200_000),
                };
                Ok(SilverRow::CivicEventPublic {
                    event_id: format!("sig:{id}"),
                    uf: extract_uf(&tid, pid.as_deref(), None, meta.as_deref()),
                    territory_id: tid,
                    valid_year: parse_year_prefix(&created_at),
                    recorded_at: created_at,
                    favorable_ppm: fav,
                    unfavorable_ppm: unfav,
                    field_delivery_ppm: (tier == "resolved_confirmed").then_some(850_000),
                    source_payload_sha256: bronze_d_sha.clone(),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        civic_rows.extend(sigs);

        let mut s3_stmt = conn.prepare(
            "SELECT f.id, f.territory_id, t.parent_id, t.metadata_json, f.created_at, f.finding_status
             FROM field_audits_s3star f
             JOIN territories t ON t.id = f.territory_id
             ORDER BY f.id ASC",
        )?;
        let s3s = s3_stmt
            .query_map([], |r| {
                let id: String = r.get(0)?;
                let tid: String = r.get(1)?;
                let pid: Option<String> = r.get(2)?;
                let meta: Option<String> = r.get(3)?;
                let created_at: String = r.get(4)?;
                let status: String = r.get(5)?;
                let (fav, unfav, field_ppm) = match status.as_str() {
                    "regular_verified" => (900_000, 100_000, 900_000),
                    "irregularity_found" => (100_000, 850_000, 150_000),
                    _ => (100_000, 900_000, 0),
                };
                Ok(SilverRow::CivicEventPublic {
                    event_id: format!("s3:{id}"),
                    uf: extract_uf(&tid, pid.as_deref(), None, meta.as_deref()),
                    territory_id: tid,
                    valid_year: parse_year_prefix(&created_at),
                    recorded_at: created_at,
                    favorable_ppm: fav,
                    unfavorable_ppm: unfav,
                    field_delivery_ppm: Some(field_ppm),
                    source_payload_sha256: bronze_d_sha.clone(),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        civic_rows.extend(s3s);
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

    // 2f. Gold Pure-TCB + Apache Parquet colunar zero-float
    let gold_snapshots = lakehouse
        .iceberg
        .compute_gold_snapshots_sync(None, None)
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
        if !gold_snapshots.is_empty() {
            let p = lakehouse_dir
                .join("warehouse")
                .join("capiba")
                .join("gold_territory_stoch_snapshots")
                .join("latest.parquet");
            let _ = write_gold_snapshots_parquet(&gold_snapshots, &p).map_err(map_lk_err)?;
            parquet_files_written += 1;
        }
    }

    // -------------------------------------------------------------------------
    // 3. Camada Geoespacial (PMTiles v3 em geo/ e alias em tiles/br.pmtiles)
    // -------------------------------------------------------------------------
    let mut terr_meta: HashMap<String, (String, String, u8)> = HashMap::new();
    let mut centroid_candidates: Vec<(String, String, String, f64, f64, u8)> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT t.id, t.name, t.level, t.centroid_lat, t.centroid_lon,
                    COALESCE(s.level1_packed_byte, 0)
             FROM territories t
             LEFT JOIN territory_stoch_snapshots s ON s.territory_id = t.id
             WHERE t.level IN ('state', 'municipality', 'rpa_or_district')
             ORDER BY t.id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<f64>>(3)?,
                    r.get::<_, Option<f64>>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (tid, name, level, lat_opt, lon_opt, l1_i64) in rows {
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

    if let Some(db_dir) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        scan_geojson_dir(
            &db_dir.join("geojson-cache"),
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

    // -------------------------------------------------------------------------
    // 4. Camada Vetorial Híbrida (chunks obrigatoriamente via SanitizedSummary)
    // -------------------------------------------------------------------------
    let mut chunks_by_col: BTreeMap<VectorCollection, Vec<SanitizedVectorChunk>> = BTreeMap::new();

    // 4a. PublicDocuments: territórios + proveniência oficial ingerida
    {
        let mut stmt = conn.prepare(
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
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (tid, name, level, pid, meta, verdict, ind_cnt, prov_cnt) in rows {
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

        let mut p_stmt = conn.prepare(
            "SELECT p.territory_id, t.name, t.parent_id, t.metadata_json,
                    p.axis_code, p.source_code, p.source_label, p.status,
                    p.reference_year, p.records_count, COALESCE(p.payload_sha256, '')
             FROM territory_data_provenance p
             JOIN territories t ON t.id = p.territory_id
             WHERE p.status IN ('ingested', 'measured_zero', 'entity_omission_verified')
             ORDER BY p.territory_id ASC, p.axis_code ASC, p.source_code ASC",
        )?;
        let provs = p_stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, Option<i32>>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, String>(10)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (tid, tname, pid, meta, axis, src, label, status, yr, cnt, psha) in provs {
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

    // 4b. PncpContracts: contratos públicos com objeto e empresa sanitizados
    {
        let mut stmt = conn.prepare(
            "SELECT pc.id, pc.contract_number, pc.territory_id, t.name, t.parent_id, t.metadata_json,
                    pc.policy_domain_code, pc.object_summary, pc.initial_value_cents,
                    pc.amendments_value_cents, pc.paid_value_cents, pc.start_date, pc.status,
                    c.legal_name
             FROM public_contracts pc
             JOIN contractors c ON c.id = pc.contractor_id
             JOIN territories t ON t.id = pc.territory_id
             ORDER BY pc.id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, String>(13)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (cid, num, tid, tname, pid, meta, dom, obj, init_c, amend_c, paid_c, start, status, legal) in
            rows
        {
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

    // 4c. SanitizedSignals: sinais públicos coletivos já validados por ECA/LGPD
    {
        let mut stmt = conn.prepare(
            "SELECT s.id, s.protocol_code, s.territory_id, t.name, t.parent_id, t.metadata_json,
                    s.policy_domain_code, s.summary, s.trust_tier, s.severity, s.created_at
             FROM algedonic_signals s
             JOIN territories t ON t.id = s.territory_id
             WHERE s.trust_tier != 'flagged_anomaly'
             ORDER BY s.id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, String>(10)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (sid, proto, tid, tname, pid, meta, dom, summary, tier, sev, created_at) in rows {
            let uf = extract_uf(&tid, pid.as_deref(), None, meta.as_deref());
            let yr = parse_year_prefix(&created_at);
            let prov = match tier.as_str() {
                "corroborated" | "alert_ready" | "dispatched" | "response_under_review"
                | "resolved_confirmed" | "escalated" => EvidenceProvenanceClass::CorroboratedField,
                _ => EvidenceProvenanceClass::UnverifiedLead,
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
        let mut stmt = conn.prepare(
            "SELECT b.territory_id, t.name, t.parent_id, t.metadata_json,
                    b.policy_domain_code, b.fiscal_year, b.loa_function_code,
                    b.authorized_cents, b.paid_cents, b.source_name
             FROM budget_execution_loa b
             JOIN territories t ON t.id = b.territory_id
             ORDER BY b.territory_id ASC, b.fiscal_year ASC, b.policy_domain_code ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i32>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, String>(9)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (tid, tname, pid, meta, dom, yr, func_code, auth_c, paid_c, src_name) in rows {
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
        let mut stmt = conn.prepare(
            "SELECT f.id, f.territory_id, t.name, t.parent_id, t.metadata_json,
                    f.finding_status, f.summary, f.created_at, COALESCE(f.evidence_hash, '')
             FROM field_audits_s3star f
             JOIN territories t ON t.id = f.territory_id
             ORDER BY f.id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (fid, tid, tname, pid, meta, status, summary, created_at, ev_hash) in rows {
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

    // -------------------------------------------------------------------------
    // 5. Grafo CSR & Manifesto completo do Fork Pacífico
    // -------------------------------------------------------------------------
    let graph_stats = lakehouse
        .graph
        .rebuild_from_sqlite(&conn)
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
        parquet_files_written,
        pmtiles_features_count: pmtiles_meta.feature_count,
        pmtiles_byte_len: pmtiles_meta.byte_len,
        pmtiles_path: primary_pmtiles_path.display().to_string(),
        pmtiles_tiles_alias_path: tiles_alias_path.display().to_string(),
        vector_chunks_upserted,
        vector_collections_updated,
        graph_nodes_count: graph_stats.node_count,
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

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
