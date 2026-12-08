//! On-demand and batch multilayer GeoJSON enrichment (districts, urban neighborhoods, rural tracts).

use std::collections::{HashMap, HashSet};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::upsert_data_provenance_db;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::http::{build_http_client, source_cache_dir};

use super::gpkg::{
    GpkgLayerKind, ParsedDivisionRow, discover_and_cache_uf_gpkg, read_divisions_from_uf_gpkg,
    read_setores_from_uf_gpkg, write_geojson_atomic,
};

/// Enriches a specific municipality's GeoJSON on demand with official **Districts**
/// (`rpa_or_district`) and **Rural / Census Tracts** (`census_tract`) layers, ensuring full
/// coverage for interior cities even when `BR_bairros_CD2022.gpkg` covers only urban seat neighborhoods.
#[cfg(feature = "sqlite")]
pub async fn ensure_municipality_multilayer_geojson(
    db_path: &Path,
    static_dir: &Path,
    raw_cache_dir: &Path,
    mun_tid: &str,
    online: bool,
) -> StoreResult<Option<Value>> {
    let db_dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("data"));
    let geojson_cache_dir = db_dir.join("geojson-cache");
    let db = CivicSqlDb::open_sqlite(db_path)?;
    ensure_municipality_multilayer_geojson_in(
        &db,
        &geojson_cache_dir,
        static_dir,
        raw_cache_dir,
        mun_tid,
        online,
    )
    .await
}

/// Backend-agnostic (`&CivicSqlDb`: SQLite or Postgres) version of `ensure_municipality_multilayer_geojson`.
pub async fn ensure_municipality_multilayer_geojson_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    raw_cache_dir: &Path,
    mun_tid: &str,
    online: bool,
) -> StoreResult<Option<Value>> {
    let geojson_cache_dir = raw_cache_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(raw_cache_dir)
        .join("geojson-cache");
    ensure_municipality_multilayer_geojson_in(
        db,
        &geojson_cache_dir,
        static_dir,
        raw_cache_dir,
        mun_tid,
        online,
    )
    .await
}

async fn ensure_municipality_multilayer_geojson_in(
    db: &CivicSqlDb,
    geojson_cache_dir: &Path,
    static_dir: &Path,
    raw_cache_dir: &Path,
    mun_tid: &str,
    online: bool,
) -> StoreResult<Option<Value>> {
    let safe_id = mun_tid.replace(['/', '\\', '.'], "");
    if safe_id.is_empty() {
        return Ok(None);
    }

    let cache_geo_path = geojson_cache_dir.join(format!("{safe_id}.geojson"));
    let static_geo_path = static_dir
        .join("municipalities")
        .join(format!("{safe_id}.geojson"));

    for candidate in [&cache_geo_path, &static_geo_path] {
        if let Ok(raw) = std::fs::read_to_string(candidate)
            && let Ok(v) = serde_json::from_str::<Value>(&raw)
            && (v.get("layers").is_some()
                || v.get("multilayer_checked").and_then(Value::as_bool) == Some(true))
        {
            return Ok(Some(v));
        }
    }

    let existing_fc: Option<Value> = std::fs::read_to_string(&static_geo_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());

    struct MunRow {
        level: String,
        name: String,
        ibge_code: Option<String>,
        parent_id: Option<String>,
        meta_json: String,
    }
    let mun_row: Option<MunRow> = db
        .query_opt(
            "SELECT level, name, ibge_code, parent_id, metadata_json FROM territories WHERE id = ?1",
            &[SqlParam::from(mun_tid)],
        )?
        .map(|r| -> StoreResult<MunRow> {
            Ok(MunRow {
                level: r.get_string(0)?,
                name: r.get_string(1)?,
                ibge_code: r.get_opt_string(2)?,
                parent_id: r.get_opt_string(3)?,
                meta_json: r.get_string(4)?,
            })
        })
        .transpose()?;
    let Some(mrow) = mun_row else {
        return Ok(None);
    };
    if mrow.level != "municipality" {
        return Ok(None);
    }
    let Some(ibge_code) = mrow
        .ibge_code
        .as_deref()
        .map(str::trim)
        .filter(|s| s.len() == 7 && s.chars().all(|c| c.is_ascii_digit()))
        .map(str::to_owned)
    else {
        return Ok(None);
    };
    let uf = serde_json::from_str::<Value>(&mrow.meta_json)
        .ok()
        .and_then(|v| v.get("uf").and_then(Value::as_str).map(str::to_ascii_uppercase))
        .or_else(|| {
            mrow.parent_id
                .as_deref()
                .and_then(|p| p.strip_prefix("br-"))
                .filter(|s| s.len() == 2)
                .map(str::to_ascii_uppercase)
        });
    let Some(uf) = uf else {
        return Ok(None);
    };

    struct RpaRow {
        id: String,
        name: String,
        ibge_code: Option<String>,
    }
    let mut rpas: Vec<RpaRow> = Vec::new();
    for r in db.query_rows(
        "SELECT id, name, ibge_code FROM territories WHERE parent_id = ?1 AND level = 'rpa_or_district'",
        &[SqlParam::from(mun_tid)],
    )? {
        rpas.push(RpaRow {
            id: r.get_string(0)?,
            name: r.get_string(1)?,
            ibge_code: r.get_opt_string(2)?,
        });
    }

    let existing_features: Vec<Value> = existing_fc
        .as_ref()
        .and_then(|v| v.get("features").and_then(Value::as_array))
        .cloned()
        .unwrap_or_default();
    let existing_source = existing_fc
        .as_ref()
        .and_then(|v| v.get("source").and_then(Value::as_str))
        .unwrap_or("");
    let existing_feat_count = existing_features.len();
    let existing_ids: HashSet<String> = existing_features
        .iter()
        .filter_map(|f| {
            f.pointer("/properties/territory_id")
                .or_else(|| f.pointer("/properties/id"))
                .or_else(|| f.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let existing_ibges: HashSet<String> = existing_features
        .iter()
        .filter_map(|f| {
            f.pointer("/properties/ibge_code")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let unmapped_ibge_rpas = rpas
        .iter()
        .filter(|r| {
            r.ibge_code
                .as_deref()
                .is_some_and(|code| !existing_ids.contains(&r.id) && !existing_ibges.contains(code))
        })
        .count();
    let has_state_geo = static_dir
        .join("states")
        .join(format!("br-{}.geojson", uf.to_ascii_lowercase()))
        .is_file();

    let needs_enrich = unmapped_ibge_rpas > 0
        || (existing_fc.is_some()
            && existing_source.contains("BR_bairros")
            && existing_feat_count < 30)
        || (existing_fc.is_none() && has_state_geo && !rpas.is_empty());

    if !needs_enrich {
        return Ok(None);
    }

    let cache_dir = source_cache_dir(raw_cache_dir, "ibge");
    let _ = std::fs::create_dir_all(&cache_dir);
    let client = build_http_client(120)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao inicializar HTTP client: {e}")))?;

    let mut target_map = HashMap::new();
    target_map.insert(ibge_code.clone(), mun_tid.to_owned());

    let mut district_rows: Vec<ParsedDivisionRow> = Vec::new();
    if let Some((dist_gpkg, _, _)) =
        discover_and_cache_uf_gpkg(&client, &cache_dir, &uf, GpkgLayerKind::Distritos, online).await
        && let Ok(mut by_mun) =
            read_divisions_from_uf_gpkg(&dist_gpkg, GpkgLayerKind::Distritos, &target_map)
        && let Some(rows) = by_mun.remove(mun_tid)
    {
        district_rows = rows;
    }

    let mut setor_rows: Vec<ParsedDivisionRow> = Vec::new();
    if let Some((set_gpkg, _, _)) =
        discover_and_cache_uf_gpkg(&client, &cache_dir, &uf, GpkgLayerKind::Setores, online).await
        && let Ok(mut by_mun) = read_setores_from_uf_gpkg(&set_gpkg, &target_map)
        && let Some(rows) = by_mun.remove(mun_tid)
    {
        setor_rows = rows;
    }

    if district_rows.is_empty() && setor_rows.is_empty() {
        return Ok(None);
    }

    let mut district_by_code: HashMap<String, String> = HashMap::new();
    let mut district_by_norm: HashMap<String, String> = HashMap::new();
    for r in &rpas {
        if let Some(ref c) = r.ibge_code {
            district_by_code.insert(c.trim().to_owned(), r.id.clone());
        }
        let n = normalize_pt_ascii(&r.name);
        if !n.is_empty() {
            district_by_norm.insert(n, r.id.clone());
        }
    }

    let now = utc_now_iso();
    let mun_norm = normalize_pt_ascii(&mrow.name);
    let mut territories_updated = false;
    let mut district_feats: Vec<Value> = Vec::new();
    let mut rural_feats: Vec<Value> = Vec::new();

    let upsert_dist_sql = "INSERT INTO territories
         (id, parent_id, level, name, ibge_code, geometry_ref, centroid_lat, centroid_lon, metadata_json, created_at)
         VALUES (?1, ?2, 'rpa_or_district', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET
           name = EXCLUDED.name,
           ibge_code = COALESCE(territories.ibge_code, EXCLUDED.ibge_code),
           centroid_lat = EXCLUDED.centroid_lat,
           centroid_lon = EXCLUDED.centroid_lon";
    let upd_dist_centroid_sql =
        "UPDATE territories SET ibge_code = COALESCE(ibge_code, ?1), centroid_lat = ?2, centroid_lon = ?3 WHERE id = ?4";
    let upd_nb_parent_sql = "UPDATE territories SET parent_id = ?1 WHERE id = ?2";
    let upsert_setor_sql = "INSERT INTO territories
         (id, parent_id, level, name, ibge_code, geometry_ref, centroid_lat, centroid_lon, metadata_json, created_at)
         VALUES (?1, ?2, 'census_tract', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET
           parent_id = EXCLUDED.parent_id,
           name = EXCLUDED.name,
           ibge_code = COALESCE(territories.ibge_code, EXCLUDED.ibge_code),
           centroid_lat = EXCLUDED.centroid_lat,
           centroid_lon = EXCLUDED.centroid_lon,
           metadata_json = EXCLUDED.metadata_json";

    db.in_transaction(|tx| -> StoreResult<()> {
        if district_rows.len() >= 2 {
            for dr in &district_rows {
                let dnorm = normalize_pt_ascii(&dr.div_name);
                let is_seat = dnorm == mun_norm;
                let zone_kind = if is_seat { "mixed" } else { "rural" };
                let did = if let Some(existing_id) = district_by_code
                    .get(&dr.div_code)
                    .or_else(|| district_by_norm.get(&dnorm))
                {
                    let _ = tx.execute(
                        upd_dist_centroid_sql,
                        &[
                            SqlParam::from(dr.div_code.as_str()),
                            SqlParam::Float(dr.lat),
                            SqlParam::Float(dr.lon),
                            SqlParam::from(existing_id.as_str()),
                        ],
                    )?;
                    existing_id.clone()
                } else {
                    let new_id = format!(
                        "{}-dist-{}",
                        mun_tid,
                        crate::common::neighborhood_match::slugify(&dr.div_name)
                    );
                    let meta_json = json!({
                        "uf": uf,
                        "short_name": dr.div_name,
                        "ibge_division_kind": "distrito",
                        "is_seat_district": is_seat,
                        "zone_kind": zone_kind,
                        "source": "IBGE Censo 2022 — Malha Oficial de Distritos (GPKG)"
                    })
                    .to_string();
                    let geom_ref = format!("ibge:censo2022:distritos:{}", dr.div_code);
                    tx.execute(
                        upsert_dist_sql,
                        &[
                            SqlParam::from(new_id.as_str()),
                            SqlParam::from(mun_tid),
                            SqlParam::from(dr.div_name.as_str()),
                            SqlParam::from(dr.div_code.as_str()),
                            SqlParam::from(geom_ref.as_str()),
                            SqlParam::Float(dr.lat),
                            SqlParam::Float(dr.lon),
                            SqlParam::from(meta_json.as_str()),
                            SqlParam::from(now.as_str()),
                        ],
                    )?;
                    territories_updated = true;
                    new_id
                };
                district_by_code
                    .entry(dr.div_code.clone())
                    .or_insert_with(|| did.clone());
                district_by_norm.entry(dnorm).or_insert_with(|| did.clone());

                district_feats.push(json!({
                    "type": "Feature",
                    "id": did,
                    "properties": {
                        "id": did,
                        "territory_id": did,
                        "parent_id": mun_tid,
                        "name": dr.div_name,
                        "short_name": dr.div_name,
                        "ibge_code": dr.div_code,
                        "level": "rpa_or_district",
                        "zone_kind": zone_kind,
                        "layer_kind": "district",
                        "centroid_lat": dr.lat,
                        "centroid_lon": dr.lon,
                    },
                    "geometry": dr.geometry_json,
                }));
            }
        }

        // Update existing urban neighborhoods' parent_id to the corresponding district (when applicable)
        let mut nb_meta_rows: Vec<(String, String, String)> = Vec::new();
        for r in tx.query_rows(
            "SELECT id, parent_id, metadata_json FROM territories
             WHERE parent_id = ?1 AND level = 'neighborhood'",
            &[SqlParam::from(mun_tid)],
        )? {
            nb_meta_rows.push((r.get_string(0)?, r.get_string(1)?, r.get_string(2)?));
        }
        let mut nb_parent_map: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
        for (nid, _cur_parent, meta_raw) in nb_meta_rows {
            let mv = serde_json::from_str::<Value>(&meta_raw).ok();
            let dname = mv
                .as_ref()
                .and_then(|v| v.get("distrito").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let dcode = mv
                .as_ref()
                .and_then(|v| v.get("cd_dist").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let resolved = dcode
                .as_deref()
                .and_then(|c| district_by_code.get(c))
                .or_else(|| {
                    dname
                        .as_deref()
                        .and_then(|n| district_by_norm.get(&normalize_pt_ascii(n)))
                })
                .cloned();
            if let Some(ref did) = resolved {
                let _ = tx.execute(
                    upd_nb_parent_sql,
                    &[SqlParam::from(did.as_str()), SqlParam::from(nid.as_str())],
                )?;
                territories_updated = true;
            }
            nb_parent_map.insert(nid, (resolved, dname));
        }

        // Rural tracts (when urban neighborhoods exist) or full tracts
        let has_urban_bairros = existing_feat_count >= 2;
        for r in &setor_rows {
            if has_urban_bairros && !r.is_rural {
                continue;
            }
            let prefix_dist = if r.div_code.len() >= 9 {
                Some(&r.div_code[..9])
            } else {
                None
            };
            let did_opt = r
                .dist_code
                .as_deref()
                .and_then(|c| district_by_code.get(c))
                .or_else(|| prefix_dist.and_then(|c| district_by_code.get(c)))
                .or_else(|| {
                    r.dist_name
                        .as_deref()
                        .and_then(|n| district_by_norm.get(&normalize_pt_ascii(n)))
                })
                .cloned();
            let parent_tid = did_opt.as_deref().unwrap_or(mun_tid).to_owned();
            let zone_kind = if r.is_rural { "rural" } else { "urban" };
            let tid = format!("{}-setor-{}", mun_tid, r.div_code);
            let meta_json = json!({
                "cd_setor": r.div_code,
                "cd_dist": r.dist_code.as_deref().or(prefix_dist),
                "distrito": r.dist_name,
                "zone_kind": zone_kind,
                "layer": "setores",
                "source": "IBGE Censo 2022 — Malha de Setores Censitários (GPKG)"
            })
            .to_string();
            let geom_ref = format!("ibge:censo2022:setores:{}", r.div_code);
            tx.execute(
                upsert_setor_sql,
                &[
                    SqlParam::from(tid.as_str()),
                    SqlParam::from(parent_tid.as_str()),
                    SqlParam::from(r.div_name.as_str()),
                    SqlParam::from(r.div_code.as_str()),
                    SqlParam::from(geom_ref.as_str()),
                    SqlParam::Float(r.lat),
                    SqlParam::Float(r.lon),
                    SqlParam::from(meta_json.as_str()),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            territories_updated = true;

            rural_feats.push(json!({
                "type": "Feature",
                "id": tid,
                "properties": {
                    "id": tid,
                    "territory_id": tid,
                    "parent_id": parent_tid,
                    "district_id": did_opt,
                    "district_name": r.dist_name,
                    "name": r.div_name,
                    "short_name": r.div_name,
                    "ibge_code": r.div_code,
                    "level": "census_tract",
                    "zone_kind": zone_kind,
                    "layer_kind": if r.is_rural { "rural" } else { "census_tract" },
                    "centroid_lat": r.lat,
                    "centroid_lon": r.lon,
                },
                "geometry": r.geometry_json,
            }));
        }

        let _ = nb_parent_map;
        Ok(())
    })?;

    // Reload district lookup for neighborhoods after commit to enrich feature properties
    let mut nb_lookup: HashMap<String, (String, Option<String>)> = HashMap::new();
    for r in db.query_rows(
        "SELECT t.id, t.parent_id, p.name
         FROM territories t
         LEFT JOIN territories p ON p.id = t.parent_id AND p.level = 'rpa_or_district'
         WHERE (t.parent_id = ?1 OR t.parent_id IN (SELECT id FROM territories WHERE parent_id = ?1))
           AND t.level = 'neighborhood'",
        &[SqlParam::from(mun_tid)],
    )? {
        nb_lookup.insert(r.get_string(0)?, (r.get_string(1)?, r.get_opt_string(2)?));
    }

    let enriched_bairros: Vec<Value> = existing_features
        .into_iter()
        .map(|mut feat| {
            let tid = feat
                .pointer("/properties/territory_id")
                .or_else(|| feat.pointer("/properties/id"))
                .or_else(|| feat.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if let Some(props) = feat.get_mut("properties").and_then(Value::as_object_mut) {
                if let Some((pid, pname)) = nb_lookup.get(&tid) {
                    props.insert(String::from("parent_id"), Value::String(pid.clone()));
                    if let Some(dn) = pname {
                        props.insert(String::from("district_id"), Value::String(pid.clone()));
                        props.insert(String::from("district_name"), Value::String(dn.clone()));
                    }
                }
                props
                    .entry(String::from("zone_kind"))
                    .or_insert_with(|| Value::String(String::from("urban")));
                props
                    .entry(String::from("layer_kind"))
                    .or_insert_with(|| Value::String(String::from("neighborhood")));
            }
            feat
        })
        .collect();

    let mut covered_district_ids: HashSet<String> = HashSet::new();
    for f in enriched_bairros.iter().chain(rural_feats.iter()) {
        if let Some(did) = f
            .pointer("/properties/district_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            covered_district_ids.insert(did.to_owned());
        }
    }

    let mut combined_features = Vec::new();
    combined_features.extend(enriched_bairros.iter().cloned());
    combined_features.extend(rural_feats.iter().cloned());
    for df in &district_feats {
        let did = df
            .pointer("/properties/territory_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !did.is_empty() && !covered_district_ids.contains(did) {
            combined_features.push(df.clone());
        }
    }

    let fc = json!({
        "type": "FeatureCollection",
        "name": mun_tid,
        "multilayer_checked": true,
        "territories_updated": territories_updated,
        "source": format!("IBGE Censo 2022 — Distritos, Bairros Urbanos e Zona Rural ({uf})"),
        "layers": {
            "districts": district_feats,
            "neighborhoods": enriched_bairros,
            "rural": rural_feats,
        },
        "features": combined_features,
    });

    let _ = write_geojson_atomic(&cache_geo_path, &fc);
    let _ = write_geojson_atomic(&static_geo_path, &fc);

    Ok(Some(fc))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuralBatchReport {
    pub municipalities_scanned: usize,
    pub municipalities_enriched: usize,
    pub district_features_total: usize,
    pub rural_and_tract_features_total: usize,
    pub notes: Vec<String>,
}

/// Materializes in batch, grouped by UF (reusing one GPKG download per state),
/// official Districts (`rpa_or_district`) and Urban/Rural Census Tracts (`census_tract`)
/// for active municipalities or filtered by UF, recording `ibge_malhas_bairros_setores = 'ingested'` provenance.
#[cfg(feature = "sqlite")]
pub async fn sync_ibge_multilayer_rural_batch(
    db_path: &Path,
    static_dir: &Path,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    online: bool,
) -> StoreResult<RuralBatchReport> {
    let db_dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("data"));
    let geojson_cache_dir = db_dir.join("geojson-cache");
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_ibge_multilayer_rural_batch_in(
        &db,
        &geojson_cache_dir,
        static_dir,
        raw_cache_dir,
        uf_filter,
        limit,
        online,
    )
    .await
}

/// Backend-agnostic (`&CivicSqlDb`: SQLite or Postgres) version of `sync_ibge_multilayer_rural_batch`.
pub async fn sync_ibge_multilayer_rural_batch_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    online: bool,
) -> StoreResult<RuralBatchReport> {
    let geojson_cache_dir = raw_cache_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(raw_cache_dir)
        .join("geojson-cache");
    sync_ibge_multilayer_rural_batch_in(
        db,
        &geojson_cache_dir,
        static_dir,
        raw_cache_dir,
        uf_filter,
        limit,
        online,
    )
    .await
}

async fn sync_ibge_multilayer_rural_batch_in(
    db: &CivicSqlDb,
    geojson_cache_dir: &Path,
    static_dir: &Path,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    online: bool,
) -> StoreResult<RuralBatchReport> {
    db.init_schema()?;
    let targets = crate::common::neighborhood_match::resolve_target_municipalities_db(db, uf_filter)?;

    let mut ordered = targets.list;
    ordered.sort_by(|a, b| a.uf.cmp(&b.uf).then(a.id.cmp(&b.id)));
    if let Some(n) = limit.filter(|&v| v > 0) {
        ordered.truncate(n);
    }

    let mut report = RuralBatchReport {
        municipalities_scanned: ordered.len(),
        ..Default::default()
    };
    let now = utc_now_iso();

    for mun in ordered {
        match ensure_municipality_multilayer_geojson_in(
            db,
            geojson_cache_dir,
            static_dir,
            raw_cache_dir,
            &mun.id,
            online,
        )
        .await
        {
            Ok(Some(fc)) => {
                let districts = fc
                    .pointer("/layers/districts")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                let rural = fc
                    .pointer("/layers/rural")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                let total_feats = fc
                    .get("features")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                if districts > 0 || rural > 0 || total_feats > 0 {
                    report.municipalities_enriched += 1;
                    report.district_features_total += districts;
                    report.rural_and_tract_features_total += rural;
                    let _ = upsert_data_provenance_db(
                        db,
                        &mun.id,
                        "E",
                        "ibge_malhas_bairros_setores",
                        "IBGE Malhas de Bairros (~1.150 cidades) e Setores Censitários Urbano/Rural",
                        "ingested",
                        Some(2022),
                        total_feats as i64,
                        Some("https://www.ibge.gov.br/geociencias/organizacao-do-territorio/malhas-territoriais.html"),
                        None,
                        &format!(
                            "Sincronização batch multicamada: {districts} distritos e {rural} setores urbanos/rurais."
                        ),
                        &now,
                    );
                }
            }
            Ok(None) => {}
            Err(err) => {
                report.notes.push(format!("{}/{}: {err}", mun.name, mun.uf));
            }
        }
    }

    Ok(report)
}
