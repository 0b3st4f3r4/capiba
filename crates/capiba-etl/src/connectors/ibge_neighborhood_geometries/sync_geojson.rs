//! National batch GeoJSON & territory synchronization from IBGE Censo 2022 GPKGs.

#[cfg(feature = "sqlite")]
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

#[cfg(feature = "sqlite")]
use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::CivicSqlDb;
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqlParam;
#[cfg(feature = "sqlite")]
use capiba_store::territory_repo::upsert_data_provenance_db;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
#[cfg(feature = "sqlite")]
use serde_json::{Value, json};

#[cfg(feature = "sqlite")]
use crate::common::hash::sha256_file;
#[cfg(feature = "sqlite")]
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};

#[cfg(feature = "sqlite")]
use super::geometry::{SIMPLIFY_EPSILON_DEG, decode_gpkg_geometry, simplify_and_centroid};
#[cfg(feature = "sqlite")]
use super::gpkg::{
    GpkgLayerKind, ParsedDivisionRow, discover_and_cache_uf_gpkg, inspect_gpkg_schema,
    optional_cast_expr, read_divisions_from_uf_gpkg, read_setores_from_uf_gpkg,
    write_geojson_atomic,
};

pub const IBGE_BAIRROS_GPKG_URL: &str = "https://geoftp.ibge.gov.br/organizacao_do_territorio/malhas_territoriais/malhas_de_setores_censitarios__divisoes_intramunicipais/censo_2022/bairros/gpkg/BR/BR_bairros_CD2022.gpkg";
#[cfg(feature = "sqlite")]
const IBGE_BAIRROS_GPKG_FILENAME: &str = "BR_bairros_CD2022.gpkg";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbgeBairrosGeoJsonReport {
    pub source_url: String,
    pub cache_path: String,
    pub payload_sha256: Option<String>,
    pub neighborhoods_parsed: usize,
    pub neighborhoods_upserted: usize,
    pub neighborhoods_centroids_updated: usize,
    pub geojson_files_written: usize,
    pub detail: String,
}

#[cfg(feature = "sqlite")]
struct NeighborhoodIndex {
    mun_by_ibge: HashMap<String, String>,
    existing_by_code: HashMap<String, String>,
    existing_by_mun_norm: HashMap<(String, String), String>,
    existing_parent_by_nb_id: HashMap<String, String>,
    sub_to_mun: HashMap<String, String>,
    district_by_mun_code: HashMap<(String, String), String>,
    district_by_mun_norm: HashMap<(String, String), String>,
}

#[cfg(feature = "sqlite")]
impl NeighborhoodIndex {
    fn load(db: &CivicSqlDb) -> StoreResult<Self> {
        let mut mun_by_ibge = HashMap::new();
        for r in db.query_rows(
            "SELECT ibge_code, id FROM territories
             WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )? {
            mun_by_ibge.insert(r.get_string(0)?, r.get_string(1)?);
        }

        let mut existing_by_code = HashMap::new();
        let mut existing_by_mun_norm = HashMap::new();
        let mut existing_parent_by_nb_id = HashMap::new();
        let mut sub_to_mun = HashMap::new();
        let mut district_by_mun_code = HashMap::new();
        let mut district_by_mun_norm = HashMap::new();

        for r in db.query_rows(
            "SELECT id, parent_id, name, ibge_code FROM territories WHERE level = 'rpa_or_district' AND parent_id IS NOT NULL",
            &[],
        )? {
            let sid = r.get_string(0)?;
            let pid = r.get_string(1)?;
            let sname = r.get_string(2)?;
            let scode = r.get_opt_string(3)?;
            sub_to_mun.insert(sid.clone(), pid.clone());
            if let Some(code) = scode.map(|c| c.trim().to_owned()).filter(|c| !c.is_empty()) {
                district_by_mun_code
                    .entry((pid.clone(), code))
                    .or_insert_with(|| sid.clone());
            }
            let dnorm = normalize_pt_ascii(&sname);
            if !dnorm.is_empty() {
                district_by_mun_norm.entry((pid, dnorm)).or_insert(sid);
            }
        }

        for r in db.query_rows(
            "SELECT id, parent_id, name, ibge_code FROM territories WHERE level = 'neighborhood'",
            &[],
        )? {
            let id = r.get_string(0)?;
            let parent_opt = r.get_opt_string(1)?;
            let name = r.get_string(2)?;
            let code_opt = r.get_opt_string(3)?;
            if let Some(code) = code_opt {
                existing_by_code.insert(code, id.clone());
            }
            if let Some(pid) = parent_opt {
                existing_parent_by_nb_id.insert(id.clone(), pid.clone());
                let mun_tid = sub_to_mun.get(&pid).cloned().unwrap_or(pid);
                let norm = normalize_pt_ascii(&name);
                if !norm.is_empty() {
                    existing_by_mun_norm.entry((mun_tid, norm)).or_insert(id);
                }
            }
        }

        Ok(Self {
            mun_by_ibge,
            existing_by_code,
            existing_by_mun_norm,
            existing_parent_by_nb_id,
            sub_to_mun,
            district_by_mun_code,
            district_by_mun_norm,
        })
    }

    fn resolve_district_tid(
        &self,
        mun_tid: &str,
        cd_dist: Option<&str>,
        nm_dist: Option<&str>,
    ) -> Option<String> {
        if let Some(code) = cd_dist.map(str::trim).filter(|s| !s.is_empty())
            && let Some(did) = self
                .district_by_mun_code
                .get(&(mun_tid.to_owned(), code.to_owned()))
        {
            return Some(did.clone());
        }
        if let Some(dname) = nm_dist.map(str::trim).filter(|s| !s.is_empty()) {
            let dnorm = normalize_pt_ascii(dname);
            if !dnorm.is_empty()
                && let Some(did) = self.district_by_mun_norm.get(&(mun_tid.to_owned(), dnorm))
            {
                return Some(did.clone());
            }
        }
        None
    }
}

#[cfg(feature = "sqlite")]
struct SyncCounters {
    parsed: usize,
    upserted: usize,
    centroids_updated: usize,
    files_written: usize,
}

#[cfg(feature = "sqlite")]
struct IngestedBairros {
    features_by_mun: BTreeMap<String, Vec<Value>>,
    covered_muns: HashSet<String>,
}

#[cfg(feature = "sqlite")]
struct RuralTractOutput {
    features_by_covered_mun: HashMap<String, Vec<Value>>,
    count_by_mun: HashMap<String, i64>,
}

#[cfg(feature = "sqlite")]
struct UfSyncContext<'a> {
    db: &'a CivicSqlDb,
    uf: &'a str,
    mun_geo_dir: &'a Path,
    now: &'a str,
}

#[cfg(feature = "sqlite")]
fn write_mun_geojson(mun_geo_dir: &Path, mun_tid: &str, fc: &Value) -> StoreResult<()> {
    let out_path = mun_geo_dir.join(format!("{mun_tid}.geojson"));
    write_geojson_atomic(&out_path, fc).map_err(StoreError::BadRequest)
}

#[cfg(feature = "sqlite")]
async fn ensure_bairros_gpkg_cached(
    gpkg_path: &Path,
    online: bool,
) -> StoreResult<Option<String>> {
    if gpkg_path.exists()
        && std::fs::metadata(gpkg_path).map(|m| m.len()).unwrap_or(0) > 1_000_000
    {
        return Ok(Some(sha256_file(gpkg_path)?));
    }
    if !online {
        return Ok(None);
    }
    let client = build_http_client(180)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao inicializar HTTP client: {e}")))?;
    let (_, hash) = stream_download_to_cache(&client, &[IBGE_BAIRROS_GPKG_URL], gpkg_path)
        .await
        .map_err(StoreError::BadRequest)?;
    Ok(Some(hash))
}

#[cfg(feature = "sqlite")]
fn ingest_bairros_from_gpkg(
    db: &CivicSqlDb,
    gpkg: &Connection,
    index: &mut NeighborhoodIndex,
    payload_sha256: &str,
    now: &str,
    counters: &mut SyncCounters,
) -> StoreResult<IngestedBairros> {
    let meta = inspect_gpkg_schema(gpkg, GpkgLayerKind::Bairros)?;
    let cd_dist_expr = optional_cast_expr(meta.cd_dist_col.as_deref());
    let dist_expr = optional_cast_expr(meta.nm_dist_col.as_deref());
    let sql = format!(
        "SELECT CAST(\"{}\" AS TEXT), CAST(\"{}\" AS TEXT), CAST(\"{}\" AS TEXT), {cd_dist_expr}, {dist_expr}, \"{}\"
         FROM \"{}\"",
        meta.cd_mun_col, meta.cd_bairro_col, meta.nm_bairro_col, meta.geom_col, meta.table_name
    );

    let mut features_by_mun: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut covered_muns: HashSet<String> = HashSet::new();

    let upsert_bairro_sql = "INSERT INTO territories
         (id, parent_id, level, name, ibge_code, geometry_ref, centroid_lat, centroid_lon, metadata_json, created_at)
         VALUES (?1, ?2, 'neighborhood', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET
           parent_id = EXCLUDED.parent_id,
           name = EXCLUDED.name,
           ibge_code = COALESCE(territories.ibge_code, EXCLUDED.ibge_code),
           centroid_lat = EXCLUDED.centroid_lat,
           centroid_lon = EXCLUDED.centroid_lon";
    let upd_centroid_sql =
        "UPDATE territories SET ibge_code = COALESCE(ibge_code, ?1), centroid_lat = ?2, centroid_lon = ?3 WHERE id = ?4";
    let upd_parent_sql = "UPDATE territories SET parent_id = ?1 WHERE id = ?2";

    db.in_transaction(|tx| -> StoreResult<()> {
        let mut gstmt = gpkg.prepare(&sql)?;
        let mut grows = gstmt.query([])?;
        while let Some(row) = grows.next()? {
            let cd_mun_raw: Option<String> = row.get(0)?;
            let cd_bairro_raw: Option<String> = row.get(1)?;
            let nm_bairro_raw: Option<String> = row.get(2)?;
            let cd_dist_raw: Option<String> = row.get(3)?;
            let nm_dist: Option<String> = row.get(4)?;
            let blob: Option<Vec<u8>> = row.get(5)?;

            let (Some(cd_mun_s), Some(cd_bairro_s), Some(nm_bairro_s), Some(wkb_blob)) =
                (cd_mun_raw, cd_bairro_raw, nm_bairro_raw, blob)
            else {
                continue;
            };
            let cd_mun = cd_mun_s.trim();
            let cd_bairro = cd_bairro_s.trim();
            let nm_bairro = nm_bairro_s.trim();
            if cd_mun.len() != 7 || cd_bairro.is_empty() || nm_bairro.is_empty() {
                continue;
            }
            let Some(mun_tid) = index.mun_by_ibge.get(cd_mun).cloned() else {
                continue;
            };

            let Ok(decoded) = decode_gpkg_geometry(&wkb_blob) else {
                continue;
            };
            let Some((geometry_json, lat, lon)) =
                simplify_and_centroid(&decoded, SIMPLIFY_EPSILON_DEG)
            else {
                continue;
            };
            counters.parsed += 1;

            let cd_dist_opt = cd_dist_raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
            let nm_dist_opt = nm_dist.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
            let inferred_dist_tid = index.resolve_district_tid(
                &mun_tid,
                cd_dist_opt.as_deref(),
                nm_dist_opt.as_deref(),
            );

            let matched_id = index.existing_by_code.get(cd_bairro).cloned().or_else(|| {
                let norm = normalize_pt_ascii(nm_bairro);
                index.existing_by_mun_norm.get(&(mun_tid.clone(), norm)).cloned()
            });
            let (tid, district_tid_opt) = if let Some(existing_id) = matched_id {
                let changed = tx.execute(
                    upd_centroid_sql,
                    &[
                        SqlParam::from(cd_bairro),
                        SqlParam::Float(lat),
                        SqlParam::Float(lon),
                        SqlParam::from(existing_id.as_str()),
                    ],
                )?;
                if changed > 0 {
                    counters.centroids_updated += 1;
                }
                let existing_parent = index.existing_parent_by_nb_id.get(&existing_id).cloned();
                let resolved_dist = if let Some(ref ep) = existing_parent
                    && index.sub_to_mun.contains_key(ep)
                {
                    Some(ep.clone())
                } else {
                    if let Some(ref dtid) = inferred_dist_tid
                        && existing_parent.as_deref() == Some(mun_tid.as_str())
                    {
                        let _ = tx.execute(
                            upd_parent_sql,
                            &[
                                SqlParam::from(dtid.as_str()),
                                SqlParam::from(existing_id.as_str()),
                            ],
                        );
                    }
                    inferred_dist_tid.clone()
                };
                index
                    .existing_by_code
                    .entry(cd_bairro.to_owned())
                    .or_insert_with(|| existing_id.clone());
                (existing_id, resolved_dist)
            } else {
                let new_id = format!("{mun_tid}-ibgeb-{cd_bairro}");
                let resolved_parent = inferred_dist_tid.as_deref().unwrap_or(mun_tid.as_str());
                let meta_json = json!({
                    "cd_bairro": cd_bairro,
                    "cd_dist": cd_dist_opt,
                    "distrito": nm_dist_opt,
                    "zone_kind": "urban",
                    "source": "IBGE Censo 2022 — Malha Oficial de Bairros (GPKG)"
                })
                .to_string();
                let geom_ref = format!("ibge:censo2022:malha_bairro:{cd_bairro}");
                tx.execute(
                    upsert_bairro_sql,
                    &[
                        SqlParam::from(new_id.as_str()),
                        SqlParam::from(resolved_parent),
                        SqlParam::from(nm_bairro),
                        SqlParam::from(cd_bairro),
                        SqlParam::from(geom_ref.as_str()),
                        SqlParam::Float(lat),
                        SqlParam::Float(lon),
                        SqlParam::from(meta_json.as_str()),
                        SqlParam::from(now),
                    ],
                )?;
                counters.upserted += 1;
                index.existing_by_code.insert(cd_bairro.to_owned(), new_id.clone());
                (new_id, inferred_dist_tid)
            };

            let resolved_parent_id = district_tid_opt
                .as_deref()
                .unwrap_or(mun_tid.as_str())
                .to_owned();
            features_by_mun
                .entry(mun_tid.clone())
                .or_default()
                .push(json!({
                    "type": "Feature",
                    "id": tid,
                    "properties": {
                        "id": tid,
                        "territory_id": tid,
                        "parent_id": resolved_parent_id,
                        "district_id": district_tid_opt,
                        "district_name": nm_dist_opt,
                        "name": nm_bairro,
                        "short_name": nm_bairro,
                        "ibge_code": cd_bairro,
                        "level": "neighborhood",
                        "zone_kind": "urban",
                        "layer_kind": "neighborhood",
                        "centroid_lat": lat,
                        "centroid_lon": lon,
                    },
                    "geometry": geometry_json,
                }));
        }

        // Only treat municipality as covered by neighborhoods when >= 2 polygons exist;
        // single-record cities (e.g., Passo Fundo/RS) fall through to subdistricts/districts/tracts.
        for (mun_tid, feats) in &features_by_mun {
            if feats.len() >= 2 {
                covered_muns.insert(mun_tid.clone());
            }
        }

        for mun_tid in &covered_muns {
            let nb_cnt: i64 = tx
                .query_opt(
                    "SELECT COUNT(*) FROM territories
                     WHERE (parent_id = ?1 OR parent_id IN (SELECT id FROM territories WHERE parent_id = ?1))
                       AND level = 'neighborhood'",
                    &[SqlParam::from(mun_tid.as_str())],
                )?
                .map(|r| r.get_i64(0))
                .transpose()?
                .unwrap_or(0);
            upsert_data_provenance_db(
                tx,
                mun_tid,
                "E",
                "ibge_malhas_bairros_setores",
                "IBGE Censo 2022 — Malha Vetorial Oficial de Bairros (GPKG + Censo)",
                "ingested",
                Some(2022),
                nb_cnt,
                Some(IBGE_BAIRROS_GPKG_URL),
                Some(payload_sha256),
                &format!("{nb_cnt} bairros oficiais com polígonos vetoriais e centroides IBGE Censo 2022."),
                now,
            )?;
        }
        Ok(())
    })?;

    Ok(IngestedBairros {
        features_by_mun,
        covered_muns,
    })
}

#[cfg(feature = "sqlite")]
fn upsert_uf_best_divisions(
    ctx: &UfSyncContext<'_>,
    best_for_mun: &BTreeMap<String, (GpkgLayerKind, String, String, Vec<ParsedDivisionRow>)>,
    counters: &mut SyncCounters,
) -> StoreResult<()> {
    if best_for_mun.is_empty() {
        return Ok(());
    }
    let mut existing_children: HashMap<String, HashMap<String, String>> = HashMap::new();
    let uf_parent = format!("br-{}", ctx.uf.to_ascii_lowercase());
    for r in ctx.db.query_rows(
        "SELECT id, parent_id, ibge_code FROM territories
         WHERE parent_id IN (SELECT id FROM territories WHERE parent_id = ?1)
           AND ibge_code IS NOT NULL",
        &[SqlParam::from(uf_parent.as_str())],
    )? {
        let cid = r.get_string(0)?;
        let pid = r.get_string(1)?;
        let code = r.get_string(2)?;
        existing_children.entry(pid).or_default().insert(code, cid);
    }

    let upsert_div_sql = "INSERT INTO territories
         (id, parent_id, level, name, ibge_code, geometry_ref, centroid_lat, centroid_lon, metadata_json, created_at)
         VALUES (?1, ?2, 'rpa_or_district', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET
           name = EXCLUDED.name,
           ibge_code = COALESCE(territories.ibge_code, EXCLUDED.ibge_code),
           centroid_lat = EXCLUDED.centroid_lat,
           centroid_lon = EXCLUDED.centroid_lon";
    let upd_div_centroid_sql =
        "UPDATE territories SET centroid_lat = ?1, centroid_lon = ?2 WHERE id = ?3";

    ctx.db.in_transaction(|tx2| -> StoreResult<()> {
        for (mun_tid, (kind, src_url, uf_sha, rows)) in best_for_mun {
            let code_map = existing_children.get(mun_tid);
            let mut mun_features = Vec::with_capacity(rows.len());
            for r in rows {
                counters.parsed += 1;
                let tid = if let Some(eid) = code_map.and_then(|m| m.get(&r.div_code)) {
                    let chg = tx2.execute(
                        upd_div_centroid_sql,
                        &[
                            SqlParam::Float(r.lat),
                            SqlParam::Float(r.lon),
                            SqlParam::from(eid.as_str()),
                        ],
                    )?;
                    if chg > 0 {
                        counters.centroids_updated += 1;
                    }
                    eid.clone()
                } else {
                    let new_id = format!("{}-ibged-{}", r.mun_tid, r.div_code);
                    let meta_json = json!({
                        "cd_div": r.div_code,
                        "distrito": r.dist_name,
                        "layer": kind.folder(),
                        "source": "IBGE Censo 2022 — Malha Oficial Intramunicipal (GPKG)"
                    })
                    .to_string();
                    let geom_ref = format!("ibge:censo2022:{}:{}", kind.folder(), r.div_code);
                    tx2.execute(
                        upsert_div_sql,
                        &[
                            SqlParam::from(new_id.as_str()),
                            SqlParam::from(r.mun_tid.as_str()),
                            SqlParam::from(r.div_name.as_str()),
                            SqlParam::from(r.div_code.as_str()),
                            SqlParam::from(geom_ref.as_str()),
                            SqlParam::Float(r.lat),
                            SqlParam::Float(r.lon),
                            SqlParam::from(meta_json.as_str()),
                            SqlParam::from(ctx.now),
                        ],
                    )?;
                    counters.upserted += 1;
                    new_id
                };

                mun_features.push(json!({
                    "type": "Feature",
                    "id": tid,
                    "properties": {
                        "id": tid,
                        "territory_id": tid,
                        "name": r.div_name,
                        "short_name": r.div_name,
                        "ibge_code": r.div_code,
                        "level": kind.folder(),
                        "layer_kind": "district",
                        "centroid_lat": r.lat,
                        "centroid_lon": r.lon,
                    },
                    "geometry": r.geometry_json,
                }));
            }

            let fc = json!({
                "type": "FeatureCollection",
                "name": mun_tid,
                "source": format!("IBGE Censo 2022 — {} ({})", ctx.uf, kind.folder()),
                "features": mun_features,
            });
            write_mun_geojson(ctx.mun_geo_dir, mun_tid, &fc)?;
            counters.files_written += 1;

            let div_cnt = rows.len() as i64;
            upsert_data_provenance_db(
                tx2,
                mun_tid,
                "E",
                "ibge_malhas_bairros_setores",
                "IBGE Censo 2022 — Malha Vetorial Oficial Intramunicipal (GPKG)",
                "ingested",
                Some(2022),
                div_cnt,
                Some(src_url),
                Some(uf_sha),
                &format!(
                    "{div_cnt} divisões oficiais ({}) com polígonos vetoriais e centroides IBGE Censo 2022.",
                    kind.folder()
                ),
                ctx.now,
            )?;
        }
        Ok(())
    })
}

#[cfg(feature = "sqlite")]
fn upsert_uf_census_tracts(
    ctx: &UfSyncContext<'_>,
    index: &NeighborhoodIndex,
    covered_muns: &HashSet<String>,
    by_mun_setores: &BTreeMap<String, Vec<ParsedDivisionRow>>,
    set_url: &str,
    set_sha: &str,
    counters: &mut SyncCounters,
) -> StoreResult<RuralTractOutput> {
    let mut features_by_covered_mun: HashMap<String, Vec<Value>> = HashMap::new();
    let mut count_by_mun: HashMap<String, i64> = HashMap::new();

    if by_mun_setores.is_empty() {
        return Ok(RuralTractOutput {
            features_by_covered_mun,
            count_by_mun,
        });
    }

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

    ctx.db.in_transaction(|tx3| -> StoreResult<()> {
        for (mun_tid, rows) in by_mun_setores {
            let is_covered_city = covered_muns.contains(mun_tid.as_str());
            if !is_covered_city && rows.len() < 2 {
                continue;
            }
            let mut mun_features = Vec::new();
            let mut rural_cnt = 0_i64;
            for r in rows {
                if is_covered_city && !r.is_rural {
                    // Cities covered by BR_bairros already have urban neighborhoods;
                    // append rural tracts to cover rural settlements and districts.
                    continue;
                }
                counters.parsed += 1;
                let district_tid_opt = index.resolve_district_tid(
                    mun_tid,
                    r.dist_code.as_deref(),
                    r.dist_name.as_deref(),
                );
                let parent_tid = district_tid_opt
                    .as_deref()
                    .unwrap_or(r.mun_tid.as_str())
                    .to_owned();
                let zone_kind = if r.is_rural { "rural" } else { "urban" };
                let tid = format!("{}-setor-{}", r.mun_tid, r.div_code);
                let meta_json = json!({
                    "cd_setor": r.div_code,
                    "cd_dist": r.dist_code,
                    "distrito": r.dist_name,
                    "zone_kind": zone_kind,
                    "layer": "setores",
                    "source": "IBGE Censo 2022 — Malha de Setores Censitários (GPKG)"
                })
                .to_string();
                let geom_ref = format!("ibge:censo2022:setores:{}", r.div_code);
                tx3.execute(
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
                        SqlParam::from(ctx.now),
                    ],
                )?;
                counters.upserted += 1;
                if r.is_rural {
                    rural_cnt += 1;
                }

                mun_features.push(json!({
                    "type": "Feature",
                    "id": tid,
                    "properties": {
                        "id": tid,
                        "territory_id": tid,
                        "parent_id": parent_tid,
                        "district_id": district_tid_opt,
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

            if is_covered_city {
                if !mun_features.is_empty() {
                    features_by_covered_mun.insert(mun_tid.clone(), mun_features);
                    count_by_mun.insert(mun_tid.clone(), rural_cnt);
                }
                continue;
            }

            if mun_features.is_empty() {
                continue;
            }

            let fc = json!({
                "type": "FeatureCollection",
                "name": mun_tid,
                "source": format!("IBGE Censo 2022 — {} (setores censitários)", ctx.uf),
                "features": mun_features,
            });
            write_mun_geojson(ctx.mun_geo_dir, mun_tid, &fc)?;
            counters.files_written += 1;

            let setor_cnt = rows.len() as i64;
            upsert_data_provenance_db(
                tx3,
                mun_tid,
                "E",
                "ibge_malhas_bairros_setores",
                "IBGE Censo 2022 — Malha Vetorial Oficial de Setores Censitários (GPKG)",
                "ingested",
                Some(2022),
                setor_cnt,
                Some(set_url),
                Some(set_sha),
                &format!(
                    "{setor_cnt} setores censitários oficiais com polígonos vetoriais e centroides IBGE Censo 2022."
                ),
                ctx.now,
            )?;
        }
        Ok(())
    })?;

    Ok(RuralTractOutput {
        features_by_covered_mun,
        count_by_mun,
    })
}

#[cfg(feature = "sqlite")]
fn consolidate_covered_multilayer_geojsons(
    ctx: &UfSyncContext<'_>,
    index: &NeighborhoodIndex,
    features_by_mun: &BTreeMap<String, Vec<Value>>,
    mut district_polys_covered: HashMap<String, Vec<ParsedDivisionRow>>,
    mut rural_tracts: RuralTractOutput,
    payload_sha256: &str,
    counters: &mut SyncCounters,
) -> StoreResult<()> {
    let mut covered_to_rewrite: HashSet<String> = district_polys_covered.keys().cloned().collect();
    covered_to_rewrite.extend(rural_tracts.features_by_covered_mun.keys().cloned());
    if covered_to_rewrite.is_empty() {
        return Ok(());
    }

    let upd_dist_centroid_sql =
        "UPDATE territories SET centroid_lat = ?1, centroid_lon = ?2 WHERE id = ?3";

    ctx.db.in_transaction(|tx4| -> StoreResult<()> {
        for mun_tid in covered_to_rewrite {
            let bairro_feats = features_by_mun.get(&mun_tid).cloned().unwrap_or_default();
            let rural_feats = rural_tracts
                .features_by_covered_mun
                .remove(&mun_tid)
                .unwrap_or_default();
            let dist_rows = district_polys_covered.remove(&mun_tid).unwrap_or_default();

            let mut district_feats = Vec::with_capacity(dist_rows.len());
            for dr in dist_rows {
                counters.parsed += 1;
                let did = index
                    .resolve_district_tid(
                        &mun_tid,
                        Some(dr.div_code.as_str()),
                        Some(dr.div_name.as_str()),
                    )
                    .unwrap_or_else(|| format!("{}-dist-{}", mun_tid, dr.div_code));
                let changed = tx4.execute(
                    upd_dist_centroid_sql,
                    &[
                        SqlParam::Float(dr.lat),
                        SqlParam::Float(dr.lon),
                        SqlParam::from(did.as_str()),
                    ],
                )?;
                if changed > 0 {
                    counters.centroids_updated += 1;
                }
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
                        "layer_kind": "district",
                        "centroid_lat": dr.lat,
                        "centroid_lon": dr.lon,
                    },
                    "geometry": dr.geometry_json,
                }));
            }

            let mut covered_district_ids: HashSet<String> = HashSet::new();
            for f in bairro_feats.iter().chain(rural_feats.iter()) {
                if let Some(did) = f
                    .pointer("/properties/district_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    covered_district_ids.insert(did.to_owned());
                }
            }

            let mut combined_features = Vec::new();
            combined_features.extend(bairro_feats.iter().cloned());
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
                "source": format!("IBGE Censo 2022 — Bairros, Distritos e Zona Rural ({})", ctx.uf),
                "layers": {
                    "districts": district_feats,
                    "neighborhoods": bairro_feats,
                    "rural": rural_feats,
                },
                "features": combined_features,
            });
            write_mun_geojson(ctx.mun_geo_dir, &mun_tid, &fc)?;

            if let Some(&rcnt) = rural_tracts.count_by_mun.get(&mun_tid)
                && rcnt > 0
            {
                let nb_total = bairro_feats.len() as i64 + rcnt;
                upsert_data_provenance_db(
                    tx4,
                    &mun_tid,
                    "E",
                    "ibge_malhas_bairros_setores",
                    "IBGE Censo 2022 — Bairros Urbanos + Setores Rurais + Distritos",
                    "ingested",
                    Some(2022),
                    nb_total,
                    Some(IBGE_BAIRROS_GPKG_URL),
                    Some(payload_sha256),
                    &format!(
                        "{} bairros urbanos + {rcnt} setores rurais oficiais com polígonos IBGE Censo 2022.",
                        bairro_feats.len()
                    ),
                    ctx.now,
                )?;
            }
        }
        Ok(())
    })
}

/// Downloads (with cache at `data/raw/ibge/BR_bairros_CD2022.gpkg`) and generates official
/// per-municipality GeoJSON files in `static_dir/municipalities/{mun_id}.geojson`, updating
/// real neighborhood centroids and Axis E provenance in SQLite.
#[cfg(feature = "sqlite")]
pub async fn sync_ibge_bairros_geojson(
    db_path: &Path,
    static_dir: &Path,
    raw_cache_dir: &Path,
    online: bool,
) -> StoreResult<IbgeBairrosGeoJsonReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_ibge_bairros_geojson_db(&db, static_dir, raw_cache_dir, online).await
}

#[cfg(not(feature = "sqlite"))]
pub async fn sync_ibge_bairros_geojson_db(
    _db: &CivicSqlDb,
    _static_dir: &Path,
    _raw_cache_dir: &Path,
    _online: bool,
) -> StoreResult<IbgeBairrosGeoJsonReport> {
    Err(StoreError::BadRequest(String::from(
        "Sincronização de GeoPackage IBGE (.gpkg) requer compilação com `--features sqlite`.",
    )))
}

/// Backend-agnostic (`&CivicSqlDb`: SQLite or Postgres) version of `sync_ibge_bairros_geojson`.
#[cfg(feature = "sqlite")]
pub async fn sync_ibge_bairros_geojson_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    raw_cache_dir: &Path,
    online: bool,
) -> StoreResult<IbgeBairrosGeoJsonReport> {
    let cache_dir = source_cache_dir(raw_cache_dir, "ibge");
    let gpkg_path = cache_dir.join(IBGE_BAIRROS_GPKG_FILENAME);

    let Some(payload_sha256) = ensure_bairros_gpkg_cached(&gpkg_path, online).await? else {
        return Ok(IbgeBairrosGeoJsonReport {
            source_url: String::from(IBGE_BAIRROS_GPKG_URL),
            cache_path: gpkg_path.display().to_string(),
            payload_sha256: None,
            neighborhoods_parsed: 0,
            neighborhoods_upserted: 0,
            neighborhoods_centroids_updated: 0,
            geojson_files_written: 0,
            detail: String::from(
                "Cache BR_bairros_CD2022.gpkg ausente em modo offline (zero dado sintético).",
            ),
        });
    };

    let gpkg = Connection::open_with_flags(&gpkg_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let now = utc_now_iso();
    let mut index = NeighborhoodIndex::load(db)?;
    let mut counters = SyncCounters {
        parsed: 0,
        upserted: 0,
        centroids_updated: 0,
        files_written: 0,
    };

    let IngestedBairros {
        features_by_mun,
        covered_muns,
    } = ingest_bairros_from_gpkg(db, &gpkg, &mut index, &payload_sha256, &now, &mut counters)?;

    let mun_geo_dir = static_dir.join("municipalities");
    std::fs::create_dir_all(&mun_geo_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar {}: {e}", mun_geo_dir.display())))?;
    for (mun_tid, features) in &features_by_mun {
        if features.len() < 2 {
            continue;
        }
        let fc = json!({
            "type": "FeatureCollection",
            "name": mun_tid,
            "source": "IBGE Censo 2022 — BR_bairros_CD2022.gpkg",
            "features": features,
        });
        write_mun_geojson(&mun_geo_dir, mun_tid, &fc)?;
        counters.files_written += 1;
    }

    // Official IBGE Censo 2022 fallback (subdistritos -> distritos -> setores) for active cities
    // + district and rural tract registration for interior cities covered only in urban seat
    let mut missing_by_uf: BTreeMap<String, HashMap<String, String>> = BTreeMap::new();
    let mut covered_rural_by_uf: BTreeMap<String, HashMap<String, String>> = BTreeMap::new();
    for r in db.query_rows(
        "SELECT DISTINCT m.id, m.ibge_code, m.parent_id
         FROM territories m
         WHERE m.level = 'municipality'
           AND m.ibge_code IS NOT NULL
           AND m.id IN (SELECT DISTINCT territory_id FROM authority_territories)",
        &[],
    )? {
        let mun_id = r.get_string(0)?;
        let ibge = r.get_string(1)?;
        let parent_id = r.get_opt_string(2)?;
        let Some(uf) = parent_id
            .as_deref()
            .and_then(|p| p.strip_prefix("br-"))
            .filter(|s| s.len() == 2)
            .map(str::to_ascii_uppercase)
        else {
            continue;
        };
        if covered_muns.contains(&mun_id) {
            covered_rural_by_uf.entry(uf).or_default().insert(ibge, mun_id);
        } else {
            missing_by_uf.entry(uf).or_default().insert(ibge, mun_id);
        }
    }

    let mut all_ufs: BTreeSet<String> = missing_by_uf.keys().cloned().collect();
    all_ufs.extend(covered_rural_by_uf.keys().cloned());

    if !all_ufs.is_empty() {
        let client = build_http_client(180)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao inicializar HTTP client: {e}")))?;

        for uf in &all_ufs {
            let muns_map = missing_by_uf.get(uf);
            let covered_map = covered_rural_by_uf.get(uf);

            let mut best_for_mun: BTreeMap<
                String,
                (GpkgLayerKind, String, String, Vec<ParsedDivisionRow>),
            > = BTreeMap::new();
            let mut district_polys_covered: HashMap<String, Vec<ParsedDivisionRow>> = HashMap::new();

            if let Some(muns) = muns_map {
                for kind in [GpkgLayerKind::Subdistritos, GpkgLayerKind::Distritos] {
                    let Some((uf_gpkg, src_url, uf_sha)) =
                        discover_and_cache_uf_gpkg(&client, &cache_dir, uf, kind, online).await
                    else {
                        continue;
                    };
                    if let Ok(by_mun) = read_divisions_from_uf_gpkg(&uf_gpkg, kind, muns) {
                        for (mun_tid, rows) in by_mun {
                            if rows.len() <= 1 {
                                continue;
                            }
                            let replace = match best_for_mun.get(&mun_tid) {
                                None => true,
                                Some((prev_kind, _, _, prev_rows)) => {
                                    rows.len() > prev_rows.len()
                                        || (rows.len() == prev_rows.len()
                                            && *prev_kind == GpkgLayerKind::Distritos
                                            && kind == GpkgLayerKind::Subdistritos)
                                }
                            };
                            if replace {
                                best_for_mun.insert(
                                    mun_tid,
                                    (kind, src_url.clone(), uf_sha.clone(), rows),
                                );
                            }
                        }
                    }
                    if kind == GpkgLayerKind::Distritos
                        && let Some(cov) = covered_map
                        && let Ok(by_cov) = read_divisions_from_uf_gpkg(&uf_gpkg, kind, cov)
                    {
                        for (mun_tid, rows) in by_cov {
                            if rows.len() >= 2 {
                                district_polys_covered.insert(mun_tid, rows);
                            }
                        }
                    }
                }
            } else if let Some(cov) = covered_map
                && let Some((uf_gpkg, _, _)) =
                    discover_and_cache_uf_gpkg(&client, &cache_dir, uf, GpkgLayerKind::Distritos, online)
                        .await
                && let Ok(by_cov) = read_divisions_from_uf_gpkg(&uf_gpkg, GpkgLayerKind::Distritos, cov)
            {
                for (mun_tid, rows) in by_cov {
                    if rows.len() >= 2 {
                        district_polys_covered.insert(mun_tid, rows);
                    }
                }
            }

            let uf_ctx = UfSyncContext {
                db,
                uf,
                mun_geo_dir: &mun_geo_dir,
                now: &now,
            };
            upsert_uf_best_divisions(&uf_ctx, &best_for_mun, &mut counters)?;

            let mut setores_targets: HashMap<String, String> = muns_map
                .map(|m| {
                    m.iter()
                        .filter(|(_, mun_tid)| !best_for_mun.contains_key(mun_tid.as_str()))
                        .map(|(ibge, mun_tid)| (ibge.clone(), mun_tid.clone()))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(cov) = covered_map {
                for (ibge, mun_tid) in cov {
                    setores_targets.insert(ibge.clone(), mun_tid.clone());
                }
            }

            let rural_tracts = if !setores_targets
                .is_empty()
                && let Some((set_gpkg, set_url, set_sha)) =
                    discover_and_cache_uf_gpkg(&client, &cache_dir, uf, GpkgLayerKind::Setores, online)
                        .await
                && let Ok(by_mun_setores) = read_setores_from_uf_gpkg(&set_gpkg, &setores_targets)
            {
                upsert_uf_census_tracts(
                    &uf_ctx,
                    &index,
                    &covered_muns,
                    &by_mun_setores,
                    &set_url,
                    &set_sha,
                    &mut counters,
                )?
            } else {
                RuralTractOutput {
                    features_by_covered_mun: HashMap::new(),
                    count_by_mun: HashMap::new(),
                }
            };

            consolidate_covered_multilayer_geojsons(
                &uf_ctx,
                &index,
                &features_by_mun,
                district_polys_covered,
                rural_tracts,
                &payload_sha256,
                &mut counters,
            )?;
        }
    }

    Ok(IbgeBairrosGeoJsonReport {
        source_url: String::from(IBGE_BAIRROS_GPKG_URL),
        cache_path: gpkg_path.display().to_string(),
        payload_sha256: Some(payload_sha256),
        neighborhoods_parsed: counters.parsed,
        neighborhoods_upserted: counters.upserted,
        neighborhoods_centroids_updated: counters.centroids_updated,
        geojson_files_written: counters.files_written,
        detail: format!(
            "{} divisões decodificadas do IBGE Censo 2022; {} municípios com malha GeoJSON intraurbana gerada.",
            counters.parsed, counters.files_written
        ),
    })
}
