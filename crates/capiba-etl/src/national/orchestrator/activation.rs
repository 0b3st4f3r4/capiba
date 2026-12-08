//! On-demand municipality activation, IBGE snapshot fetching, reverse lookup, and GeoJSON extraction.

use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::{append_event_tx, utc_now_iso};
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::upsert_catalog_entry_db;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::http::build_http_client;
use crate::common::neighborhood_match::slugify;

use super::catalog::{
    BRAZIL_STATES, EXTRA_HUB_CITIES, StateDef, find_state_by_ibge_prefix, find_state_by_uf,
    seed_fallback_municipalities_catalog_db,
};
use super::scaffolding::{ensure_national_foundation_db, ensure_state_scaffolding_db};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivateMunicipalityReport {
    pub territory_id: String,
    pub ibge_code: String,
    pub name: String,
    pub uf: String,
    pub state_name: String,
    pub already_active: bool,
    pub ibge_live: bool,
    pub subregions_count: usize,
    pub facilities_count: usize,
    pub authorities_count: usize,
    pub population_total: f64,
    pub geojson_path: String,
}

#[derive(Debug, Clone)]
pub struct ActivateMunicipalityInput {
    pub ibge_code: Option<String>,
    pub name: Option<String>,
    pub uf: Option<String>,
    pub online: bool,
}

struct RemoteCitySnapshot {
    live: bool,
    ibge_code: String,
    name: String,
    uf: String,
    population: f64,
    has_official_pop: bool,
    households: f64,
    districts: Vec<(String, String)>,
    geojson: Option<Value>,
}

async fn fetch_ibge_city_snapshot(
    ibge_code: &str,
    fallback_name: &str,
    fallback_uf: &str,
    fallback_pop: f64,
    online: bool,
) -> RemoteCitySnapshot {
    let mut snap = RemoteCitySnapshot {
        live: false,
        ibge_code: String::from(ibge_code),
        name: String::from(fallback_name),
        uf: String::from(fallback_uf),
        population: fallback_pop,
        has_official_pop: false,
        households: (fallback_pop / 2.85).round(),
        districts: Vec::new(),
        geojson: None,
    };

    if !online || ibge_code.len() != 7 {
        return snap;
    }

    let Ok(client) = build_http_client(6) else {
        return snap;
    };

    // 1. Official IBGE municipality metadata
    let meta_url = format!(
        "https://servicodados.ibge.gov.br/api/v1/localidades/municipios/{ibge_code}"
    );
    if let Ok(resp) = client.get(&meta_url).send().await
        && resp.status().is_success()
        && let Ok(v) = resp.json::<Value>().await
    {
        if let Some(n) = v.get("nome").and_then(Value::as_str) {
            snap.name = n.to_owned();
            snap.live = true;
        }
        if let Some(u) = v
            .pointer("/microrregiao/mesorregiao/UF/sigla")
            .or_else(|| v.pointer("/regiao-imediata/regiao-intermediaria/UF/sigla"))
            .and_then(Value::as_str)
        {
            snap.uf = u.to_uppercase();
        }
    }

    // 2. Subdistricts (capitals/metros) or Districts
    for endpoint in ["subdistritos", "distritos"] {
        let url = format!(
            "https://servicodados.ibge.gov.br/api/v1/localidades/municipios/{ibge_code}/{endpoint}"
        );
        if let Ok(resp) = client.get(&url).send().await
            && resp.status().is_success()
            && let Ok(Value::Array(arr)) = resp.json::<Value>().await
            && arr.len() > 1
        {
            for item in arr {
                if let (Some(id), Some(nome)) = (
                    item.get("id").map(|v| v.to_string().trim_matches('"').to_owned()),
                    item.get("nome").and_then(Value::as_str),
                ) {
                    snap.districts.push((id, nome.to_owned()));
                }
            }
            break;
        }
    }

    // 3. Censo 2022 Population
    let pop_url = format!(
        "https://servicodados.ibge.gov.br/api/v3/agregados/4714/periodos/2022/variaveis/93?localidades=N6[{ibge_code}]"
    );
    if let Ok(resp) = client.get(&pop_url).send().await
        && resp.status().is_success()
        && let Ok(v) = resp.json::<Value>().await
        && let Some(s) = v
            .pointer("/0/resultados/0/series/0/serie/2022")
            .and_then(Value::as_str)
        && let Ok(p) = s.parse::<f64>()
        && p > 0.0
    {
        snap.population = p;
        snap.has_official_pop = true;
        snap.households = (p / 2.85).round();
        snap.live = true;
    }

    // 4. Official IBGE municipality GeoJSON mesh
    let malha_url = format!(
        "https://servicodados.ibge.gov.br/api/v3/malhas/municipios/{ibge_code}?formato=application/vnd.geo+json&qualidade=minima"
    );
    if let Ok(resp) = client.get(&malha_url).send().await
        && resp.status().is_success()
        && let Ok(v) = resp.json::<Value>().await
        && v.get("type").and_then(Value::as_str) == Some("FeatureCollection")
    {
        snap.geojson = Some(v);
        snap.live = true;
    }

    snap
}

pub(super) fn compute_geojson_centroid(geojson: &Value) -> Option<(f64, f64)> {
    let mut sum_lat = 0.0_f64;
    let mut sum_lon = 0.0_f64;
    let mut cnt = 0_usize;

    fn walk(v: &Value, sum_lat: &mut f64, sum_lon: &mut f64, cnt: &mut usize) {
        if let Some(arr) = v.as_array() {
            if arr.len() >= 2
                && let (Some(lon), Some(lat)) = (arr[0].as_f64(), arr[1].as_f64())
            {
                *sum_lon += lon;
                *sum_lat += lat;
                *cnt += 1;
                return;
            }
            for item in arr {
                walk(item, sum_lat, sum_lon, cnt);
            }
        } else if let Some(obj) = v.as_object() {
            for val in obj.values() {
                walk(val, sum_lat, sum_lon, cnt);
            }
        }
    }

    walk(geojson, &mut sum_lat, &mut sum_lon, &mut cnt);
    if cnt == 0 {
        None
    } else {
        Some((
            ((sum_lat / cnt as f64) * 10_000.0).round() / 10_000.0,
            ((sum_lon / cnt as f64) * 10_000.0).round() / 10_000.0,
        ))
    }
}

fn known_pop_for_ibge(code: &str) -> f64 {
    BRAZIL_STATES
        .iter()
        .find(|s| s.capital_ibge == code)
        .map(|s| s.capital_pop)
        .or_else(|| EXTRA_HUB_CITIES.iter().find(|c| c.0 == code).map(|c| c.5))
        .unwrap_or(85_000.0)
}

fn resolve_target_municipality_seed(
    db: &CivicSqlDb,
    input: &ActivateMunicipalityInput,
) -> StoreResult<(String, String, String, f64, f64, f64)> {
    db.init_schema()?;
    seed_fallback_municipalities_catalog_db(db)?;

    if let Some(ref code) = input.ibge_code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let cat: Option<(String, String, Option<f64>, Option<f64>)> = db
            .query_opt(
                "SELECT name, uf, centroid_lat, centroid_lon FROM municipalities_catalog WHERE ibge_code = ?1",
                &[SqlParam::from(*code)],
            )?
            .map(|r| -> StoreResult<_> {
                Ok((
                    r.get_string(0)?,
                    r.get_string(1)?,
                    r.get_opt_f64(2)?,
                    r.get_opt_f64(3)?,
                ))
            })
            .transpose()?;
        if let Some((n, u, clat, clon)) = cat {
            let st = find_state_by_uf(&u);
            return Ok((
                (*code).to_owned(),
                n,
                u,
                clat.or_else(|| st.map(|s| s.lat)).unwrap_or(-14.235),
                clon.or_else(|| st.map(|s| s.lon)).unwrap_or(-51.925),
                known_pop_for_ibge(code),
            ));
        }
        let st = find_state_by_ibge_prefix(code).ok_or_else(|| {
            StoreError::BadRequest(format!("Código IBGE inválido ou não encontrado: {code}"))
        })?;
        let n = input
            .name
            .clone()
            .unwrap_or_else(|| format!("Município {code}"));
        return Ok((
            (*code).to_owned(),
            n,
            st.uf.to_owned(),
            st.lat,
            st.lon,
            65_000.0,
        ));
    }

    let raw_name = input
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            StoreError::BadRequest(String::from(
                "Informe ibge_code ou name (+ uf) para ativar o município.",
            ))
        })?;

    let norm = normalize_pt_ascii(raw_name);
    let like_pat = format!("%{norm}%");
    let uf_filter = input
        .uf
        .as_deref()
        .map(|u| u.trim().to_uppercase())
        .filter(|s| !s.is_empty());

    #[allow(clippy::type_complexity)]
    let row: Option<(String, String, String, Option<f64>, Option<f64>)> =
        if let Some(ref uf) = uf_filter {
            db.query_opt(
                "SELECT ibge_code, name, uf, centroid_lat, centroid_lon
                 FROM municipalities_catalog
                 WHERE (normalized_name = ?1 OR normalized_name LIKE ?2) AND uf = ?3
                 ORDER BY CASE WHEN normalized_name = ?1 THEN 0 ELSE 1 END LIMIT 1",
                &[
                    SqlParam::from(norm.as_str()),
                    SqlParam::from(like_pat.as_str()),
                    SqlParam::from(uf.as_str()),
                ],
            )?
        } else {
            db.query_opt(
                "SELECT ibge_code, name, uf, centroid_lat, centroid_lon
                 FROM municipalities_catalog
                 WHERE normalized_name = ?1 OR normalized_name LIKE ?2
                 ORDER BY CASE WHEN normalized_name = ?1 THEN 0 ELSE 1 END LIMIT 1",
                &[
                    SqlParam::from(norm.as_str()),
                    SqlParam::from(like_pat.as_str()),
                ],
            )?
        }
        .map(|r| -> StoreResult<_> {
            Ok((
                r.get_string(0)?,
                r.get_string(1)?,
                r.get_string(2)?,
                r.get_opt_f64(3)?,
                r.get_opt_f64(4)?,
            ))
        })
        .transpose()?;

    if let Some((code, n, u, clat, clon)) = row {
        let st = find_state_by_uf(&u);
        let pop = known_pop_for_ibge(&code);
        return Ok((
            code,
            n,
            u,
            clat.or_else(|| st.map(|s| s.lat)).unwrap_or(-14.235),
            clon.or_else(|| st.map(|s| s.lon)).unwrap_or(-51.925),
            pop,
        ));
    }

    let uf = uf_filter.ok_or_else(|| {
        StoreError::BadRequest(format!(
            "Município '{raw_name}' não encontrado no cache local. Informe também a UF (ex.: 'SP', 'MG', 'BA') ou o código IBGE."
        ))
    })?;
    let st = find_state_by_uf(&uf)
        .ok_or_else(|| StoreError::BadRequest(format!("UF brasileira inválida: {uf}")))?;
    let digest = capiba_core::sha256::sha256(format!("{uf}:{norm}").as_bytes());
    let synth_code = format!(
        "{}{:05}",
        st.ibge_code,
        (digest[0] as u32 * 256 + digest[1] as u32) % 99_999
    );
    Ok((
        synth_code,
        raw_name.to_owned(),
        uf,
        st.lat,
        st.lon,
        55_000.0,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_already_active_report(
    db: &CivicSqlDb,
    st: &StateDef,
    existing_id: String,
    ibge_code: String,
    name: String,
    ibge_live: bool,
    population_total: f64,
    geojson_path: String,
) -> StoreResult<ActivateMunicipalityReport> {
    ensure_national_foundation_db(db)?;
    ensure_state_scaffolding_db(db, st)?;
    let sub_cnt: i64 = db
        .query_opt(
            "SELECT COUNT(*) FROM territories WHERE parent_id = ?1 AND level = 'rpa_or_district'",
            &[SqlParam::from(existing_id.as_str())],
        )?
        .map(|r| r.get_i64(0))
        .transpose()?
        .unwrap_or(0);
    let fac_cnt: i64 = db
        .query_opt(
            "WITH RECURSIVE s(id) AS (SELECT id FROM territories WHERE id = ?1 UNION ALL SELECT t.id FROM territories t JOIN s ON t.parent_id = s.id)
             SELECT COUNT(*) FROM public_facilities WHERE territory_id IN (SELECT id FROM s)",
            &[SqlParam::from(existing_id.as_str())],
        )?
        .map(|r| r.get_i64(0))
        .transpose()?
        .unwrap_or(0);
    let auth_cnt: i64 = db
        .query_opt(
            "WITH RECURSIVE s(id) AS (SELECT id FROM territories WHERE id = ?1 UNION ALL SELECT t.id FROM territories t JOIN s ON t.parent_id = s.id)
             SELECT COUNT(DISTINCT authority_unit_id) FROM authority_territories WHERE territory_id IN (SELECT id FROM s)",
            &[SqlParam::from(existing_id.as_str())],
        )?
        .map(|r| r.get_i64(0))
        .transpose()?
        .unwrap_or(0);
    Ok(ActivateMunicipalityReport {
        territory_id: existing_id,
        ibge_code,
        name,
        uf: String::from(st.uf),
        state_name: String::from(st.name),
        already_active: true,
        ibge_live,
        subregions_count: sub_cnt as usize,
        facilities_count: fac_cnt as usize,
        authorities_count: auth_cnt as usize,
        population_total,
        geojson_path,
    })
}

/// Activates and provisions **any Brazilian municipality** on demand (by IBGE code or name+UF).
#[cfg(feature = "sqlite")]
pub async fn activate_municipality(
    db_path: &Path,
    static_dir: &Path,
    input: &ActivateMunicipalityInput,
) -> StoreResult<ActivateMunicipalityReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    activate_municipality_db(&db, static_dir, input).await
}

/// Backend-agnostic (`&CivicSqlDb`: SQLite or Postgres) version of `activate_municipality`.
pub async fn activate_municipality_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    input: &ActivateMunicipalityInput,
) -> StoreResult<ActivateMunicipalityReport> {
    let (ibge_code, base_name, base_uf, fallback_lat, fallback_lon, fallback_pop) =
        resolve_target_municipality_seed(db, input)?;

    let pre_st = find_state_by_uf(&base_uf).ok_or_else(|| {
        StoreError::BadRequest(format!("UF inválida para o município: {base_uf}"))
    })?;
    let pre_tid = format!("br-{}-{}", pre_st.uf.to_lowercase(), slugify(&base_name));

    // Local fast path: check if already fully active or already has Censo 2022 + local state mesh
    let (local_has_pop, local_has_state_geo) = {
        let existing_fast: Option<(String, String, bool)> = db
            .query_opt(
                "SELECT t.id, t.name,
                        EXISTS(SELECT 1 FROM authority_territories at WHERE at.territory_id = t.id)
                 FROM territories t
                 WHERE t.id = ?1 OR (t.ibge_code = ?2 AND t.level = 'municipality')
                 LIMIT 1",
                &[SqlParam::from(pre_tid.as_str()), SqlParam::from(ibge_code.as_str())],
            )?
            .map(|r| -> StoreResult<_> {
                Ok((r.get_string(0)?, r.get_string(1)?, r.get_bool(2)?))
            })
            .transpose()?;

        if let Some((existing_id, existing_name, true)) = existing_fast
            && crate::national::city_detail::municipality_has_full_detail_db(db, &existing_id)?
        {
            let pop_val: f64 = db
                .query_opt(
                    "SELECT metric_value_x10000 FROM territory_indicators
                     WHERE territory_id = ?1 AND metric_key = 'populacao_total'
                     ORDER BY reference_year DESC LIMIT 1",
                    &[SqlParam::from(existing_id.as_str())],
                )?
                .map(|r| r.get_i64(0))
                .transpose()?
                .map(crate::common::unscale_metric_x10000)
                .unwrap_or(fallback_pop);
            let geo_path_str = static_dir
                .join("municipalities")
                .join(format!("{existing_id}.geojson"))
                .display()
                .to_string();
            return build_already_active_report(
                db,
                pre_st,
                existing_id,
                ibge_code,
                existing_name,
                false,
                pop_val,
                geo_path_str,
            );
        }

        let has_pop: bool = db
            .query_opt(
                "SELECT EXISTS(SELECT 1 FROM territory_indicators WHERE territory_id = ?1 AND metric_key = 'populacao_total')",
                &[SqlParam::from(pre_tid.as_str())],
            )?
            .map(|r| r.get_bool(0))
            .transpose()?
            .unwrap_or(false);
        let has_geo = static_dir
            .join("states")
            .join(format!("br-{}.geojson", pre_st.uf.to_lowercase()))
            .exists();
        (has_pop, has_geo)
    };

    // 2. Fetch live IBGE data only when online and not yet preloaded locally
    let fetch_online = input.online && !(local_has_pop && local_has_state_geo);
    let snap = fetch_ibge_city_snapshot(
        &ibge_code,
        &base_name,
        &base_uf,
        fallback_pop,
        fetch_online,
    )
    .await;

    let st = find_state_by_uf(&snap.uf).ok_or_else(|| {
        StoreError::BadRequest(format!("UF inválida para o município: {}", snap.uf))
    })?;
    let uf_low = st.uf.to_lowercase();
    let city_slug = slugify(&snap.name);
    let mun_tid = format!("br-{uf_low}-{city_slug}");

    let (lat, lon) = snap
        .geojson
        .as_ref()
        .and_then(compute_geojson_centroid)
        .unwrap_or((fallback_lat, fallback_lon));

    let existing: Option<(String, bool, Option<f64>, Option<f64>)> = db
        .query_opt(
            "SELECT t.id,
                    EXISTS(SELECT 1 FROM authority_territories at WHERE at.territory_id = t.id) AS has_auth,
                    t.centroid_lat, t.centroid_lon
             FROM territories t
             WHERE t.id = ?1 OR (t.ibge_code = ?2 AND t.level = 'municipality')
             LIMIT 1",
            &[SqlParam::from(mun_tid.as_str()), SqlParam::from(snap.ibge_code.as_str())],
        )?
        .map(|r| -> StoreResult<_> {
            Ok((
                r.get_string(0)?,
                r.get_bool(1)?,
                r.get_opt_f64(2)?,
                r.get_opt_f64(3)?,
            ))
        })
        .transpose()?;

    let mun_dir = static_dir.join("municipalities");
    let _ = std::fs::create_dir_all(&mun_dir);
    let geo_file = mun_dir.join(format!("{mun_tid}.geojson"));

    if let Some((ref existing_id, true, _, _)) = existing
        && crate::national::city_detail::municipality_has_full_detail_db(db, existing_id)?
    {
        return build_already_active_report(
            db,
            st,
            existing_id.clone(),
            snap.ibge_code,
            snap.name,
            snap.live,
            snap.population,
            geo_file.display().to_string(),
        );
    }

    // Reuse existing territory centroid & Censo 2022 metrics when already in national DB
    let (lat, lon) = match existing {
        Some((_, _, Some(elat), Some(elon))) => (elat, elon),
        _ => (lat, lon),
    };
    let existing_pop: Option<f64> = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = ?1 AND metric_key = 'populacao_total'
             ORDER BY reference_year DESC LIMIT 1",
            &[SqlParam::from(mun_tid.as_str())],
        )?
        .map(|r| r.get_i64(0))
        .transpose()?
        .map(crate::common::unscale_metric_x10000);
    let existing_dom: Option<f64> = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = ?1 AND metric_key = 'domicilios_ocupados'
             ORDER BY reference_year DESC LIMIT 1",
            &[SqlParam::from(mun_tid.as_str())],
        )?
        .map(|r| r.get_i64(0))
        .transpose()?
        .map(crate::common::unscale_metric_x10000);
    let final_pop = if snap.live {
        snap.population
    } else {
        existing_pop.unwrap_or(snap.population)
    };
    let final_dom = if snap.live {
        snap.households
    } else {
        existing_dom.unwrap_or_else(|| (final_pop / 2.85).round())
    };
    let snap = RemoteCitySnapshot {
        population: final_pop,
        households: final_dom,
        ..snap
    };

    // 3. Complete atomic provisioning of the municipality
    let now = utc_now_iso();
    let pop = snap.population.max(1_000.0);
    let households = snap.households;

    db.in_transaction(|tx| -> StoreResult<()> {
        ensure_national_foundation_db(tx)?;
        let state_tid = ensure_state_scaffolding_db(tx, st)?;
        upsert_catalog_entry_db(
            tx,
            &snap.ibge_code,
            &snap.name,
            st.uf,
            st.name,
            st.region,
            Some(lat),
            Some(lon),
            &now,
        )?;

        let geo_rel_ref = format!("data/static/municipalities/{mun_tid}.geojson");
        let meta_json = json!({
            "uf": st.uf,
            "state_name": st.name,
            "region": st.region,
        })
        .to_string();

        tx.execute(
            "INSERT INTO territories (
                id, parent_id, level, name, ibge_code, geometry_ref,
                centroid_lat, centroid_lon, metadata_json, created_at
             ) VALUES (?1, ?2, 'municipality', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                geometry_ref = EXCLUDED.geometry_ref,
                centroid_lat = COALESCE(territories.centroid_lat, EXCLUDED.centroid_lat),
                centroid_lon = COALESCE(territories.centroid_lon, EXCLUDED.centroid_lon),
                metadata_json = EXCLUDED.metadata_json",
            &[
                SqlParam::from(mun_tid.as_str()),
                SqlParam::from(state_tid.as_str()),
                SqlParam::from(snap.name.as_str()),
                SqlParam::from(snap.ibge_code.as_str()),
                SqlParam::from(geo_rel_ref.as_str()),
                SqlParam::Float(lat),
                SqlParam::Float(lon),
                SqlParam::from(meta_json.as_str()),
                SqlParam::from(now.as_str()),
            ],
        )?;

        let known_censo_pop = snap.has_official_pop
            || BRAZIL_STATES
                .iter()
                .any(|s| s.capital_ibge == snap.ibge_code)
            || EXTRA_HUB_CITIES.iter().any(|c| c.0 == snap.ibge_code);
        if existing_pop.is_none() && known_censo_pop && snap.population > 0.0 {
            tx.execute(
                "INSERT INTO territory_indicators (
                    territory_id, metric_key, metric_value_x10000, unit, reference_year,
                    source_name, source_url, updated_at
                 ) VALUES (?1, 'populacao_total', ?2, 'hab', 2022,
                           'IBGE Censo Demográfico 2022 (API Oficial)',
                           'https://servicodados.ibge.gov.br/api/v3/agregados/4714', ?3)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(mun_tid.as_str()),
                    SqlParam::Int(crate::common::scale_metric_x10000(snap.population)),
                    SqlParam::from(now.as_str()),
                ],
            )?;
        }

        let key = format!("{uf_low}-{city_slug}");
        let pref_id = format!("prefeitura-{key}");
        let camara_id = format!("camara-{key}");
        let cmdca_id = format!("cmdca-{key}");
        let ct_id = format!("ct-{key}-sede");
        let sec_educ = format!("sec-educ-{key}");
        let sec_saude = format!("sec-saude-{key}");
        let sec_suas = format!("sec-suas-{key}");
        let sec_cult = format!("sec-cult-{key}");
        let sec_infra = format!("sec-infra-{key}");
        let sec_mob = format!("sec-mob-{key}");
        let sec_seg = format!("sec-seg-{key}");
        let sec_amb = format!("sec-amb-{key}");
        let sec_plan = format!("sec-plan-{key}");
        let cgm_id = format!("cgm-{key}");
        let com_cam = format!("comissao-camara-{key}");
        let mp_com = format!("mp-comarca-{key}");
        let vara_com = format!("vara-comarca-{key}");

        #[allow(clippy::type_complexity)]
        let mun_units: Vec<(String, Option<String>, String, &str, &str, &str, i64, i64, Option<&str>)> = vec![
            (pref_id.clone(), None, format!("Prefeitura Municipal de {} ({})", snap.name, st.uf), "executive", "executive_head", "municipal", 1, 15, None),
            (sec_educ, Some(pref_id.clone()), format!("Secretaria Municipal de Educação de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 10, Some("educacao")),
            (sec_saude, Some(pref_id.clone()), format!("Secretaria Municipal de Saúde de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 10, Some("saude")),
            (sec_suas, Some(pref_id.clone()), format!("Secretaria Municipal de Assistência Social e Direitos Humanos de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 10, Some("assistencia_social,infancia_juventude")),
            (sec_cult, Some(pref_id.clone()), format!("Secretaria Municipal de Cultura, Esporte e Lazer de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 15, Some("cultura_esporte_lazer")),
            (sec_infra, Some(pref_id.clone()), format!("Secretaria Municipal de Obras, Saneamento e Habitação de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 10, Some("infraestrutura_saneamento_habitacao")),
            (sec_mob, Some(pref_id.clone()), format!("Órgão Municipal de Mobilidade e Trânsito de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 10, Some("mobilidade_transporte")),
            (sec_seg, Some(pref_id.clone()), format!("Secretaria de Segurança Cidadã / Guarda Municipal de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 10, Some("seguranca_ordem_publica")),
            (sec_amb, Some(pref_id.clone()), format!("Secretaria de Meio Ambiente e Defesa Civil de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 5, Some("meio_ambiente_defesa_civil")),
            (sec_plan, Some(pref_id), format!("Secretaria Municipal de Planejamento e Orçamento de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 15, Some("orcamento_integridade_administracao")),
            (cmdca_id.clone(), None, format!("CMDCA — Conselho Municipal dos Direitos da Criança e do Adolescente de {}", snap.name), "participatory_council", "rights_or_policy_council", "municipal", 1, 10, Some("infancia_juventude")),
            (ct_id, Some(cmdca_id), format!("Conselho Tutelar de {} ({})", snap.name, st.uf), "participatory_council", "tutelary_council", "sub_municipal", 1, 7, None),
            (cgm_id, None, format!("Controladoria e Ouvidoria-Geral do Município de {}", snap.name), "audit_and_control", "comptroller_or_ombudsman", "municipal", 1, 15, None),
            (camara_id.clone(), None, format!("Câmara Municipal de {} ({})", snap.name, st.uf), "legislative", "legislative_house", "municipal", 1, 15, None),
            (com_cam, Some(camara_id), format!("Comissões Permanentes da Câmara Municipal de {}", snap.name), "legislative", "legislative_committee", "municipal", 1, 15, None),
            (mp_com, None, format!("Promotoria de Justiça da Comarca de {} ({})", snap.name, st.mp_acronym), "public_prosecutor", "prosecutor_office", "municipal", 1, 15, None),
            (vara_com, None, format!("Vara da Fazenda Pública e Infância da Comarca de {} ({})", snap.name, st.tj_acronym), "judiciary", "judicial_court_or_vara", "municipal", 0, 30, None),
        ];

        for (id, parent, name, branch, kind, scope, disp, sla, dom) in mun_units {
            tx.execute(
                "INSERT INTO authority_units (
                    id, parent_unit_id, name, branch, unit_kind, scope_level,
                    can_receive_direct_dispatch, sla_days, policy_domain_code,
                    official_channels_json, active, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, '{}', 1, ?10)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(id.as_str()),
                    SqlParam::from(parent.as_deref()),
                    SqlParam::from(name.as_str()),
                    SqlParam::from(branch),
                    SqlParam::from(kind),
                    SqlParam::from(scope),
                    SqlParam::Int(disp),
                    SqlParam::Int(sla),
                    SqlParam::from(dom),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            tx.execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                 VALUES (?1, ?2, 'primary')
                 ON CONFLICT DO NOTHING",
                &[SqlParam::from(id.as_str()), SqlParam::from(mun_tid.as_str())],
            )?;
        }
        Ok(())
    })?;

    // 4. Full Recife-level city detail enrichment
    let enriched = crate::national::city_detail::enrich_municipality_full_detail_db(
        db,
        &crate::national::city_detail::EnrichCityParams {
            mun_tid: &mun_tid,
            ibge_code: &snap.ibge_code,
            city_name: &snap.name,
            st,
            center_lat: lat,
            center_lon: lon,
            population: pop,
            households,
            online: input.online,
            static_dir,
            preloaded_divisions: None,
        },
    )
    .await?;

    let payload = json!({
        "ibge_code": snap.ibge_code,
        "name": snap.name,
        "uf": st.uf,
        "ibge_live": snap.live,
        "siconfi_live": enriched.siconfi_live,
        "cnes_live_count": enriched.cnes_live_count,
        "subregions_count": enriched.subregions_count,
        "neighborhoods_count": enriched.neighborhoods_count,
        "facilities_count": enriched.facilities_count,
        "authorities_count": enriched.authorities_count,
        "loa_rows_count": enriched.loa_rows_count,
        "contracts_count": enriched.contracts_count,
        "population_total": pop,
    });
    db.in_transaction(|tx_log| {
        append_event_tx(
            tx_log,
            "municipality_activated",
            &mun_tid,
            &payload,
            Some(&now),
        )?;
        Ok(())
    })?;

    Ok(ActivateMunicipalityReport {
        territory_id: mun_tid,
        ibge_code: snap.ibge_code,
        name: snap.name,
        uf: String::from(st.uf),
        state_name: String::from(st.name),
        already_active: false,
        ibge_live: snap.live || enriched.siconfi_live || enriched.cnes_live_count > 0,
        subregions_count: enriched.subregions_count,
        facilities_count: enriched.facilities_count,
        authorities_count: enriched.authorities_count,
        population_total: pop,
        geojson_path: enriched.geojson_path,
    })
}

/// Municipal-level reverse geocoding (`zoom=10`) for interior cities without local cached centroids.
/// Never writes raw coordinates to disk or logs.
pub async fn reverse_lookup_brazil_city(lat: f64, lon: f64) -> Option<(String, String)> {
    if !(-34.5..=6.0).contains(&lat) || !(-74.5..=-32.0).contains(&lon) {
        return None;
    }
    let client = build_http_client(4).ok()?;

    // Round to ~1 km (2 decimal places) before external query for privacy
    let lat_coarse = (lat * 100.0).round() / 100.0;
    let lon_coarse = (lon * 100.0).round() / 100.0;
    let url = format!(
        "https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat={lat_coarse}&lon={lon_coarse}&zoom=10&addressdetails=1&accept-language=pt-BR"
    );
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = resp.json().await.ok()?;
    let addr = val.get("address")?;
    if addr.get("country_code").and_then(Value::as_str) != Some("br") {
        return None;
    }
    let city = addr
        .get("city")
        .or_else(|| addr.get("town"))
        .or_else(|| addr.get("municipality"))
        .or_else(|| addr.get("village"))
        .and_then(Value::as_str)?
        .trim()
        .to_owned();

    let uf = addr
        .get("ISO3166-2-lvl4")
        .and_then(Value::as_str)
        .and_then(|code| code.strip_prefix("BR-"))
        .map(str::to_uppercase)
        .or_else(|| {
            let st_name = addr.get("state").and_then(Value::as_str)?;
            let norm = normalize_pt_ascii(st_name);
            BRAZIL_STATES
                .iter()
                .find(|s| normalize_pt_ascii(s.name) == norm)
                .map(|s| s.uf.to_owned())
        })?;

    find_state_by_uf(&uf)?;
    Some((city, uf))
}

/// Extracts a specific municipality's official IBGE polygon from the state file
/// `data/static/states/br-{uf}.geojson`.
pub fn extract_municipality_geojson_from_state(
    static_dir: &Path,
    uf: &str,
    ibge_code: &str,
    territory_id: &str,
    city_name: &str,
) -> Option<Value> {
    let state_file = static_dir
        .join("states")
        .join(format!("br-{}.geojson", uf.to_lowercase()));
    let raw = std::fs::read_to_string(state_file).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let features = val.get("features")?.as_array()?;
    for feat in features {
        let code = feat
            .pointer("/properties/codarea")
            .and_then(Value::as_str)
            .unwrap_or("");
        if code == ibge_code {
            let mut f = feat.clone();
            if let Some(obj) = f.as_object_mut() {
                obj.insert(String::from("id"), Value::String(territory_id.to_owned()));
                let props = obj
                    .entry(String::from("properties"))
                    .or_insert_with(|| json!({}));
                if let Some(pobj) = props.as_object_mut() {
                    pobj.insert(String::from("id"), Value::String(territory_id.to_owned()));
                    pobj.insert(
                        String::from("name"),
                        Value::String(format!("{city_name} ({})", uf.to_uppercase())),
                    );
                    pobj.insert(String::from("short_name"), Value::String(city_name.to_owned()));
                    pobj.insert(String::from("ibge_code"), Value::String(ibge_code.to_owned()));
                }
            }
            return Some(json!({
                "type": "FeatureCollection",
                "name": territory_id,
                "features": [f],
            }));
        }
    }
    None
}
