//! National batch ETL execution and population-threshold municipality activation.

use std::collections::HashMap;
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::{
    append_event_tx, create_signed_checkpoint_tx, utc_now_iso, verify_chain_db,
};
use capiba_store::pqc::HybridKeypair;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use capiba_store::territory_repo::{count_municipalities_catalog_db, upsert_catalog_entry_db};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::http::build_http_client;
use crate::common::neighborhood_match::slugify;

use super::activation::{
    ActivateMunicipalityInput, activate_municipality_db, compute_geojson_centroid,
};
use super::catalog::{
    BRAZIL_STATES, EXTRA_HUB_CITIES, IBGE_ALL_MUNICIPALITIES_URL, find_state_by_ibge_prefix,
    find_state_by_uf,
};
use super::scaffolding::{ensure_national_foundation_db, ensure_state_scaffolding_db};

/// Default minimum population for automatic national activation (IBGE Censo 2022).
pub const DEFAULT_MIN_ACTIVATION_POPULATION: f64 = 100_000.0;

/// Options controlling national Brazil ETL execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NationalEtlRunOptions {
    pub online: bool,
    pub skip_100k_online: bool,
}

impl NationalEtlRunOptions {
    pub const fn new(online: bool) -> Self {
        Self {
            online,
            skip_100k_online: false,
        }
    }

    pub const fn activate_above_100k_online(&self) -> bool {
        self.online && !self.skip_100k_online
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivatePopBatchReport {
    pub min_population: f64,
    pub total_matching: usize,
    pub already_active: usize,
    pub newly_activated: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NationalEtlReport {
    pub db_path: String,
    pub static_dir: String,
    pub zero_synthetic_policy: bool,
    pub states_count: usize,
    pub municipalities_catalog_count: usize,
    pub municipalities_territories_count: usize,
    pub municipalities_with_censo2022_pop: usize,
    pub municipalities_with_censo2022_households: usize,
    pub municipalities_with_censo2022_sanitation: usize,
    pub municipalities_with_censo2022_literacy: usize,
    pub municipalities_with_ibge_centroids: usize,
    pub ibge_divisions_municipalities: usize,
    pub ibge_official_bairros_count: usize,
    pub senators_ingested_count: usize,
    pub state_geojson_files_count: usize,
    pub pre_activated_capitals_count: usize,
    pub enriched_hub_cities_count: usize,
    pub activated_above_100k_count: usize,
    pub ledger_valid: bool,
    pub ledger_entries: usize,
    pub checkpoint_signature_scheme: Option<String>,
    pub lakehouse_sync: Option<crate::lakehouse_sync::LakehouseSyncReport>,
}

/// Activates all Brazilian municipalities with population (IBGE Censo 2022) >= `min_population`.
#[cfg(feature = "sqlite")]
pub async fn activate_municipalities_above_population(
    db_path: &Path,
    static_dir: &Path,
    min_population: f64,
    online: bool,
) -> StoreResult<ActivatePopBatchReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    activate_municipalities_above_population_db(&db, static_dir, min_population, online).await
}

/// Backend-agnostic (`&CivicSqlDb`: SQLite or Postgres) version of `activate_municipalities_above_population`.
pub async fn activate_municipalities_above_population_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    min_population: f64,
    online: bool,
) -> StoreResult<ActivatePopBatchReport> {
    struct TargetCity {
        tid: String,
        ibge_code: String,
        name: String,
        uf: String,
        already_active: bool,
    }

    let targets: Vec<TargetCity> = {
        db.init_schema()?;
        let min_pop_x10000 = crate::common::scale_metric_x10000(min_population);
        let rows = db.query_rows(
            "SELECT t.id, t.ibge_code, t.name, t.parent_id, t.metadata_json,
                    EXISTS(SELECT 1 FROM authority_territories at WHERE at.territory_id = t.id) AS has_auth
             FROM territories t
             JOIN territory_indicators ti ON ti.territory_id = t.id
             WHERE t.level = 'municipality'
               AND t.ibge_code IS NOT NULL
               AND ti.metric_key = 'populacao_total'
             GROUP BY t.id, t.ibge_code, t.name, t.parent_id, t.metadata_json
             HAVING MAX(ti.metric_value_x10000) >= ?1
             ORDER BY MAX(ti.metric_value_x10000) DESC, t.name ASC",
            &[SqlParam::Int(min_pop_x10000)],
        )?;
        let mut rows_out = Vec::new();
        for row in rows {
            let tid = row.get_string(0)?;
            let ibge_code = row.get_string(1)?;
            let name = row.get_string(2)?;
            let parent_id = row.get_opt_string(3)?;
            let meta_raw = row.get_string(4)?;
            let has_auth = row.get_bool(5)?;
            let uf = serde_json::from_str::<Value>(&meta_raw)
                .ok()
                .and_then(|v| v.get("uf").and_then(Value::as_str).map(str::to_uppercase))
                .or_else(|| {
                    parent_id
                        .as_deref()
                        .and_then(|p| p.strip_prefix("br-"))
                        .filter(|s| s.len() == 2)
                        .map(str::to_uppercase)
                })
                .or_else(|| find_state_by_ibge_prefix(&ibge_code).map(|s| s.uf.to_owned()))
                .unwrap_or_else(|| String::from("BR"));
            let full = has_auth
                && crate::national::city_detail::municipality_has_full_detail_db(db, &tid)
                    .unwrap_or(false);
            rows_out.push(TargetCity {
                tid,
                ibge_code,
                name,
                uf,
                already_active: full,
            });
        }
        rows_out
    };

    let total_matching = targets.len();
    let mut already_active = 0_usize;
    let mut newly_activated = 0_usize;
    let mut failed = 0_usize;

    for target in targets {
        if target.already_active {
            already_active += 1;
            continue;
        }
        let res = activate_municipality_db(
            db,
            static_dir,
            &ActivateMunicipalityInput {
                ibge_code: Some(target.ibge_code),
                name: Some(target.name),
                uf: Some(target.uf),
                online,
            },
        )
        .await;
        match res {
            Ok(rep) => {
                if rep.already_active {
                    already_active += 1;
                } else {
                    newly_activated += 1;
                }
            }
            Err(_) => {
                let _ = &target.tid;
                failed += 1;
            }
        }
    }

    if newly_activated > 0 {
        let now = utc_now_iso();
        let payload = json!({
            "min_population": min_population,
            "total_matching": total_matching,
            "already_active": already_active,
            "newly_activated": newly_activated,
            "failed": failed,
        });
        db.in_transaction(|tx| {
            append_event_tx(
                tx,
                "municipalities_population_batch_activated",
                "br",
                &payload,
                Some(&now),
            )?;
            Ok(())
        })?;
    }

    Ok(ActivatePopBatchReport {
        min_population,
        total_matching,
        already_active,
        newly_activated,
        failed,
    })
}

async fn fetch_ibge_agregado_series(client: &reqwest::Client, url: &str) -> HashMap<String, f64> {
    let mut out = HashMap::new();
    let Ok(resp) = client.get(url).send().await else {
        return out;
    };
    if !resp.status().is_success() {
        return out;
    }
    let Ok(v) = resp.json::<Value>().await else {
        return out;
    };
    let Some(series) = v.pointer("/0/resultados/0/series").and_then(Value::as_array) else {
        return out;
    };
    for item in series {
        if let (Some(id), Some(val_str)) = (
            item.pointer("/localidade/id").and_then(Value::as_str),
            item.pointer("/serie/2022").and_then(Value::as_str),
        ) && let Ok(val) = val_str.parse::<f64>()
        {
            out.insert(id.to_owned(), val);
        }
    }
    out
}

fn insert_censo_indicator(
    tx: &impl SqlExec,
    tid: &str,
    metric_key: &str,
    value: f64,
    unit: &str,
    url: &str,
    now: &str,
) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, updated_at
         ) VALUES (?1, ?2, ?3, ?4, 2022, 'IBGE Censo Demográfico 2022 (API Oficial)', ?5, ?6)
         ON CONFLICT DO NOTHING",
        &[
            SqlParam::from(tid),
            SqlParam::from(metric_key),
            SqlParam::Int(crate::common::scale_metric_x10000(value)),
            SqlParam::from(unit),
            SqlParam::from(url),
            SqlParam::from(now),
        ],
    )?;
    Ok(())
}

/// Builds the complete **Brazil National Database** (27 UFs + up to 5,571 IBGE municipalities +
/// official Censo 2022 metrics + state GeoJSON meshes + pre-activated >=100k cities & capitals +
/// hybrid PQC `ed25519+ml-dsa-65` Merkle checkpoint).
#[cfg(feature = "sqlite")]
pub async fn run_national_brazil_etl(
    db_path: &Path,
    static_dir: &Path,
    online: bool,
    signing_seed: &str,
) -> StoreResult<NationalEtlReport> {
    run_national_brazil_etl_with_options(
        db_path,
        static_dir,
        NationalEtlRunOptions::new(online),
        signing_seed,
    )
    .await
}

/// Runs the Brazil National ETL with explicit [`NationalEtlRunOptions`].
#[cfg(feature = "sqlite")]
pub async fn run_national_brazil_etl_with_options(
    db_path: &Path,
    static_dir: &Path,
    run_opts: NationalEtlRunOptions,
    signing_seed: &str,
) -> StoreResult<NationalEtlReport> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao criar dir DB: {e}")))?;
    }
    let db = CivicSqlDb::open_sqlite(db_path)?;
    let label = db_path.display().to_string();
    run_national_brazil_etl_in(&db, &label, static_dir, run_opts, signing_seed).await
}

/// Backend-agnostic (`&CivicSqlDb`: SQLite or Postgres) version of `run_national_brazil_etl`.
pub async fn run_national_brazil_etl_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    online: bool,
    signing_seed: &str,
) -> StoreResult<NationalEtlReport> {
    run_national_brazil_etl_db_with_options(
        db,
        static_dir,
        NationalEtlRunOptions::new(online),
        signing_seed,
    )
    .await
}

/// Backend-agnostic version of `run_national_brazil_etl` accepting [`NationalEtlRunOptions`].
pub async fn run_national_brazil_etl_db_with_options(
    db: &CivicSqlDb,
    static_dir: &Path,
    run_opts: NationalEtlRunOptions,
    signing_seed: &str,
) -> StoreResult<NationalEtlReport> {
    let label = if db.is_postgres() {
        "postgres"
    } else {
        "sqlite"
    };
    run_national_brazil_etl_in(db, label, static_dir, run_opts, signing_seed).await
}

async fn run_national_brazil_etl_in(
    db: &CivicSqlDb,
    db_label: &str,
    static_dir: &Path,
    run_opts: NationalEtlRunOptions,
    signing_seed: &str,
) -> StoreResult<NationalEtlReport> {
    let online = run_opts.online;
    std::fs::create_dir_all(static_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar dir static: {e}")))?;
    db.init_schema()?;
    ensure_national_foundation_db(db)?;

    let states_dir = static_dir.join("states");
    std::fs::create_dir_all(&states_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar dir states: {e}")))?;

    let mut ibge_cities: Vec<(String, String, String, String, String)> = Vec::new();
    let mut pop_by_ibge: HashMap<String, f64> = HashMap::new();
    let mut dom_by_ibge: HashMap<String, f64> = HashMap::new();
    let mut san_by_ibge: HashMap<String, f64> = HashMap::new();
    let mut lit_by_ibge: HashMap<String, f64> = HashMap::new();
    let mut centroid_by_ibge: HashMap<String, (f64, f64)> = HashMap::new();
    let mut state_geo_files = 0_usize;

    let ibge_divisions = crate::connectors::ibge::fetch_all_ibge_divisions(online).await;
    if !ibge_divisions.by_mun.is_empty() {
        let _ = ibge_divisions.save(static_dir);
    }

    if online && let Ok(client) = build_http_client(30) {
        if let Ok(resp) = client.get(IBGE_ALL_MUNICIPALITIES_URL).send().await
            && resp.status().is_success()
            && let Ok(Value::Array(items)) = resp.json::<Value>().await
        {
            for item in items {
                let code = match item.get("id") {
                    Some(Value::Number(n)) => n.to_string(),
                    Some(Value::String(s)) => s.clone(),
                    _ => continue,
                };
                let Some(name) = item.get("nome").and_then(Value::as_str) else {
                    continue;
                };
                let uf = item
                    .pointer("/microrregiao/mesorregiao/UF/sigla")
                    .or_else(|| item.pointer("/regiao-imediata/regiao-intermediaria/UF/sigla"))
                    .and_then(Value::as_str)
                    .or_else(|| find_state_by_ibge_prefix(&code).map(|s| s.uf))
                    .unwrap_or("BR");
                let st = find_state_by_uf(uf);
                ibge_cities.push((
                    code,
                    name.to_owned(),
                    uf.to_uppercase(),
                    st.map(|s| s.name).unwrap_or(uf).to_owned(),
                    st.map(|s| s.region).unwrap_or("Brasil").to_owned(),
                ));
            }
        }

        pop_by_ibge = fetch_ibge_agregado_series(
            &client,
            "https://servicodados.ibge.gov.br/api/v3/agregados/4714/periodos/2022/variaveis/93?localidades=N6[all]",
        )
        .await;
        dom_by_ibge = fetch_ibge_agregado_series(
            &client,
            "https://servicodados.ibge.gov.br/api/v3/agregados/4712/periodos/2022/variaveis/381?localidades=N6[all]",
        )
        .await;
        san_by_ibge = fetch_ibge_agregado_series(
            &client,
            "https://servicodados.ibge.gov.br/api/v3/agregados/6805/periodos/2022/variaveis/1000381?localidades=N6[all]&classificacao=11558[46290]",
        )
        .await;
        lit_by_ibge = fetch_ibge_agregado_series(
            &client,
            "https://servicodados.ibge.gov.br/api/v3/agregados/9543/periodos/2022/variaveis/2513?localidades=N6[all]",
        )
        .await;

        for st in BRAZIL_STATES {
            let url = format!(
                "https://servicodados.ibge.gov.br/api/v3/malhas/estados/{}?formato=application/vnd.geo+json&intrarregiao=municipio&qualidade=minima",
                st.ibge_code
            );
            if let Ok(resp) = client.get(&url).send().await
                && resp.status().is_success()
                && let Ok(raw_text) = resp.text().await
                && let Ok(val) = serde_json::from_str::<Value>(&raw_text)
                && let Some(features) = val.get("features").and_then(Value::as_array)
            {
                let out_path = states_dir.join(format!("br-{}.geojson", st.uf.to_lowercase()));
                if std::fs::write(&out_path, &raw_text).is_ok() {
                    state_geo_files += 1;
                }
                for feat in features {
                    if let Some(code) = feat.pointer("/properties/codarea").and_then(Value::as_str)
                        && let Some((clat, clon)) = compute_geojson_centroid(feat)
                    {
                        centroid_by_ibge.insert(code.to_owned(), (clat, clon));
                    }
                }
            }
        }
    }

    if ibge_cities.is_empty() {
        for s in BRAZIL_STATES {
            ibge_cities.push((
                String::from(s.capital_ibge),
                String::from(s.capital),
                String::from(s.uf),
                String::from(s.name),
                String::from(s.region),
            ));
            pop_by_ibge.entry(String::from(s.capital_ibge)).or_insert(s.capital_pop);
            centroid_by_ibge
                .entry(String::from(s.capital_ibge))
                .or_insert((s.lat, s.lon));
        }
        for &(code, name, uf, lat, lon, pop) in EXTRA_HUB_CITIES {
            if let Some(st) = find_state_by_uf(uf) {
                ibge_cities.push((
                    String::from(code),
                    String::from(name),
                    String::from(st.uf),
                    String::from(st.name),
                    String::from(st.region),
                ));
                pop_by_ibge.entry(String::from(code)).or_insert(pop);
                centroid_by_ibge.entry(String::from(code)).or_insert((lat, lon));
            }
        }
    }

    let now = utc_now_iso();
    let mut mun_terr_inserted = 0_usize;

    db.in_transaction(|tx| -> StoreResult<()> {
        ensure_national_foundation_db(tx)?;
        for st in BRAZIL_STATES {
            ensure_state_scaffolding_db(tx, st)?;
        }

        let upsert_mun_sql = "INSERT INTO territories (
                id, parent_id, level, name, ibge_code, geometry_ref,
                centroid_lat, centroid_lon, metadata_json, created_at
             ) VALUES (?1, ?2, 'municipality', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                ibge_code = COALESCE(territories.ibge_code, EXCLUDED.ibge_code),
                centroid_lat = COALESCE(EXCLUDED.centroid_lat, territories.centroid_lat),
                centroid_lon = COALESCE(EXCLUDED.centroid_lon, territories.centroid_lon)";

        for (code, name, uf, state_name, region_name) in &ibge_cities {
            let st_opt = find_state_by_uf(uf);
            let (clat, clon) = centroid_by_ibge
                .get(code)
                .copied()
                .or_else(|| {
                    BRAZIL_STATES
                        .iter()
                        .find(|s| s.capital_ibge == code)
                        .map(|s| (s.lat, s.lon))
                })
                .or_else(|| {
                    EXTRA_HUB_CITIES
                        .iter()
                        .find(|c| c.0 == code)
                        .map(|c| (c.3, c.4))
                })
                .map(|(a, b)| (Some(a), Some(b)))
                .unwrap_or((st_opt.map(|s| s.lat), st_opt.map(|s| s.lon)));

            upsert_catalog_entry_db(
                tx,
                code,
                name,
                uf,
                state_name,
                region_name,
                clat,
                clon,
                &now,
            )?;

            let uf_low = uf.to_lowercase();
            let slug = slugify(name);
            let tid = format!("br-{uf_low}-{slug}");
            let state_tid = format!("br-{uf_low}");
            let geo_ref = format!("data/static/states/br-{uf_low}.geojson#{code}");
            let meta_json = json!({
                "uf": uf,
                "state_name": state_name,
                "region": region_name,
            })
            .to_string();

            tx.execute(
                upsert_mun_sql,
                &[
                    SqlParam::from(tid.as_str()),
                    SqlParam::from(state_tid.as_str()),
                    SqlParam::from(name.as_str()),
                    SqlParam::from(code.as_str()),
                    SqlParam::from(geo_ref.as_str()),
                    clat.map(SqlParam::Float).unwrap_or(SqlParam::Null),
                    clon.map(SqlParam::Float).unwrap_or(SqlParam::Null),
                    SqlParam::from(meta_json.as_str()),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            mun_terr_inserted += 1;

            let url = format!("https://cidades.ibge.gov.br/brasil/{uf_low}/{slug}");

            if let Some(&pop) = pop_by_ibge.get(code)
                && pop > 0.0
            {
                insert_censo_indicator(tx, &tid, "populacao_total", pop, "hab", &url, &now)?;
            }
            if let Some(&dom) = dom_by_ibge.get(code)
                && dom > 0.0
            {
                insert_censo_indicator(tx, &tid, "domicilios_ocupados", dom, "domicilios", &url, &now)?;
            }
            if let Some(&san) = san_by_ibge.get(code)
                && san >= 0.0
            {
                insert_censo_indicator(tx, &tid, "saneamento_adequado_pct", san, "%", &url, &now)?;
            }
            if let Some(&lit) = lit_by_ibge.get(code)
                && lit > 0.0
            {
                insert_censo_indicator(tx, &tid, "taxa_alfabetizacao_pct", lit, "%", &url, &now)?;
            }
        }
        Ok(())
    })?;

    let bairros_rep = crate::connectors::ibge::ingest_ibge_official_bairros_db(db, online).await?;
    let senado_rep = crate::connectors::federal_senate::ingest_senado_mandates_db(db, online).await?;
    let _ = crate::connectors::channels::seed_verified_federal_channels_db(db)?;
    let _outcomes_recife = crate::connectors::outcomes::sync_outcomes_batch_db(db, online, true).await?;

    let mut capitals_activated = 0_usize;
    for st in BRAZIL_STATES {
        let res = activate_municipality_db(
            db,
            static_dir,
            &ActivateMunicipalityInput {
                ibge_code: Some(String::from(st.capital_ibge)),
                name: Some(String::from(st.capital)),
                uf: Some(String::from(st.uf)),
                online,
            },
        )
        .await;
        if res.is_ok() {
            capitals_activated += 1;
        }
    }

    let mut hubs_enriched = 0_usize;
    for &(code, name, uf, _, _, _) in EXTRA_HUB_CITIES {
        let res = activate_municipality_db(
            db,
            static_dir,
            &ActivateMunicipalityInput {
                ibge_code: Some(String::from(code)),
                name: Some(String::from(name)),
                uf: Some(String::from(uf)),
                online,
            },
        )
        .await;
        if res.is_ok() {
            hubs_enriched += 1;
        }
    }

    let pop_batch = activate_municipalities_above_population_db(
        db,
        static_dir,
        DEFAULT_MIN_ACTIVATION_POPULATION,
        run_opts.activate_above_100k_online(),
    )
    .await?;

    let catalog_cnt = count_municipalities_catalog_db(db)? as usize;
    let keypair = HybridKeypair::from_seed_material(signing_seed)?;
    let event_payload = json!({
        "zero_synthetic_policy": true,
        "states_count": BRAZIL_STATES.len(),
        "municipalities_catalog_count": catalog_cnt,
        "municipalities_territories_count": mun_terr_inserted,
        "municipalities_with_censo2022_pop": pop_by_ibge.len(),
        "municipalities_with_censo2022_households": dom_by_ibge.len(),
        "municipalities_with_censo2022_sanitation": san_by_ibge.len(),
        "municipalities_with_censo2022_literacy": lit_by_ibge.len(),
        "municipalities_with_ibge_centroids": centroid_by_ibge.len(),
        "ibge_divisions_municipalities": ibge_divisions.by_mun.len(),
        "ibge_official_bairros_count": bairros_rep.bairros_inserted,
        "senators_ingested_count": senado_rep.senators_ingested,
        "state_geojson_files_count": state_geo_files,
        "pre_activated_capitals_count": capitals_activated,
        "enriched_hub_cities_count": hubs_enriched,
        "activated_above_100k_count": pop_batch.total_matching.saturating_sub(pop_batch.failed),
        "activated_above_100k_online": run_opts.activate_above_100k_online(),
    });
    let cp = db.in_transaction(|tx| {
        append_event_tx(
            tx,
            "national_brazil_etl_loaded",
            "br",
            &event_payload,
            Some(&now),
        )?;
        create_signed_checkpoint_tx(
            tx,
            Some("etl-brasil-nacional-zero-sintetico-v1"),
            Some(&keypair),
            Some(&now),
        )
    })?;

    let _ = capiba_store::notifications_repo::sync_notifications_from_data_db(db, None);
    let ver = verify_chain_db(db)?;

    let lakehouse_report = crate::lakehouse_sync::sync_lakehouse_from_db(db, static_dir, None).await?;

    Ok(NationalEtlReport {
        db_path: String::from(db_label),
        static_dir: static_dir.display().to_string(),
        zero_synthetic_policy: true,
        states_count: BRAZIL_STATES.len(),
        municipalities_catalog_count: catalog_cnt,
        municipalities_territories_count: mun_terr_inserted,
        municipalities_with_censo2022_pop: pop_by_ibge.len(),
        municipalities_with_censo2022_households: dom_by_ibge.len(),
        municipalities_with_censo2022_sanitation: san_by_ibge.len(),
        municipalities_with_censo2022_literacy: lit_by_ibge.len(),
        municipalities_with_ibge_centroids: centroid_by_ibge.len(),
        ibge_divisions_municipalities: ibge_divisions.by_mun.len(),
        ibge_official_bairros_count: bairros_rep.bairros_inserted,
        senators_ingested_count: senado_rep.senators_ingested,
        state_geojson_files_count: state_geo_files,
        pre_activated_capitals_count: capitals_activated,
        enriched_hub_cities_count: hubs_enriched,
        activated_above_100k_count: pop_batch.total_matching.saturating_sub(pop_batch.failed),
        ledger_valid: ver.valid,
        ledger_entries: ver.checked_entries,
        checkpoint_signature_scheme: cp.signature_scheme,
        lakehouse_sync: Some(lakehouse_report),
    })
}

#[cfg(test)]
mod tests {
    use super::NationalEtlRunOptions;

    #[test]
    fn national_etl_run_options_propagates_online_unless_skipped() {
        assert!(!NationalEtlRunOptions {
            online: false,
            skip_100k_online: false,
        }
        .activate_above_100k_online());
        assert!(!NationalEtlRunOptions {
            online: false,
            skip_100k_online: true,
        }
        .activate_above_100k_online());
        assert!(NationalEtlRunOptions {
            online: true,
            skip_100k_online: false,
        }
        .activate_above_100k_online());
        assert!(!NationalEtlRunOptions {
            online: true,
            skip_100k_online: true,
        }
        .activate_above_100k_online());
        assert!(NationalEtlRunOptions::new(true).activate_above_100k_online());
        assert!(!NationalEtlRunOptions::new(false).activate_above_100k_online());
    }
}
