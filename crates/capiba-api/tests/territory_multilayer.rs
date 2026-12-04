#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_etl::fase2::ensure_municipality_multilayer_geojson;
use capiba_store::db::open_connection;
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;

fn make_gpkg_polygon_blob(ring: &[[f64; 2]]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"GP");
    buf.push(0);
    buf.push(0x01);
    buf.extend_from_slice(&4674_i32.to_le_bytes());
    buf.push(1);
    buf.extend_from_slice(&3_u32.to_le_bytes());
    buf.extend_from_slice(&1_u32.to_le_bytes());
    buf.extend_from_slice(&(ring.len() as u32).to_le_bytes());
    for &[x, y] in ring {
        buf.extend_from_slice(&x.to_le_bytes());
        buf.extend_from_slice(&y.to_le_bytes());
    }
    buf
}

fn create_synthetic_distritos_gpkg(path: &std::path::Path) {
    let conn = Connection::open(path).expect("open dist gpkg");
    conn.execute_batch(
        "CREATE TABLE gpkg_contents (table_name TEXT, data_type TEXT);
         CREATE TABLE gpkg_geometry_columns (table_name TEXT, column_name TEXT);
         INSERT INTO gpkg_contents VALUES ('PE_distritos_CD2022', 'features');
         INSERT INTO gpkg_geometry_columns VALUES ('PE_distritos_CD2022', 'geom');
         CREATE TABLE PE_distritos_CD2022 (
             id INTEGER PRIMARY KEY,
             CD_MUN TEXT,
             CD_DIST TEXT,
             NM_DIST TEXT,
             geom BLOB
         );",
    )
    .expect("dist schema");

    let sede_poly = make_gpkg_polygon_blob(&[
        [-36.51, -7.99],
        [-36.48, -7.99],
        [-36.48, -7.97],
        [-36.51, -7.97],
        [-36.51, -7.99],
    ]);
    let rural_dist_poly = make_gpkg_polygon_blob(&[
        [-36.60, -8.08],
        [-36.52, -8.08],
        [-36.52, -8.00],
        [-36.60, -8.00],
        [-36.60, -8.08],
    ]);
    conn.execute(
        "INSERT INTO PE_distritos_CD2022 (CD_MUN, CD_DIST, NM_DIST, geom) VALUES
         ('2608008', '260800805', 'Jataúba', ?1),
         ('2608008', '260800810', 'Passagem do Tó', ?2)",
        [sede_poly, rural_dist_poly],
    )
    .expect("insert dists");
    // Padding para superar o limiar mínimo de 10KB de cache GPKG válido
    conn.execute_batch(
        "CREATE TABLE _pad (data BLOB);
         INSERT INTO _pad VALUES (zeroblob(12000));",
    )
    .expect("pad dist gpkg");
}

fn create_synthetic_setores_gpkg(path: &std::path::Path) {
    let conn = Connection::open(path).expect("open set gpkg");
    conn.execute_batch(
        "CREATE TABLE gpkg_contents (table_name TEXT, data_type TEXT);
         CREATE TABLE gpkg_geometry_columns (table_name TEXT, column_name TEXT);
         INSERT INTO gpkg_contents VALUES ('PE_setores_CD2022', 'features');
         INSERT INTO gpkg_geometry_columns VALUES ('PE_setores_CD2022', 'geom');
         CREATE TABLE PE_setores_CD2022 (
             id INTEGER PRIMARY KEY,
             CD_MUN TEXT,
             CD_SETOR TEXT,
             CD_DIST TEXT,
             NM_DIST TEXT,
             SITUACAO TEXT,
             CD_SIT TEXT,
             NM_AGLOM TEXT,
             geom BLOB
         );",
    )
    .expect("set schema");

    let rural_s1 = make_gpkg_polygon_blob(&[
        [-36.59, -8.07],
        [-36.53, -8.07],
        [-36.53, -8.01],
        [-36.59, -8.01],
        [-36.59, -8.07],
    ]);
    let urban_s2 = make_gpkg_polygon_blob(&[
        [-36.50, -7.99],
        [-36.49, -7.99],
        [-36.49, -7.98],
        [-36.50, -7.98],
        [-36.50, -7.99],
    ]);
    conn.execute(
        "INSERT INTO PE_setores_CD2022 (CD_MUN, CD_SETOR, CD_DIST, NM_DIST, SITUACAO, CD_SIT, NM_AGLOM, geom) VALUES
         ('2608008', '260800810000002', '260800810', 'Passagem do Tó', 'Rural', '8', 'Povoado Passagem do Tó', ?1),
         ('2608008', '260800805000001', '260800805', 'Jataúba', 'Urbana', '1', NULL, ?2)",
        [rural_s1, urban_s2],
    )
    .expect("insert setores");
    conn.execute_batch(
        "CREATE TABLE _pad (data BLOB);
         INSERT INTO _pad VALUES (zeroblob(12000));",
    )
    .expect("pad set gpkg");
}

#[tokio::test]
async fn on_demand_geojson_enriches_districts_and_rural_sectors_for_interior_city() {
    let tmp = std::env::temp_dir().join(format!(
        "capiba_multilayer_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos()
    ));
    let _ = fs::remove_dir_all(&tmp);
    let db_path = tmp.join("brasil.db");
    let static_dir = tmp.join("static");
    let raw_ibge_dir = tmp.join("raw").join("ibge");
    let web_dir = tmp.join("web");
    fs::create_dir_all(static_dir.join("municipalities")).expect("mun dir");
    fs::create_dir_all(&raw_ibge_dir).expect("raw dir");
    fs::create_dir_all(&web_dir).expect("web dir");

    let mut state = AppState::new(
        db_path.clone(),
        static_dir.clone(),
        web_dir,
        String::from("ml-test-salt"),
        "ml-test-seed",
    )
    .expect("state");
    state.search.online_server_override = Some(false);

    {
        let conn = open_connection(&db_path).expect("conn");
        let now = "2026-12-04T00:00:00Z";
        conn.execute(
            "INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', '76', ?1),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1)",
            [now],
        )
        .expect("seed br-pe");
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
             ('br-pe-jatauba', 'br-pe', 'municipality', 'Jataúba', '2608008', '{\"uf\":\"PE\"}', ?1),
             ('br-pe-jatauba-dist-jatauba', 'br-pe-jatauba', 'rpa_or_district', 'Jataúba', '260800805', '{\"uf\":\"PE\"}', ?1),
             ('br-pe-jatauba-dist-passagem-do-to', 'br-pe-jatauba', 'rpa_or_district', 'Passagem do Tó', '260800810', '{\"uf\":\"PE\"}', ?1),
             ('br-pe-jatauba-ibgeb-2608008006', 'br-pe-jatauba', 'neighborhood', 'Centro', '2608008006', '{\"distrito\":\"Jataúba\"}', ?1)",
            [now],
        )
        .expect("seed jatauba");
    }

    // Arquivo GeoJSON antigo contendo só bairros urbanos da sede (ex.: Centro e Boa Vista)
    let legacy_gj = json!({
        "type": "FeatureCollection",
        "name": "br-pe-jatauba",
        "source": "IBGE Censo 2022 — BR_bairros_CD2022.gpkg",
        "features": [
            {
                "type": "Feature",
                "id": "br-pe-jatauba-ibgeb-2608008006",
                "properties": {
                    "id": "br-pe-jatauba-ibgeb-2608008006",
                    "territory_id": "br-pe-jatauba-ibgeb-2608008006",
                    "name": "Centro",
                    "short_name": "Centro",
                    "ibge_code": "2608008006",
                    "level": "neighborhood"
                },
                "geometry": {
                    "type": "Polygon",
                    "coordinates": [[[-36.50, -7.99], [-36.49, -7.99], [-36.49, -7.98], [-36.50, -7.98], [-36.50, -7.99]]]
                }
            },
            {
                "type": "Feature",
                "id": "br-pe-jatauba-ibgeb-2608008001",
                "properties": {
                    "id": "br-pe-jatauba-ibgeb-2608008001",
                    "territory_id": "br-pe-jatauba-ibgeb-2608008001",
                    "name": "Boa Vista",
                    "short_name": "Boa Vista",
                    "ibge_code": "2608008001",
                    "level": "neighborhood"
                },
                "geometry": {
                    "type": "Polygon",
                    "coordinates": [[[-36.49, -7.99], [-36.48, -7.99], [-36.48, -7.98], [-36.49, -7.98], [-36.49, -7.99]]]
                }
            }
        ]
    });
    fs::write(
        static_dir.join("municipalities").join("br-pe-jatauba.geojson"),
        serde_json::to_vec(&legacy_gj).expect("json"),
    )
    .expect("write legacy gj");

    create_synthetic_distritos_gpkg(&raw_ibge_dir.join("PE_distritos_CD2022.gpkg"));
    create_synthetic_setores_gpkg(&raw_ibge_dir.join("PE_setores_CD2022.gpkg"));

    // Garante arquivos acima do limiar mínimo de 10KB para cache local
    let dist_file = raw_ibge_dir.join("PE_distritos_CD2022.gpkg");
    let set_file = raw_ibge_dir.join("PE_setores_CD2022.gpkg");
    assert!(fs::metadata(&dist_file).expect("meta").len() > 10_000);
    assert!(fs::metadata(&set_file).expect("meta").len() > 10_000);

    let app = create_router(state);
    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/territories/br-pe-jatauba/geojson")
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let gj: Value = serde_json::from_slice(&body).expect("geojson");

    assert_eq!(gj["multilayer_checked"], true);
    assert_eq!(gj["territories_updated"], true);
    assert_eq!(gj["layers"]["districts"].as_array().expect("districts").len(), 2);
    assert_eq!(gj["layers"]["neighborhoods"].as_array().expect("neighborhoods").len(), 2);
    assert_eq!(gj["layers"]["rural"].as_array().expect("rural").len(), 1);
    assert_eq!(gj["features"].as_array().expect("features").len(), 3); // Centro + Boa Vista + setor rural Passagem do Tó
    assert_eq!(
        gj["layers"]["rural"][0]["properties"]["district_id"],
        "br-pe-jatauba-dist-passagem-do-to"
    );
    assert_eq!(
        gj["layers"]["neighborhoods"][0]["properties"]["district_id"],
        "br-pe-jatauba-dist-jatauba"
    );

    // Confirma persistência do setor rural na API de territórios
    let tracts_req = Request::builder()
        .method(Method::GET)
        .uri("/api/territories?root_id=br-pe-jatauba&level=census_tract")
        .body(Body::empty())
        .expect("req");
    let tracts_resp = app.oneshot(tracts_req).await.expect("tracts resp");
    assert_eq!(tracts_resp.status(), StatusCode::OK);
    let tracts_bytes = axum::body::to_bytes(tracts_resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let tracts: Vec<Value> = serde_json::from_slice(&tracts_bytes).expect("tracts json");
    assert_eq!(tracts.len(), 1);
    assert_eq!(tracts[0]["parent_id"], "br-pe-jatauba-dist-passagem-do-to");
    assert_eq!(tracts[0]["metadata"]["zone_kind"], "rural");

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[ignore = "Executa enriquecimento real do IBGE GPKG no banco local para Jataúba"]
async fn enrich_real_jatauba_local_db() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let db_path = root.join("data/capiba_brasil.db");
    let static_dir = root.join("data/static");
    let raw_dir = root.join("data/raw");
    let res = ensure_municipality_multilayer_geojson(
        &db_path,
        &static_dir,
        &raw_dir,
        "br-pe-jatauba",
        true,
    )
    .await
    .expect("enrich real jatauba")
    .expect("geojson returned");
    println!(
        "JATAUBA_ENRICHED districts={} neighborhoods={} rural={} features={}",
        res["layers"]["districts"].as_array().map(|a| a.len()).unwrap_or(0),
        res["layers"]["neighborhoods"].as_array().map(|a| a.len()).unwrap_or(0),
        res["layers"]["rural"].as_array().map(|a| a.len()).unwrap_or(0),
        res["features"].as_array().map(|a| a.len()).unwrap_or(0),
    );
}
