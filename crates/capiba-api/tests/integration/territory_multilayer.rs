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

fn create_synthetic_districts_gpkg(path: &std::path::Path) {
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

    let seat_poly = make_gpkg_polygon_blob(&[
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
        [seat_poly, rural_dist_poly],
    )
    .expect("insert dists");
    // Padding to exceed the 10KB minimum threshold for valid GPKG cache
    conn.execute_batch(
        "CREATE TABLE _pad (data BLOB);
         INSERT INTO _pad VALUES (zeroblob(12000));",
    )
    .expect("pad dist gpkg");
}

fn create_synthetic_sectors_gpkg(path: &std::path::Path) {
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

    // Legacy GeoJSON file containing only urban seat neighborhoods (e.g., Centro and Boa Vista)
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

    create_synthetic_districts_gpkg(&raw_ibge_dir.join("PE_distritos_CD2022.gpkg"));
    create_synthetic_sectors_gpkg(&raw_ibge_dir.join("PE_setores_CD2022.gpkg"));

    // Ensure files exceed the 10KB minimum threshold for local cache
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
    assert_eq!(gj["features"].as_array().expect("features").len(), 3); // Centro + Boa Vista + rural sector Passagem do Tó
    assert_eq!(
        gj["layers"]["rural"][0]["properties"]["district_id"],
        "br-pe-jatauba-dist-passagem-do-to"
    );
    assert_eq!(
        gj["layers"]["neighborhoods"][0]["properties"]["district_id"],
        "br-pe-jatauba-dist-jatauba"
    );

    // Confirm persistence of rural sector in territories API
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
#[ignore = "Runs live IBGE GPKG enrichment against local DB for Jataúba"]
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

#[tokio::test]
async fn phase2_contracted_subjects_intersectional_equity_and_did_3_level_http() {
    let tmp = std::env::temp_dir().join(format!("capiba_p2_terr_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let db_path = tmp.join("p2_terr.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    capiba_etl::run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    {
        let conn = open_connection(&db_path).expect("open db");
        conn.execute_batch(
            "INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description) VALUES
                ('saneamento', 'Saneamento', '17', '512', 1, 'Saneamento');
             INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('br-ba', 'br', 'state', 'Bahia', '29', '{\"uf\":\"BA\"}', '2026-12-08T00:00:00Z'),
                ('br-pe-small', 'br-pe', 'municipality', 'Itamaracá Teste', '2607604', '{\"uf\":\"PE\"}', '2026-12-08T00:00:00Z'),
                ('rgi-pe-1', 'br-pe', 'immediate_region', 'RGI Teste PE', NULL, '{\"uf\":\"PE\"}', '2026-12-08T00:00:00Z'),
                ('br-pe-ctrl1', 'br-pe', 'municipality', 'Ctrl PE 1', '2600104', '{\"uf\":\"PE\"}', '2026-12-08T00:00:00Z'),
                ('br-pe-ctrl2', 'br-pe', 'municipality', 'Ctrl PE 2', '2600203', '{\"uf\":\"PE\"}', '2026-12-08T00:00:00Z'),
                ('br-ba-ctrl1', 'br-ba', 'municipality', 'Ctrl BA 1', '2900108', '{\"uf\":\"BA\"}', '2026-12-08T00:00:00Z');
             INSERT OR IGNORE INTO territory_meshes (mesh_id, mesh_kind, vintage_year, valid_from, is_exact_partition, source_name, created_at) VALUES
                ('rgi_2017', 'rgi_2017', 2017, '2017-01-01', 1, 'IBGE', '2026-12-08T00:00:00Z');
             INSERT OR IGNORE INTO territory_closure (mesh_id, ancestor_id, descendant_id, depth) VALUES
                ('rgi_2017', 'rgi-pe-1', 'br-pe-small', 1);
             INSERT OR IGNORE INTO territory_rollup_snapshots (
                mesh_id, territory_id, territory_level, valid_year, metric_code, n_total, n_known,
                n_applicable_unknown, n_inapplicable, n_not_askable, eligible_universe, coverage_ppm,
                num_sum_text, den_sum_text, ratio_ppm, ratio_codd_tag,
                p10_ppm, p50_ppm, p90_ppm,
                intra_mun_sanitation_gap_ppm, favela_sanitation_gap_ppm, computed_at
             ) VALUES (
                'rgi_2017', 'rgi-pe-1', 'immediate_region', 2024, 'saneamento_adequado_pct', 10, 10, 0, 0, 0, 10, 1000000,
                '680000', '1000000', 680000, 1, 500000, 680000, 850000, 120000, 200000, '2026-12-08T00:00:00Z'
             );
             INSERT OR REPLACE INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at
             ) VALUES
                ('rgi-pe-1', 'populacao_total', 1800000000, 'habitantes', 2024, 'IBGE', '2026-12-08T00:00:00Z'),
                ('br-pe-small', 'populacao_total', 35000000, 'habitantes', 2024, 'IBGE', '2026-12-08T00:00:00Z'),
                ('br-pe-small', 'saneamento_adequado_pct', 420000, 'pct', 2024, 'IBGE', '2026-12-08T00:00:00Z'),
                ('br-pe-small', 'intra_mun_sanitation_gap_ppm', 2500000000, 'ppm', 2024, 'IBGE', '2026-12-08T00:00:00Z'),
                ('br-pe-recife', 'populacao_total', 15000000000, 'habitantes', 2024, 'IBGE', '2026-12-08T00:00:00Z'),
                ('br-pe-recife', 'capag_rcl_brl', 60000000000000, 'BRL', 2024, 'STN', '2026-12-08T00:00:00Z'),
                ('br-pe-recife', 'saneamento_adequado_pct', 700000, 'pct', 2022, 'SNIS', '2026-12-08T00:00:00Z'),
                ('br-pe-recife', 'saneamento_adequado_pct', 840000, 'pct', 2024, 'SNIS', '2026-12-08T00:00:00Z'),
                ('br-pe-ctrl1', 'populacao_total', 12000000000, 'habitantes', 2024, 'IBGE', '2026-12-08T00:00:00Z'),
                ('br-pe-ctrl1', 'capag_rcl_brl', 48000000000000, 'BRL', 2024, 'STN', '2026-12-08T00:00:00Z'),
                ('br-pe-ctrl1', 'saneamento_adequado_pct', 680000, 'pct', 2022, 'SNIS', '2026-12-08T00:00:00Z'),
                ('br-pe-ctrl1', 'saneamento_adequado_pct', 720000, 'pct', 2024, 'SNIS', '2026-12-08T00:00:00Z'),
                ('br-pe-ctrl2', 'populacao_total', 9000000000, 'habitantes', 2024, 'IBGE', '2026-12-08T00:00:00Z'),
                ('br-pe-ctrl2', 'capag_rcl_brl', 36000000000000, 'BRL', 2024, 'STN', '2026-12-08T00:00:00Z'),
                ('br-pe-ctrl2', 'saneamento_adequado_pct', 650000, 'pct', 2022, 'SNIS', '2026-12-08T00:00:00Z'),
                ('br-pe-ctrl2', 'saneamento_adequado_pct', 690000, 'pct', 2024, 'SNIS', '2026-12-08T00:00:00Z'),
                ('br-ba-ctrl1', 'populacao_total', 11000000000, 'habitantes', 2024, 'IBGE', '2026-12-08T00:00:00Z'),
                ('br-ba-ctrl1', 'capag_rcl_brl', 44000000000000, 'BRL', 2024, 'STN', '2026-12-08T00:00:00Z'),
                ('br-ba-ctrl1', 'saneamento_adequado_pct', 600000, 'pct', 2022, 'SNIS', '2026-12-08T00:00:00Z'),
                ('br-ba-ctrl1', 'saneamento_adequado_pct', 620000, 'pct', 2024, 'SNIS', '2026-12-08T00:00:00Z');
             INSERT OR IGNORE INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at) VALUES
                ('cons-rmr-1', 'Consórcio RMR', 'executive', 'public_consortium', 'intermunicipal', 1, 15, '{}', 1, '2026-12-08T00:00:00Z'),
                ('dnit-pe', 'DNIT Pernambuco', 'executive', 'secretariat_or_ministry', 'federal', 1, 15, '{}', 1, '2026-12-08T00:00:00Z'),
                ('arpe-pe', 'ARPE', 'executive', 'regulatory_agency', 'state', 1, 15, '{}', 1, '2026-12-08T00:00:00Z');
             INSERT OR IGNORE INTO contractors (id, cnpj, legal_name, entity_kind, source_name, cnpj_root_8, created_at) VALUES
                ('ctr-cons-1', '22334455000101', 'Consorcio Obras Sul SA', 'empresa_privada', 'PNCP', '22334455', '2026-12-08T00:00:00Z'),
                ('ctr-fed-1', '33445566000102', 'Rodovias Brasil LTDA', 'empresa_privada', 'PNCP', '33445566', '2026-12-08T00:00:00Z'),
                ('ctr-conc-1', '44556677000103', 'Concessionária Águas PE SA', 'empresa_privada', 'PNCP', '44556677', '2026-12-08T00:00:00Z');
             INSERT OR IGNORE INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                object_summary, initial_value_cents, start_date, status, source_name, updated_at
             ) VALUES
                ('ct-cons-rec', 'CT-CONS-01', 'ctr-cons-1', 'cons-rmr-1', 'br-pe-recife', 'saneamento', 'Drenagem metropolitana', 80000000, '2025-01-01', 'active', 'PNCP', '2026-12-08T00:00:00Z'),
                ('ct-fed-rec', 'CT-FED-01', 'ctr-fed-1', 'dnit-pe', 'br-pe-recife', 'saneamento', 'Obra federal local', 90000000, '2025-01-01', 'active', 'PNCP', '2026-12-08T00:00:00Z');
             INSERT OR IGNORE INTO regulated_concessions (
                id, concession_code, concession_name, service_sector, policy_domain_code, contractor_id,
                operator_cnpj, cnpj_root_8, operator_name, granting_authority_id, regulator_authority_id,
                federative_sphere, status, source_name, metadata_json, updated_at
             ) VALUES (
                'conc-aguas-rec', 'CONC-01', 'Concessão Saneamento RMR', 'saneamento', 'saneamento', 'ctr-conc-1',
                '44556677000103', '44556677', 'Concessionária Águas PE SA', 'sec-educ-recife', 'arpe-pe',
                'state', 'active', 'SNIS', '{}', '2026-12-08T00:00:00Z'
             );
             INSERT OR IGNORE INTO municipality_concessions (concession_id, territory_id, policy_domain_code) VALUES
                ('conc-aguas-rec', 'br-pe-recife', 'saneamento');",
        )
        .expect("seed phase 2 territory endpoints");
    }

    let state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("p2-terr-salt"),
        "p2-terr-seed",
    )
    .expect("state");
    let app = create_router(state);

    // 1. GET /api/territories/br-pe-recife/contracted-subjects
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/territories/br-pe-recife/contracted-subjects")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("contracted subjects");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let cs: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(cs["territory_id"], "br-pe-recife");
    let groups = cs["groups"].as_array().expect("groups array");
    assert_eq!(groups.len(), 4);
    assert_eq!(groups[0]["label"], "Contratos Municipais");
    assert_eq!(groups[1]["label"], "Estaduais Multi-Municipais & Consórcios");
    assert_eq!(groups[2]["label"], "Federais Locais");
    assert_eq!(groups[3]["label"], "Concessionárias");
    assert!(!cs["municipal_contracts"].as_array().unwrap().is_empty());
    assert!(!cs["state_or_consortium_contracts"].as_array().unwrap().is_empty());
    assert!(!cs["federal_local_contracts"].as_array().unwrap().is_empty());
    assert!(!cs["concession_operators"].as_array().unwrap().is_empty());
    assert_eq!(cs["concession_operators"][0]["policy_domain_code"], "saneamento");
    assert_eq!(cs["concession_operators"][0]["federative_sphere"], "state");
    assert_eq!(cs["concession_operators"][0]["policy_domain_locked"], true);
    assert_eq!(cs["concession_operators"][0]["federative_sphere_locked"], true);

    // Domain filter works cleanly
    let resp_san = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/territories/br-pe-recife/contracted-subjects?policy_domain_code=saneamento")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("contracted subjects filtered");
    assert_eq!(resp_san.status(), StatusCode::OK);
    let cs_san: Value =
        serde_json::from_slice(&axum::body::to_bytes(resp_san.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(cs_san["policy_domain_filter"], "saneamento");
    assert!(cs_san["total_count"].as_u64().unwrap() >= 3);

    // 2. GET /api/territories/br-pe-small/intersectional-equity (<5k pop -> escalates to RGI!)
    let resp_eq = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/territories/br-pe-small/intersectional-equity?year=2024")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("intersectional equity");
    assert_eq!(resp_eq.status(), StatusCode::OK);
    let eq_val: Value =
        serde_json::from_slice(&axum::body::to_bytes(resp_eq.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(eq_val["resolved_scale"], "immediate_region");
    assert_eq!(eq_val["escalated_strata_count"], 1);
    assert_eq!(eq_val["intersectional_floor_ppm"], 680_000);
    assert_eq!(eq_val["intra_mun_sanitation_gap_ppm"], 250_000);

    // 3. GET /api/territories/br-pe-recife/did-3-level
    let resp_did = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/territories/br-pe-recife/did-3-level?metric_key=saneamento_adequado_pct&pre_year=2022&post_year=2024")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("did 3 level");
    assert_eq!(resp_did.status(), StatusCode::OK);
    let did_val: Value =
        serde_json::from_slice(&axum::body::to_bytes(resp_did.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(did_val["territory_id"], "br-pe-recife");
    assert_eq!(did_val["level_1_state"]["control_count"], 2);
    assert_eq!(did_val["level_2_macroregion"]["control_count"], 3);
    assert_eq!(did_val["level_3_national"]["control_count"], 3);
    assert_eq!(did_val["selected_level"], 2);

    let resp_bad_did = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/territories/br-pe-recife/did-3-level?pre_year=2025&post_year=2024")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("bad did");
    assert_eq!(resp_bad_did.status(), StatusCode::BAD_REQUEST);

    let _ = fs::remove_dir_all(&tmp);
}
