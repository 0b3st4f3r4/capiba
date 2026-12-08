#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::harness::{build_territory_evidence_bundle, enrich_bundle_with_vector_lakehouse};
use capiba_api::{AppState, create_router};
use capiba_core::sha256::sha256_hex;
use capiba_etl::run_offline_fixture;
use capiba_lakehouse::geo::{GeoLakehousePort, GeoTerritoryFeature};
use capiba_lakehouse::iceberg::{
    CoddMetricCell, IcebergLakehousePort, SilverRow, SilverTable,
};
use capiba_lakehouse::vector::{
    EvidenceProvenanceClass, HybridVectorLakehousePort, SanitizedVectorChunk, VectorCollection,
};
use capiba_stoch::math::CoddValue;
use serde_json::Value;
use tower::ServiceExt;

async fn send_raw(
    app: &Router,
    method: Method,
    uri: &str,
    range_header: Option<&str>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(r) = range_header {
        builder = builder.header("range", r);
    }
    let req = builder.body(Body::empty()).expect("req");
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let st = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes")
        .to_vec();
    (st, bytes)
}

#[tokio::test]
async fn lakehouse_manifest_csr_graph_pmtiles_206_and_vector_harness_work() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_lakehouse_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("lakehouse.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    // Inject shared partner + nominal homonymy with a real mandate to validate CSR via SQLite
    let contractor_id: String = {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        let cid: String = conn
            .query_row("SELECT id FROM contractors LIMIT 1", [], |r| r.get(0))
            .expect("contractor");
        let mandate_holder: String = conn
            .query_row("SELECT holder_name FROM mandates LIMIT 1", [], |r| r.get(0))
            .expect("mandate");
        conn.execute(
            "INSERT INTO contractors (id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at)
             VALUES ('ctr-irmao-test', '99.888.777/0001-66', 'Irmã Obras LTDA', 'Irmã Obras', 'empresa_privada', 'PNCP', '2026-01-01T00:00:00Z')",
            [],
        )
        .expect("insert second contractor");
        let p_hash = sha256_hex(b"socio-em-comum-123");
        conn.execute(
            "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
             VALUES (?1, ?2, ?3, 'Sócio-Administrador', 2025, 'RFB'),
                    ('ctr-irmao-test', ?2, ?3, 'Sócio-Administrador', 2025, 'RFB')",
            rusqlite::params![cid, mandate_holder, p_hash],
        )
        .expect("insert shared partner");
        cid
    };

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("lk-salt"),
        "lk-seed",
    )
    .expect("state");

    // 1. Populate Bronze CAS, Silver/Gold Iceberg, PMTiles, and Hybrid Vector store
    let bronze_ref = state
        .lakehouse
        .bronze
        .put_immutable("A", "siconfi_loa", br#"{"municipio":"recife"}"#)
        .await
        .expect("bronze put");
    state
        .lakehouse
        .iceberg
        .append_silver_rows(
            SilverTable::OfficialIndicators,
            "PE",
            2025,
            &[SilverRow::OfficialIndicator {
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                valid_year: 2025,
                recorded_at: String::from("2026-01-01T00:00:00Z"),
                s_epi_ppm: CoddMetricCell::from_codd(CoddValue::Known(750_000)),
                s_vital_ppm: CoddMetricCell::from_codd(CoddValue::Known(820_000)),
                s_gov_ppm: CoddMetricCell::from_codd(CoddValue::Known(790_000)),
                theta_basin_ppm: CoddMetricCell::from_codd(CoddValue::Known(700_000)),
                reserve_i64: 1_000,
                reserve_known: true,
                is_provisional: false,
                reference_period: None,
                population_n: None,
                n_obs: 3,
                absorbed: false,
                theta_basin_source: Some(String::from("direct_environmental")),
                source_payload_sha256: bronze_ref.sha256_hex.clone(),
            }],
            &bronze_ref.sha256_hex,
        )
        .await
        .expect("silver append");

    let recife_box = GeoTerritoryFeature::from_ring(
        String::from("br-pe-recife"),
        String::from("Recife"),
        String::from("municipality"),
        vec![
            (-8_150_000, -34_980_000),
            (-8_150_000, -34_850_000),
            (-7_950_000, -34_850_000),
            (-7_950_000, -34_980_000),
        ],
        52,
    );
    state
        .lakehouse
        .geo
        .build_pmtiles_archive(&[recife_box])
        .await
        .expect("pmtiles");

    let doc_chunk = SanitizedVectorChunk::from_official_public_text(
        String::from("doc-rec-1"),
        String::from("DO:2026-01"),
        sha256_hex(b"diario-oficial-merenda"),
        Some(String::from("br-pe-recife")),
        Some(String::from("PE")),
        Some(String::from("educacao")),
        Some(2026),
        "Extrato de contrato de fornecimento de merenda escolar e manutenção de creches no Recife.",
        EvidenceProvenanceClass::OfficialPrimary,
    )
    .expect("sanitized chunk");
    let vecs = state
        .embedder
        .embed_batch(&[doc_chunk.text()])
        .await
        .expect("embed");
    state
        .lakehouse
        .vector
        .upsert_chunks(
            VectorCollection::PublicDocuments,
            state.embedder.spec(),
            &[doc_chunk],
            &vecs,
        )
        .await
        .expect("vector upsert");

    // 2. Testa enrich_bundle_with_vector_lakehouse (Hit vs NoGroundedEvidence)
    let mut bundle_hit = build_territory_evidence_bundle(
        state.oltp.as_ref(),
        Some("br-pe-recife"),
        None,
        None,
        None,
    )
    .await
    .expect("bundle");
    enrich_bundle_with_vector_lakehouse(
        &mut bundle_hit,
        "merenda escolar creches recife",
        &state.lakehouse.vector,
        state.embedder.as_ref(),
    )
    .await;
    assert!(bundle_hit.valid_ref_ids.contains("VEC:DO:2026-01"));
    assert!(bundle_hit.evidence_hashes.iter().any(|h| h.starts_with("vec:v1:")));

    let mut bundle_miss = build_territory_evidence_bundle(
        state.oltp.as_ref(),
        Some("br-pe-recife"),
        None,
        None,
        None,
    )
    .await
    .expect("bundle");
    let prev_gaps = bundle_miss.fde_summary.neither_gaps;
    enrich_bundle_with_vector_lakehouse(
        &mut bundle_miss,
        "zzzzqwkjhf exploracao espacial lunar",
        &state.lakehouse.vector,
        state.embedder.as_ref(),
    )
    .await;
    assert!(bundle_miss.fde_summary.neither_gaps > prev_gaps);

    let app = create_router(state);

    // 3. GET /api/lakehouse/manifest
    let (st, m_bytes) = send_raw(&app, Method::GET, "/api/lakehouse/manifest", None).await;
    assert_eq!(st, StatusCode::OK);
    let manifest: Value = serde_json::from_slice(&m_bytes).unwrap();
    assert_eq!(manifest["zero_float_policy"], true);
    assert_eq!(manifest["codd_4state_policy"], true);
    assert_eq!(manifest["bronze_objects_count"], 1);
    assert_eq!(manifest["manifest_sha256_hex"].as_str().unwrap().len(), 64);

    // 4. GET /api/lakehouse/graph/contractor/<id>?max_hops=3
    let (st, g_bytes) = send_raw(
        &app,
        Method::GET,
        &format!("/api/lakehouse/graph/contractor/{contractor_id}?max_hops=3"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let graph_rep: Value = serde_json::from_slice(&g_bytes).unwrap();
    assert_eq!(graph_rep["homonymy_verification_required"], true);
    assert!(!graph_rep["shared_partner_rings"].as_array().unwrap().is_empty());

    // 5. GET /api/tiles/br.pmtiles with HTTP 206 Partial Content and 416 out of bounds
    let (st, hdr) = send_raw(&app, Method::GET, "/api/tiles/br.pmtiles", Some("bytes=0-7")).await;
    assert_eq!(st, StatusCode::PARTIAL_CONTENT);
    assert_eq!(&hdr, b"PMTiles\x03");

    let (st, _) = send_raw(
        &app,
        Method::GET,
        "/api/tiles/br.pmtiles",
        Some("bytes=99999999-99999999"),
    )
    .await;
    assert_eq!(st, StatusCode::RANGE_NOT_SATISFIABLE);

    // 6. Iceberg time-travel snapshots & trajectories and 404 before syncing diagnostics
    let (st, s_bytes) = send_raw(
        &app,
        Method::GET,
        "/api/lakehouse/snapshots?as_of_snapshot_id=1&uf=PE",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let snaps: Value = serde_json::from_slice(&s_bytes).unwrap();
    assert_eq!(snaps.as_array().unwrap().len(), 1);

    let (st, t_bytes) = send_raw(
        &app,
        Method::GET,
        "/api/lakehouse/trajectories/br-pe-recife?from_year=2025&to_year=2025",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let traj: Value = serde_json::from_slice(&t_bytes).unwrap();
    assert_eq!(traj["points"].as_array().unwrap().len(), 1);

    let (st, _) = send_raw(
        &app,
        Method::GET,
        "/api/lakehouse/trajectories/br-pe-recife?from_year=2026&to_year=2024",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = send_raw(&app, Method::GET, "/api/lakehouse/diagnostics", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn sync_lakehouse_e2e_populates_manifest_pmtiles_200_and_vector_hits() {
    let tmp = std::env::temp_dir().join(format!("capiba_sync_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("capiba_e2e.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    // Inject sanitized collective signal to also exercise SanitizedSignals + CivicEventsPublic
    {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        let auth_id: String = conn
            .query_row("SELECT id FROM authority_units LIMIT 1", [], |r| r.get(0))
            .expect("authority");
        conn.execute(
            "INSERT INTO algedonic_signals (
                id, protocol_code, territory_id, policy_domain_code, demand_nature,
                federative_sphere, primary_authority_unit_id, severity, summary,
                reporter_pseudonym_hash, trust_tier, created_at, updated_at
             ) VALUES (
                'sig-e2e-1', 'CAP-E2E-001', 'br-pe-recife', 'educacao',
                'service_or_infrastructure_gap', 'municipal', ?1, 4,
                'Atraso recorrente no fornecimento de merenda escolar em creches municipais.',
                'pseudo-hash-e2e', 'corroborated', '2026-02-01T10:00:00Z', '2026-02-01T10:00:00Z'
             )",
            [&auth_id],
        )
        .expect("insert signal");
    }

    let lakehouse_dir = tmp.join("lakehouse");
    let sync_rep = capiba_etl::sync_lakehouse(&db_path, &static_dir, Some(&lakehouse_dir))
        .await
        .expect("sync_lakehouse");

    assert!(sync_rep.bronze_objects_written > 0);
    assert!(sync_rep.bronze_objects_total > 0);
    assert!(sync_rep.silver_rows_written > 0);
    assert!(sync_rep.gold_snapshots_count > 0);
    assert!(sync_rep.parquet_files_written >= 2);
    assert!(sync_rep.pmtiles_features_count > 0);
    assert!(sync_rep.pmtiles_byte_len >= 127);
    assert!(PathBuf::from(&sync_rep.pmtiles_tiles_alias_path).exists());
    assert!(sync_rep.vector_chunks_upserted > 0);
    assert!(!sync_rep.vector_collections_updated.is_empty());

    // Verify that Silver and Gold Parquets written to disk enforce zero-float and Codd 4-state semantics
    let silver_pq = lakehouse_dir.join("warehouse/capiba/silver_official_indicators/latest.parquet");
    let gold_pq = lakehouse_dir.join("warehouse/capiba/gold_territory_stoch_snapshots/latest.parquet");
    assert!(silver_pq.exists());
    assert!(gold_pq.exists());
    assert!(
        !capiba_lakehouse::iceberg_parquet::read_silver_indicators_parquet(&silver_pq)
            .expect("read silver parquet")
            .is_empty()
    );
    assert!(
        !capiba_lakehouse::iceberg_parquet::read_gold_snapshots_parquet(&gold_pq)
            .expect("read gold parquet")
            .is_empty()
    );

    // Idempotent re-run must not duplicate Silver snapshots when SQLite has not changed
    let sync_rep_2 = capiba_etl::sync_lakehouse(&db_path, &static_dir, Some(&lakehouse_dir))
        .await
        .expect("sync_lakehouse idempotent");
    assert_eq!(sync_rep_2.silver_rows_written, 0);

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("lk-e2e-salt"),
        "lk-e2e-seed",
    )
    .expect("state");

    // 1. Hybrid vector search via harness finds real evidence from sync_lakehouse
    let mut bundle = build_territory_evidence_bundle(
        state.oltp.as_ref(),
        Some("br-pe-recife"),
        None,
        None,
        None,
    )
    .await
    .expect("bundle");
    enrich_bundle_with_vector_lakehouse(
        &mut bundle,
        "merenda escolar creches contrato municipio recife",
        &state.lakehouse.vector,
        state.embedder.as_ref(),
    )
    .await;
    assert!(
        bundle.valid_ref_ids.iter().any(|r| r.starts_with("VEC:")),
        "esperava hit vetorial VEC:* após sync_lakehouse; refs={:?}",
        bundle.valid_ref_ids
    );
    assert!(
        bundle.evidence_hashes.iter().any(|h| h.starts_with("vec:v")),
        "esperava hash vetorial no bundle"
    );

    let app = create_router(state);

    // 2. GET /api/lakehouse/manifest populado
    let (st, m_bytes) = send_raw(&app, Method::GET, "/api/lakehouse/manifest", None).await;
    assert_eq!(st, StatusCode::OK);
    let manifest: Value = serde_json::from_slice(&m_bytes).unwrap();
    assert_eq!(manifest["zero_float_policy"], true);
    assert_eq!(manifest["codd_4state_policy"], true);
    assert!(manifest["bronze_objects_count"].as_u64().unwrap() > 0);
    assert!(manifest["pmtiles_sha256_hex"].as_str().is_some());
    assert!(
        manifest["iceberg_tables"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["current_snapshot_id"].as_i64().unwrap_or(-1) >= 1)
    );
    assert!(!manifest["vector_collections"].as_object().unwrap().is_empty());

    // 3. GET /api/tiles/br.pmtiles returns full 200 OK with valid gzip PMTiles v3 header
    let (st, full_pmtiles) = send_raw(&app, Method::GET, "/api/tiles/br.pmtiles", None).await;
    assert_eq!(st, StatusCode::OK);
    let hdr = capiba_lakehouse::geo::parse_pmtiles_v3_header(&full_pmtiles).expect("pmtiles v3");
    assert_eq!(hdr.spec_version, 3);
    assert_eq!(
        hdr.tile_compression,
        capiba_lakehouse::geo::PMTILES_V3_COMPRESSION_GZIP
    );
    assert!(hdr.tile_data_bytes > 0);

    // 4. GET /api/lakehouse/diagnostics after sync_lakehouse
    let (st, d_bytes) = send_raw(&app, Method::GET, "/api/lakehouse/diagnostics", None).await;
    assert_eq!(st, StatusCode::OK);
    let diag: Value = serde_json::from_slice(&d_bytes).unwrap();
    assert_eq!(diag["spot_check_rate_ppm"], 50_000);
    assert!(diag["threshold_bunching"]["min_quorum"].as_u64() == Some(20));

    // 5. GET /api/lakehouse/snapshots is strictly read-only on disk (does not overwrite latest.json)
    let gold_json_path = lakehouse_dir.join("warehouse/capiba/gold_territory_stoch_snapshots/latest.json");
    let gold_json_before = std::fs::read(&gold_json_path).expect("read gold latest.json");
    let (st, snap_pe_bytes) = send_raw(&app, Method::GET, "/api/lakehouse/snapshots?uf=PE", None).await;
    assert_eq!(st, StatusCode::OK);
    let snap_pe: Value = serde_json::from_slice(&snap_pe_bytes).unwrap();
    assert!(!snap_pe.as_array().unwrap().is_empty());

    let (st, snap_empty_bytes) = send_raw(
        &app,
        Method::GET,
        "/api/lakehouse/snapshots?as_of_snapshot_id=0&uf=ZZ",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let snap_empty: Value = serde_json::from_slice(&snap_empty_bytes).unwrap();
    assert!(snap_empty.as_array().unwrap().is_empty());
    assert_eq!(
        std::fs::read(&gold_json_path).expect("read gold latest.json after"),
        gold_json_before
    );

    // 6. GET /api/lakehouse/trajectories/{id}: 200 OK, 400 on inverted range, 404 for unknown
    let (st, traj_bytes) = send_raw(&app, Method::GET, "/api/lakehouse/trajectories/br-pe-recife", None).await;
    assert_eq!(st, StatusCode::OK);
    let traj: Value = serde_json::from_slice(&traj_bytes).unwrap();
    assert!(!traj["points"].as_array().unwrap().is_empty());

    let (st, _) = send_raw(
        &app,
        Method::GET,
        "/api/lakehouse/trajectories/br-pe-recife?from_year=2026&to_year=2024",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = send_raw(&app, Method::GET, "/api/lakehouse/trajectories/br-zz-inexistente", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase2_lakehouse_regional_overlap_http_enforces_deterministic_keys() {
    let tmp = std::env::temp_dir().join(format!("capiba_p2_lk_overlap_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("lk_overlap.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    {
        let conn = capiba_store::db::open_connection(&db_path).expect("open db");
        conn.execute_batch(
            "INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '{\"uf\":\"PE\"}', '2026-12-08T00:00:00Z');
             INSERT OR IGNORE INTO contractors (id, cnpj, legal_name, entity_kind, source_name, cnpj_root_8, created_at) VALUES
                ('ctr-ov-1', '55667788000101', 'Regional Serviços A LTDA', 'empresa_privada', 'PNCP', '55667788', '2026-12-08T00:00:00Z'),
                ('ctr-ov-2', '55667788000282', 'Regional Serviços Filial LTDA', 'empresa_privada', 'PNCP', '55667788', '2026-12-08T00:00:00Z');
             INSERT OR IGNORE INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name) VALUES
                ('ctr-ov-1', 'Sócio Regional Compartilhado', 'hash-socio-reg-1', 'Sócio-Administrador', 2025, 'RFB'),
                ('ctr-ov-2', 'Sócio Regional Compartilhado', 'hash-socio-reg-1', 'Sócio-Administrador', 2025, 'RFB');
             INSERT OR IGNORE INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                object_summary, initial_value_cents, amendments_value_cents, paid_value_cents,
                start_date, status, source_name, updated_at
             ) VALUES
                ('ct-ov-rec', 'CT-OV-1', 'ctr-ov-1', 'sec-educ-recife', 'br-pe-recife', 'educacao', 'Transporte escolar Recife', 40000000, 0, 20000000, '2025-01-01', 'active', 'PNCP', '2026-12-08T00:00:00Z'),
                ('ct-ov-oli', 'CT-OV-2', 'ctr-ov-1', 'sec-educ-recife', 'br-pe-olinda', 'educacao', 'Transporte escolar Olinda', 30000000, 0, 15000000, '2025-01-01', 'active', 'PNCP', '2026-12-08T00:00:00Z'),
                ('ct-ov-r8',  'CT-OV-3', 'ctr-ov-2', 'sec-educ-recife', 'br-pe-olinda', 'educacao', 'Filial Olinda', 10000000, 0, 5000000, '2025-01-01', 'active', 'PNCP', '2026-12-08T00:00:00Z');",
        )
        .expect("seed overlap");
    }

    let state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("lk-ov-salt"),
        "lk-ov-seed",
    )
    .expect("state");
    let app = create_router(state);

    let (st_ok, ov_bytes) = send_raw(
        &app,
        Method::GET,
        "/api/lakehouse/graph/regional-overlap?mesh_id=sus_cir&territory_ids=br-pe-recife,br-pe-olinda",
        None,
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    let ov: Value = serde_json::from_slice(&ov_bytes).unwrap();
    assert_eq!(ov["mesh_id"], "sus_cir");
    assert!(
        !ov["overlapping_contractors"].as_array().unwrap().is_empty(),
        "expected shared contractor across Recife and Olinda: {ov}"
    );
    assert!(
        !ov["overlapping_cnpj_root8_groups"]
            .as_array()
            .unwrap()
            .is_empty(),
        "expected cnpj_root_8 group overlap: {ov}"
    );
    assert!(
        ov["total_regional_deterministic_flow_cents"]
            .as_i64()
            .unwrap()
            >= 80_000_000
    );

    let (st_bad, _) = send_raw(
        &app,
        Method::GET,
        "/api/lakehouse/graph/regional-overlap?mesh_id=",
        None,
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase3_historical_ibge_point_layers_and_multi_region_qd_harness_e2e() {
    use axum::routing::post;
    use axum::Json;
    use capiba_lakehouse::contextual_layers::{
        CivicPointKind, ContextualLayerKind, ContextualPolygonFeature, GeoreferencedCivicPoint,
    };
    use capiba_lakehouse::iceberg::{Ibge1989To2017BridgeEntry, IbgeHistoricalBridgeTable};
    use capiba_store::regional_repo::{
        RegionalMeshSeed, TransversalMeshGroupSeed, seed_macroregions_and_mesh_db,
        seed_transversal_mesh_db,
    };
    use capiba_store::sql_db::CivicSqlDb;
    use serde_json::json;

    let tmp = std::env::temp_dir().join(format!("capiba_p3_lk_api_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("p3_lk.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    {
        let sql_db = CivicSqlDb::open_sqlite(&db_path).expect("sql db");
        sql_db
            .in_transaction(|tx| {
                tx.execute(
                    "INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                     ('br-pa', 'br', 'state', 'Pará', '15', '{\"uf\":\"PA\"}', '2026-12-08T00:00:00Z'),
                     ('br-ba', 'br', 'state', 'Bahia', '29', '{\"uf\":\"BA\"}', '2026-12-08T00:00:00Z'),
                     ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '{\"uf\":\"PE\"}', '2026-12-08T00:00:00Z'),
                     ('br-pa-mojui-dos-campos', 'br-pa', 'municipality', 'Mojuí dos Campos', '1504752', '{\"uf\":\"PA\"}', '2026-12-08T00:00:00Z'),
                     ('br-ba-salvador', 'br-ba', 'municipality', 'Salvador', '2927408', '{\"uf\":\"BA\"}', '2026-12-08T00:00:00Z')",
                    &[],
                )?;
                tx.execute(
                    "INSERT OR IGNORE INTO territory_indicators (
                        territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at
                     ) VALUES
                     ('br-pe-recife', 'populacao_total', 14889200000, 'hab', 2022, 'IBGE', '2026-12-08T00:00:00Z'),
                     ('br-pe-olinda', 'populacao_total', 3499760000, 'hab', 2022, 'IBGE', '2026-12-08T00:00:00Z'),
                     ('br-pa-mojui-dos-campos', 'populacao_total', 235000000, 'hab', 2022, 'IBGE', '2026-12-08T00:00:00Z')",
                    &[],
                )?;
                Ok(())
            })
            .expect("seed territories");
        seed_macroregions_and_mesh_db(&sql_db, None, Some("2020-01-01")).expect("seed macro");
        seed_transversal_mesh_db(
            &sql_db,
            &RegionalMeshSeed {
                mesh_id: String::from("sus_cir"),
                mesh_kind: String::from("sus_cir"),
                vintage_year: 2024,
                valid_from: String::from("2024-01-01"),
                valid_to: None,
                is_exact_partition: false,
                source_name: String::from("DATASUS"),
            },
            &[TransversalMeshGroupSeed {
                group_id: String::from("cir-pe-01"),
                name: String::from("CIR I Recife/Olinda"),
                ibge_code: None,
                member_municipality_ids: vec![
                    String::from("br-pe-recife"),
                    String::from("br-pe-olinda"),
                ],
            }],
        )
        .expect("seed sus_cir");
    }

    let mut state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("p3-lk-salt"),
        "p3-lk-seed",
    )
    .expect("state");

    // Mock local OpenAI-compatible LLM server capturing system prompt for multi-region check
    let mock_llm = Router::new().route(
        "/v1/chat/completions",
        post(|| async move {
            Json(json!({
                "model": "qwen2.5:7b",
                "choices": [{
                    "message": {
                        "content": serde_json::json!({
                            "answer": "Síntese regional baseada nas gazetas do Querido Diário.",
                            "claims": [{
                                "text": "Extratos de merenda escolar em Recife e Olinda.",
                                "evidentiality": "official_record",
                                "source_refs": ["VEC:qd:2611606:2026-01-15:rec001"]
                            }]
                        }).to_string()
                    }
                }],
                "usage": { "prompt_tokens": 12, "completion_tokens": 10, "total_tokens": 22 }
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock llm");
    let llm_addr = listener.local_addr().expect("addr");
    let _llm_task = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_llm).await;
    });
    state.search.allow_local_llm = true;

    let app_empty = create_router(state.clone());

    // 1. Before materialization: IBGE historical returns 404, point-layers returns empty reports array
    let (st_hist_404, _) = send_raw(
        &app_empty,
        Method::GET,
        "/api/lakehouse/historical/ibge-1989-2017?territory_id=br-pe-recife",
        None,
    )
    .await;
    assert_eq!(st_hist_404, StatusCode::NOT_FOUND);

    let (st_pt_empty, pt_empty_bytes) =
        send_raw(&app_empty, Method::GET, "/api/lakehouse/geo/point-layers", None).await;
    assert_eq!(st_pt_empty, StatusCode::OK);
    let pt_empty: Value = serde_json::from_slice(&pt_empty_bytes).unwrap();
    assert_eq!(pt_empty["area_proration_prohibited"], true);
    assert!(pt_empty["reports"].as_array().unwrap().is_empty());

    // 2. Materialize IBGE 1989->2017 bridge table
    let bridge = IbgeHistoricalBridgeTable::from_entries(vec![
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
    ])
    .unwrap();
    state
        .lakehouse
        .iceberg
        .materialize_historical_ibge_bridge_sync(&bridge, "p3-prov-sha")
        .expect("materialize bridge");

    // 3. Persist contextual point-in-polygon layer (WatershedBasin)
    let basin = ContextualPolygonFeature::from_ring(
        "basin-capibaribe",
        ContextualLayerKind::WatershedBasin,
        "Bacia do Capibaribe",
        "ANA-OTTO-391",
        vec![
            (-8_200_000, -35_200_000),
            (-8_200_000, -34_800_000),
            (-7_900_000, -34_800_000),
            (-7_900_000, -35_200_000),
        ],
    );
    state
        .lakehouse
        .contextual_layers
        .save_layer_features(ContextualLayerKind::WatershedBasin, &[basin])
        .expect("save basin");
    state
        .lakehouse
        .contextual_layers
        .evaluate_and_persist_report(
            ContextualLayerKind::WatershedBasin,
            &[
                GeoreferencedCivicPoint {
                    point_id: String::from("dam-carpina"),
                    kind: CivicPointKind::AnaSnisbDam,
                    label: String::from("Barragem Carpina"),
                    territory_id: Some(String::from("br-pe-recife")),
                    lat_microdeg: -8_050_000,
                    lon_microdeg: -34_900_000,
                },
                GeoreferencedCivicPoint {
                    point_id: String::from("sen-recife"),
                    kind: CivicPointKind::SenappenUnit,
                    label: String::from("Unidade Recife"),
                    territory_id: Some(String::from("br-pe-recife")),
                    lat_microdeg: -8_060_000,
                    lon_microdeg: -34_910_000,
                },
            ],
        )
        .expect("persist point report");

    // 4. Populate PublicDocuments with qd: Querido Diário gazettes across Recife + Olinda (and outside Salvador)
    let qd_chunks = vec![
        SanitizedVectorChunk::from_official_public_text(
            String::from("qd-chunk-rec"),
            String::from("qd:2611606:2026-01-15:rec001"),
            sha256_hex(b"qd-rec-1"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("educacao")),
            Some(2026),
            "Gazeta Querido Diário Recife: contrato de merenda escolar para creches municipais.",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap(),
        SanitizedVectorChunk::from_official_public_text(
            String::from("qd-chunk-oli"),
            String::from("qd:2609600:2026-01-16:oli001"),
            sha256_hex(b"qd-oli-1"),
            Some(String::from("br-pe-olinda")),
            Some(String::from("PE")),
            Some(String::from("educacao")),
            Some(2026),
            "Gazeta Querido Diário Olinda: licitação de merenda escolar na rede municipal.",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap(),
        SanitizedVectorChunk::from_official_public_text(
            String::from("qd-chunk-ssa"),
            String::from("qd:2927408:2026-01-17:ssa001"),
            sha256_hex(b"qd-ssa-1"),
            Some(String::from("br-ba-salvador")),
            Some(String::from("BA")),
            Some(String::from("educacao")),
            Some(2026),
            "Gazeta Querido Diário Salvador: merenda escolar fora da malha CIR I PE.",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap(),
    ];
    let qd_texts: Vec<&str> = qd_chunks.iter().map(|c| c.text()).collect();
    let qd_vecs = state.embedder.embed_batch(&qd_texts).await.unwrap();
    state
        .lakehouse
        .vector
        .upsert_chunks(
            VectorCollection::PublicDocuments,
            state.embedder.spec(),
            &qd_chunks,
            &qd_vecs,
        )
        .await
        .unwrap();

    let app = create_router(state);

    // 5. Verify GET /api/lakehouse/historical/ibge-1989-2017 (exact partition & pre-emancipation NotAskable)
    let (st_rec, rec_bytes) = send_raw(
        &app,
        Method::GET,
        "/api/lakehouse/historical/ibge-1989-2017?territory_id=br-pe-recife&metric_code=populacao_total",
        None,
    )
    .await;
    assert_eq!(st_rec, StatusCode::OK);
    let rec_rep: Value = serde_json::from_slice(&rec_bytes).unwrap();
    assert_eq!(rec_rep["is_exact_1989_to_2017_partition"], true);
    assert_eq!(rec_rep["bridge_sha256_hex"].as_str().unwrap().len(), 64);
    assert!(
        rec_rep["points"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["valid_year"] == 2022 && p["value_i64"] == 1_488_920 && p["codd_status"] == "known")
    );

    let (st_moj, moj_bytes) = send_raw(
        &app,
        Method::GET,
        "/api/lakehouse/historical/ibge-1989-2017?territory_id=br-pa-mojui-dos-campos",
        None,
    )
    .await;
    assert_eq!(st_moj, StatusCode::OK);
    let moj_rep: Value = serde_json::from_slice(&moj_bytes).unwrap();
    assert_eq!(moj_rep["is_exact_1989_to_2017_partition"], false);
    assert_eq!(moj_rep["continuity_break_year"], 2017);
    let moj_pts = moj_rep["points"].as_array().unwrap();
    assert!(
        moj_pts
            .iter()
            .any(|p| p["valid_year"] == 2010 && p["codd_status"] == "not_askable" && p["value_i64"].is_null())
    );
    assert!(
        moj_pts
            .iter()
            .any(|p| p["valid_year"] == 2017 && p["is_continuity_break_year"] == true)
    );

    // 6. Verify GET /api/lakehouse/geo/point-layers (all layers + specific layer_kind + invalid 400)
    let (st_all, all_bytes) =
        send_raw(&app, Method::GET, "/api/lakehouse/geo/point-layers", None).await;
    assert_eq!(st_all, StatusCode::OK);
    let all_layers: Value = serde_json::from_slice(&all_bytes).unwrap();
    assert_eq!(all_layers["area_proration_prohibited"], true);
    assert_eq!(all_layers["reports"].as_array().unwrap().len(), 1);
    assert_eq!(all_layers["reports"][0]["matched_points_total"], 2);
    assert_eq!(all_layers["reports"][0]["features"][0]["total_points"], 2);

    let (st_one, one_bytes) = send_raw(
        &app,
        Method::GET,
        "/api/lakehouse/geo/point-layers?layer_kind=watershed_basin",
        None,
    )
    .await;
    assert_eq!(st_one, StatusCode::OK);
    let one_layer: Value = serde_json::from_slice(&one_bytes).unwrap();
    assert_eq!(one_layer["layer_kind"], "watershed_basin");
    assert_eq!(one_layer["area_proration_prohibited"], true);
    assert_eq!(one_layer["counts_by_point_kind"]["ana_snisb_dam"], 1);
    assert_eq!(one_layer["counts_by_point_kind"]["senappen_unit"], 1);

    let (st_bad_kind, _) = send_raw(
        &app,
        Method::GET,
        "/api/lakehouse/geo/point-layers?layer_kind=invalid_layer",
        None,
    )
    .await;
    assert_eq!(st_bad_kind, StatusCode::BAD_REQUEST);

    // 7. Verify POST /api/assistant/ask multi-region PublicDocuments (qd:) + anti-cross-mesh
    let send_ask = |body: Value| {
        let app_ref = app.clone();
        let base_url = format!("http://{llm_addr}/v1");
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/assistant/ask")
                .header("content-type", "application/json")
                .header("x-llm-provider", "openai_compatible")
                .header("x-llm-base-url", base_url)
                .header("x-llm-api-key", "local-test-key")
                .body(Body::from(body.to_string()))
                .expect("req");
            let resp = app_ref.oneshot(req).await.expect("oneshot");
            let st = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("bytes");
            let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (st, val)
        }
    };

    // 7a. Cross-mesh rejected with 400
    let (st_cm, _) = send_ask(json!({
        "prompt": "Merenda escolar na região",
        "mesh_id": "ibge_macro_5",
        "region_id": "cir-pe-01"
    }))
    .await;
    assert_eq!(st_cm, StatusCode::BAD_REQUEST);

    let (st_cm2, _) = send_ask(json!({
        "prompt": "Merenda escolar",
        "mesh_id": "ibge_macro_5,sus_cir",
        "region_id": "cir-pe-01"
    }))
    .await;
    assert_eq!(st_cm2, StatusCode::BAD_REQUEST);

    // 7b. Uni-mesh sus_cir + cir-pe-01 resolves Recife+Olinda leaves and queries PublicDocuments (qd:)
    let (st_ok_reg, reg_ask) = send_ask(json!({
        "prompt": "Qual o histórico de merenda escolar em creches na região?",
        "mesh_id": "sus_cir",
        "region_id": "cir-pe-01"
    }))
    .await;
    assert_eq!(st_ok_reg, StatusCode::OK, "multi-region ask failed: {reg_ask}");
    assert_eq!(reg_ask["harness"]["regional_scope"]["mesh_id"], "sus_cir");
    assert_eq!(reg_ask["harness"]["regional_scope"]["region_id"], "cir-pe-01");
    let sources = reg_ask["harness"]["sources_consulted"].as_array().unwrap();
    assert!(
        sources.iter().any(|s| {
            s["ref_id"] == "VEC:qd:2611606:2026-01-15:rec001"
                && s["label"]
                    .as_str()
                    .unwrap_or("")
                    .contains("Registros Administrativos Oficiais / PublicDocuments Multi-Região")
        }),
        "expected Recife qd: hit with non-causal label: {sources:?}"
    );
    assert!(
        sources.iter().any(|s| s["ref_id"] == "VEC:qd:2609600:2026-01-16:oli001"),
        "expected Olinda qd: hit: {sources:?}"
    );
    assert!(
        !sources.iter().any(|s| s["ref_id"] == "VEC:qd:2927408:2026-01-17:ssa001"),
        "Salvador outside cir-pe-01 must NOT leak into regional scope"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
