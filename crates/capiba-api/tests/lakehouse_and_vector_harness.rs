#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::harness::{build_territory_evidence_bundle, enrich_bundle_with_vector_lakehouse};
use capiba_api::{AppState, create_router};
use capiba_core::sha256::sha256_hex;
use capiba_etl::run_offline_fixture;
use capiba_lakehouse::bronze::BronzeCasPort;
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

    // Injeta sócio compartilhado + homonímia nominal com mandato real para validar CSR via SQLite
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

    // 1. Popula Bronze CAS, Iceberg Prata/Ouro, PMTiles e Vetor Híbrido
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
                absorbed: false,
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
    let mut bundle_hit = {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        build_territory_evidence_bundle(&conn, Some("br-pe-recife"), None, None, None)
            .expect("bundle")
    };
    enrich_bundle_with_vector_lakehouse(
        &mut bundle_hit,
        "merenda escolar creches recife",
        &state.lakehouse.vector,
        state.embedder.as_ref(),
    )
    .await;
    assert!(bundle_hit.valid_ref_ids.contains("VEC:DO:2026-01"));
    assert!(bundle_hit.evidence_hashes.iter().any(|h| h.starts_with("vec:v1:")));

    let mut bundle_miss = {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        build_territory_evidence_bundle(&conn, Some("br-pe-recife"), None, None, None)
            .expect("bundle")
    };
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

    // 5. GET /api/tiles/br.pmtiles com HTTP 206 Partial Content e 416 fora dos limites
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

    let _ = std::fs::remove_dir_all(&tmp);
}
