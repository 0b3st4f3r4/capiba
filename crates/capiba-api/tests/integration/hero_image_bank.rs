#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_etl::run_offline_fixture;
use serde_json::{Value, json};
use tower::ServiceExt;

const TINY_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
    0x42, 0x60, 0x82,
];

fn setup_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "capiba_hero_bank_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[tokio::test]
async fn local_curated_city_hero_image_serves_meta_and_bytes_with_fallback() {
    let tmp = setup_test_dir("curated");
    let db_path = tmp.join("brasil.db");
    let static_dir = tmp.join("static");
    let web_dir = tmp.join("web");
    let cities_dir = web_dir.join("assets").join("hero").join("cities");
    fs::create_dir_all(&cities_dir).expect("cities dir");

    run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    fs::write(cities_dir.join("2611606.png"), TINY_PNG).expect("write curated png");
    let manifest = json!({
        "version": 1,
        "cities": {
            "2611606": {
                "file": "cities/2611606.png",
                "credit": "Acervo Editorial Capiba · Recife",
                "license": "CC BY 4.0",
                "width": 960,
                "height": 640
            }
        }
    });
    fs::write(
        web_dir.join("assets").join("hero").join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).expect("manifest json"),
    )
    .expect("write manifest");

    let mut state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("hero-test-salt"),
        "hero-test-seed",
    )
    .expect("state");
    // Isola o teste de chamadas de rede externas
    state.search.online_server_override = Some(false);
    let app = create_router(state);

    // 1. Curated municipality metadata (Recife - IBGE 2611606)
    let meta_req = Request::builder()
        .method(Method::GET)
        .uri("/api/territories/br-pe-recife/hero-image/meta")
        .body(Body::empty())
        .expect("req");
    let meta_resp = app.clone().oneshot(meta_req).await.expect("meta resp");
    assert_eq!(meta_resp.status(), StatusCode::OK);
    let meta_bytes = axum::body::to_bytes(meta_resp.into_body(), usize::MAX)
        .await
        .expect("meta bytes");
    let meta: Value = serde_json::from_slice(&meta_bytes).expect("meta json");
    assert_eq!(meta["available"], true);
    assert_eq!(meta["source"], "local-curated");
    assert_eq!(meta["ibge_code"], "2611606");
    assert_eq!(meta["credit"], "Acervo Editorial Capiba · Recife");
    assert_eq!(meta["license"], "CC BY 4.0");
    assert_eq!(meta["image_url"], "/api/territories/br-pe-recife/hero-image");

    // 2. Sub-territory (Recife RPA/neighborhood) automatically inherits parent municipality photo
    let sub_meta_req = Request::builder()
        .method(Method::GET)
        .uri("/api/territories/br-pe-recife-rpa4/hero-image/meta")
        .body(Body::empty())
        .expect("sub req");
    let sub_meta_resp = app
        .clone()
        .oneshot(sub_meta_req)
        .await
        .expect("sub meta resp");
    assert_eq!(sub_meta_resp.status(), StatusCode::OK);
    let sub_meta_bytes = axum::body::to_bytes(sub_meta_resp.into_body(), usize::MAX)
        .await
        .expect("sub meta bytes");
    let sub_meta: Value = serde_json::from_slice(&sub_meta_bytes).expect("sub meta json");
    assert_eq!(sub_meta["available"], true);
    assert_eq!(sub_meta["source"], "local-curated");
    assert_eq!(sub_meta["city_name"], "Recife");

    // 3. Binary served from same origin with correct Content-Type
    let img_req = Request::builder()
        .method(Method::GET)
        .uri("/api/territories/br-pe-recife/hero-image")
        .body(Body::empty())
        .expect("img req");
    let img_resp = app.clone().oneshot(img_req).await.expect("img resp");
    assert_eq!(img_resp.status(), StatusCode::OK);
    assert_eq!(
        img_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    assert_eq!(
        img_resp
            .headers()
            .get("x-capiba-hero-source")
            .and_then(|v| v.to_str().ok()),
        Some("local-curated")
    );
    let img_bytes = axum::body::to_bytes(img_resp.into_body(), usize::MAX)
        .await
        .expect("img bytes");
    assert_eq!(&img_bytes[..], TINY_PNG);

    // 4. City without local image and remote fetch disabled -> clean biome fallback (200 meta / 404 img)
    let miss_meta_req = Request::builder()
        .method(Method::GET)
        .uri("/api/territories/3550308/hero-image/meta")
        .body(Body::empty())
        .expect("sp meta req");
    let miss_meta_resp = app
        .clone()
        .oneshot(miss_meta_req)
        .await
        .expect("sp meta resp");
    assert_eq!(miss_meta_resp.status(), StatusCode::OK);
    let miss_meta_bytes = axum::body::to_bytes(miss_meta_resp.into_body(), usize::MAX)
        .await
        .expect("sp meta bytes");
    let miss_meta: Value = serde_json::from_slice(&miss_meta_bytes).expect("sp meta json");
    assert_eq!(miss_meta["available"], false);
    assert_eq!(miss_meta["source"], "biome-fallback");
    assert!(miss_meta["image_url"].is_null());

    let miss_img_req = Request::builder()
        .method(Method::GET)
        .uri("/api/territories/3550308/hero-image")
        .body(Body::empty())
        .expect("sp img req");
    let miss_img_resp = app.clone().oneshot(miss_img_req).await.expect("sp img resp");
    assert_eq!(miss_img_resp.status(), StatusCode::NOT_FOUND);

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn repository_curated_hero_manifest_covers_all_27_capitals_and_ufs_offline() {
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
    let hero_dir = web_dir.join("assets").join("hero");
    let manifest_raw = fs::read_to_string(hero_dir.join("manifest.json")).expect("read manifest");
    let manifest: Value = serde_json::from_str(&manifest_raw).expect("parse manifest");

    let cities = manifest["cities"].as_object().expect("cities object");
    let ufs = manifest["ufs"].as_object().expect("ufs object");
    assert_eq!(cities.len(), 27, "Esperadas 27 capitais em cities");
    assert_eq!(ufs.len(), 27, "Esperadas 27 UFs em ufs");

    for (code, entry) in cities {
        let rel = entry["file"].as_str().expect("file path");
        let path = hero_dir.join(rel);
        assert!(path.is_file(), "Arquivo ausente para {code}: {}", path.display());
        let bytes = fs::read(&path).expect("read hero asset");
        assert!(
            capiba_api::routes::hero_image::detect_image_content_type(&bytes).is_some(),
            "Magic bytes inválidos em {}",
            path.display()
        );
        assert!(
            !entry["credit"].as_str().unwrap_or("").trim().is_empty(),
            "Crédito ausente para {code}"
        );
    }

    // Validates 100% offline resolution via HTTP endpoint using real web/ for Palmas/TO and Recife/PE
    let tmp = setup_test_dir("repo_27_ufs");
    let db_path = tmp.join("brasil.db");
    let static_dir = tmp.join("static");
    run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    let mut state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("hero-27-salt"),
        "hero-27-seed",
    )
    .expect("state");
    state.search.online_server_override = Some(false);
    let app = create_router(state);

    for tid in ["br-pe-recife", "1721000"] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/api/territories/{tid}/hero-image/meta"))
            .body(Body::empty())
            .expect("req");
        let resp = app.clone().oneshot(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("bytes");
        let meta: Value = serde_json::from_slice(&body).expect("meta");
        assert_eq!(meta["available"], true, "tid={tid} meta={meta}");
        assert_eq!(meta["source"], "local-curated");
    }

    let _ = fs::remove_dir_all(&tmp);
}
