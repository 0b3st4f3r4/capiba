#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_etl::run_offline_fixture;
use serde_json::{Value, json};
use tower::ServiceExt;

fn setup_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "capiba_city_wiki_{tag}_{}_{}",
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

async fn get_json(app: &axum::Router, uri: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    let st = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let val = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    (st, val)
}

#[tokio::test]
async fn city_wiki_serves_three_surfaces_solar_cache_edge_cases_and_js_parity() {
    let tmp = setup_test_dir("surfaces");
    let db_path = tmp.join("brasil.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    let mut state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir.clone(),
        String::from("wiki-test-salt"),
        "wiki-test-seed",
    )
    .expect("state");
    // Isola o teste de chamadas externas de rede
    state.search.online_server_override = Some(false);
    let app = create_router(state);

    // 1. Recife no Solstício de Inverno Austral (21/06/2026)
    let (st, rec_jun) = get_json(&app, "/api/territories/br-pe-recife/wiki?date=2026-06-21").await;
    assert_eq!(st, StatusCode::OK, "recife jun failed: {rec_jun}");
    assert_eq!(rec_jun["city_name"], "Recife");
    assert_eq!(rec_jun["uf"], "PE");
    assert_eq!(rec_jun["ibge_code"], "2611606");
    assert_eq!(rec_jun["coordinates_source"], "territory_centroid");
    assert_eq!(rec_jun["is_capital_fallback"], false);
    assert_eq!(rec_jun["surfaces"]["governance"]["fiscal_data_error"], false);
    assert_eq!(rec_jun["timezone"]["iana_id"], "America/Recife");
    assert_eq!(rec_jun["timezone"]["utc_offset_minutes"], -180);
    assert_eq!(rec_jun["surfaces"]["vital"]["biome_key"], "mata-atlantica");
    assert_eq!(rec_jun["surfaces"]["vital"]["biome_name"], "Mata Atlântica");
    assert_eq!(rec_jun["surfaces"]["vital"]["solar"]["date"], "2026-06-21");
    assert_eq!(
        rec_jun["surfaces"]["vital"]["solar"]["season_label"],
        "Inverno Austral"
    );
    assert!(
        !rec_jun["surfaces"]["vital"]["species"]
            .as_array()
            .expect("species arr")
            .is_empty(),
        "Deve incluir catálogo científico de espécies do bioma"
    );
    assert!(
        !rec_jun["surfaces"]["vital"]["surface_implications"]
            .as_array()
            .expect("vital impl")
            .is_empty()
    );
    assert!(
        !rec_jun["surfaces"]["epistemic"]["surface_implications"]
            .as_array()
            .expect("epi impl")
            .is_empty()
    );
    assert!(
        !rec_jun["surfaces"]["governance"]["surface_implications"]
            .as_array()
            .expect("gov impl")
            .is_empty()
    );

    // 2. Recife no Solstício de Verão Austral (21/12/2026) — dia mais longo que em junho
    let (st, rec_dec) = get_json(&app, "/api/territories/br-pe-recife/wiki?date=2026-12-21").await;
    assert_eq!(st, StatusCode::OK);
    let len_jun = rec_jun["surfaces"]["vital"]["solar"]["day_length_minutes"]
        .as_u64()
        .expect("len jun");
    let len_dec = rec_dec["surfaces"]["vital"]["solar"]["day_length_minutes"]
        .as_u64()
        .expect("len dec");
    assert!(
        len_dec > len_jun + 40,
        "Recife Dez ({len_dec} min) deve ter >40 min mais luz que Jun ({len_jun} min)"
    );

    // 3. Sub-território (RPA 4) herda Recife preservando requested_territory_id
    let (st, rpa_wiki) = get_json(&app, "/api/territories/br-pe-recife-rpa4/wiki").await;
    assert_eq!(st, StatusCode::OK, "rpa4 failed: {rpa_wiki}");
    assert_eq!(rpa_wiki["requested_territory_id"], "br-pe-recife-rpa4");
    assert_eq!(rpa_wiki["municipality_id"], "br-pe-recife");
    assert_eq!(rpa_wiki["city_name"], "Recife");

    // 4. Consulta direta por código IBGE de 7 dígitos:
    // 4a. Município já existente em `territories` (Recife - 2611606) deve resolver para `br-pe-recife` com métricas locais
    let (st, rec_by_ibge) = get_json(&app, "/api/territories/2611606/wiki?date=2026-06-21").await;
    assert_eq!(st, StatusCode::OK, "recife ibge failed: {rec_by_ibge}");
    assert_eq!(rec_by_ibge["municipality_id"], "br-pe-recife");
    assert_eq!(rec_by_ibge["city_name"], "Recife");
    assert!(
        rec_by_ibge["surfaces"]["vital"]["vital_metrics"]["populacao_total"]
            .as_f64()
            .is_some_and(|p| p > 100_000.0),
        "Lookup por IBGE 2611606 deve herdar métricas locais de br-pe-recife: {rec_by_ibge}"
    );
    assert_eq!(
        rec_by_ibge["surfaces"]["epistemic"]["geography"]["source_url"],
        "https://cidades.ibge.gov.br/brasil/pe/recife"
    );
    assert_eq!(
        rec_by_ibge["surfaces"]["epistemic"]["history"]["provenance_tier"],
        "db_official",
        "Modo offline não deve rotular fallback local como official_api"
    );

    // 4b. Município presente apenas no catálogo nacional (São Paulo - 3550308)
    let (st, sp_wiki) = get_json(&app, "/api/territories/3550308/wiki?date=2026-03-20").await;
    assert_eq!(st, StatusCode::OK, "sp ibge failed: {sp_wiki}");
    assert_eq!(sp_wiki["uf"], "SP");
    assert_eq!(sp_wiki["timezone"]["iana_id"], "America/Sao_Paulo");
    assert_eq!(
        sp_wiki["surfaces"]["epistemic"]["geography"]["source_url"],
        "https://cidades.ibge.gov.br/brasil/sp/sao-paulo"
    );

    // 5. Cache persistente em disco:
    // 5a. Cache parcial (ex.: IBGE ok mas Wikipédia falhou) expira após 30 min (auto-recuperação)
    let cache_dir = tmp.join("wiki-cache");
    fs::create_dir_all(&cache_dir).expect("cache dir");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let stale_partial = json!({
        "fetched_at": now_secs.saturating_sub(3600),
        "mesorregiao": "Parcial Antiga",
        "ibge_live": true,
        "wikidata_live": false,
        "wikipedia_live": false,
        "gbif_live": false
    });
    fs::write(
        cache_dir.join("2611606.wiki.json"),
        serde_json::to_vec_pretty(&stale_partial).expect("partial json"),
    )
    .expect("write partial cache");
    let (st, rec_partial_expired) =
        get_json(&app, "/api/territories/br-pe-recife/wiki?date=2026-06-21").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        rec_partial_expired["cache_status"], "offline-scientific-baseline",
        "Cache parcial com >30min deve expirar em vez de ficar preso por 14 dias"
    );

    // 5b. Cache completo (IBGE + Wikipédia) com 1h continua válido por 14 dias
    let cached_payload = json!({
        "fetched_at": now_secs.saturating_sub(3600),
        "mesorregiao": "Metropolitana de Recife",
        "microrregiao": "Recife",
        "regiao_intermediaria": "Recife",
        "regiao_imediata": "Recife",
        "wikidata_qid": "Q48344",
        "ptwiki_title": "Recife",
        "wikipedia_url": "https://pt.wikipedia.org/wiki/Recife",
        "lead_summary": "Recife é a capital do estado de Pernambuco.",
        "altitude_m": 4.0,
        "area_km2": 218.8,
        "foundation_date": "12/03/1537",
        "demonym": "recifense",
        "koppen_label": "As (Tropical Litorâneo)",
        "water_bodies": ["Rio Capibaribe", "Rio Beberibe"],
        "drainage_basins": ["Bacia do Rio Capibaribe"],
        "section_history": "Fundada em 1537 às margens do Capibaribe.",
        "section_geography": "Cortada por rios, canais e pontes.",
        "section_climate": "Clima tropical úmido com chuvas de outono-inverno.",
        "section_vegetation": "Remanescentes de Mata Atlântica e manguezais.",
        "section_hydrography": "Encontro dos rios Capibaribe e Beberibe.",
        "section_geology": "Planície flúvio-marinha e morros da Formação Barreiras.",
        "section_economy": "Polo de serviços, saúde, educação e tecnologia.",
        "section_culture": "Frevo, maracatu e patrimônio histórico.",
        "gbif_species": [],
        "ibge_live": true,
        "wikidata_live": true,
        "wikipedia_live": true,
        "gbif_live": false
    });
    fs::write(
        cache_dir.join("2611606.wiki.json"),
        serde_json::to_vec_pretty(&cached_payload).expect("cache json"),
    )
    .expect("write cache");

    let (st, rec_cached) = get_json(&app, "/api/territories/br-pe-recife/wiki?date=2026-06-21").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rec_cached["cache_status"], "disk-cache");
    assert_eq!(
        rec_cached["surfaces"]["epistemic"]["regional"]["mesorregiao"],
        "Metropolitana de Recife"
    );
    assert_eq!(rec_cached["surfaces"]["epistemic"]["demonym"], "recifense");
    assert_eq!(rec_cached["surfaces"]["vital"]["altitude_m"], 4.0);
    assert!(
        rec_cached["surfaces"]["vital"]["hydrography"]["summary"]
            .as_str()
            .unwrap()
            .contains("Capibaribe")
    );

    // 6. Edge cases: data inválida faz fallback gracioso; território inexistente retorna 404
    let (st, bad_date) = get_json(&app, "/api/territories/br-pe-recife/wiki?date=9999-99-99").await;
    assert_eq!(st, StatusCode::OK, "invalid date should gracefully fallback: {bad_date}");
    assert!(bad_date["surfaces"]["vital"]["solar"]["sunrise_local"].as_str().is_some());

    let (st, _) = get_json(&app, "/api/territories/territorio-inexistente-xyz/wiki").await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 7. Paridade Matemática Rust <-> JS (web/js/solar-ephemeris.js) via Node.js
    let solar_mod_path = web_dir.join("js").join("solar-ephemeris.js");
    let parity_payload = json!({
        "solarModulePath": solar_mod_path.to_string_lossy(),
        "recifeJun": {
            "lat": rec_jun["coordinates"][0],
            "lon": rec_jun["coordinates"][1],
            "tzOffset": rec_jun["timezone"]["utc_offset_minutes"],
            "date": "2026-06-21",
            "expectedSunrise": rec_jun["surfaces"]["vital"]["solar"]["sunrise_local"],
            "expectedNoon": rec_jun["surfaces"]["vital"]["solar"]["solar_noon_local"],
            "expectedSunset": rec_jun["surfaces"]["vital"]["solar"]["sunset_local"],
            "expectedDayLen": rec_jun["surfaces"]["vital"]["solar"]["day_length_minutes"]
        },
        "recifeDec": {
            "lat": rec_dec["coordinates"][0],
            "lon": rec_dec["coordinates"][1],
            "tzOffset": rec_dec["timezone"]["utc_offset_minutes"],
            "date": "2026-12-21",
            "expectedSunrise": rec_dec["surfaces"]["vital"]["solar"]["sunrise_local"],
            "expectedNoon": rec_dec["surfaces"]["vital"]["solar"]["solar_noon_local"],
            "expectedSunset": rec_dec["surfaces"]["vital"]["solar"]["sunset_local"],
            "expectedDayLen": rec_dec["surfaces"]["vital"]["solar"]["day_length_minutes"]
        }
    });
    let payload_path = tmp.join("solar_parity.json");
    fs::write(&payload_path, parity_payload.to_string()).expect("write parity json");

    let node_script = r#"
import assert from "node:assert/strict";
import fs from "node:fs";
import { pathToFileURL } from "node:url";

const input = JSON.parse(fs.readFileSync(process.env.CAPIBA_SOLAR_PARITY_JSON, "utf8"));
const mod = await import(pathToFileURL(input.solarModulePath).href);

for (const tc of [input.recifeJun, input.recifeDec]) {
  const res = mod.computeSolarEphemeris(tc.lat, tc.lon, tc.tzOffset, tc.date, new Date("2026-06-21T15:00:00Z"));
  assert.equal(res.sunrise_local, tc.expectedSunrise, `sunrise mismatch for ${tc.date}`);
  assert.equal(res.solar_noon_local, tc.expectedNoon, `noon mismatch for ${tc.date}`);
  assert.equal(res.sunset_local, tc.expectedSunset, `sunset mismatch for ${tc.date}`);
  assert.equal(res.day_length_minutes, tc.expectedDayLen, `day length mismatch for ${tc.date}`);
  const svg = mod.renderSolarArcSvg(res);
  assert.ok(svg.includes("<svg") && svg.includes(res.sunrise_local) && svg.includes(res.sunset_local));
  assert.ok(!svg.includes("feTurbulence"));
}

// Verifica os 4 fusos oficiais brasileiros + guarda contra lon=0.0 no motor JS offline
assert.equal(mod.resolveBrazilTimezone("PE", "2605459", -32.42).utc_offset_minutes, -120);
assert.equal(mod.resolveBrazilTimezone("PE", "2611606", -34.87).utc_offset_minutes, -180);
assert.equal(mod.resolveBrazilTimezone("AM", "1302603", -60.02).utc_offset_minutes, -240);
assert.equal(mod.resolveBrazilTimezone("AM", "1304062", -69.94).utc_offset_minutes, -300);
assert.equal(mod.resolveBrazilTimezone("AC", "1200401", -67.82).utc_offset_minutes, -300);
assert.equal(mod.resolveBrazilTimezone("SP", "", 0.0).iana_id, "America/Sao_Paulo");

// Verifica rejeição de data calendário impossível (2026-02-31) -> fallback para hoje local
const febBad = mod.computeSolarEphemeris(-8.0476, -34.877, -180, "2026-02-31", new Date("2026-06-21T15:00:00Z"));
assert.equal(febBad.date, "2026-06-21");

// Verifica escape XML seguro em renderSolarArcSvg
const xssSvg = mod.renderSolarArcSvg({ ...febBad, sunrise_local: "<script>alert(1)</script>" });
assert.ok(!xssSvg.includes("<script>"), "renderSolarArcSvg deve escapar markup");

// Verifica paridade 1-a-1 de classifyBrazilBiome com Rust em UFs de ecótono
assert.equal(mod.classifyBrazilBiome("PE", -8.0476, -34.877), "mata-atlantica");
assert.equal(mod.classifyBrazilBiome("PE", -9.3891, -40.5027), "caatinga");
assert.equal(mod.classifyBrazilBiome("TO", -10.2491, -48.3243), "cerrado");
assert.equal(mod.classifyBrazilBiome("MG", -19.9167, -43.9345), "mata-atlantica");
assert.equal(mod.classifyBrazilBiome("MS", -20.4697, -54.6201), "cerrado");
assert.equal(mod.classifyBrazilBiome("MS", -19.009, -57.653), "pantanal");
assert.equal(mod.classifyBrazilBiome("RS", -30.0346, -51.2177), "pampa");
assert.equal(mod.classifyBrazilBiome("RS", -29.168, -51.179), "mata-atlantica");
console.log("SOLAR_PARITY_OK");
"#;

    let out = Command::new("node")
        .arg("--input-type=module")
        .arg("--eval")
        .arg(node_script)
        .env("CAPIBA_SOLAR_PARITY_JSON", &payload_path)
        .output()
        .expect("run node");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("SOLAR_PARITY_OK"),
        "Node solar parity failed:\nstdout: {stdout}\nstderr: {stderr}"
    );

    // 8. Contrato Editorial Cívico + PWA + CSP
    let index_html = fs::read_to_string(web_dir.join("index.html")).expect("index.html");
    assert!(index_html.contains("id=\"city-hero-atmosphere\""));
    assert!(index_html.contains("id=\"city-wiki-section\""));
    assert!(!index_html.contains("style=\""), "index.html não pode conter style= inline");

    let sw_js = fs::read_to_string(web_dir.join("sw.js")).expect("sw.js");
    assert!(sw_js.contains("./js/solar-ephemeris.js"));
    assert!(sw_js.contains("./js/city-wiki.js"));
    assert!(sw_js.contains("pathname.endsWith(\"/wiki\")"));

    let city_wiki_js = fs::read_to_string(web_dir.join("js/city-wiki.js")).expect("city-wiki.js");
    assert!(city_wiki_js.contains("bindRovingTablist"), "Abas da wiki devem suportar navegação por teclado (roving tabindex)");
    assert!(city_wiki_js.contains("wiki-solar-dynamic-body"), "Observatório solar deve atualizar corpo dinâmico sem perder foco");

    for entry in fs::read_dir(web_dir.join("css")).expect("read css") {
        let p = entry.expect("entry").path();
        if p.extension().and_then(|e| e.to_str()) == Some("css") {
            let css = fs::read_to_string(&p).expect("read css file");
            assert!(!css.contains("backdrop-filter"), "{} contém backdrop-filter", p.display());
            assert!(!css.contains("feTurbulence"), "{} contém feTurbulence", p.display());
            assert!(!css.contains("@layer"), "{} contém @layer", p.display());
        }
    }

    assert!(capiba_api::security::CSP_POLICY.contains("img-src 'self' data:;"));
    assert!(capiba_api::security::CSP_POLICY.contains("connect-src 'self';"));

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn city_wiki_rejects_unknown_uf_exposes_capital_fallback_and_surfaces_fiscal_errors() {
    let tmp = setup_test_dir("hardening");
    let db_path = tmp.join("wiki_hardening.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    {
        let conn = capiba_store::db::open_connection(&db_path).expect("open db");
        // Território sem UF determinável (sem metadata.uf, sem parent br-<uf>, sem ibge_code)
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, centroid_lat, centroid_lon, metadata_json, created_at)
             VALUES ('territorio-sem-uf', NULL, 'municipality', 'Sem UF', NULL, -10.0, -50.0, '{}', '2026-01-01T00:00:00Z')",
            [],
        )
        .expect("insert unknown uf territory");
        // Município com UF=BA conhecida, mas sem centróide próprio -> deve marcar is_capital_fallback=true
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, centroid_lat, centroid_lon, metadata_json, created_at)
             VALUES ('br-ba-sem-centroide', NULL, 'municipality', 'Cidade Sem Centróide', NULL, NULL, NULL, '{\"uf\":\"BA\"}', '2026-01-01T00:00:00Z')",
            [],
        )
        .expect("insert missing centroid territory");
    }

    let mut state = AppState::new(
        db_path.clone(),
        static_dir.clone(),
        web_dir.clone(),
        String::from("wiki-hard-salt"),
        "wiki-hard-seed",
    )
    .expect("state");
    state.search.online_server_override = Some(false);
    let app = create_router(state);

    // 1. Território sem UF determinável deve retornar erro explícito (sem fallback silencioso para "PE")
    let (st_no_uf, err_no_uf) = get_json(&app, "/api/territories/territorio-sem-uf/wiki").await;
    assert_eq!(
        st_no_uf,
        StatusCode::BAD_REQUEST,
        "território sem UF não pode assumir PE silenciosamente: {err_no_uf}"
    );

    // 2. Município sem centróide usa fallback da capital da UF, mas marca explicitamente
    let (st_fb, fb_res) = get_json(&app, "/api/territories/br-ba-sem-centroide/wiki").await;
    assert_eq!(st_fb, StatusCode::OK, "missing centroid failed: {fb_res}");
    assert_eq!(fb_res["uf"], "BA");
    assert_eq!(fb_res["coordinates_source"], "uf_capital_fallback");
    assert_eq!(fb_res["is_capital_fallback"], true);
    assert_eq!(fb_res["coordinates"][0], -12.9714);
    assert_eq!(fb_res["coordinates"][1], -38.5014);
    assert_eq!(fb_res["surfaces"]["governance"]["fiscal_data_error"], false);
    assert!(fb_res["surfaces"]["governance"]["fiscal_summary"].is_object());

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[ignore = "Executa chamadas HTTP reais contra IBGE, Wikidata, Wikipédia PT e GBIF"]
async fn live_sovereign_proxy_parses_real_cities_without_false_positives() {
    let tmp = setup_test_dir("live_proxy");
    let db_path = tmp.join("brasil.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    let mut state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("wiki-live-salt"),
        "wiki-live-seed",
    )
    .expect("state");
    state.search.online_server_override = Some(true);
    let app = create_router(state);

    // 1. Recife (2611606): História real (não Etimologia!), Hidrografia Capibaribe, GBIF live, IBGE Mesorregião
    let (st, rec) = get_json(&app, "/api/territories/br-pe-recife/wiki?date=2026-06-21").await;
    assert_eq!(st, StatusCode::OK, "Recife live failed: {rec}");
    assert_eq!(rec["cache_status"], "sovereign-live-cached");
    assert_eq!(
        rec["surfaces"]["epistemic"]["regional"]["mesorregiao"],
        "Metropolitana de Recife"
    );
    let rec_hist = rec["surfaces"]["epistemic"]["history"]["summary"]
        .as_str()
        .unwrap_or("");
    assert!(
        !rec_hist.starts_with("Arrecife é a forma antiga"),
        "Recife history caiu em Etimologia: {rec_hist}"
    );
    assert!(
        rec["surfaces"]["vital"]["species"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["source_label"].as_str().unwrap_or("").contains("GBIF")),
        "Recife deve trazer ocorrências reais GBIF"
    );

    // 2. Segunda chamada deve servir de disk-cache instantaneamente
    let (st, rec2) = get_json(&app, "/api/territories/br-pe-recife/wiki?date=2026-12-21").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rec2["cache_status"], "disk-cache");

    // 3. Corumbá (5003207) se presente no catálogo offline; valida que Cultura NÃO casa "agricultura"
    let (st_cor, cor) = get_json(&app, "/api/territories/5003207/wiki").await;
    if st_cor == StatusCode::OK {
        let cor_cult = cor["surfaces"]["governance"]["culture"]["summary"]
            .as_str()
            .unwrap_or("");
        assert!(
            !cor_cult.contains("estabelecimentos agropecuários"),
            "Corumbá culture casou falsamente 'agricultura': {cor_cult}"
        );
    }

    // 4. Porto Alegre (4314902) / São Paulo (3550308): História real rolada de subseções
    let (st_sp, sp) = get_json(&app, "/api/territories/3550308/wiki").await;
    assert_eq!(st_sp, StatusCode::OK, "SP live failed: {sp}");
    assert_eq!(
        sp["surfaces"]["epistemic"]["history"]["provenance_tier"],
        "community_wiki",
        "São Paulo deve extrair == História == mesmo abrindo direto com subseções: {}",
        sp["surfaces"]["epistemic"]["history"]
    );

    let _ = fs::remove_dir_all(&tmp);
}
