use std::collections::BTreeMap;

use capiba_store::error::StoreError;
use chrono::{NaiveDate, TimeZone, Utc};

use super::handlers::{insert_fiscal_metrics, resolve_fiscal_surface_state};
use super::sections::{
    find_matching_wiki_section, normalize_wikidata_altitude_m, normalize_wikidata_area_km2,
    resolve_ptwiki_title_candidate,
};
use super::*;

#[test]
fn brazil_timezones_cover_all_four_official_zones() {
    let now = Utc.with_ymd_and_hms(2026, 6, 21, 15, 0, 0).unwrap();

    let noronha = resolve_brazil_timezone("PE", Some("2605459"), -32.42, now);
    assert_eq!(noronha.iana_id, "America/Noronha");
    assert_eq!(noronha.utc_offset_minutes, -120);
    assert_eq!(noronha.local_time_now, "13:00");

    let recife = resolve_brazil_timezone("PE", Some("2611606"), -34.877, now);
    assert_eq!(recife.iana_id, "America/Recife");
    assert_eq!(recife.utc_offset_minutes, -180);
    assert_eq!(recife.local_time_now, "12:00");

    let manaus = resolve_brazil_timezone("AM", Some("1302603"), -60.02, now);
    assert_eq!(manaus.iana_id, "America/Manaus");
    assert_eq!(manaus.utc_offset_minutes, -240);
    assert_eq!(manaus.local_time_now, "11:00");

    let tabatinga = resolve_brazil_timezone("AM", Some("1304062"), -69.94, now);
    assert_eq!(tabatinga.iana_id, "America/Eirunepe");
    assert_eq!(tabatinga.utc_offset_minutes, -300);
    assert_eq!(tabatinga.local_time_now, "10:00");

    let rio_branco = resolve_brazil_timezone("AC", Some("1200401"), -67.82, now);
    assert_eq!(rio_branco.iana_id, "America/Rio_Branco");
    assert_eq!(rio_branco.utc_offset_minutes, -300);
}

#[test]
fn solar_ephemeris_matches_astronomical_expectation_across_latitudes_and_solstices() {
    let now = Utc.with_ymd_and_hms(2026, 6, 21, 15, 0, 0).unwrap();

    // Recife (-8.0476, -34.8770, UTC-3) on Austral Winter Solstice (21/06)
    let rec_jun = compute_solar_ephemeris(
        -8.0476,
        -34.8770,
        -180,
        NaiveDate::from_ymd_opt(2026, 6, 21).unwrap(),
        now,
    );
    assert!(
        (rec_jun.sunrise_minutes - (5.0 * 60.0 + 35.0)).abs() < 12.0,
        "Recife Jun sunrise expected ~05:35, got {}",
        rec_jun.sunrise_local
    );
    assert!(
        (rec_jun.sunset_minutes - (17.0 * 60.0 + 10.0)).abs() < 12.0,
        "Recife Jun sunset expected ~17:10, got {}",
        rec_jun.sunset_local
    );
    assert!(rec_jun.solar_declination_deg > 23.0 && rec_jun.solar_declination_deg < 23.6);
    assert_eq!(rec_jun.season_label, "Inverno Austral");

    // Porto Alegre (-30.0346, -51.2177, UTC-3): large daylight difference between June and December
    let poa_jun = compute_solar_ephemeris(
        -30.0346,
        -51.2177,
        -180,
        NaiveDate::from_ymd_opt(2026, 6, 21).unwrap(),
        now,
    );
    let poa_dec = compute_solar_ephemeris(
        -30.0346,
        -51.2177,
        -180,
        NaiveDate::from_ymd_opt(2026, 12, 21).unwrap(),
        now,
    );
    assert!(
        poa_dec.day_length_minutes > poa_jun.day_length_minutes + 200,
        "Porto Alegre Dec ({}) should have >3h20 more daylight than Jun ({})",
        poa_dec.day_length_minutes,
        poa_jun.day_length_minutes
    );
    assert!(poa_dec.solar_declination_deg < -23.0);
    assert_eq!(poa_dec.season_label, "Verão Austral");
}

#[test]
fn biome_refinement_distinguishes_coastal_pe_from_sertanejo_pe() {
    // Recife (coastal PE) -> Mata Atlântica
    assert_eq!(classify_brazil_biome("PE", -8.0476, -34.8770), "mata-atlantica");
    // Petrolina (sertão PE) -> Caatinga
    assert_eq!(classify_brazil_biome("PE", -9.3891, -40.5027), "caatinga");
    // Corumbá (MS) -> Pantanal
    assert_eq!(classify_brazil_biome("MS", -19.009, -57.653), "pantanal");
    // Bagé (RS) -> Pampa
    assert_eq!(classify_brazil_biome("RS", -31.331, -54.106), "pampa");
}

#[test]
fn wiki_extract_section_parser_extracts_thematic_headings_and_avoids_false_positives() {
    let sample = "Recife é a capital de Pernambuco.\n\n== Etimologia ==\nOrigem da palavra arrecife.\n\n== História ==\n=== Primeiros povos ===\nFundada em 1537 às margens do estuário.\n\n== Geografia ==\n=== Clima ===\nClima tropical litorâneo.\n\n=== Hidrografia ===\nCortada pelos rios Capibaribe e Beberibe.\n\n== Economia ==\n=== Agricultura e pecuária ===\nProdução agropecuária local.\n=== Comércio ===\nPolo comercial.\n\n== Transportes ==\n=== Ferroviários ===\nRamais ferroviários.\n";
    let sections = parse_ptwiki_extract_sections(sample);
    assert!(sections.iter().find(|s| s.heading == "_lead").unwrap().body.contains("capital de Pernambuco"));

    // História must beat Etimologia even when == História == opens directly with === Primeiros povos ===
    let hist = find_matching_wiki_section(&sections, &["historia", "formacao", "origens", "etimologia"]).unwrap();
    assert!(hist.contains("1537"), "expected History rollup, got: {hist}");

    assert!(find_matching_wiki_section(&sections, &["clima"]).unwrap().contains("tropical"));
    assert!(find_matching_wiki_section(&sections, &["hidrograf", "bacia", "rios"]).unwrap().contains("Capibaribe"));

    // "cultura" must NOT match "agricultura e pecuária"
    assert!(
        find_matching_wiki_section(&sections, &["cultura", "patrimonio"]).is_none(),
        "agricultura must not match cultura"
    );
    // "rios" must NOT match "ferroviários"
    assert!(
        find_matching_wiki_section(&sections, &["rios"]).is_none(),
        "ferroviários must not match rios"
    );
    // "economia" must beat "comercio" and inherit subsection text
    let econ = find_matching_wiki_section(&sections, &["economia", "comercio"]).unwrap();
    assert!(econ.contains("agropecuária"), "expected Economia rollup, got: {econ}");
}

#[test]
fn wikidata_rank_and_unit_conversion_and_timezone_zero_lon_guard() {
    // lon = 0.0 (invalid/missing coordinate) must not be classified as Fernando de Noronha
    let zero_lon = resolve_brazil_timezone("SP", None, 0.0, Utc.with_ymd_and_hms(2026, 6, 21, 15, 0, 0).unwrap());
    assert_eq!(zero_lon.iana_id, "America/Sao_Paulo");
    assert_eq!(zero_lon.utc_offset_minutes, -180);

    // Wikidata: deprecated is ignored, preferred beats normal, hectare converts to km^2
    let claims = serde_json::json!({
        "P2046": [
            { "rank": "deprecated", "mainsnak": { "datavalue": { "value": { "amount": "+999999", "unit": "http://www.wikidata.org/entity/Q712226" } } } },
            { "rank": "normal", "mainsnak": { "datavalue": { "value": { "amount": "+500", "unit": "http://www.wikidata.org/entity/Q712226" } } } },
            { "rank": "preferred", "mainsnak": { "datavalue": { "value": { "amount": "+21884", "unit": "http://www.wikidata.org/entity/Q35852" } } } }
        ],
        "P2044": [
            { "rank": "preferred", "mainsnak": { "datavalue": { "value": { "amount": "+0.5", "unit": "http://www.wikidata.org/entity/Q828224" } } } }
        ]
    });
    assert_eq!(normalize_wikidata_area_km2(&claims), Some(218.84));
    assert_eq!(normalize_wikidata_altitude_m(&claims), Some(500.0));
}

#[test]
fn fiscal_error_sets_flag_and_omits_fabricated_zeros() {
    let (fiscal_opt, fiscal_err) = resolve_fiscal_surface_state(
        Err(StoreError::BadRequest(String::from("simulated OLTP failure"))),
        "br-pe-recife",
    );
    assert!(fiscal_err);
    assert!(fiscal_opt.is_none());

    let mut metrics = BTreeMap::new();
    insert_fiscal_metrics(&mut metrics, fiscal_opt.as_ref());
    assert!(
        !metrics.contains_key("contratos_pncp_qtd"),
        "fiscal error must not fabricate contratos_pncp_qtd=0: {metrics:?}"
    );
    assert!(!metrics.contains_key("contratos_pncp_brl"));
    assert!(!metrics.contains_key("loa_autorizado_brl"));
}

#[test]
fn ptwiki_title_candidate_never_uses_bare_city_for_non_capital_homonyms() {
    // Capital homonym in another state (Palmas/PR vs Palmas/TO) must qualify with state name.
    assert_eq!(
        resolve_ptwiki_title_candidate(None, "Palmas", "Paraná", "PR"),
        "Palmas (Paraná)"
    );
    // Actual state capital resolves directly.
    assert_eq!(
        resolve_ptwiki_title_candidate(None, "Palmas", "Tocantins", "TO"),
        "Palmas"
    );
    // Non-capital municipality never falls back to bare name without state.
    assert_eq!(
        resolve_ptwiki_title_candidate(None, "Bonito", "Pernambuco", "PE"),
        "Bonito (Pernambuco)"
    );
    // Explicit Wikidata title is preserved.
    assert_eq!(
        resolve_ptwiki_title_candidate(Some("Bonito (Mato Grosso do Sul)"), "Bonito", "Mato Grosso do Sul", "MS"),
        "Bonito (Mato Grosso do Sul)"
    );
}
