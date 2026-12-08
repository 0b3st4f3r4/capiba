//! External sovereign wiki fetchers and parsers (IBGE Localidades, Wikidata, PT Wikipedia,
//! and GBIF species occurrences), plus cached external wiki orchestration.

use std::collections::HashMap;

use capiba_etl::brazil::BRAZIL_STATES;
use capiba_etl::common::http::percent_encode_query;
use serde_json::Value;

use crate::routes::hero_image::sanitize_cache_key;
use crate::state::AppState;

use super::wiki_helpers::{
    build_wiki_http_client, get_json_opt, is_complete_external_cache, now_epoch_secs,
    read_cached_external, remote_wiki_enabled, round2, wiki_cache_dir, write_cached_external,
};
use super::{
    CachedExternalWikiData, MAX_SECTION_CHARS, ResolvedWikiTerritory, SpeciesEntry,
    WikiExtractSection,
};

fn truncate_clean_text(raw: &str, max_chars: usize) -> Option<String> {
    let cleaned: String = raw
        .replace('\r', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().count() <= max_chars {
        return Some(trimmed.to_owned());
    }
    let slice: String = trimmed.chars().take(max_chars).collect();
    if let Some(last_dot) = slice.rfind(". ")
        && last_dot > max_chars / 2
    {
        return Some(format!("{}.", &slice[..last_dot]));
    }
    Some(format!("{}…", slice.trim_end()))
}

/// Strips simple wikitext/HTML markup and returns a clean paragraph.
pub fn clean_wiki_plain_text(raw: &str, max_chars: usize) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    let decoded = out
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&ndash;", "–")
        .replace("&mdash;", "—");
    truncate_clean_text(&decoded, max_chars)
}

async fn fetch_ibge_regional_hierarchy(
    client: &reqwest::Client,
    ibge_code: &str,
) -> Option<(Option<String>, Option<String>, Option<String>, Option<String>)> {
    if ibge_code.len() != 7 {
        return None;
    }
    let url = format!(
        "https://servicodados.ibge.gov.br/api/v1/localidades/municipios/{ibge_code}"
    );
    let val = get_json_opt(client, &url).await?;
    let micro = val
        .pointer("/microrregiao/nome")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let meso = val
        .pointer("/microrregiao/mesorregiao/nome")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let immediate = val
        .pointer("/regiao-imediata/nome")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let intermediate = val
        .pointer("/regiao-imediata/regiao-intermediaria/nome")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some((meso, micro, intermediate, immediate))
}

#[derive(Default)]
struct WikidataParsed {
    qid: Option<String>,
    ptwiki_title: Option<String>,
    altitude_m: Option<f64>,
    area_km2: Option<f64>,
    foundation_date: Option<String>,
    demonym: Option<String>,
    koppen_label: Option<String>,
    water_bodies: Vec<String>,
    drainage_basins: Vec<String>,
}

fn ordered_wikidata_claims<'a>(claims: &'a Value, prop: &str) -> Vec<&'a Value> {
    let Some(arr) = claims.get(prop).and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut preferred = Vec::new();
    let mut normal = Vec::new();
    for item in arr {
        match item.get("rank").and_then(Value::as_str).unwrap_or("normal") {
            "deprecated" => continue,
            "preferred" => preferred.push(item),
            _ => normal.push(item),
        }
    }
    preferred.extend(normal);
    preferred
}

fn extract_quantity_claim(claims: &Value, prop: &str) -> Option<(f64, Option<String>)> {
    for item in ordered_wikidata_claims(claims, prop) {
        let Some(val) = item.pointer("/mainsnak/datavalue/value") else {
            continue;
        };
        let Some(amt) = val.get("amount").and_then(Value::as_str) else {
            continue;
        };
        if let Ok(parsed) = amt.trim_start_matches('+').parse::<f64>() {
            let unit_qid = val
                .get("unit")
                .and_then(Value::as_str)
                .and_then(|u| u.rsplit('/').next())
                .filter(|u| u.starts_with('Q'))
                .map(str::to_owned);
            return Some((parsed, unit_qid));
        }
    }
    None
}

pub(super) fn normalize_wikidata_altitude_m(claims: &Value) -> Option<f64> {
    let (val, unit) = extract_quantity_claim(claims, "P2044")?;
    let meters = match unit.as_deref() {
        Some("Q828224") => val * 1000.0, // kilometer
        Some("Q174728") => val / 100.0,  // centimeter
        Some("Q3710") => val * 0.3048,   // foot
        _ => val,                        // meter (Q11573) or default
    };
    Some(round2(meters))
}

pub(super) fn normalize_wikidata_area_km2(claims: &Value) -> Option<f64> {
    let (val, unit) = extract_quantity_claim(claims, "P2046")?;
    let km2 = match unit.as_deref() {
        Some("Q35852") => val / 100.0,         // hectare -> km^2
        Some("Q25343") => val / 1_000_000.0,   // square meter -> km^2
        Some("Q232291") => val * 2.589_988_11, // square mile -> km^2
        _ => val,                              // km^2 (Q712226) or default
    };
    Some(round2(km2))
}

fn extract_entity_ids_claim(claims: &Value, prop: &str, limit: usize) -> Vec<String> {
    let mut ids = Vec::new();
    for item in ordered_wikidata_claims(claims, prop) {
        if ids.len() >= limit {
            break;
        }
        if let Some(id) = item
            .pointer("/mainsnak/datavalue/value/id")
            .and_then(Value::as_str)
            && !ids.iter().any(|existing| existing == id)
        {
            ids.push(id.to_owned());
        }
    }
    ids
}

fn format_wikidata_time(raw: &str) -> Option<String> {
    // Typical format: "+1537-03-12T00:00:00Z" or "+1897-12-12T00:00:00Z"
    let cleaned = raw.trim().trim_start_matches('+');
    let date_part = cleaned.split('T').next()?;
    let parts: Vec<&str> = date_part.split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let year = parts[0].trim_start_matches('0');
    if year.is_empty() {
        return None;
    }
    let month = parts[1];
    let day = parts[2];
    if month == "00" || day == "00" {
        Some(year.to_owned())
    } else {
        Some(format!("{day}/{month}/{year}"))
    }
}

async fn fetch_wikidata_city_facts(
    client: &reqwest::Client,
    ibge_code: &str,
) -> Option<WikidataParsed> {
    if ibge_code.len() != 7 {
        return None;
    }
    let encoded_stmt = percent_encode_query(&format!("haswbstatement:P1585={ibge_code}"));
    let search_url = format!(
        "https://www.wikidata.org/w/api.php?action=query&list=search&srsearch={encoded_stmt}&format=json&srlimit=1"
    );
    let search_val = get_json_opt(client, &search_url).await?;
    let qid = search_val
        .pointer("/query/search/0/title")
        .and_then(Value::as_str)?
        .to_owned();

    let ent_url = format!(
        "https://www.wikidata.org/w/api.php?action=wbgetentities&ids={}&props=claims|sitelinks&sitefilter=ptwiki&format=json",
        percent_encode_query(&qid)
    );
    let ent_val = get_json_opt(client, &ent_url).await?;
    let entity = ent_val.get("entities")?.get(&qid)?;
    let claims = entity.get("claims");

    let mut out = WikidataParsed {
        qid: Some(qid),
        ptwiki_title: entity
            .pointer("/sitelinks/ptwiki/title")
            .and_then(Value::as_str)
            .map(str::to_owned),
        ..Default::default()
    };

    if let Some(c) = claims {
        out.altitude_m = normalize_wikidata_altitude_m(c);
        out.area_km2 = normalize_wikidata_area_km2(c);
        out.foundation_date = ordered_wikidata_claims(c, "P571")
            .into_iter()
            .find_map(|item| {
                item.pointer("/mainsnak/datavalue/value/time")
                    .and_then(Value::as_str)
                    .and_then(format_wikidata_time)
            });

        for item in ordered_wikidata_claims(c, "P1549") {
            let lang = item
                .pointer("/mainsnak/datavalue/value/language")
                .and_then(Value::as_str)
                .unwrap_or("");
            if (lang == "pt" || lang == "pt-br")
                && let Some(txt) = item
                    .pointer("/mainsnak/datavalue/value/text")
                    .and_then(Value::as_str)
            {
                out.demonym = Some(txt.to_owned());
                break;
            }
        }

        let koppen_ids = extract_entity_ids_claim(c, "P2564", 1);
        let water_ids = extract_entity_ids_claim(c, "P206", 5);
        let basin_ids = extract_entity_ids_claim(c, "P4614", 3);

        let mut all_ids = Vec::new();
        for id in koppen_ids
            .iter()
            .chain(water_ids.iter())
            .chain(basin_ids.iter())
        {
            if !all_ids.contains(id) {
                all_ids.push(id.clone());
            }
        }

        if !all_ids.is_empty() {
            let joined = all_ids.join("|");
            let labels_url = format!(
                "https://www.wikidata.org/w/api.php?action=wbgetentities&ids={}&props=labels&languages=pt|en&format=json",
                percent_encode_query(&joined)
            );
            if let Some(lv) = get_json_opt(client, &labels_url).await
                && let Some(ents) = lv.get("entities").and_then(Value::as_object)
            {
                let label_of = |qid_ref: &str| -> Option<String> {
                    let e = ents.get(qid_ref)?;
                    e.pointer("/labels/pt/value")
                        .or_else(|| e.pointer("/labels/en/value"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                };
                if let Some(kid) = koppen_ids.first() {
                    out.koppen_label = label_of(kid);
                }
                for wid in &water_ids {
                    if let Some(lbl) = label_of(wid) {
                        out.water_bodies.push(lbl);
                    }
                }
                for bid in &basin_ids {
                    if let Some(lbl) = label_of(bid) {
                        out.drainage_basins.push(lbl);
                    }
                }
            }
        }
    }

    Some(out)
}

#[derive(Default)]
struct WikipediaSectionsParsed {
    url: Option<String>,
    lead: Option<String>,
    history: Option<String>,
    geography: Option<String>,
    climate: Option<String>,
    vegetation: Option<String>,
    hydrography: Option<String>,
    geology: Option<String>,
    economy: Option<String>,
    culture: Option<String>,
}

fn parse_wiki_heading_line(trimmed: &str) -> Option<(u8, String)> {
    let lead_eq = trimmed.bytes().take_while(|&b| b == b'=').count();
    let trail_eq = trimmed.bytes().rev().take_while(|&b| b == b'=').count();
    let level = lead_eq.min(trail_eq);
    if level < 2 || trimmed.len() <= level * 2 {
        return None;
    }
    let inner = trimmed[level..trimmed.len() - level].trim();
    if inner.is_empty() {
        return None;
    }
    Some((level.min(6) as u8, inner.to_lowercase()))
}

/// Extracts thematic sections from Portuguese Wikipedia in document order (`explaintext=1`),
/// rolling child subsections up into the level-2 chapter when the main section opens directly
/// with subsections (e.g., `== História ==` followed by `=== Primeiros povos ===`).
pub fn parse_ptwiki_extract_sections(extract: &str) -> Vec<WikiExtractSection> {
    let mut sections: Vec<WikiExtractSection> = Vec::new();
    let mut cur_level: u8 = 0;
    let mut cur_heading = String::from("_lead");
    let mut buf = String::new();
    let mut active_l2_idx: Option<usize> = None;

    let flush_current = |sections: &mut Vec<WikiExtractSection>,
                         active_l2_idx: &mut Option<usize>,
                         level: u8,
                         heading: &str,
                         buf: &mut String| {
        let body = buf.trim().to_owned();
        buf.clear();
        if level == 0 {
            if !body.is_empty() {
                sections.push(WikiExtractSection {
                    level: 0,
                    heading: heading.to_owned(),
                    body,
                });
            }
            return;
        }
        if level == 2 {
            let idx = sections.len();
            sections.push(WikiExtractSection {
                level: 2,
                heading: heading.to_owned(),
                body,
            });
            *active_l2_idx = Some(idx);
            return;
        }
        // Subsection (level >= 3): keep as its own section AND append to parent level-2 section
        // if it still has little or no direct body text.
        if !body.is_empty() {
            if let Some(p_idx) = *active_l2_idx
                && let Some(parent) = sections.get_mut(p_idx)
                && parent.body.chars().count() < MAX_SECTION_CHARS * 2
            {
                if !parent.body.is_empty() {
                    parent.body.push(' ');
                }
                parent.body.push_str(&body);
            }
            sections.push(WikiExtractSection {
                level,
                heading: heading.to_owned(),
                body,
            });
        }
    };

    for line in extract.lines() {
        let trimmed = line.trim();
        if let Some((lvl, heading)) = parse_wiki_heading_line(trimmed) {
            flush_current(
                &mut sections,
                &mut active_l2_idx,
                cur_level,
                &cur_heading,
                &mut buf,
            );
            cur_level = lvl;
            cur_heading = heading;
        } else if !trimmed.is_empty() {
            if !buf.is_empty() {
                buf.push(' ');
            }
            buf.push_str(trimmed);
        }
    }
    flush_current(
        &mut sections,
        &mut active_l2_idx,
        cur_level,
        &cur_heading,
        &mut buf,
    );

    sections.retain(|s| !s.body.trim().is_empty());
    sections
}

fn heading_matches_keyword(norm_heading: &str, kw: &str) -> bool {
    if kw.contains(' ') {
        let padded_h = format!(" {norm_heading} ");
        let padded_k = format!(" {kw} ");
        return padded_h.contains(&padded_k);
    }
    // Short words that would trigger prefix/substring false positives ("rios" in "ferroviarios", "solo" in "solucao")
    let exact_only = matches!(kw, "rio" | "rios" | "pib" | "solo" | "solos");
    norm_heading
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .any(|word| {
            if exact_only {
                word == kw
            } else {
                word.starts_with(kw)
            }
        })
}

pub(super) fn find_matching_wiki_section(
    sections: &[WikiExtractSection],
    keywords: &[&str],
) -> Option<String> {
    // Respects explicit keyword priority (prevents "etimologia" or "comercio" from beating
    // "historia" / "economia", and avoids false positives like "agricultura" matching "cultura").
    for &kw in keywords {
        for sec in sections {
            if sec.heading == "_lead" {
                continue;
            }
            let norm = capiba_core::cpf::normalize_pt_ascii(&sec.heading);
            if heading_matches_keyword(&norm, kw)
                && let Some(clean) = truncate_clean_text(&sec.body, MAX_SECTION_CHARS)
            {
                return Some(clean);
            }
        }
    }
    None
}

async fn fetch_ptwiki_sections(
    client: &reqwest::Client,
    title: &str,
) -> Option<WikipediaSectionsParsed> {
    let encoded_title = percent_encode_query(title);
    let url = format!(
        "https://pt.wikipedia.org/w/api.php?action=query&titles={encoded_title}&redirects=1&prop=extracts|info&inprop=url&explaintext=1&format=json"
    );
    let val = get_json_opt(client, &url).await?;
    let pages = val.pointer("/query/pages")?.as_object()?;
    let page = pages.values().next()?;
    if page.get("missing").is_some() {
        return None;
    }
    let extract = page.get("extract").and_then(Value::as_str)?;
    let fullurl = page
        .get("fullurl")
        .and_then(Value::as_str)
        .filter(|u| u.starts_with("https://"))
        .map(str::to_owned);

    let sections = parse_ptwiki_extract_sections(extract);
    let lead = sections
        .iter()
        .find(|s| s.heading == "_lead")
        .and_then(|s| truncate_clean_text(&s.body, 720));

    Some(WikipediaSectionsParsed {
        url: fullurl,
        lead,
        history: find_matching_wiki_section(&sections, &["historia", "formacao", "origens", "etimologia"]),
        geography: find_matching_wiki_section(&sections, &["geografia", "localizacao", "subdivis"]),
        climate: find_matching_wiki_section(&sections, &["clima"]),
        vegetation: find_matching_wiki_section(
            &sections,
            &["vegetac", "flora", "biodiversidade", "ecologia", "meio ambiente", "parques"],
        ),
        hydrography: find_matching_wiki_section(&sections, &["hidrograf", "bacia", "rios", "rio"]),
        geology: find_matching_wiki_section(&sections, &["geolog", "relevo", "geomorfolog", "solos", "solo"]),
        economy: find_matching_wiki_section(&sections, &["economia", "pib", "industria", "comercio", "turismo"]),
        culture: find_matching_wiki_section(&sections, &["cultura", "patrimonio", "festas", "musica", "arte", "esporte"]),
    })
}

fn translate_gbif_group(kingdom: &str, class_name: &str) -> &'static str {
    match class_name {
        "Aves" => "Ave",
        "Mammalia" => "Mamífero",
        "Reptilia" => "Réptil",
        "Amphibia" => "Anfíbio",
        "Insecta" => "Inseto",
        "Actinopterygii" | "Teleostei" => "Peixe",
        "Malacostraca" => "Crustáceo",
        "Magnoliopsida" | "Liliopsida" | "Pinopsida" | "Polypodiopsida" => "Flora / Planta",
        _ => match kingdom {
            "Plantae" => "Flora",
            "Animalia" => "Fauna",
            "Fungi" => "Fungo",
            _ => "Biodiversidade",
        },
    }
}

async fn fetch_gbif_species_near(
    client: &reqwest::Client,
    lat: f64,
    lon: f64,
) -> Option<Vec<SpeciesEntry>> {
    let lat_min = (lat - 0.16).clamp(-35.0, 6.0);
    let lat_max = (lat + 0.16).clamp(-35.0, 6.0);
    let lon_min = (lon - 0.16).clamp(-75.0, -32.0);
    let lon_max = (lon + 0.16).clamp(-75.0, -32.0);
    let url = format!(
        "https://api.gbif.org/v1/occurrence/search?country=BR&hasCoordinate=true&decimalLatitude={lat_min:.3},{lat_max:.3}&decimalLongitude={lon_min:.3},{lon_max:.3}&limit=45"
    );
    let val = get_json_opt(client, &url).await?;
    let results = val.get("results")?.as_array()?;

    struct GbifAgg {
        count: u64,
        kingdom: String,
        class_name: String,
        taxon_key: Option<u64>,
        vernacular: Option<String>,
    }

    let mut counts: HashMap<String, GbifAgg> = HashMap::new();
    for rec in results {
        let Some(sci) = rec
            .get("species")
            .or_else(|| rec.get("scientificName"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let kingdom = rec
            .get("kingdom")
            .and_then(Value::as_str)
            .unwrap_or("Biota")
            .to_owned();
        let class_name = rec
            .get("class")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let taxon_key = rec
            .get("speciesKey")
            .or_else(|| rec.get("taxonKey"))
            .and_then(Value::as_u64);
        let vernacular = rec
            .get("vernacularName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let entry = counts.entry(sci.to_owned()).or_insert(GbifAgg {
            count: 0,
            kingdom,
            class_name,
            taxon_key,
            vernacular: vernacular.clone(),
        });
        entry.count += 1;
        if entry.vernacular.is_none() && vernacular.is_some() {
            entry.vernacular = vernacular;
        }
    }

    let mut sorted: Vec<_> = counts.into_iter().collect();
    sorted.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));

    let mut out = Vec::new();
    for (sci, agg) in sorted.into_iter().take(8) {
        let group = translate_gbif_group(&agg.kingdom, &agg.class_name);
        let url = agg.taxon_key.map(|k| format!("https://www.gbif.org/species/{k}"));
        out.push(SpeciesEntry {
            scientific_name: sci,
            common_name: agg.vernacular,
            group_label: String::from(group),
            kingdom: agg.kingdom,
            ecological_role: format!(
                "Registro georreferenciado no território ({} ocorrência(s) na amostra GBIF)",
                agg.count
            ),
            conservation_status: None,
            observation_count: Some(agg.count),
            source_label: String::from("GBIF · Ocorrências Georreferenciadas"),
            source_url: url,
        });
    }
    Some(out)
}

pub(super) fn resolve_ptwiki_title_candidate(
    wd_ptwiki_title: Option<&str>,
    city_name: &str,
    state_name: &str,
    uf: &str,
) -> String {
    if let Some(explicit) = wd_ptwiki_title.map(str::trim).filter(|s| !s.is_empty()) {
        return explicit.to_owned();
    }
    if BRAZIL_STATES.iter().any(|s| {
        s.uf.eq_ignore_ascii_case(uf.trim()) && s.capital.eq_ignore_ascii_case(city_name.trim())
    }) {
        city_name.trim().to_owned()
    } else {
        format!("{} ({})", city_name.trim(), state_name.trim())
    }
}

pub(super) async fn load_or_fetch_external_wiki(
    state: &AppState,
    info: &ResolvedWikiTerritory,
) -> (CachedExternalWikiData, &'static str) {
    let cache_dir = wiki_cache_dir(state);
    let cache_key = info
        .ibge_code
        .as_deref()
        .and_then(sanitize_cache_key)
        .or_else(|| sanitize_cache_key(&info.municipality_id))
        .unwrap_or_else(|| String::from("unknown"));

    let cached_initial = {
        let dir_c = cache_dir.clone();
        let key_c = cache_key.clone();
        tokio::task::spawn_blocking(move || read_cached_external(&dir_c, &key_c))
            .await
            .ok()
            .flatten()
    };
    if let Some(cached) = cached_initial {
        return (cached, "disk-cache");
    }

    if !remote_wiki_enabled(state) {
        return (CachedExternalWikiData::default(), "offline-scientific-baseline");
    }

    let lock = state.wiki_fetch_locks.lock_for(&cache_key);
    let _guard = lock.lock().await;
    let cached_recheck = {
        let dir_c = cache_dir.clone();
        let key_c = cache_key.clone();
        tokio::task::spawn_blocking(move || read_cached_external(&dir_c, &key_c))
            .await
            .ok()
            .flatten()
    };
    if let Some(cached) = cached_recheck {
        return (cached, "disk-cache");
    }

    let Ok(client) = build_wiki_http_client(7, &state.runtime_flags.extra_ca_cert_paths) else {
        return (CachedExternalWikiData::default(), "offline-scientific-baseline");
    };

    let ibge = info.ibge_code.as_deref().unwrap_or("");
    let (ibge_res, wd_res, gbif_res) = if info.is_capital_fallback {
        let (ibge_res, wd_res) = tokio::join!(
            fetch_ibge_regional_hierarchy(&client, ibge),
            fetch_wikidata_city_facts(&client, ibge),
        );
        (ibge_res, wd_res, None)
    } else {
        tokio::join!(
            fetch_ibge_regional_hierarchy(&client, ibge),
            fetch_wikidata_city_facts(&client, ibge),
            fetch_gbif_species_near(&client, info.lat, info.lon),
        )
    };

    let ptwiki_title = resolve_ptwiki_title_candidate(
        wd_res.as_ref().and_then(|w| w.ptwiki_title.as_deref()),
        &info.city_name,
        &info.state_name,
        &info.uf,
    );

    let wiki_res = fetch_ptwiki_sections(&client, &ptwiki_title).await;

    let mut data = CachedExternalWikiData {
        fetched_at: now_epoch_secs(),
        ..Default::default()
    };

    if let Some((meso, micro, inter, immed)) = ibge_res {
        data.mesorregiao = meso;
        data.microrregiao = micro;
        data.intermediate_region = inter;
        data.immediate_region = immed;
        data.ibge_live = true;
    }

    if let Some(wd) = wd_res {
        data.wikidata_qid = wd.qid;
        data.ptwiki_title = wd.ptwiki_title;
        data.altitude_m = wd.altitude_m;
        data.area_km2 = wd.area_km2;
        data.foundation_date = wd.foundation_date;
        data.demonym = wd.demonym;
        data.koppen_label = wd.koppen_label;
        data.water_bodies = wd.water_bodies;
        data.drainage_basins = wd.drainage_basins;
        data.wikidata_live = true;
    }

    if let Some(wk) = wiki_res {
        data.wikipedia_url = wk.url;
        data.lead_summary = wk.lead;
        data.section_history = wk.history;
        data.section_geography = wk.geography;
        data.section_climate = wk.climate;
        data.section_vegetation = wk.vegetation;
        data.section_hydrography = wk.hydrography;
        data.section_geology = wk.geology;
        data.section_economy = wk.economy;
        data.section_culture = wk.culture;
        data.wikipedia_live = true;
    }

    if let Some(sp) = gbif_res
        && !sp.is_empty()
    {
        data.gbif_species = sp;
        data.gbif_live = true;
    }

    let status = if data.ibge_live || data.wikidata_live || data.wikipedia_live || data.gbif_live {
        let is_complete = is_complete_external_cache(&data);
        let data_for_disk = data.clone();
        let _ = tokio::task::spawn_blocking(move || {
            write_cached_external(&cache_dir, &cache_key, &data_for_disk);
        })
        .await;
        if is_complete {
            "sovereign-live-cached"
        } else {
            "sovereign-partial-cached"
        }
    } else {
        "offline-scientific-baseline"
    };

    (data, status)
}
