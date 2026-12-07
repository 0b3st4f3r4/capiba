//! HTTP handler for `GET /api/territories/{territory_id}/wiki` and surface assembly.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use capiba_store::ports::TerritoryFiscalSummaryOut;
use chrono::{NaiveDate, Utc};
use serde_json::Value;

use crate::error::ApiResult;
use crate::state::AppState;

use super::sections::load_or_fetch_external_wiki;
use super::wiki_helpers::{
    biome_scientific_profile, classify_brazil_biome, compute_solar_ephemeris,
    regional_climate_baseline, regional_geology_baseline, regional_hydrography_baseline,
    resolve_brazil_timezone, resolve_wiki_territory, round2, round4,
};
use super::{
    CityWikiQuery, CityWikiResponse, CityWikiSurfaces, MAX_SPECIES_RESULTS, RegionalHierarchy,
    SpeciesEntry, SurfaceEpistemicWiki, SurfaceGovernanceWiki, SurfaceVitalWiki,
    WikiNarrativeSection, WikiSourceRef,
};

pub(super) fn resolve_fiscal_surface_state(
    res: capiba_store::error::StoreResult<TerritoryFiscalSummaryOut>,
    db_mun_id: &str,
) -> (Option<TerritoryFiscalSummaryOut>, bool) {
    match res {
        Ok(f) => (Some(f), false),
        Err(err) => {
            tracing::warn!(
                territory_id = %db_mun_id,
                error = %err,
                "Failed to query PNCP/LOA fiscal summary in territory encyclopedia"
            );
            (None, true)
        }
    }
}

pub(super) fn insert_fiscal_metrics(
    economic_and_fiscal_metrics: &mut BTreeMap<String, Value>,
    fiscal_opt: Option<&TerritoryFiscalSummaryOut>,
) {
    if let Some(fiscal) = fiscal_opt {
        if fiscal.loa_auth_brl > 0.0 {
            economic_and_fiscal_metrics.insert(
                String::from("loa_autorizado_brl"),
                Value::from(round2(fiscal.loa_auth_brl)),
            );
            economic_and_fiscal_metrics.insert(
                String::from("loa_pago_brl"),
                Value::from(round2(fiscal.loa_paid_brl)),
            );
            economic_and_fiscal_metrics.insert(
                String::from("loa_execucao_pct"),
                Value::from(round2((fiscal.loa_paid_brl / fiscal.loa_auth_brl) * 100.0)),
            );
        }
        economic_and_fiscal_metrics.insert(
            String::from("contratos_pncp_qtd"),
            Value::from(fiscal.contracts_count),
        );
        if fiscal.contracts_brl > 0.0 {
            economic_and_fiscal_metrics.insert(
                String::from("contratos_pncp_brl"),
                Value::from(round2(fiscal.contracts_brl)),
            );
        }
    }
}

/// HTTP handler `GET /api/territories/{territory_id}/wiki?date=YYYY-MM-DD`.
pub async fn territory_wiki_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
    Query(query): Query<CityWikiQuery>,
) -> ApiResult<Json<CityWikiResponse>> {
    let info = resolve_wiki_territory(&state, &territory_id).await?;
    let now_utc = Utc::now();
    let tz = resolve_brazil_timezone(&info.uf, info.ibge_code.as_deref(), info.lon, now_utc);

    let target_date = query
        .date
        .as_deref()
        .and_then(|raw| NaiveDate::parse_from_str(raw.trim(), "%Y-%m-%d").ok())
        .unwrap_or_else(|| {
            let local_now = now_utc + chrono::Duration::minutes(i64::from(tz.utc_offset_minutes));
            local_now.date_naive()
        });

    let solar = compute_solar_ephemeris(
        info.lat,
        info.lon,
        tz.utc_offset_minutes,
        target_date,
        now_utc,
    );

    let (ext, cache_status) = load_or_fetch_external_wiki(&state, &info).await;

    // Collect real official data from OLTP port to cross-link the 3 Surfaces
    let db_tid = info.requested_territory_id.as_str();
    let db_mun_id = info.municipality_id.as_str();
    let dossier_opt = match state.oltp.get_territory_dossier(db_tid).await {
        Ok(d) => Some(d),
        Err(_) => state.oltp.get_territory_dossier(db_mun_id).await.ok(),
    };
    let oi_opt = match state
        .oltp
        .evaluate_official_outcome_index(Some(db_tid))
        .await
    {
        Ok(Some(v)) => Some(v),
        _ => state
            .oltp
            .evaluate_official_outcome_index(Some(db_mun_id))
            .await
            .ok()
            .flatten(),
    };
    let prov_opt = state.oltp.get_provenance(db_mun_id).await.ok();
    let (fiscal_opt, fiscal_data_error) = resolve_fiscal_surface_state(
        state.oltp.get_territory_fiscal_summary(db_mun_id).await,
        db_mun_id,
    );

    let biome_key = classify_brazil_biome(&info.uf, info.lat, info.lon);
    let biome_prof = biome_scientific_profile(biome_key);
    let (base_koppen, base_climate_desc, base_climate_hi) =
        regional_climate_baseline(&info.uf, biome_key, info.lat, info.lon);
    let (base_basin, base_hydro_desc, base_hydro_hi) =
        regional_hydrography_baseline(&info.uf, info.lat, info.lon);
    let (base_geol_prov, base_geol_desc, base_geol_hi) =
        regional_geology_baseline(&info.uf, info.lat, info.lon);

    let koppen_code = ext
        .koppen_label
        .clone()
        .unwrap_or_else(|| String::from(base_koppen));
    let hydro_basin = ext
        .drainage_basins
        .first()
        .cloned()
        .unwrap_or_else(|| String::from(base_basin));

    // Build combined species catalog (real local GBIF + scientific keystone biome species)
    let mut species: Vec<SpeciesEntry> = Vec::new();
    let mut seen_sci: HashSet<String> = HashSet::new();
    if !info.is_capital_fallback {
        for sp in &ext.gbif_species {
            if seen_sci.insert(sp.scientific_name.to_ascii_lowercase()) {
                species.push(sp.clone());
            }
        }
    }
    for (sci, common, group, kingdom, role, status) in biome_prof.species {
        if species.len() >= MAX_SPECIES_RESULTS {
            break;
        }
        if seen_sci.insert((*sci).to_ascii_lowercase()) {
            species.push(SpeciesEntry {
                scientific_name: String::from(*sci),
                common_name: Some(String::from(*common)),
                group_label: String::from(*group),
                kingdom: String::from(*kingdom),
                ecological_role: String::from(*role),
                conservation_status: Some(String::from(*status)),
                observation_count: None,
                source_label: format!("Referência do Bioma {} (ICMBio/MMA)", biome_prof.name),
                source_url: Some(String::from("https://salve.icmbio.gov.br/")),
            });
        }
    }

    let species_source_note = if info.is_capital_fallback {
        format!(
            "Catálogo de referência do bioma {} (ICMBio/MMA). Ocorrências pontuais do GBIF foram omitidas porque este município usa coordenadas aproximadas da capital da UF ({}).",
            biome_prof.name, info.coordinates_source
        )
    } else if ext.gbif_live {
        format!(
            "Combina {} espécie(s) com ocorrência georreferenciada no entorno da cidade (GBIF) com espécies-chave de referência do bioma {} (ICMBio/MMA).",
            ext.gbif_species.len(),
            biome_prof.name
        )
    } else {
        format!(
            "Catálogo de referência científica do bioma {} (ICMBio/MMA). Quando online, o servidor complementa com ocorrências georreferenciadas do GBIF.",
            biome_prof.name
        )
    };

    // Extract numeric indicators from local dossier
    let mut ind_map: HashMap<String, f64> = HashMap::new();
    if let Some(ref dos) = dossier_opt {
        for ind in &dos.indicators {
            ind_map.entry(ind.metric_key.clone()).or_insert(ind.metric_value);
        }
    }

    let health_fac_count = dossier_opt
        .as_ref()
        .map(|d| {
            d.facilities
                .iter()
                .filter(|f| matches!(f.facility_type.as_str(), "ubs" | "hospital_or_upa" | "caps"))
                .count()
        })
        .unwrap_or(0);
    let edu_fac_count = dossier_opt
        .as_ref()
        .map(|d| {
            d.facilities
                .iter()
                .filter(|f| matches!(f.facility_type.as_str(), "school" | "daycare"))
                .count()
        })
        .unwrap_or(0);
    let culture_fac_count = dossier_opt
        .as_ref()
        .map(|d| {
            d.facilities
                .iter()
                .filter(|f| matches!(f.facility_type.as_str(), "cultural_space" | "sports_space"))
                .count()
        })
        .unwrap_or(0);
    let oscs_count = dossier_opt
        .as_ref()
        .map(|d| d.community_orgs.len())
        .unwrap_or(0);
    let verified_oscs_count = dossier_opt
        .as_ref()
        .map(|d| {
            d.community_orgs
                .iter()
                .filter(|o| o.verification_status == "verified")
                .count()
        })
        .unwrap_or(0);
    let authorities_count = dossier_opt
        .as_ref()
        .map(|d| d.authorities.len())
        .unwrap_or(0);
    let ct_count = dossier_opt
        .as_ref()
        .map(|d| {
            d.authorities
                .iter()
                .filter(|a| a.unit_kind == "tutelary_council")
                .count()
        })
        .unwrap_or(0);
    let divisions_count = dossier_opt.as_ref().map(|d| d.children.len()).unwrap_or(0);

    // Structured metrics for each of the 3 surfaces
    let mut vital_metrics = BTreeMap::new();
    if let Some(&v) = ind_map.get("populacao_total") {
        vital_metrics.insert(String::from("populacao_total"), Value::from(v));
    }
    if let Some(&v) = ind_map
        .get("infant_mortality_rate")
        .or_else(|| ind_map.get("taxa_mortalidade_infantil"))
    {
        vital_metrics.insert(String::from("infant_mortality_rate"), Value::from(v));
    }
    if let Some(&v) = ind_map
        .get("adequate_sanitation_pct")
        .or_else(|| ind_map.get("saneamento_adequado_pct"))
    {
        vital_metrics.insert(String::from("adequate_sanitation_pct"), Value::from(v));
    }
    vital_metrics.insert(String::from("equipamentos_saude_cnes"), Value::from(health_fac_count));

    let mut education_and_data = BTreeMap::new();
    if let Some(&v) = ind_map
        .get("ideb_early_years")
        .or_else(|| ind_map.get("ideb_anos_iniciais"))
    {
        education_and_data.insert(String::from("ideb_early_years"), Value::from(v));
    }
    if let Some(&v) = ind_map
        .get("ideb_late_years")
        .or_else(|| ind_map.get("ideb_anos_finais"))
    {
        education_and_data.insert(String::from("ideb_late_years"), Value::from(v));
    }
    if let Some(&v) = ind_map
        .get("literacy_rate_pct")
        .or_else(|| ind_map.get("taxa_alfabetizacao_pct"))
    {
        education_and_data.insert(String::from("literacy_rate_pct"), Value::from(v));
    }
    education_and_data.insert(String::from("escolas_e_creches"), Value::from(edu_fac_count));
    education_and_data.insert(String::from("divisoes_territoriais"), Value::from(divisions_count));
    if let Some(ref p) = prov_opt {
        education_and_data.insert(String::from("fontes_oficiais_ingeridas"), Value::from(p.ingested_sources));
        education_and_data.insert(
            String::from("omissoes_verificadas"),
            Value::from(p.entity_omissions_verified),
        );
    }

    let mut economic_and_fiscal_metrics = BTreeMap::new();
    if let Some(&v) = ind_map.get("pib_per_capita_brl") {
        economic_and_fiscal_metrics.insert(String::from("pib_per_capita_brl"), Value::from(v));
    }
    if let Some(&v) = ind_map
        .get("household_per_capita_income_brl")
        .or_else(|| ind_map.get("renda_domiciliar_per_capita_brl"))
    {
        economic_and_fiscal_metrics.insert(
            String::from("household_per_capita_income_brl"),
            Value::from(v),
        );
    }
    insert_fiscal_metrics(&mut economic_and_fiscal_metrics, fiscal_opt.as_ref());

    let mut institutional_metrics = BTreeMap::new();
    institutional_metrics.insert(String::from("autoridades_ativas"), Value::from(authorities_count));
    institutional_metrics.insert(String::from("conselhos_tutelares"), Value::from(ct_count));
    institutional_metrics.insert(String::from("espacos_cultura_esporte"), Value::from(culture_fac_count));
    institutional_metrics.insert(String::from("oscs_cadastradas"), Value::from(oscs_count));
    institutional_metrics.insert(String::from("oscs_verificadas"), Value::from(verified_oscs_count));

    // Build narrative sections with explicit provenance
    let climate_section = WikiNarrativeSection {
        title: format!("Clima & Atmosfera ({koppen_code})"),
        summary: ext
            .section_climate
            .clone()
            .unwrap_or_else(|| String::from(base_climate_desc)),
        highlights: base_climate_hi.iter().map(|s| String::from(*s)).collect(),
        source_label: if ext.section_climate.is_some() {
            String::from("Wikipédia PT + Classificação Köppen-Geiger")
        } else {
            String::from("Referência Climática Regional (Köppen-Geiger / INMET)")
        },
        source_url: ext.wikipedia_url.clone(),
        provenance_tier: if ext.section_climate.is_some() {
            String::from("community_wiki")
        } else if info.is_capital_fallback {
            String::from("uf_capital_fallback_approximate")
        } else {
            String::from("biome_reference")
        },
    };

    let vegetation_section = WikiNarrativeSection {
        title: format!("Bioma {} & Cobertura Vegetal", biome_prof.name),
        summary: ext
            .section_vegetation
            .clone()
            .unwrap_or_else(|| String::from(biome_prof.vegetation_summary)),
        highlights: biome_prof
            .vegetation_highlights
            .iter()
            .map(|s| String::from(*s))
            .collect(),
        source_label: if ext.section_vegetation.is_some() {
            format!("Wikipédia PT + Bioma {} (IBGE)", biome_prof.name)
        } else {
            format!("Referência Bioma {} (IBGE / MMA)", biome_prof.name)
        },
        source_url: ext.wikipedia_url.clone(),
        provenance_tier: if ext.section_vegetation.is_some() {
            String::from("community_wiki")
        } else if info.is_capital_fallback {
            String::from("uf_capital_fallback_approximate")
        } else {
            String::from("biome_reference")
        },
    };

    let mut hydro_highlights: Vec<String> = base_hydro_hi.iter().map(|s| String::from(*s)).collect();
    if !ext.water_bodies.is_empty() {
        hydro_highlights.insert(
            0,
            format!("Corpos d'água registrados (Wikidata): {}", ext.water_bodies.join(", ")),
        );
    }
    let hydrography_section = WikiNarrativeSection {
        title: format!("Hidrografia · {hydro_basin}"),
        summary: ext
            .section_hydrography
            .clone()
            .unwrap_or_else(|| String::from(base_hydro_desc)),
        highlights: hydro_highlights,
        source_label: if ext.section_hydrography.is_some() || !ext.water_bodies.is_empty() {
            String::from("Wikipédia PT / Wikidata + Regiões Hidrográficas ANA")
        } else {
            String::from("Referência Hidrográfica Regional (ANA)")
        },
        source_url: ext.wikipedia_url.clone(),
        provenance_tier: if ext.section_hydrography.is_some() {
            String::from("community_wiki")
        } else if info.is_capital_fallback {
            String::from("uf_capital_fallback_approximate")
        } else {
            String::from("biome_reference")
        },
    };

    let mut geol_highlights: Vec<String> = base_geol_hi.iter().map(|s| String::from(*s)).collect();
    if let Some(alt) = ext.altitude_m {
        geol_highlights.insert(0, format!("Altitude média registrada (Wikidata): {:.0} m", alt));
    }
    let geology_section = WikiNarrativeSection {
        title: format!("Geologia & Relevo · {base_geol_prov}"),
        summary: ext
            .section_geology
            .clone()
            .unwrap_or_else(|| String::from(base_geol_desc)),
        highlights: geol_highlights,
        source_label: if ext.section_geology.is_some() {
            String::from("Wikipédia PT + Províncias Geológicas CPRM/SGB")
        } else {
            String::from("Referência Geológica Regional (CPRM / Serviço Geológico do Brasil)")
        },
        source_url: ext.wikipedia_url.clone(),
        provenance_tier: if ext.section_geology.is_some() {
            String::from("community_wiki")
        } else if info.is_capital_fallback {
            String::from("uf_capital_fallback_approximate")
        } else {
            String::from("biome_reference")
        },
    };

    let mut history_highlights = Vec::new();
    if let Some(ref fdate) = ext.foundation_date {
        history_highlights.push(format!("Fundação / Marco inicial (Wikidata): {fdate}"));
    }
    if let Some(ref dem) = ext.demonym {
        history_highlights.push(format!("Gentílico oficial: {dem}"));
    }
    history_highlights.push(format!(
        "Unidade da Federação: {} ({}) · Região {}",
        info.state_name, info.uf, info.region
    ));

    let ibge_cities_url = {
        let slug: String = capiba_core::cpf::normalize_pt_ascii(&info.city_name)
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .split('-')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        if !slug.is_empty() {
            Some(format!(
                "https://cidades.ibge.gov.br/brasil/{}/{slug}",
                info.uf.to_ascii_lowercase()
            ))
        } else {
            None
        }
    };

    let history_section = WikiNarrativeSection {
        title: format!("História & Formação de {}", info.city_name),
        summary: ext.section_history.clone().unwrap_or_else(|| {
            format!(
                "Município brasileiro localizado no estado de {} ({}), na Região {}. A memória histórica territorial integra arquivos do IBGE Cidades, marcos de emancipação municipal e registros cívicos da comunidade.",
                info.state_name, info.uf, info.region
            )
        }),
        highlights: history_highlights,
        source_label: if ext.section_history.is_some() {
            String::from("Wikipédia PT + Wikidata")
        } else {
            String::from("Catálogo Institucional IBGE")
        },
        source_url: ext.wikipedia_url.clone().or_else(|| ibge_cities_url.clone()),
        provenance_tier: if ext.section_history.is_some() {
            String::from("community_wiki")
        } else {
            String::from("db_official")
        },
    };

    let mut geo_highlights = vec![if info.is_capital_fallback {
        format!(
            "Coordenadas aproximadas (fallback capital da UF {}): {:.4}°, {:.4}° ({})",
            info.uf, info.lat, info.lon, solar.hemisphere
        )
    } else {
        format!(
            "Coordenadas centrais: {:.4}°, {:.4}° ({})",
            info.lat, info.lon, solar.hemisphere
        )
    }];
    if let Some(area) = ext.area_km2 {
        geo_highlights.push(format!("Área territorial (Wikidata): {:.1} km²", area));
    }
    if let Some(ref meso) = ext.mesorregiao {
        geo_highlights.push(format!("Mesorregião IBGE: {meso}"));
    }
    if let Some(ref micro) = ext.microrregiao {
        geo_highlights.push(format!("Microrregião IBGE: {micro}"));
    }
    if let Some(ref immed) = ext.immediate_region {
        geo_highlights.push(format!("Região Geográfica Imediata (IBGE): {immed}"));
    }

    let geography_section = WikiNarrativeSection {
        title: format!("Geografia Regional & Divisão Territorial de {}", info.city_name),
        summary: ext.section_geography.clone().unwrap_or_else(|| {
            format!(
                "{} integra o estado de {} ({}) na macrorregião {}, com malha oficial georreferenciada no IBGE e fuso horário {} ({}).",
                info.city_name, info.state_name, info.uf, info.region, tz.iana_id, tz.utc_offset_label
            )
        }),
        highlights: geo_highlights,
        source_label: if ext.ibge_live {
            String::from("API IBGE Localidades + Wikipédia PT")
        } else {
            String::from("Catálogo IBGE Local")
        },
        source_url: ibge_cities_url,
        provenance_tier: if ext.ibge_live {
            String::from("official_api")
        } else {
            String::from("db_official")
        },
    };

    let mut econ_highlights = Vec::new();
    if let Some(&pib_pc) = ind_map.get("pib_per_capita_brl") {
        econ_highlights.push(format!("PIB per capita oficial: R$ {:.2}", pib_pc));
    }
    if let Some(&income_pc) = ind_map
        .get("household_per_capita_income_brl")
        .or_else(|| ind_map.get("renda_domiciliar_per_capita_brl"))
    {
        econ_highlights.push(format!("Renda domiciliar per capita: R$ {:.2}", income_pc));
    }
    if let Some(ref fiscal) = fiscal_opt {
        if fiscal.contracts_count > 0 {
            econ_highlights.push(format!(
                "{} contrato(s) público(s) PNCP auditados no banco local",
                fiscal.contracts_count
            ));
        }
    } else if fiscal_data_error {
        econ_highlights.push(String::from(
            "Resumo fiscal PNCP/LOA indisponível por erro de consulta ao banco local.",
        ));
    }
    let economy_section = WikiNarrativeSection {
        title: format!("Economia & Matriz Produtiva de {}", info.city_name),
        summary: ext.section_economy.clone().unwrap_or_else(|| {
            format!(
                "A dinâmica econômica de {} ({}) combina atividades locais de serviços, comércio, administração pública e cadeias produtivas regionais, acompanhadas no Capiba por indicadores IBGE, execução orçamentária SICONFI e contratos PNCP.",
                info.city_name, info.uf
            )
        }),
        highlights: econ_highlights,
        source_label: if ext.section_economy.is_some() {
            String::from("Wikipédia PT + IBGE / SICONFI / PNCP")
        } else {
            String::from("Indicadores Oficiais IBGE / SICONFI / PNCP")
        },
        source_url: ext.wikipedia_url.clone(),
        provenance_tier: if ext.section_economy.is_some() {
            String::from("community_wiki")
        } else {
            String::from("db_official")
        },
    };

    let mut cult_highlights = vec![
        format!("Organizações populares registradas: {oscs_count} ({verified_oscs_count} verificadas)"),
        format!("Equipamentos culturais e esportivos mapeados: {culture_fac_count}"),
    ];
    if let Some(ref dem) = ext.demonym {
        cult_highlights.insert(0, format!("Identidade local / Gentílico: {dem}"));
    }
    let culture_section = WikiNarrativeSection {
        title: format!("Cultura, Patrimônio & Tecido Comunitário de {}", info.city_name),
        summary: ext.section_culture.clone().unwrap_or_else(|| {
            format!(
                "A vida cultural de {} ({}) expressa-se no patrimônio histórico, nas festas populares, nos equipamentos públicos de cultura/esporte e na rede de associações comunitárias e coletivos locais.",
                info.city_name, info.uf
            )
        }),
        highlights: cult_highlights,
        source_label: if ext.section_culture.is_some() {
            String::from("Wikipédia PT + Cadastro Comunitário Capiba")
        } else {
            String::from("Cadastro Comunitário e Rede Pública Capiba")
        },
        source_url: ext.wikipedia_url.clone(),
        provenance_tier: if ext.section_culture.is_some() {
            String::from("community_wiki")
        } else {
            String::from("db_official")
        },
    };

    // Explicit syntheses showing how the Encyclopedia shapes each of the 3 Surfaces
    let mut vital_implications = vec![
        format!(
            "Bioma {} e clima {} definem a carga ambiental basal (estresse térmico, chuvas extremas ou estiagem) sobre saúde e infraestrutura.",
            biome_prof.name, koppen_code
        ),
        format!(
            "Hidrografia ({}) e geologia ({}) determinam áreas de risco de cheia/deslizamento, segurança hídrica e impacto real do saneamento básico no eixo S_vital.",
            hydro_basin, base_geol_prov
        ),
        format!(
            "Ciclo solar de {} ({} → {}) e biodiversidade local calibram o equilíbrio ecológico e a resiliência cotidiana da população.",
            solar.day_length_label, solar.sunrise_local, solar.sunset_local
        ),
    ];
    if info.is_capital_fallback {
        vital_implications.push(format!(
            "Aviso de granularidade territorial: coordenadas usam o centroide aproximado da capital da UF ({}); clima, hidrografia, relevo e efemérides solares têm natureza regional aproximada (`uf_capital_fallback_approximate`), e ocorrências pontuais GBIF foram omitidas.",
            info.coordinates_source
        ));
    }

    let epistemic_implications = vec![
        format!(
            "A inserção regional ({}{}) e a história municipal explicam desigualdades estruturais acumuladas e o grau de cobertura estatística.",
            ext.mesorregiao
                .as_deref()
                .map(|m| format!("Mesorregião {m}, "))
                .unwrap_or_default(),
            info.state_name
        ),
        String::from(
            "Na Superfície Epistêmica (S_epi), educação (IDEB/alfabetização), memória histórica e proveniência auditável (Codd 4-estados) impedem que a ausência de dados seja confundida com ausência de problemas.",
        ),
    ];

    let governance_implications = vec![
        String::from(
            "A base econômica (PIB/renda), a execução real da LOA e os contratos PNCP medem a capacidade fiscal e a aderência do orçamento às prioridades vitais.",
        ),
        format!(
            "A cultura cívica ({oscs_count} OSCs, {authorities_count} órgãos públicos e {ct_count} Conselhos Tutelares) sustenta a responsividade institucional na Superfície de Governança (S_gov)."
        ),
    ];

    let lead_summary = ext.lead_summary.clone().unwrap_or_else(|| {
        format!(
            "{} é um município brasileiro do estado de {} ({}), na Região {}, inserido no bioma {} e na {}.",
            info.city_name, info.state_name, info.uf, info.region, biome_prof.name, hydro_basin
        )
    });

    let mut sources = vec![
        WikiSourceRef {
            label: String::from("Cálculo Astronômico Solar NOAA / Meeus (Exato)"),
            kind: String::from("astronomical_exact"),
            url: Some(String::from("https://gml.noaa.gov/grad/solcalc/")),
            status: String::from("computed"),
        },
        WikiSourceRef {
            label: String::from("IBGE Localidades & Catálogo Nacional"),
            kind: String::from("official_api"),
            url: info.ibge_code.as_ref().map(|c| {
                format!("https://servicodados.ibge.gov.br/api/v1/localidades/municipios/{c}")
            }),
            status: if ext.ibge_live {
                String::from("live_cached")
            } else {
                String::from("local_catalog")
            },
        },
        WikiSourceRef {
            label: String::from("Wikidata (Propriedade IBGE P1585)"),
            kind: String::from("community_wiki"),
            url: ext
                .wikidata_qid
                .as_ref()
                .map(|q| format!("https://www.wikidata.org/wiki/{q}")),
            status: if ext.wikidata_live {
                String::from("live_cached")
            } else {
                String::from("offline_fallback")
            },
        },
        WikiSourceRef {
            label: String::from("Wikipédia em Português (CC BY-SA 4.0)"),
            kind: String::from("community_wiki"),
            url: ext.wikipedia_url.clone(),
            status: if ext.wikipedia_live {
                String::from("live_cached")
            } else {
                String::from("offline_fallback")
            },
        },
        WikiSourceRef {
            label: String::from("GBIF · Global Biodiversity Information Facility"),
            kind: String::from("official_api"),
            url: Some(String::from("https://www.gbif.org/")),
            status: if ext.gbif_live {
                String::from("live_cached")
            } else {
                String::from("biome_reference_fallback")
            },
        },
        WikiSourceRef {
            label: String::from("Referência Científica Biomas/ANA/CPRM/ICMBio"),
            kind: String::from("biome_reference"),
            url: Some(String::from("https://www.gov.br/icmbio/")),
            status: String::from("verified_baseline"),
        },
    ];
    if prov_opt.is_some() {
        sources.push(WikiSourceRef {
            label: String::from("Banco Territorial Capiba (Censo 2022 · INEP · CNES · SICONFI · PNCP)"),
            kind: String::from("db_official"),
            url: None,
            status: String::from("local_db"),
        });
    }

    let olc_calibrated = oi_opt.as_ref().is_some_and(|o| o.olc_calibrated);
    let binding_axis_inconclusive = oi_opt
        .as_ref()
        .is_some_and(|o| o.binding_axis_inconclusive);
    let binding_axis = oi_opt
        .as_ref()
        .filter(|o| !o.binding_axis_inconclusive)
        .and_then(|o| o.binding_axis.as_deref());
    let axis_floor_breached = |axis: &str, score: Option<i64>| -> bool {
        score.is_some_and(|v| v < 500_000)
            || oi_opt
                .as_ref()
                .is_some_and(|o| o.independently_breached_axes.iter().any(|a| a == axis))
    };
    let axis_penumbra = |axis: &str| -> bool {
        let prefix = format!("{axis}:");
        oi_opt
            .as_ref()
            .is_some_and(|o| o.threshold_penumbra_axes.iter().any(|p| p.starts_with(&prefix)))
    };
    let s_vital_ppm = oi_opt.as_ref().and_then(|o| o.s_vital_ppm);
    let s_epi_ppm = oi_opt.as_ref().and_then(|o| o.s_epi_ppm);
    let s_gov_ppm = oi_opt.as_ref().and_then(|o| o.s_gov_ppm);
    let resp = CityWikiResponse {
        requested_territory_id: info.requested_territory_id,
        municipality_id: info.municipality_id,
        city_name: info.city_name,
        uf: info.uf.clone(),
        state_name: info.state_name.clone(),
        ibge_code: info.ibge_code,
        coordinates: (round4(info.lat), round4(info.lon)),
        coordinates_source: String::from(info.coordinates_source),
        is_capital_fallback: info.is_capital_fallback,
        lead_summary,
        wikipedia_url: ext.wikipedia_url,
        wikidata_qid: ext.wikidata_qid,
        timezone: tz,
        cache_status: String::from(cache_status),
        generated_at: now_utc.to_rfc3339(),
        surfaces: CityWikiSurfaces {
            vital: SurfaceVitalWiki {
                score_ppm: s_vital_ppm,
                score_pct: oi_opt.as_ref().and_then(|o| o.s_vital_pct),
                is_binding: binding_axis == Some("vital"),
                olc_calibrated,
                binding_axis_inconclusive,
                floor_breached: axis_floor_breached("vital", s_vital_ppm),
                in_threshold_penumbra: axis_penumbra("vital"),
                critical_vital_alert: oi_opt.as_ref().is_some_and(|o| o.critical_vital_alert),
                coordinates_fallback: info.is_capital_fallback,
                coordinates_source: String::from(info.coordinates_source),
                biome_key: String::from(biome_prof.key),
                biome_name: String::from(biome_prof.name),
                koppen_code,
                climate_summary: String::from(base_climate_desc),
                hydrography_basin: hydro_basin,
                geology_province: String::from(base_geol_prov),
                altitude_m: ext.altitude_m,
                solar,
                climate: climate_section,
                vegetation: vegetation_section,
                hydrography: hydrography_section,
                geology: geology_section,
                species,
                species_source_note,
                vital_metrics,
                surface_implications: vital_implications,
            },
            epistemic: SurfaceEpistemicWiki {
                score_ppm: s_epi_ppm,
                score_pct: oi_opt.as_ref().and_then(|o| o.s_epi_pct),
                is_binding: binding_axis == Some("epistemic"),
                olc_calibrated,
                binding_axis_inconclusive,
                floor_breached: axis_floor_breached("epistemic", s_epi_ppm),
                in_threshold_penumbra: axis_penumbra("epistemic"),
                opacity_alert: oi_opt.as_ref().is_some_and(|o| o.opacity_alert),
                blind_spot_warning: oi_opt
                    .as_ref()
                    .and_then(|o| o.epistemic_blind_spot.as_ref())
                    .is_some_and(|b| b.warning),
                foundation_date: ext.foundation_date,
                demonym: ext.demonym,
                area_km2: ext.area_km2,
                regional: RegionalHierarchy {
                    macroregion: info.region,
                    uf: info.uf,
                    state_name: info.state_name,
                    mesorregiao: ext.mesorregiao,
                    microrregiao: ext.microrregiao,
                    intermediate_region: ext.intermediate_region,
                    immediate_region: ext.immediate_region,
                    source_label: if ext.ibge_live {
                        String::from("API IBGE Localidades")
                    } else {
                        String::from("Catálogo IBGE Local")
                    },
                },
                history: history_section,
                geography: geography_section,
                education_and_data,
                surface_implications: epistemic_implications,
            },
            governance: SurfaceGovernanceWiki {
                score_ppm: s_gov_ppm,
                score_pct: oi_opt.as_ref().and_then(|o| o.s_gov_pct),
                is_binding: binding_axis == Some("governance"),
                olc_calibrated,
                binding_axis_inconclusive,
                floor_breached: axis_floor_breached("governance", s_gov_ppm),
                in_threshold_penumbra: axis_penumbra("governance"),
                economy: economy_section,
                culture: culture_section,
                economic_and_fiscal_metrics,
                institutional_metrics,
                surface_implications: governance_implications,
                fiscal_data_error,
                fiscal_summary: fiscal_opt,
            },
        },
        sources,
    };

    Ok(Json(resp))
}
