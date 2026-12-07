#![forbid(unsafe_code)]

//! Living Territory Encyclopedia (`/api/territories/{territory_id}/wiki`):
//! sovereignly aggregates on the backend (with persistent disk cache + scientific offline fallback)
//! physical, ecological, astronomical, historical, economic, cultural, and institutional information
//! organized across Capiba's 3 Non-Compensable Surfaces:
//! - Vital Surface (`S_vital`): Sun/photoperiod, climate, biome/vegetation, hydrography, species, geology, and vital health;
//! - Epistemic Surface (`S_epi`): history, IBGE mesoregion/regional division, education, and provenance/blind spot;
//! - Governance Surface (`S_gov`): economy, culture/CSOs, public finance (LOA/PNCP), and institutions/official channels.

mod handlers;
mod sections;
mod wiki_helpers;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use capiba_store::ports::TerritoryFiscalSummaryOut;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use handlers::territory_wiki_handler;
pub use sections::{clean_wiki_plain_text, parse_ptwiki_extract_sections};
pub use wiki_helpers::{classify_brazil_biome, compute_solar_ephemeris, resolve_brazil_timezone};

pub(super) const WIKI_CACHE_TTL_SECS: u64 = 14 * 24 * 3600;
pub(super) const PARTIAL_WIKI_CACHE_TTL_SECS: u64 = 30 * 60;
pub(super) const MAX_SECTION_CHARS: usize = 950;
pub(super) const MAX_SPECIES_RESULTS: usize = 12;

#[derive(Debug, Clone, Deserialize)]
pub struct CityWikiQuery {
    /// Optional `YYYY-MM-DD` date to simulate/query solar ephemeris for that day.
    pub date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimezoneInfo {
    pub iana_id: String,
    pub utc_offset_minutes: i32,
    pub utc_offset_label: String,
    pub official_name: String,
    pub observes_dst: bool,
    pub local_time_now: String,
    pub local_date_now: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SolarEphemeris {
    pub date: String,
    pub day_of_year: u32,
    pub latitude: f64,
    pub longitude: f64,
    pub hemisphere: String,
    pub sunrise_local: String,
    pub solar_noon_local: String,
    pub sunset_local: String,
    pub civil_dawn_local: String,
    pub civil_dusk_local: String,
    pub golden_hour_morning_end: String,
    pub golden_hour_evening_start: String,
    pub sunrise_minutes: f64,
    pub solar_noon_minutes: f64,
    pub sunset_minutes: f64,
    pub day_length_minutes: u32,
    pub day_length_label: String,
    pub solar_declination_deg: f64,
    pub equation_of_time_min: f64,
    pub solar_noon_altitude_deg: f64,
    pub current_elevation_deg: f64,
    pub current_azimuth_deg: f64,
    pub solar_phase: String,
    pub solar_phase_label: String,
    pub day_progress_pct: Option<f64>,
    pub season_label: String,
    pub earth_sun_distance_au: f64,
    pub solstice_equinox_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionalHierarchy {
    pub macroregion: String,
    pub uf: String,
    pub state_name: String,
    pub mesorregiao: Option<String>,
    pub microrregiao: Option<String>,
    pub intermediate_region: Option<String>,
    pub immediate_region: Option<String>,
    pub source_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WikiNarrativeSection {
    pub title: String,
    pub summary: String,
    pub highlights: Vec<String>,
    pub source_label: String,
    pub source_url: Option<String>,
    pub provenance_tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeciesEntry {
    pub scientific_name: String,
    pub common_name: Option<String>,
    pub group_label: String,
    pub kingdom: String,
    pub ecological_role: String,
    pub conservation_status: Option<String>,
    pub observation_count: Option<u64>,
    pub source_label: String,
    pub source_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WikiSourceRef {
    pub label: String,
    pub kind: String,
    pub url: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SurfaceVitalWiki {
    pub score_ppm: Option<i64>,
    pub score_pct: Option<f64>,
    pub is_binding: bool,
    #[serde(default)]
    pub olc_calibrated: bool,
    #[serde(default)]
    pub binding_axis_inconclusive: bool,
    #[serde(default)]
    pub floor_breached: bool,
    #[serde(default)]
    pub in_threshold_penumbra: bool,
    pub critical_vital_alert: bool,
    #[serde(default)]
    pub coordinates_fallback: bool,
    #[serde(default)]
    pub coordinates_source: String,
    pub biome_key: String,
    pub biome_name: String,
    pub koppen_code: String,
    pub climate_summary: String,
    pub hydrography_basin: String,
    pub geology_province: String,
    pub altitude_m: Option<f64>,
    pub solar: SolarEphemeris,
    pub climate: WikiNarrativeSection,
    pub vegetation: WikiNarrativeSection,
    pub hydrography: WikiNarrativeSection,
    pub geology: WikiNarrativeSection,
    pub species: Vec<SpeciesEntry>,
    pub species_source_note: String,
    pub vital_metrics: BTreeMap<String, Value>,
    pub surface_implications: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SurfaceEpistemicWiki {
    pub score_ppm: Option<i64>,
    pub score_pct: Option<f64>,
    pub is_binding: bool,
    #[serde(default)]
    pub olc_calibrated: bool,
    #[serde(default)]
    pub binding_axis_inconclusive: bool,
    #[serde(default)]
    pub floor_breached: bool,
    #[serde(default)]
    pub in_threshold_penumbra: bool,
    pub opacity_alert: bool,
    pub blind_spot_warning: bool,
    pub foundation_date: Option<String>,
    pub demonym: Option<String>,
    pub area_km2: Option<f64>,
    pub regional: RegionalHierarchy,
    pub history: WikiNarrativeSection,
    pub geography: WikiNarrativeSection,
    pub education_and_data: BTreeMap<String, Value>,
    pub surface_implications: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SurfaceGovernanceWiki {
    pub score_ppm: Option<i64>,
    pub score_pct: Option<f64>,
    pub is_binding: bool,
    #[serde(default)]
    pub olc_calibrated: bool,
    #[serde(default)]
    pub binding_axis_inconclusive: bool,
    #[serde(default)]
    pub floor_breached: bool,
    #[serde(default)]
    pub in_threshold_penumbra: bool,
    pub economy: WikiNarrativeSection,
    pub culture: WikiNarrativeSection,
    pub economic_and_fiscal_metrics: BTreeMap<String, Value>,
    pub institutional_metrics: BTreeMap<String, Value>,
    pub surface_implications: Vec<String>,
    pub fiscal_data_error: bool,
    pub fiscal_summary: Option<TerritoryFiscalSummaryOut>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CityWikiSurfaces {
    pub vital: SurfaceVitalWiki,
    pub epistemic: SurfaceEpistemicWiki,
    pub governance: SurfaceGovernanceWiki,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CityWikiResponse {
    pub requested_territory_id: String,
    pub municipality_id: String,
    pub city_name: String,
    pub uf: String,
    pub state_name: String,
    pub ibge_code: Option<String>,
    pub coordinates: (f64, f64),
    pub coordinates_source: String,
    pub is_capital_fallback: bool,
    pub lead_summary: String,
    pub wikipedia_url: Option<String>,
    pub wikidata_qid: Option<String>,
    pub timezone: TimezoneInfo,
    pub cache_status: String,
    pub generated_at: String,
    pub surfaces: CityWikiSurfaces,
    pub sources: Vec<WikiSourceRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WikiExtractSection {
    pub level: u8,
    pub heading: String,
    pub body: String,
}

#[derive(Debug, Clone)]
pub(super) struct ResolvedWikiTerritory {
    pub(super) requested_territory_id: String,
    pub(super) municipality_id: String,
    pub(super) city_name: String,
    pub(super) uf: String,
    pub(super) state_name: String,
    pub(super) region: String,
    pub(super) ibge_code: Option<String>,
    pub(super) lat: f64,
    pub(super) lon: f64,
    pub(super) is_capital_fallback: bool,
    pub(super) coordinates_source: &'static str,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct CachedExternalWikiData {
    pub(super) fetched_at: u64,
    pub(super) mesorregiao: Option<String>,
    pub(super) microrregiao: Option<String>,
    pub(super) intermediate_region: Option<String>,
    pub(super) immediate_region: Option<String>,
    pub(super) wikidata_qid: Option<String>,
    pub(super) ptwiki_title: Option<String>,
    pub(super) wikipedia_url: Option<String>,
    pub(super) lead_summary: Option<String>,
    pub(super) altitude_m: Option<f64>,
    pub(super) area_km2: Option<f64>,
    pub(super) foundation_date: Option<String>,
    pub(super) demonym: Option<String>,
    pub(super) koppen_label: Option<String>,
    pub(super) water_bodies: Vec<String>,
    pub(super) drainage_basins: Vec<String>,
    pub(super) section_history: Option<String>,
    pub(super) section_geography: Option<String>,
    pub(super) section_climate: Option<String>,
    pub(super) section_vegetation: Option<String>,
    pub(super) section_hydrography: Option<String>,
    pub(super) section_geology: Option<String>,
    pub(super) section_economy: Option<String>,
    pub(super) section_culture: Option<String>,
    pub(super) gbif_species: Vec<SpeciesEntry>,
    pub(super) ibge_live: bool,
    pub(super) wikidata_live: bool,
    pub(super) wikipedia_live: bool,
    pub(super) gbif_live: bool,
}

pub(super) struct BiomeScientificProfile {
    pub(super) key: &'static str,
    pub(super) name: &'static str,
    pub(super) vegetation_summary: &'static str,
    pub(super) vegetation_highlights: &'static [&'static str],
    pub(super) species: &'static [(
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    )],
}
