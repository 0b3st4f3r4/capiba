#![forbid(unsafe_code)]

//! Enciclopédia Viva do Território (`/api/territories/{territory_id}/wiki`):
//! agrega soberanamente no backend (com cache persistente em disco + fallback offline científico)
//! informações físicas, ecológicas, astronômicas, históricas, econômicas, culturais e institucionais
//! organizadas sobre as 3 Superfícies Não-Compensáveis do Capiba:
//! - Superfície Vital (`S_vital`): Sol/fotoperíodo, clima, bioma/vegetação, hidrografia, espécies, geologia e saúde vital;
//! - Superfície Epistêmica (`S_epi`): história, mesorregião/divisão regional IBGE, educação e proveniência/ponto cego;
//! - Superfície de Governança (`S_gov`): economia, cultura/OSCs, finanças (LOA/PNCP) e instituições/canais oficiais.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use capiba_etl::brazil::BRAZIL_STATES;
use capiba_etl::common::http::percent_encode_query;
use capiba_store::env_file::get_env_var;
use capiba_store::error::StoreError;
use capiba_store::ports::TerritoryFiscalSummaryOut;
use chrono::{Datelike, NaiveDate, Timelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ApiResult;
use crate::routes::hero_image::sanitize_cache_key;
use crate::state::AppState;

const WIKI_CACHE_TTL_SECS: u64 = 14 * 24 * 3600;
const PARTIAL_WIKI_CACHE_TTL_SECS: u64 = 30 * 60;
const MAX_SECTION_CHARS: usize = 950;
const MAX_SPECIES_RESULTS: usize = 12;

/// Municípios oficiais do sudoeste do Amazonas em UTC-05:00 (America/Eirunepe, Lei 12.876/2013).
const AM_UTC_MINUS_5_IBGE: [&str; 13] = [
    "1300201", // Atalaia do Norte
    "1300607", // Benjamin Constant
    "1300706", // Boca do Acre
    "1301407", // Eirunepé
    "1301506", // Envira
    "1301654", // Guajará
    "1301803", // Ipixuna
    "1301951", // Itamarati
    "1302306", // Jutaí
    "1302405", // Lábrea
    "1303502", // Pauini
    "1303908", // São Paulo de Olivença
    "1304062", // Tabatinga
];

#[derive(Debug, Clone, Deserialize)]
pub struct CityWikiQuery {
    /// Data opcional `YYYY-MM-DD` para simular/consultar efemérides solares daquele dia.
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
    pub regiao_intermediaria: Option<String>,
    pub regiao_imediata: Option<String>,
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

#[derive(Debug, Clone)]
struct ResolvedWikiTerritory {
    requested_territory_id: String,
    municipality_id: String,
    city_name: String,
    uf: String,
    state_name: String,
    region: String,
    ibge_code: Option<String>,
    lat: f64,
    lon: f64,
    is_capital_fallback: bool,
    coordinates_source: &'static str,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CachedExternalWikiData {
    fetched_at: u64,
    mesorregiao: Option<String>,
    microrregiao: Option<String>,
    regiao_intermediaria: Option<String>,
    regiao_imediata: Option<String>,
    wikidata_qid: Option<String>,
    ptwiki_title: Option<String>,
    wikipedia_url: Option<String>,
    lead_summary: Option<String>,
    altitude_m: Option<f64>,
    area_km2: Option<f64>,
    foundation_date: Option<String>,
    demonym: Option<String>,
    koppen_label: Option<String>,
    water_bodies: Vec<String>,
    drainage_basins: Vec<String>,
    section_history: Option<String>,
    section_geography: Option<String>,
    section_climate: Option<String>,
    section_vegetation: Option<String>,
    section_hydrography: Option<String>,
    section_geology: Option<String>,
    section_economy: Option<String>,
    section_culture: Option<String>,
    gbif_species: Vec<SpeciesEntry>,
    ibge_live: bool,
    wikidata_live: bool,
    wikipedia_live: bool,
    gbif_live: bool,
}

struct BiomeScientificProfile {
    key: &'static str,
    name: &'static str,
    vegetation_summary: &'static str,
    vegetation_highlights: &'static [&'static str],
    species: &'static [(&'static str, &'static str, &'static str, &'static str, &'static str, &'static str)],
}

static WIKI_FETCH_LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

fn wiki_fetch_lock(key: &str) -> Arc<tokio::sync::Mutex<()>> {
    let map = WIKI_FETCH_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = match map.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.len() > 2048 {
        guard.retain(|_, lock| Arc::strong_count(lock) > 1);
    }
    guard
        .entry(key.to_owned())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn wiki_cache_dir(state: &AppState) -> PathBuf {
    state
        .db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("data"))
        .join("wiki-cache")
}

fn remote_wiki_enabled(state: &AppState) -> bool {
    if state.search.online_server_override == Some(false) {
        return false;
    }
    if let Some(raw) = get_env_var("CAPIBA_WIKI_REMOTE_FETCH") {
        let lower = raw.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    true
}

fn state_def_for_uf(uf: &str) -> Option<&'static capiba_etl::brazil::StateDef> {
    BRAZIL_STATES
        .iter()
        .find(|s| s.uf.eq_ignore_ascii_case(uf))
}

fn uf_capital_fallback_coords(uf: &str) -> (f64, f64) {
    match uf.to_ascii_uppercase().as_str() {
        "AC" => (-9.97499, -67.8243),
        "AL" => (-9.66599, -35.7350),
        "AM" => (-3.11903, -60.0217),
        "AP" => (0.03493, -51.0694),
        "BA" => (-12.9714, -38.5014),
        "CE" => (-3.71722, -38.5433),
        "DF" => (-15.7939, -47.8828),
        "ES" => (-20.3155, -40.3128),
        "GO" => (-16.6869, -49.2648),
        "MA" => (-2.53073, -44.3068),
        "MG" => (-19.9167, -43.9345),
        "MS" => (-20.4697, -54.6201),
        "MT" => (-15.6010, -56.0974),
        "PA" => (-1.45583, -48.5044),
        "PB" => (-7.11532, -34.8610),
        "PE" => (-8.04756, -34.8770),
        "PI" => (-5.08921, -42.8016),
        "PR" => (-25.4284, -49.2733),
        "RJ" => (-22.9068, -43.1729),
        "RN" => (-5.79448, -35.2110),
        "RO" => (-8.76116, -63.9004),
        "RR" => (2.82351, -60.6758),
        "RS" => (-30.0346, -51.2177),
        "SC" => (-27.5954, -48.5480),
        "SE" => (-10.9472, -37.0731),
        "SP" => (-23.5505, -46.6333),
        "TO" => (-10.2491, -48.3243),
        _ => (-14.2350, -51.9253),
    }
}

/// Resolve o fuso horário oficial brasileiro (Lei 12.876/2013 e Decreto 9.772/2019).
pub fn resolve_brazil_timezone(
    uf: &str,
    ibge_code: Option<&str>,
    lon: f64,
    now_utc: chrono::DateTime<Utc>,
) -> TimezoneInfo {
    let uf_up = uf.trim().to_ascii_uppercase();
    let ibge = ibge_code.unwrap_or("").trim();

    let (iana, offset_min, official_name) =
        if ibge == "2605459" || (lon > -33.2 && lon < -28.0) {
        (
            "America/Noronha",
            -120,
            "Horário de Fernando de Noronha (FNT)",
        )
    } else if uf_up == "AC"
        || (uf_up == "AM"
            && (AM_UTC_MINUS_5_IBGE.contains(&ibge) || (ibge.is_empty() && lon < -67.5)))
    {
        (
            if uf_up == "AC" {
                "America/Rio_Branco"
            } else {
                "America/Eirunepe"
            },
            -300,
            "Horário do Acre (ACT)",
        )
    } else if matches!(uf_up.as_str(), "AM" | "RR" | "RO" | "MT" | "MS") {
        let iana = match uf_up.as_str() {
            "AM" => "America/Manaus",
            "RR" => "America/Boa_Vista",
            "RO" => "America/Porto_Velho",
            "MT" => "America/Cuiaba",
            _ => "America/Campo_Grande",
        };
        (iana, -240, "Horário do Amazonas / Mato Grosso (AMT)")
    } else {
        let iana = match uf_up.as_str() {
            "PE" => "America/Recife",
            "CE" | "RN" | "PB" | "PI" | "MA" => "America/Fortaleza",
            "BA" => "America/Bahia",
            "AL" | "SE" => "America/Maceio",
            "PA" | "AP" => "America/Belem",
            "TO" => "America/Araguaina",
            _ => "America/Sao_Paulo",
        };
        (iana, -180, "Horário Oficial de Brasília (BRT)")
    };

    let offset_hours = offset_min / 60;
    let utc_offset_label = format!("UTC{offset_hours:+03}:00");
    let local_dt = now_utc + chrono::Duration::minutes(i64::from(offset_min));
    let local_time_now = format!("{:02}:{:02}", local_dt.hour(), local_dt.minute());
    let local_date_now = format!(
        "{:04}-{:02}-{:02}",
        local_dt.year(),
        local_dt.month(),
        local_dt.day()
    );

    TimezoneInfo {
        iana_id: String::from(iana),
        utc_offset_minutes: offset_min,
        utc_offset_label,
        official_name: String::from(official_name),
        observes_dst: false,
        local_time_now,
        local_date_now,
    }
}

fn julian_day_utc(year: i32, month: u32, day: u32, frac_day: f64) -> f64 {
    let (y, m) = if month <= 2 {
        (f64::from(year - 1), f64::from(month + 12))
    } else {
        (f64::from(year), f64::from(month))
    };
    let a = (y / 100.0).floor();
    let b = 2.0 - a + (a / 4.0).floor();
    (365.25 * (y + 4716.0)).floor() + (30.6001 * (m + 1.0)).floor() + f64::from(day) + b - 1524.5
        + frac_day
}

struct SolarOrbitalVars {
    decl_rad: f64,
    decl_deg: f64,
    eot_min: f64,
    distance_au: f64,
}

fn solar_orbital_vars(jd: f64) -> SolarOrbitalVars {
    let t = (jd - 2_451_545.0) / 36_525.0;
    let l0_deg = (280.46646 + t * (36000.76983 + 0.0003032 * t)).rem_euclid(360.0);
    let m_deg = 357.52911 + t * (35999.05029 - 0.0001537 * t);
    let m_rad = m_deg.to_radians();
    let l0_rad = l0_deg.to_radians();

    let e = 0.016708634 - t * (0.000042037 + 0.0000001267 * t);
    let c_deg = m_rad.sin() * (1.914602 - t * (0.004817 + 0.000014 * t))
        + (2.0 * m_rad).sin() * (0.019993 - 0.000101 * t)
        + (3.0 * m_rad).sin() * 0.000289;

    let true_lon_deg = l0_deg + c_deg;
    let true_anom_rad = (m_deg + c_deg).to_radians();
    let distance_au = (1.000001018 * (1.0 - e * e)) / (1.0 + e * true_anom_rad.cos());

    let omega_rad = (125.04 - 1934.136 * t).to_radians();
    let app_lon_rad = (true_lon_deg - 0.00569 - 0.00478 * omega_rad.sin()).to_radians();

    let eps0_deg = 23.0
        + (26.0 + (21.448 - t * (46.815 + t * (0.00059 - t * 0.001813))) / 60.0) / 60.0;
    let eps_rad = (eps0_deg + 0.00256 * omega_rad.cos()).to_radians();

    let decl_rad = (eps_rad.sin() * app_lon_rad.sin()).clamp(-1.0, 1.0).asin();
    let decl_deg = decl_rad.to_degrees();

    let y_var = (eps_rad / 2.0).tan().powi(2);
    let eot_rad = y_var * (2.0 * l0_rad).sin()
        - 2.0 * e * m_rad.sin()
        + 4.0 * e * y_var * m_rad.sin() * (2.0 * l0_rad).cos()
        - 0.5 * y_var * y_var * (4.0 * l0_rad).sin()
        - 1.25 * e * e * (2.0 * m_rad).sin();
    let eot_min = 4.0 * eot_rad.to_degrees();

    SolarOrbitalVars {
        decl_rad,
        decl_deg,
        eot_min,
        distance_au,
    }
}

fn hour_angle_for_zenith_deg(lat_rad: f64, decl_rad: f64, zenith_deg: f64) -> f64 {
    let cos_ha =
        (zenith_deg.to_radians().cos() / (lat_rad.cos() * decl_rad.cos())) - lat_rad.tan() * decl_rad.tan();
    cos_ha.clamp(-1.0, 1.0).acos().to_degrees()
}

fn format_minutes_hhmm(minutes: f64) -> String {
    let total = minutes.rem_euclid(1440.0).round() as u32 % 1440;
    format!("{:02}:{:02}", total / 60, total % 60)
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

/// Calcula efemérides solares exatas (equações NOAA / Meeus) para a posição da cidade na Terra
/// e o dia selecionado.
pub fn compute_solar_ephemeris(
    lat_deg: f64,
    lon_deg: f64,
    tz_offset_min: i32,
    target_date: NaiveDate,
    now_utc: chrono::DateTime<Utc>,
) -> SolarEphemeris {
    let frac_noon_utc = (12.0 - f64::from(tz_offset_min) / 60.0) / 24.0;
    let jd_noon = julian_day_utc(
        target_date.year(),
        target_date.month(),
        target_date.day(),
        frac_noon_utc,
    );
    let orb = solar_orbital_vars(jd_noon);
    let lat_rad = lat_deg.to_radians();

    let ha_sun = hour_angle_for_zenith_deg(lat_rad, orb.decl_rad, 90.833);
    let ha_civil = hour_angle_for_zenith_deg(lat_rad, orb.decl_rad, 96.0);
    let ha_golden = hour_angle_for_zenith_deg(lat_rad, orb.decl_rad, 84.0);

    let solar_noon_min = 720.0 - 4.0 * lon_deg - orb.eot_min + f64::from(tz_offset_min);
    let sunrise_min = solar_noon_min - ha_sun * 4.0;
    let sunset_min = solar_noon_min + ha_sun * 4.0;
    let civil_dawn_min = solar_noon_min - ha_civil * 4.0;
    let civil_dusk_min = solar_noon_min + ha_civil * 4.0;
    let golden_morning_end_min = solar_noon_min - ha_golden * 4.0;
    let golden_evening_start_min = solar_noon_min + ha_golden * 4.0;

    let day_length_minutes = (ha_sun * 8.0).round().clamp(0.0, 1440.0) as u32;
    let day_length_label = format!("{}h {:02}min", day_length_minutes / 60, day_length_minutes % 60);

    let solar_noon_altitude_deg = (90.0 - (lat_deg - orb.decl_deg).abs()).clamp(0.0, 90.0);

    // Elevação e azimute instantâneos para `now_utc`
    let now_frac = (f64::from(now_utc.hour())
        + f64::from(now_utc.minute()) / 60.0
        + f64::from(now_utc.second()) / 3600.0)
        / 24.0;
    let jd_now = julian_day_utc(now_utc.year(), now_utc.month(), now_utc.day(), now_frac);
    let orb_now = solar_orbital_vars(jd_now);
    let local_now = now_utc + chrono::Duration::minutes(i64::from(tz_offset_min));
    let local_now_min = f64::from(local_now.hour()) * 60.0
        + f64::from(local_now.minute())
        + f64::from(local_now.second()) / 60.0;
    let tst = (local_now_min + orb_now.eot_min + 4.0 * lon_deg - f64::from(tz_offset_min))
        .rem_euclid(1440.0);
    let ha_now_deg = if tst / 4.0 < 0.0 {
        tst / 4.0 + 180.0
    } else {
        tst / 4.0 - 180.0
    };
    let ha_now_rad = ha_now_deg.to_radians();
    let cos_z = (lat_rad.sin() * orb_now.decl_rad.sin()
        + lat_rad.cos() * orb_now.decl_rad.cos() * ha_now_rad.cos())
    .clamp(-1.0, 1.0);
    let zenith_rad = cos_z.acos();
    let zenith_deg = zenith_rad.to_degrees();
    let raw_elev = 90.0 - zenith_deg;
    let refraction = if raw_elev > 85.0 {
        0.0
    } else if raw_elev > 5.0 {
        let te = raw_elev.to_radians().tan();
        (58.1 / te - 0.07 / te.powi(3) + 0.000086 / te.powi(5)) / 3600.0
    } else if raw_elev > -0.575 {
        (1735.0
            + raw_elev * (-518.2 + raw_elev * (103.4 + raw_elev * (-12.79 + raw_elev * 0.711))))
            / 3600.0
    } else {
        -20.774 / raw_elev.to_radians().tan() / 3600.0
    };
    let current_elevation_deg = raw_elev + refraction;

    let denom = lat_rad.cos() * zenith_rad.sin();
    let current_azimuth_deg = if denom.abs() < 1e-6 {
        180.0
    } else {
        let cos_az = ((lat_rad.sin() * cos_z - orb_now.decl_rad.sin()) / denom).clamp(-1.0, 1.0);
        let az_base = cos_az.acos().to_degrees();
        if ha_now_deg > 0.0 {
            (az_base + 180.0).rem_euclid(360.0)
        } else {
            (540.0 - az_base).rem_euclid(360.0)
        }
    };

    let (solar_phase, solar_phase_label) = if local_now_min < civil_dawn_min || local_now_min >= civil_dusk_min {
        ("night", "Noite")
    } else if local_now_min < sunrise_min + 30.0 {
        ("dawn", "Aurora / Nascer do Sol")
    } else if local_now_min < solar_noon_min - 75.0 {
        ("morning", "Manhã")
    } else if local_now_min <= solar_noon_min + 75.0 {
        ("noon", "Zênite Solar")
    } else if local_now_min < sunset_min - 35.0 {
        ("afternoon", "Tarde")
    } else {
        ("dusk", "Crepúsculo / Pôr do Sol")
    };

    let day_progress_pct = if local_now_min >= sunrise_min && local_now_min <= sunset_min && sunset_min > sunrise_min {
        Some(round2(
            ((local_now_min - sunrise_min) / (sunset_min - sunrise_min) * 100.0).clamp(0.0, 100.0),
        ))
    } else {
        None
    };

    let doy = target_date.ordinal();
    let hemisphere = if lat_deg.abs() < 0.5 {
        "Linha do Equador"
    } else if lat_deg < 0.0 {
        "Hemisfério Sul"
    } else {
        "Hemisfério Norte"
    };

    let season_label = if lat_deg.abs() < 5.0 {
        "Regime Equatorial (fotoperíodo quase constante ~12h)"
    } else if lat_deg < 0.0 {
        match doy {
            80..=171 => "Outono Austral",
            172..=265 => "Inverno Austral",
            266..=354 => "Primavera Austral",
            _ => "Verão Austral",
        }
    } else {
        match doy {
            80..=171 => "Primavera Boreal",
            172..=265 => "Verão Boreal",
            266..=354 => "Outono Boreal",
            _ => "Inverno Boreal",
        }
    };

    let solstice_equinox_note = format!(
        "A {:.2}° de latitude ({}), a inclinação axial da Terra (23,44°) produz declinação solar de {:+.2}° nesta data e altura máxima do Sol de {:.1}° ao meio-dia solar ({}).",
        lat_deg.abs(),
        hemisphere,
        orb.decl_deg,
        solar_noon_altitude_deg,
        format_minutes_hhmm(solar_noon_min)
    );

    SolarEphemeris {
        date: target_date.format("%Y-%m-%d").to_string(),
        day_of_year: doy,
        latitude: round4(lat_deg),
        longitude: round4(lon_deg),
        hemisphere: String::from(hemisphere),
        sunrise_local: format_minutes_hhmm(sunrise_min),
        solar_noon_local: format_minutes_hhmm(solar_noon_min),
        sunset_local: format_minutes_hhmm(sunset_min),
        civil_dawn_local: format_minutes_hhmm(civil_dawn_min),
        civil_dusk_local: format_minutes_hhmm(civil_dusk_min),
        golden_hour_morning_end: format_minutes_hhmm(golden_morning_end_min),
        golden_hour_evening_start: format_minutes_hhmm(golden_evening_start_min),
        sunrise_minutes: round2(sunrise_min),
        solar_noon_minutes: round2(solar_noon_min),
        sunset_minutes: round2(sunset_min),
        day_length_minutes,
        day_length_label,
        solar_declination_deg: round2(orb.decl_deg),
        equation_of_time_min: round2(orb.eot_min),
        solar_noon_altitude_deg: round2(solar_noon_altitude_deg),
        current_elevation_deg: round2(current_elevation_deg),
        current_azimuth_deg: round2(current_azimuth_deg),
        solar_phase: String::from(solar_phase),
        solar_phase_label: String::from(solar_phase_label),
        day_progress_pct,
        season_label: String::from(season_label),
        earth_sun_distance_au: round4(orb.distance_au),
        solstice_equinox_note,
    }
}

/// Refina o bioma predominante do município combinando UF e coordenadas geográficas reais
/// (ex.: litoral de PE/BA/AL/RN/PB/SE é Mata Atlântica litorânea, interior é Caatinga).
pub fn classify_brazil_biome(uf: &str, lat: f64, lon: f64) -> &'static str {
    match uf.trim().to_ascii_uppercase().as_str() {
        "AC" | "AM" | "AP" | "PA" | "RO" | "RR" => "amazonia",
        "TO" => {
            if lat > -7.2 && lon < -48.5 {
                "amazonia"
            } else {
                "cerrado"
            }
        }
        "MA" => {
            if lon < -45.2 && lat > -5.5 {
                "amazonia"
            } else {
                "cerrado"
            }
        }
        "MT" => {
            if lat > -13.0 {
                "amazonia"
            } else if lat < -16.0 && lon < -56.2 {
                "pantanal"
            } else {
                "cerrado"
            }
        }
        "MS" => {
            if lon < -55.8 && lat > -22.2 {
                "pantanal"
            } else {
                "cerrado"
            }
        }
        "DF" | "GO" => "cerrado",
        "PI" => {
            if lon < -43.5 && lat < -7.5 {
                "cerrado"
            } else {
                "caatinga"
            }
        }
        "CE" => "caatinga",
        "RN" => {
            if lon > -35.6 && lat < -5.3 {
                "mata-atlantica"
            } else {
                "caatinga"
            }
        }
        "PB" => {
            if lon > -35.45 {
                "mata-atlantica"
            } else {
                "caatinga"
            }
        }
        "PE" => {
            if lon > -35.65 {
                "mata-atlantica"
            } else {
                "caatinga"
            }
        }
        "AL" => {
            if lon > -36.45 {
                "mata-atlantica"
            } else {
                "caatinga"
            }
        }
        "SE" => {
            if lon > -37.55 {
                "mata-atlantica"
            } else {
                "caatinga"
            }
        }
        "BA" => {
            if lon > -39.8 && lat < -12.0 {
                "mata-atlantica"
            } else if lon < -44.0 {
                "cerrado"
            } else {
                "caatinga"
            }
        }
        "MG" => {
            if lon > -44.0 && lat < -17.5 {
                "mata-atlantica"
            } else if lat > -16.5 && lon > -44.5 {
                "caatinga"
            } else {
                "cerrado"
            }
        }
        "ES" | "RJ" | "SP" | "PR" | "SC" => "mata-atlantica",
        "RS" => {
            if lat > -29.2 && lon > -53.0 {
                "mata-atlantica"
            } else {
                "pampa"
            }
        }
        _ => "mata-atlantica",
    }
}

fn biome_scientific_profile(biome_key: &str) -> BiomeScientificProfile {
    match biome_key {
        "amazonia" => BiomeScientificProfile {
            key: "amazonia",
            name: "Amazônia",
            vegetation_summary: "Floresta Ombrófila Densa de terra firme, matas de várzea e igapó sazonalmente alagadas, campinaranas e florestas de transição com elevadíssima biomassa e ciclagem hidrológica ('rios voadores').",
            vegetation_highlights: &[
                "Floresta Ombrófila Densa de terra firme e dossel estratificado",
                "Matas de várzea e igapó reguladas pelo pulso de inundação",
                "Serviço ecossistêmico crítico de evapotranspiração continental",
            ],
            species: &[
                ("Victoria amazonica", "Vitória-régia", "Flora Aquática", "Plantae", "Macrófita de várzea e lagos amazônicos", "Pouco Preocupante"),
                ("Bertholletia excelsa", "Castanheira-do-brasil", "Flora Arbórea", "Plantae", "Árvore emergente chave da sociobiodiversidade", "Vulnerável (IUCN)"),
                ("Inia geoffrensis", "Boto-cor-de-rosa", "Mamífero Aquático", "Animalia", "Predador de topo e bioindicador fluvial", "Em Perigo (IUCN)"),
                ("Harpia harpyja", "Gavião-real / Harpia", "Ave de Rapina", "Animalia", "Indicador de integridade do dossel florestal", "Vulnerável (IUCN)"),
                ("Arapaima gigas", "Pirarucu", "Peixe de Água Doce", "Animalia", "Espécie emblemática de manejo sustentável em várzeas", "Manejo Regulado"),
            ],
        },
        "caatinga" => BiomeScientificProfile {
            key: "caatinga",
            name: "Caatinga",
            vegetation_summary: "Único bioma exclusivamente brasileiro: floresta tropical sazonalmente seca (savana-estépica) com vegetação xerófila caducifólia, cactáceas, bromeliáceas, matas ciliares de rios intermitentes e brejos de altitude.",
            vegetation_highlights: &[
                "Savana-estépica arborizada e arbustiva adaptada à seca periódica",
                "Alta taxa de endemismo vegetal e regeneração rápida no período chuvoso",
                "Sensibilidade crítica à desertificação e desmatamento para lenha",
            ],
            species: &[
                ("Cereus jamacaru", "Mandacaru", "Flora Xerófila", "Plantae", "Cactácea estruturante e reserva hídrica na estiagem", "Pouco Preocupante"),
                ("Spondias tuberosa", "Umbuzeiro", "Flora Arbórea", "Plantae", "Árvore sagrada do sertão com xilopódios armazenadores de água", "Endêmica do Brasil"),
                ("Tolypeutes tricinctus", "Tatu-bola-da-caatinga", "Mamífero", "Animalia", "Espécie endêmica ameaçada pela perda de habitat", "Vulnerável (IUCN)"),
                ("Cyanopsitta spixii", "Ararinha-azul", "Ave", "Animalia", "Símbolo da conservação da Caatinga e reintrodução", "Criticamente Ameaçada"),
                ("Ziziphus joazeiro", "Juazeiro", "Flora Arbórea", "Plantae", "Espécie perenifólia que mantém sombra durante a seca", "Endêmica do Brasil"),
            ],
        },
        "cerrado" => BiomeScientificProfile {
            key: "cerrado",
            name: "Cerrado",
            vegetation_summary: "Savana mais biodiversa do planeta e 'caixa d'água do Brasil': mosaico de cerradão, cerrado stricto sensu, campos limpos, matas de galeria e veredas de buritis que recarregam os principais aquíferos sul-americanos.",
            vegetation_highlights: &[
                "Raízes profundas ('floresta invertida') que garantem recarga hídrica",
                "Veredas de buritis e matas de galeria protegendo nascentes",
                "Adaptação evolutiva a solos ácidos e regime sazonal de estiagem",
            ],
            species: &[
                ("Caryocar brasiliense", "Pequizeiro", "Flora Arbórea", "Plantae", "Árvore chave da cultura alimentar e polinização noturna", "Protegida por Lei"),
                ("Mauritia flexuosa", "Buriti", "Palmeira de Vereda", "Plantae", "Indicadora de nascentes, veredas e lençol freático raso", "Pouco Preocupante"),
                ("Chrysocyon brachyurus", "Lobo-guará", "Mamífero", "Animalia", "Dispersor essencial da lobeira e regulador de campos", "Quase Ameaçada"),
                ("Myrmecophaga tridactyla", "Tamanduá-bandeira", "Mamífero", "Animalia", "Controle biológico de cupins e formigas no Cerrado", "Vulnerável (IUCN)"),
                ("Rhea americana", "Ema", "Ave", "Animalia", "Maior ave nativa sul-americana, dispersora de sementes", "Quase Ameaçada"),
            ],
        },
        "pantanal" => BiomeScientificProfile {
            key: "pantanal",
            name: "Pantanal",
            vegetation_summary: "Maior planície alagável contínua do planeta, regulada pelo pulso anual de cheia e vazante da Bacia do Alto Paraguai, combinando campos inundáveis, cordilheiras, capões, matas ciliares e corixos.",
            vegetation_highlights: &[
                "Dinâmica ecológica governada pelo pulso sazonal de inundação",
                "Mosaico de vegetação aquática, campos de vazante e capões",
                "Vulnerabilidade extrema a incêndios secos e assoreamento de cabeceiras",
            ],
            species: &[
                ("Jabiru mycteria", "Tuiuiú / Jaburu", "Ave Aquática", "Animalia", "Ave símbolo do Pantanal e indicadora de planícies alagadas", "Pouco Preocupante"),
                ("Panthera onca", "Onça-pintada", "Mamífero", "Animalia", "Predador de topo mantenedor do equilíbrio trófico", "Quase Ameaçada"),
                ("Anodorhynchus hyacinthinus", "Arara-azul-grande", "Ave", "Animalia", "Dependente de manduvis e palmeiras acuri/bocaiuva", "Vulnerável (IUCN)"),
                ("Handroanthus heptaphyllus", "Piúva / Ipê-roxo", "Flora Arbórea", "Plantae", "Árvore característica de cordilheiras e capões", "Pouco Preocupante"),
                ("Pteronura brasiliensis", "Ariranha", "Mamífero Aquático", "Animalia", "Bioindicador sensível da qualidade dos rios pantaneiros", "Em Perigo (IUCN)"),
            ],
        },
        "pampa" => BiomeScientificProfile {
            key: "pampa",
            name: "Pampa",
            vegetation_summary: "Campos sulinos temperados de altíssima riqueza herbácea (centenas de gramíneas e leguminosas nativas), entremeados por matas ciliares, banhados, coxilhas e capões de mata subtropical.",
            vegetation_highlights: &[
                "Ecossistema campestre nativo com elevada diversidade de gramíneas",
                "Banhados e áreas úmidas estratégicas para aves migratórias",
                "Pressão estrutural por conversão agrícola e silvicultura exótica",
            ],
            species: &[
                ("Erythrina crista-galli", "Corticeira-do-banhado", "Flora Arbórea", "Plantae", "Árvore nativa de banhados e margens de arroios", "Pouco Preocupante"),
                ("Ozotoceros bezoarticus", "Veado-campeiro", "Mamífero", "Animalia", "Herbívoro nativo indicador de campos preservados", "Quase Ameaçada"),
                ("Gubernatrix cristata", "Cardeal-amarelo", "Ave", "Animalia", "Ave campestre ameaçada por captura e perda de habitat", "Em Perigo (IUCN)"),
                ("Butia odorata", "Butiazeiro", "Palmeira Nativa", "Plantae", "Palmeira emblemática dos butiazais e sociobiodiversidade", "Ameaçada (RS)"),
                ("Vanellus chilensis", "Quero-quero", "Ave", "Animalia", "Ave sentinela onipresente nos campos e coxilhas", "Pouco Preocupante"),
            ],
        },
        _ => BiomeScientificProfile {
            key: "mata-atlantica",
            name: "Mata Atlântica",
            vegetation_summary: "Hotspot mundial de biodiversidade: floresta ombrófila densa e mista, floresta estacional semidecidual, restingas, manguezais estuarinos e brejos litorâneos que protegem encostas, mananciais urbanos e microclima.",
            vegetation_highlights: &[
                "Manguezais, estuários e restingas amortecem marés e cheias urbanas",
                "Remanescentes florestais protegem encostas e nascentes metropolitanas",
                "Hotspot global com altíssimo endemismo e fragmentação histórica",
            ],
            species: &[
                ("Paubrasilia echinata", "Pau-brasil", "Flora Arbórea", "Plantae", "Árvore nacional histórica da floresta costeira", "Em Perigo (IUCN)"),
                ("Rhizophora mangle", "Mangue-vermelho", "Flora Estuarina", "Plantae", "Berçário marinho e barreira natural contra erosão costeira", "Protegida (APP)"),
                ("Hydrochoerus hydrochaeris", "Capivara", "Mamífero", "Animalia", "Mamífero semiaquático ligado a rios e várzeas urbanas (etimo de Capibaribe)", "Pouco Preocupante"),
                ("Ucides cordatus", "Caranguejo-uçá", "Crustáceo Estuarino", "Animalia", "Engenheiro de ecossistema e sustento de comunidades pesqueiras", "Quase Ameaçada"),
                ("Bradypus variegatus", "Preguiça-comum", "Mamífero", "Animalia", "Indicadora de conectividade de copas em fragmentos urbanos", "Pouco Preocupante"),
            ],
        },
    }
}

fn regional_climate_baseline(uf: &str, biome_key: &str, lat: f64, lon: f64) -> (&'static str, &'static str, &'static [&'static str]) {
    match biome_key {
        "amazonia" => (
            "Af / Am",
            "Equatorial quente e úmido, com temperaturas médias anuais entre 25 °C e 28 °C, baixa amplitude térmica anual e precipitação abundante (1.800 a 3.000 mm/ano) modulada pela Zona de Convergência Intertropical.",
            &[
                "Umidade relativa elevada ao longo do ano",
                "Regime de cheias e vazantes governado pela estação chuvosa",
                "Sensibilidade a ilhas de calor urbanas e eventos extremos de estiagem",
            ],
        ),
        "caatinga" => (
            "BSh",
            "Semiárido quente de baixa latitude, com elevada insolação anual (>2.600 h/ano), alta taxa de evapotranspiração e chuvas irregulares concentradas em poucos meses (400 a 800 mm/ano).",
            &[
                "Elevado balanço radioativo solar e risco de estresse térmico",
                "Variabilidade interanual das chuvas associada ao Atlântico Tropical e ENSO",
                "Segurança hídrica e cisternas/adutoras como pilar vital central",
            ],
        ),
        "cerrado" => (
            "Aw / Cwa",
            "Tropical sazonal com duas estações bem definidas: verão quente e chuvoso (outubro a abril) e inverno seco (maio a setembro) com baixa umidade relativa do ar.",
            &[
                "Umidade relativa pode cair abaixo de 20% no pico da estação seca",
                "Recarga dos lençóis freáticos depende das chuvas de verão",
                "Risco sazonal de queimadas e doenças respiratórias na estiagem",
            ],
        ),
        "pantanal" => (
            "Aw",
            "Tropical de savana com verão quente e chuvoso e inverno ameno e seco, sujeito a frentes frias (friagens) e forte contraste hídrico entre cheia e seca.",
            &[
                "Amplitude térmica acentuada em episódios de friagem no inverno",
                "Forte acoplamento entre chuvas no planalto e cheia na planície",
                "Risco elevado de incêndios florestais no fim do período seco",
            ],
        ),
        "pampa" => (
            "Cfa",
            "Subtropical úmido com chuvas bem distribuídas ao longo do ano, verões quentes e invernos frios sob influência de massas polares e frentes frias.",
            &[
                "Quatro estações astronômicas bem marcadas e maior variação do fotoperíodo",
                "Ocorrência de geadas no inverno e tempestades convectivas no verão",
                "Vulnerabilidade crescente a eventos extremos de chuva intensa",
            ],
        ),
        _ => {
            if lat > -16.0 && lon > -40.5 {
                (
                    "As / Am",
                    "Tropical litorâneo quente e úmido (Köppen As/Am), sob influência dos ventos alísios de sudeste, com chuvas concentradas entre outono e inverno (abril a agosto) e verão ensolarado.",
                    &[
                        "Brisa marítima constante e elevada umidade costeira",
                        "Eventos extremos de chuva concentrada exigem drenagem e proteção de encostas",
                        "Forte incidência solar durante todo o ano próximo à faixa tropical",
                    ],
                )
            } else if matches!(uf, "SC" | "PR") || lat < -23.5 {
                (
                    "Cfa / Cfb",
                    "Subtropical úmido / temperado de altitude, com chuvas bem distribuídas, verões amenos a quentes e invernos frescos com frentes frias frequentes.",
                    &[
                        "Amplitude térmica anual expressiva entre verão e inverno",
                        "Alta influência orográfica da Serra do Mar e planaltos",
                        "Risco hidrológico em vales encaixados sob chuvas persistentes",
                    ],
                )
            } else {
                (
                    "Cwa / Aw",
                    "Tropical atlântico / tropical de altitude, com verões quentes e chuvosos e invernos mais secos e amenos influenciados pelo relevo e pela massa tropical atlântica.",
                    &[
                        "Verões chuvosos com risco de enchentes urbanas e deslizamentos",
                        "Modulação térmica significativa por altitude e cobertura arbórea",
                        "Ilhas de calor urbanas agravam vulnerabilidade vital em bairros adensados",
                    ],
                )
            }
        }
    }
}

fn regional_hydrography_baseline(uf: &str, lat: f64, lon: f64) -> (&'static str, &'static str, &'static [&'static str]) {
    match uf.trim().to_ascii_uppercase().as_str() {
        "AC" | "AM" | "AP" | "RO" | "RR" | "PA" => (
            "Região Hidrográfica Amazônica (ANA)",
            "Inserida na maior bacia hidrográfica do planeta, caracterizada por rios de águas brancas, pretas e claras, extensas planícies de várzea e transporte fluvial vital.",
            &[
                "Navegabilidade e conectividade ribeirinha essenciais aos serviços públicos",
                "Saneamento básico em áreas alagáveis exige engenharia adaptada ao pulso hídrico",
            ],
        ),
        "TO" | "GO" if lat > -15.5 => (
            "Região Hidrográfica do Tocantins-Araguaia (ANA)",
            "Bacia de drenagem central-norte com extensos afluentes de cerrado e transição amazônica, estratégica para abastecimento, pesca e geração hidrelétrica.",
            &[
                "Vazões fortemente sazonais entre estação chuvosa e estiagem",
                "Proteção de veredas e nascentes de cabeceira é crítica para o abastecimento",
            ],
        ),
        "MA" => (
            "Região Hidrográfica Atlântico Nordeste Ocidental (ANA)",
            "Bacias litorâneas e de transição com estuários, reentrâncias maranhenses, rios perenes e aquíferos sedimentares costeiros.",
            &[
                "Estuários e manguezais sustentam segurança alimentar costeira",
                "Forte interação entre marés oceânicas e drenagem fluvial",
            ],
        ),
        "PI" => (
            "Região Hidrográfica do Parnaíba (ANA)",
            "Dominada pelo rio Parnaíba e seus afluentes, combinando cursos perenes, rios intermitentes do semiárido e o grande aquífero sedimentar da Bacia do Parnaíba.",
            &[
                "Reserva subterrânea estratégica na Bacia Sedimentar do Parnaíba",
                "Uso múltiplo da água exige gestão integrada entre cidades e agricultura",
            ],
        ),
        "PE" | "PB" | "RN" | "CE" | "AL" => {
            if lon < -37.2 && matches!(uf, "PE" | "AL") {
                (
                    "Região Hidrográfica do São Francisco (ANA)",
                    "Inserida na bacia do Rio São Francisco (Velho Chico) e afluentes intermitentes do semiárido, com sistemas de transposição, açudes e perímetros irrigados.",
                    &[
                        "Dependência vital de mananciais de integração e reservação hídrica",
                        "Recuperação de matas ciliares e saneamento evitam eutrofização",
                    ],
                )
            } else {
                (
                    "Região Hidrográfica Atlântico Nordeste Oriental (ANA)",
                    "Bacias costeiras que nascem no Planalto da Borborema e deságuam no Atlântico, articulando rios perenes na zona da mata, rios intermitentes no sertão e estuários urbanos.",
                    &[
                        "Confluência de rios costeiros e maré impõe desafios de drenagem urbana",
                        "Saneamento e despoluição fluvial impactam diretamente o eixo vital",
                    ],
                )
            }
        }
        "BA" | "SE" => {
            if lon < -41.5 {
                (
                    "Região Hidrográfica do São Francisco (ANA)",
                    "Abrange o médio/submédio São Francisco e seus afluentes, com forte relevância para abastecimento humano, irrigação e equilíbrio semiárido.",
                    &[
                        "Segurança hídrica vinculada à vazão regularizada e proteção de nascentes",
                        "Monitoramento da qualidade da água e cobertura de esgotamento",
                    ],
                )
            } else {
                (
                    "Região Hidrográfica Atlântico Leste (ANA)",
                    "Rede de bacias litorâneas e do recôncavo que drenam chapadas e tabuleiros costeiros rumo ao Atlântico, combinando rios permanentes e bacias semiáridas.",
                    &[
                        "Mananciais costeiros sob alta pressão demográfica",
                        "Proteção de baías, lagoas e estuários contra lançamento de esgoto",
                    ],
                )
            }
        }
        "MS" | "MT" if lon < -55.2 => (
            "Região Hidrográfica do Paraguai (ANA)",
            "Compreende as cabeceiras no planalto e a planície inundável do Pantanal, com drenagem lenta, corixos, baías e elevada sensibilidade ao assoreamento.",
            &[
                "Conservação das nascentes no planalto determina o pulso hídrico pantaneiro",
                "Baixa declividade amplia impacto de alterações no uso do solo",
            ],
        ),
        "RJ" | "ES" => (
            "Região Hidrográfica Atlântico Sudeste (ANA)",
            "Bacias da vertente atlântica da Serra do Mar e Mantiqueira (como Paraíba do Sul e Doce), com alta densidade populacional e demanda intensiva por água.",
            &[
                "Abastecimento metropolitano dependente de transposições e mananciais serranos",
                "Risco hidrológico elevado em fundos de vale urbanizados",
            ],
        ),
        "RS" | "SC" if lon > -51.5 => (
            "Região Hidrográfica Atlântico Sul (ANA)",
            "Bacias costeiras e sistemas lagunares (como Guaíba, Patos e Mirim) drenando a Serra Geral rumo ao oceano, com elevada suscetibilidade a cheias rápidas e represamento por vento.",
            &[
                "Sistemas lagunares e deltas exigem sistemas de proteção contra cheias",
                "Drenagem e resiliência climática são determinantes para a superfície vital",
            ],
        ),
        "RS" => (
            "Região Hidrográfica do Uruguai (ANA)",
            "Bacia fronteiriça drenando os campos sulinos e o planalto meridional, com grande importância agropecuária, energética e ambiental.",
            &[
                "Afluentes sujeitos a cheias rápidas sob eventos extremos de chuva",
                "Integração com o Sistema Aquífero Guarani em porções sedimentares",
            ],
        ),
        _ => (
            "Região Hidrográfica do Paraná (ANA)",
            "Maior concentração populacional e econômica do país, drenada pelos rios Grande, Paranaíba, Tietê, Paranapanema e Iguaçu, sobrepondo-se ao Sistema Aquífero Guarani.",
            &[
                "Pressão urbana e industrial exige alta taxa de coleta e tratamento de esgoto",
                "Acesso estratégico ao Sistema Aquífero Guarani em bacias sedimentares",
            ],
        ),
    }
}

fn regional_geology_baseline(uf: &str, lat: f64, lon: f64) -> (&'static str, &'static str, &'static [&'static str]) {
    match uf.trim().to_ascii_uppercase().as_str() {
        "PE" | "PB" | "RN" | "CE" | "AL" | "SE" => {
            if lon > -35.6 {
                (
                    "Província Costeira & Margem Continental / Borborema (CPRM/SGB)",
                    "Planícies flúvio-marinhas quaternárias, recifes de arenito/coral, tabuleiros sedimentares da Formação Barreiras e embasamento cristalino da Província Borborema no interior.",
                    &[
                        "Morros e barreiras sedimentares exigem contenção geotécnica em períodos chuvosos",
                        "Planícies costeiras baixas apresentam vulnerabilidade à elevação do nível do mar e marés",
                    ],
                )
            } else {
                (
                    "Província Borborema (CPRM/SGB)",
                    "Terrenos pré-cambrianos cristalinos (gnaisses, granitos e xistos) modelados em depressões sertanejas, maciços residuais (brejos de altitude) e bacias sedimentares interiores.",
                    &[
                        "Solos rasos sobre embasamento cristalino reduzem infiltração profunda",
                        "Aquíferos fissurais exigem gestão criteriosa da água subterrânea",
                    ],
                )
            }
        }
        "BA" | "MG" if lat > -18.5 && lon < -40.5 => (
            "Cráton do São Francisco & Faixas Marginais (CPRM/SGB)",
            "Embasamento antigo recoberto por sequências sedimentares, chapadas, serras quartzíticas e relevos cársticos com cavernas e aquíferos carbonáticos.",
            &[
                "Chapadas e serras atuam como divisores de águas continentais",
                "Presença de províncias minerais requer controle socioambiental rigoroso",
            ],
        ),
        "RJ" | "ES" | "SC" | "PR" | "SP" if lon > -47.0 => (
            "Província Mantiqueira & Planalto Atlântico (CPRM/SGB)",
            "Faixa orogênica neoproterozoica com escarpas cristalinas (Serra do Mar e Mantiqueira), morros em 'meia-laranja' e planícies aluviais costeiras.",
            &[
                "Relevo acidentado de escarpas aumenta risco de escorregamentos sob chuva extrema",
                "Solos espessos (latossolos e argissolos) sobre rochas granito-gnáissicas",
            ],
        ),
        "SP" | "PR" | "SC" | "RS" | "MS" | "GO" => (
            "Bacia Sedimentar do Paraná (CPRM/SGB)",
            "Grande sinéclise intracratônica com arenitos (Formações Botucatu e Pirambóia), derrames basálticos da Formação Serra Geral e solos férteis (terra roxa / nitossolos e latossolos).",
            &[
                "Arenitos porosos hospedam o Sistema Aquífero Guarani",
                "Cuestas basálticas e planaltos ondulados sustentam alta produtividade agrícola",
            ],
        ),
        "DF" | "TO" | "MT" => (
            "Província Tocantins & Chapadas Centrais (CPRM/SGB)",
            "Planalto Central brasileiro formado por dobramentos antigos, chapadões sedimentares, latossolos profundos e relevos planos de elevada altitude relativa.",
            &[
                "Latossolos profundos favorecem infiltração e recarga de grandes bacias",
                "Planaltos e chapadas configuram os grandes divisores hidrográficos nacionais",
            ],
        ),
        "PI" | "MA" => (
            "Bacia Sedimentar do Parnaíba (CPRM/SGB)",
            "Extensa bacia paleozoica-mesozoica com chapadas sedimentares, cuestas, vales amplos e expressivos reservatórios subterrâneos.",
            &[
                "Formações areníticas armazenam importantes aquíferos regionais",
                "Transição geomorfológica entre planícies litorâneas e chapadas interiores",
            ],
        ),
        _ => (
            "Cráton Amazônico & Bacias Sedimentares Amazônicas (CPRM/SGB)",
            "Escudos antigos das Guianas e Brasil Central circundando extensas bacias sedimentares cenozoicas (Solimões/Amazonas), planícies aluviais holocênicas e terraços de terra firme.",
            &[
                "Dinâmica fluvial intensa remodela margens (terras caídas) e ilhas sedimentares",
                "Solos de terra firme geralmente intemperizados contrastam com várzeas férteis",
            ],
        ),
    }
}

async fn resolve_wiki_territory(
    state: &AppState,
    territory_id: &str,
) -> ApiResult<ResolvedWikiTerritory> {
    let tid = territory_id.trim();
    if tid.is_empty() {
        return Err(StoreError::BadRequest(String::from("territory_id vazio.")).into());
    }

    let info = state
        .oltp
        .resolve_municipality_info(tid)
        .await?
        .ok_or_else(|| {
            StoreError::NotFound(format!(
                "Território não encontrado para enciclopédia: {tid}"
            ))
        })?;

    let uf = info
        .uf
        .as_deref()
        .map(str::trim)
        .filter(|s| state_def_for_uf(s).is_some())
        .map(str::to_ascii_uppercase)
        .or_else(|| {
            info.ibge_code
                .as_deref()
                .map(str::trim)
                .filter(|c| c.len() >= 2)
                .and_then(|c| BRAZIL_STATES.iter().find(|s| s.ibge_code == &c[..2]))
                .map(|s| String::from(s.uf))
        })
        .or_else(|| {
            info.municipality_id
                .strip_prefix("br-")
                .and_then(|rest| rest.split('-').next())
                .filter(|s| s.len() == 2)
                .and_then(state_def_for_uf)
                .map(|s| String::from(s.uf))
        })
        .ok_or_else(|| {
            StoreError::BadRequest(format!(
                "Não foi possível determinar a UF do território '{tid}'."
            ))
        })?;
    let state_name = info.state_name.unwrap_or_else(|| {
        state_def_for_uf(&uf)
            .map(|s| String::from(s.name))
            .unwrap_or_else(|| uf.clone())
    });
    let region = info.region.unwrap_or_else(|| {
        state_def_for_uf(&uf)
            .map(|s| String::from(s.region))
            .unwrap_or_else(|| String::from("Brasil"))
    });
    let (lat, lon, is_capital_fallback, coordinates_source) = match (info.lat, info.lon) {
        (Some(lat), Some(lon)) => (lat, lon, false, "territory_centroid"),
        _ => {
            let (fb_lat, fb_lon) = uf_capital_fallback_coords(&uf);
            (fb_lat, fb_lon, true, "uf_capital_fallback")
        }
    };

    Ok(ResolvedWikiTerritory {
        requested_territory_id: info.requested_territory_id,
        municipality_id: info.municipality_id,
        city_name: info.city_name,
        uf,
        state_name,
        region,
        ibge_code: info.ibge_code,
        lat,
        lon,
        is_capital_fallback,
        coordinates_source,
    })
}

fn cache_file_path(cache_dir: &Path, key: &str) -> PathBuf {
    cache_dir.join(format!("{key}.wiki.json"))
}

fn is_complete_external_cache(data: &CachedExternalWikiData) -> bool {
    data.ibge_live && data.wikipedia_live
}

fn read_cached_external(cache_dir: &Path, key: &str) -> Option<CachedExternalWikiData> {
    let raw = fs::read_to_string(cache_file_path(cache_dir, key)).ok()?;
    let parsed: CachedExternalWikiData = serde_json::from_str(&raw).ok()?;
    let age = now_epoch_secs().saturating_sub(parsed.fetched_at);
    let ttl = if is_complete_external_cache(&parsed) {
        WIKI_CACHE_TTL_SECS
    } else {
        PARTIAL_WIKI_CACHE_TTL_SECS
    };
    if age < ttl {
        Some(parsed)
    } else {
        None
    }
}

fn write_cached_external(cache_dir: &Path, key: &str, data: &CachedExternalWikiData) {
    if fs::create_dir_all(cache_dir).is_err() {
        return;
    }
    let dest = cache_file_path(cache_dir, key);
    let tmp = dest.with_extension("part");
    if let Ok(bytes) = serde_json::to_vec(data)
        && fs::write(&tmp, &bytes).is_ok()
        && fs::rename(&tmp, &dest).is_err()
    {
        let _ = fs::remove_file(&tmp);
        let _ = fs::write(&dest, &bytes);
    }
}

fn build_wiki_http_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("CapibaCivicTech/0.2 (https://github.com/capiba; wiki-sovereign-proxy)");

    for var in [
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
    ] {
        if let Some(path) = get_env_var(var)
            && let Ok(bytes) = fs::read(&path)
        {
            if let Ok(certs) = reqwest::Certificate::from_pem_bundle(&bytes) {
                for cert in certs {
                    builder = builder.add_root_certificate(cert);
                }
            } else if let Ok(cert) = reqwest::Certificate::from_pem(&bytes) {
                builder = builder.add_root_certificate(cert);
            }
            break;
        }
    }
    builder.build().map_err(|e| e.to_string())
}

async fn get_json_opt(client: &reqwest::Client, url: &str) -> Option<Value> {
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<Value>().await.ok()
}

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

/// Remove marcações wikitext/HTML simples e retorna parágrafo limpo.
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
    let imediata = val
        .pointer("/regiao-imediata/nome")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let intermediaria = val
        .pointer("/regiao-imediata/regiao-intermediaria/nome")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some((meso, micro, intermediaria, imediata))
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

fn normalize_wikidata_altitude_m(claims: &Value) -> Option<f64> {
    let (val, unit) = extract_quantity_claim(claims, "P2044")?;
    let meters = match unit.as_deref() {
        Some("Q828224") => val * 1000.0, // quilômetro
        Some("Q174728") => val / 100.0,  // centímetro
        Some("Q3710") => val * 0.3048,   // pé
        _ => val,                        // metro (Q11573) ou padrão
    };
    Some(round2(meters))
}

fn normalize_wikidata_area_km2(claims: &Value) -> Option<f64> {
    let (val, unit) = extract_quantity_claim(claims, "P2046")?;
    let km2 = match unit.as_deref() {
        Some("Q35852") => val / 100.0,         // hectare -> km²
        Some("Q25343") => val / 1_000_000.0,   // metro quadrado -> km²
        Some("Q232291") => val * 2.589_988_11, // milha quadrada -> km²
        _ => val,                              // km² (Q712226) ou padrão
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
    // Formato típico: "+1537-03-12T00:00:00Z" ou "+1897-12-12T00:00:00Z"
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WikiExtractSection {
    pub level: u8,
    pub heading: String,
    pub body: String,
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

/// Extrai seções temáticas da Wikipédia em português em ordem documental (`explaintext=1`),
/// agregando subseções filhas ao capítulo de nível 2 quando a seção principal abre direto
/// com subseções (ex.: `== História ==` seguida de `=== Primeiros povos ===`).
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
        // Subseção (nível >= 3): preserva como seção própria E alimenta a seção pai nível 2
        // caso ela ainda tenha pouco ou nenhum texto direto.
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
    // Palavras curtas que causariam falsos positivos por prefixo/substring ("rios" em "ferroviarios", "solo" em "solucao")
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

fn find_matching_wiki_section(
    sections: &[WikiExtractSection],
    keywords: &[&str],
) -> Option<String> {
    // Respeita a prioridade explícita das palavras-chave (evita que "etimologia" ou "comercio" vençam
    // "historia" / "economia", e evita falsos positivos como "agricultura" casando "cultura").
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

fn resolve_ptwiki_title_candidate(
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

async fn load_or_fetch_external_wiki(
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

    if let Some(cached) = read_cached_external(&cache_dir, &cache_key) {
        return (cached, "disk-cache");
    }

    if !remote_wiki_enabled(state) {
        return (CachedExternalWikiData::default(), "offline-scientific-baseline");
    }

    let lock = wiki_fetch_lock(&cache_key);
    let _guard = lock.lock().await;
    if let Some(cached) = read_cached_external(&cache_dir, &cache_key) {
        return (cached, "disk-cache");
    }

    let Ok(client) = build_wiki_http_client(7) else {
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

    if let Some((meso, micro, inter, imed)) = ibge_res {
        data.mesorregiao = meso;
        data.microrregiao = micro;
        data.regiao_intermediaria = inter;
        data.regiao_imediata = imed;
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
        write_cached_external(&cache_dir, &cache_key, &data);
        if is_complete_external_cache(&data) {
            "sovereign-live-cached"
        } else {
            "sovereign-partial-cached"
        }
    } else {
        "offline-scientific-baseline"
    };

    (data, status)
}

fn resolve_fiscal_surface_state(
    res: capiba_store::error::StoreResult<TerritoryFiscalSummaryOut>,
    db_mun_id: &str,
) -> (Option<TerritoryFiscalSummaryOut>, bool) {
    match res {
        Ok(f) => (Some(f), false),
        Err(err) => {
            tracing::warn!(
                territory_id = %db_mun_id,
                error = %err,
                "Falha ao consultar resumo fiscal PNCP/LOA na enciclopédia territorial"
            );
            (None, true)
        }
    }
}

fn insert_fiscal_metrics(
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

/// Handler HTTP `GET /api/territories/{territory_id}/wiki?date=YYYY-MM-DD`.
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

    // Coleta os dados oficiais reais da porta OLTP para interligar às 3 Superfícies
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

    // Monta catálogo combinado de espécies (GBIF local real + espécies-chave científicas do bioma)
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

    // Extrai indicadores numéricos do dossiê local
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

    // Métricas estruturadas de cada uma das 3 superfícies
    let mut vital_metrics = BTreeMap::new();
    if let Some(&v) = ind_map.get("populacao_total") {
        vital_metrics.insert(String::from("populacao_total"), Value::from(v));
    }
    if let Some(&v) = ind_map.get("taxa_mortalidade_infantil") {
        vital_metrics.insert(String::from("taxa_mortalidade_infantil"), Value::from(v));
    }
    if let Some(&v) = ind_map.get("saneamento_adequado_pct") {
        vital_metrics.insert(String::from("saneamento_adequado_pct"), Value::from(v));
    }
    vital_metrics.insert(String::from("equipamentos_saude_cnes"), Value::from(health_fac_count));

    let mut education_and_data = BTreeMap::new();
    if let Some(&v) = ind_map.get("ideb_anos_iniciais") {
        education_and_data.insert(String::from("ideb_anos_iniciais"), Value::from(v));
    }
    if let Some(&v) = ind_map.get("ideb_anos_finais") {
        education_and_data.insert(String::from("ideb_anos_finais"), Value::from(v));
    }
    if let Some(&v) = ind_map.get("taxa_alfabetizacao_pct") {
        education_and_data.insert(String::from("taxa_alfabetizacao_pct"), Value::from(v));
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
    if let Some(&v) = ind_map.get("renda_domiciliar_per_capita_brl") {
        economic_and_fiscal_metrics.insert(
            String::from("renda_domiciliar_per_capita_brl"),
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

    // Constrói seções narrativas com proveniência explícita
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

    let ibge_cidades_url = {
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
        source_url: ext.wikipedia_url.clone().or_else(|| ibge_cidades_url.clone()),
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
    if let Some(ref imed) = ext.regiao_imediata {
        geo_highlights.push(format!("Região Geográfica Imediata (IBGE): {imed}"));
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
        source_url: ibge_cidades_url,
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
    if let Some(&renda) = ind_map.get("renda_domiciliar_per_capita_brl") {
        econ_highlights.push(format!("Renda domiciliar per capita: R$ {:.2}", renda));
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

    // Sínteses explícitas de como a Enciclopédia define cada uma das 3 Superfícies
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
                    regiao_intermediaria: ext.regiao_intermediaria,
                    regiao_imediata: ext.regiao_imediata,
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

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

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

        // Recife (-8.0476, -34.8770, UTC-3) no Solstício de Inverno Austral (21/06)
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

        // Porto Alegre (-30.0346, -51.2177, UTC-3): grande diferença entre junho e dezembro!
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
        // Recife (litoral de PE) -> Mata Atlântica
        assert_eq!(classify_brazil_biome("PE", -8.0476, -34.8770), "mata-atlantica");
        // Petrolina (sertão de PE) -> Caatinga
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

        // História deve vencer Etimologia mesmo quando == História == abre direto com === Primeiros povos ===
        let hist = find_matching_wiki_section(&sections, &["historia", "formacao", "origens", "etimologia"]).unwrap();
        assert!(hist.contains("1537"), "expected History rollup, got: {hist}");

        assert!(find_matching_wiki_section(&sections, &["clima"]).unwrap().contains("tropical"));
        assert!(find_matching_wiki_section(&sections, &["hidrograf", "bacia", "rios"]).unwrap().contains("Capibaribe"));

        // "cultura" NÃO pode casar "agricultura e pecuária"
        assert!(
            find_matching_wiki_section(&sections, &["cultura", "patrimonio"]).is_none(),
            "agricultura não pode casar cultura"
        );
        // "rios" NÃO pode casar "ferroviários"
        assert!(
            find_matching_wiki_section(&sections, &["rios"]).is_none(),
            "ferroviários não pode casar rios"
        );
        // "economia" deve vencer "comercio" e herdar texto das subseções
        let econ = find_matching_wiki_section(&sections, &["economia", "comercio"]).unwrap();
        assert!(econ.contains("agropecuária"), "expected Economia rollup, got: {econ}");
    }

    #[test]
    fn wikidata_rank_and_unit_conversion_and_timezone_zero_lon_guard() {
        // lon = 0.0 (coordenada inválida/ausente) não deve ser classificado como Fernando de Noronha
        let zero_lon = resolve_brazil_timezone("SP", None, 0.0, Utc.with_ymd_and_hms(2026, 6, 21, 15, 0, 0).unwrap());
        assert_eq!(zero_lon.iana_id, "America/Sao_Paulo");
        assert_eq!(zero_lon.utc_offset_minutes, -180);

        // Wikidata: deprecated é ignorado, preferred vence normal, hectare é convertido para km²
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
            Err(StoreError::BadRequest(String::from("falha OLTP simulada"))),
            "br-pe-recife",
        );
        assert!(fiscal_err);
        assert!(fiscal_opt.is_none());

        let mut metrics = BTreeMap::new();
        insert_fiscal_metrics(&mut metrics, fiscal_opt.as_ref());
        assert!(
            !metrics.contains_key("contratos_pncp_qtd"),
            "erro fiscal não pode inventar contratos_pncp_qtd=0: {metrics:?}"
        );
        assert!(!metrics.contains_key("contratos_pncp_brl"));
        assert!(!metrics.contains_key("loa_autorizado_brl"));
    }

    #[test]
    fn ptwiki_title_candidate_never_uses_bare_city_for_non_capital_homonyms() {
        // Homônimo de capital em outra UF (Palmas/PR vs Palmas/TO) deve qualificar com estado.
        assert_eq!(
            resolve_ptwiki_title_candidate(None, "Palmas", "Paraná", "PR"),
            "Palmas (Paraná)"
        );
        // Capital real da própria UF resolve diretamente.
        assert_eq!(
            resolve_ptwiki_title_candidate(None, "Palmas", "Tocantins", "TO"),
            "Palmas"
        );
        // Município comum nunca cai para nome nu sem estado.
        assert_eq!(
            resolve_ptwiki_title_candidate(None, "Bonito", "Pernambuco", "PE"),
            "Bonito (Pernambuco)"
        );
        // Título explícito do Wikidata é preservado.
        assert_eq!(
            resolve_ptwiki_title_candidate(Some("Bonito (Mato Grosso do Sul)"), "Bonito", "Mato Grosso do Sul", "MS"),
            "Bonito (Mato Grosso do Sul)"
        );
    }
}
