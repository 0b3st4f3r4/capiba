//! Astronomical solar ephemeris, Brazilian timezone resolution, biome/climate/hydrography/geology
//! scientific baselines, territory resolution, and disk cache / HTTP client helpers.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use capiba_etl::brazil::BRAZIL_STATES;
use capiba_store::env_file::get_env_var;
use capiba_store::error::StoreError;
use chrono::{Datelike, NaiveDate, Timelike, Utc};
use serde_json::Value;

use crate::error::ApiResult;
use crate::state::AppState;

use super::{
    BiomeScientificProfile, CachedExternalWikiData, PARTIAL_WIKI_CACHE_TTL_SECS,
    ResolvedWikiTerritory, SolarEphemeris, TimezoneInfo, WIKI_CACHE_TTL_SECS,
};

/// Official southwestern Amazonas municipalities in UTC-05:00 (America/Eirunepe, Law 12.876/2013).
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

static WIKI_FETCH_LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

pub(super) fn wiki_fetch_lock(key: &str) -> Arc<tokio::sync::Mutex<()>> {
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

pub(super) fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn wiki_cache_dir(state: &AppState) -> PathBuf {
    state
        .db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("data"))
        .join("wiki-cache")
}

pub(super) fn remote_wiki_enabled(state: &AppState) -> bool {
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

/// Resolves the official Brazilian timezone (Law 12.876/2013 and Decree 9.772/2019).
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

pub(super) fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

pub(super) fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

/// Computes exact solar ephemerides (NOAA / Meeus equations) for the city's position on Earth
/// and the selected date.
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

    // Instantaneous elevation and azimuth for `now_utc`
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

/// Refines the municipality's predominant biome by combining state (UF) and real coordinates
/// (e.g., coastal PE/BA/AL/RN/PB/SE is coastal Atlantic Forest, interior is Caatinga).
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

pub(super) fn biome_scientific_profile(biome_key: &str) -> BiomeScientificProfile {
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

pub(super) fn regional_climate_baseline(
    uf: &str,
    biome_key: &str,
    lat: f64,
    lon: f64,
) -> (&'static str, &'static str, &'static [&'static str]) {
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

pub(super) fn regional_hydrography_baseline(
    uf: &str,
    lat: f64,
    lon: f64,
) -> (&'static str, &'static str, &'static [&'static str]) {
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

pub(super) fn regional_geology_baseline(
    uf: &str,
    lat: f64,
    lon: f64,
) -> (&'static str, &'static str, &'static [&'static str]) {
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

pub(super) async fn resolve_wiki_territory(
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

pub(super) fn is_complete_external_cache(data: &CachedExternalWikiData) -> bool {
    data.ibge_live && data.wikipedia_live
}

pub(super) fn read_cached_external(cache_dir: &Path, key: &str) -> Option<CachedExternalWikiData> {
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

pub(super) fn write_cached_external(cache_dir: &Path, key: &str, data: &CachedExternalWikiData) {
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

pub(super) fn build_wiki_http_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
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

pub(super) async fn get_json_opt(client: &reqwest::Client, url: &str) -> Option<Value> {
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<Value>().await.ok()
}
