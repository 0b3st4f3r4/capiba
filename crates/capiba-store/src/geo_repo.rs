//! Resolução e verificação de localização do dispositivo em memória (zero gravação de GPS).

use capiba_core::geo::{
    LocationVerificationStatus, MAX_ACCEPTABLE_ACCURACY_M, MUNICIPALITY_MAX_RADIUS_M,
    RawDeviceCoords, level_match_radius_meters,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::{StoreError, StoreResult};
use crate::routing_repo::get_territory_ancestry;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NearestPlace {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub distance_km: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceLocationResolution {
    pub within_supported_area: bool,
    pub within_recife: bool,
    pub accuracy_ok: bool,
    pub nearest_municipality: Option<NearestPlace>,
    pub nearest_rpa: Option<NearestPlace>,
    pub nearest_neighborhood: Option<NearestPlace>,
    pub distance_km: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct LocationVerification {
    pub status: LocationVerificationStatus,
    pub matched: bool,
    pub distance_km: Option<f64>,
    pub accuracy_ok: bool,
    pub detail: String,
}

/// Converte coordenadas decimais da borda HTTP para o tipo opaco `RawDeviceCoords` (micrograus).
pub fn parse_device_coords(
    lat: f64,
    lon: f64,
    accuracy_m: Option<f64>,
) -> StoreResult<RawDeviceCoords> {
    if !lat.is_finite() || !lon.is_finite() {
        return Err(StoreError::BadRequest(String::from(
            "Coordenadas geográficas inválidas.",
        )));
    }
    let lat_micro = (lat * 1_000_000.0).round() as i64;
    let lon_micro = (lon * 1_000_000.0).round() as i64;
    let acc_u32 = accuracy_m.and_then(|v| {
        if v.is_finite() && v >= 0.0 {
            Some(v.min(u32::MAX as f64).round() as u32)
        } else {
            None
        }
    });
    Ok(RawDeviceCoords::from_microdegrees(lat_micro, lon_micro, acc_u32)?)
}

fn f64_to_micro(val: f64) -> i64 {
    (val * 1_000_000.0).round() as i64
}

fn meters_to_km_rounded(m: u64) -> f64 {
    ((m as f64) / 10.0).round() / 100.0
}

/// Estima em memória a caixa delimitadora `(min_lat, max_lat, min_lon, max_lon)` em torno de
/// `coords` usando apenas consultas de distância do tipo opaco `RawDeviceCoords`.
fn compute_bounding_box(coords: &RawDeviceCoords, radius_m: u64) -> (f64, f64, f64, f64) {
    let mut best_lon_micro: i64 = 0;
    let mut best_d = u64::MAX;
    for deg in (-180..=180).step_by(10) {
        let lon_m = deg * 1_000_000;
        let d = coords.distance_meters_to(0, lon_m);
        if d < best_d {
            best_d = d;
            best_lon_micro = lon_m;
        }
    }
    let lo_lon = (best_lon_micro - 10_000_000).max(-180_000_000);
    let hi_lon = (best_lon_micro + 10_000_000).min(180_000_000);
    for lon_m in (lo_lon..=hi_lon).step_by(500_000) {
        let d = coords.distance_meters_to(0, lon_m);
        if d < best_d {
            best_d = d;
            best_lon_micro = lon_m;
        }
    }
    let lo_lon2 = (best_lon_micro - 500_000).max(-180_000_000);
    let hi_lon2 = (best_lon_micro + 500_000).min(180_000_000);
    for lon_m in (lo_lon2..=hi_lon2).step_by(50_000) {
        let d = coords.distance_meters_to(0, lon_m);
        if d < best_d {
            best_d = d;
            best_lon_micro = lon_m;
        }
    }

    let mut best_lat_micro: i64 = 0;
    let mut best_d_lat = u64::MAX;
    for deg in (-90..=90).step_by(10) {
        let lat_m = deg * 1_000_000;
        let d = coords.distance_meters_to(lat_m, best_lon_micro);
        if d < best_d_lat {
            best_d_lat = d;
            best_lat_micro = lat_m;
        }
    }
    let lo_lat = (best_lat_micro - 10_000_000).max(-90_000_000);
    let hi_lat = (best_lat_micro + 10_000_000).min(90_000_000);
    for lat_m in (lo_lat..=hi_lat).step_by(500_000) {
        let d = coords.distance_meters_to(lat_m, best_lon_micro);
        if d < best_d_lat {
            best_d_lat = d;
            best_lat_micro = lat_m;
        }
    }
    let lo_lat2 = (best_lat_micro - 500_000).max(-90_000_000);
    let hi_lat2 = (best_lat_micro + 500_000).min(90_000_000);
    for lat_m in (lo_lat2..=hi_lat2).step_by(50_000) {
        let d = coords.distance_meters_to(lat_m, best_lon_micro);
        if d < best_d_lat {
            best_d_lat = d;
            best_lat_micro = lat_m;
        }
    }

    let lat_deg = (best_lat_micro as f64) / 1_000_000.0;
    let lon_deg = (best_lon_micro as f64) / 1_000_000.0;
    let delta_lat = (radius_m as f64) / 111_000.0 + 0.15;
    let cos_lat = lat_deg.to_radians().cos().abs().max(0.2);
    let delta_lon = (delta_lat / cos_lat).min(180.0);

    (
        (lat_deg - delta_lat).max(-90.0),
        (lat_deg + delta_lat).min(90.0),
        (lon_deg - delta_lon).max(-180.0),
        (lon_deg + delta_lon).min(180.0),
    )
}

pub fn resolve_device_location(
    conn: &Connection,
    coords: &RawDeviceCoords,
) -> StoreResult<DeviceLocationResolution> {
    let (mun_min_lat, mun_max_lat, mun_min_lon, mun_max_lon) =
        compute_bounding_box(coords, MUNICIPALITY_MAX_RADIUS_M);
    let mut mun_stmt = conn.prepare(
        "SELECT id, parent_id, name, centroid_lat, centroid_lon
         FROM territories
         WHERE level = 'municipality'
           AND centroid_lat BETWEEN ?1 AND ?2
           AND centroid_lon BETWEEN ?3 AND ?4",
    )?;
    let mut best_mun: Option<(u64, NearestPlace)> = None;
    for row in mun_stmt.query_map(
        params![mun_min_lat, mun_max_lat, mun_min_lon, mun_max_lon],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, f64>(4)?,
            ))
        },
    )? {
        let (id, parent_id, name, clat, clon) = row?;
        let dist = coords.distance_meters_to(f64_to_micro(clat), f64_to_micro(clon));
        if best_mun.as_ref().is_none_or(|(d, _)| dist < *d) {
            best_mun = Some((
                dist,
                NearestPlace {
                    id,
                    name,
                    parent_id,
                    distance_km: meters_to_km_rounded(dist),
                },
            ));
        }
    }

    let (rpa_min_lat, rpa_max_lat, rpa_min_lon, rpa_max_lon) =
        compute_bounding_box(coords, 20_000);
    let mut rpa_stmt = conn.prepare(
        "SELECT id, parent_id, name, centroid_lat, centroid_lon
         FROM territories
         WHERE level = 'rpa_or_district'
           AND centroid_lat BETWEEN ?1 AND ?2
           AND centroid_lon BETWEEN ?3 AND ?4",
    )?;
    let mut best_rpa: Option<(u64, NearestPlace)> = None;
    let rpa_iter = rpa_stmt.query_map(
        params![rpa_min_lat, rpa_max_lat, rpa_min_lon, rpa_max_lon],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, f64>(4)?,
            ))
        },
    )?;
    for row in rpa_iter {
        let (id, parent_id, name, clat, clon) = row?;
        let dist = coords.distance_meters_to(f64_to_micro(clat), f64_to_micro(clon));
        if best_rpa.as_ref().is_none_or(|(d, _)| dist < *d) {
            best_rpa = Some((
                dist,
                NearestPlace {
                    id,
                    name,
                    parent_id,
                    distance_km: meters_to_km_rounded(dist),
                },
            ));
        }
    }

    let (nb_min_lat, nb_max_lat, nb_min_lon, nb_max_lon) =
        compute_bounding_box(coords, 15_000);
    let mut nb_stmt = conn.prepare(
        "SELECT id, parent_id, name, centroid_lat, centroid_lon
         FROM territories
         WHERE level = 'neighborhood'
           AND centroid_lat BETWEEN ?1 AND ?2
           AND centroid_lon BETWEEN ?3 AND ?4",
    )?;
    let mut best_nb: Option<(u64, NearestPlace)> = None;
    let nb_iter = nb_stmt.query_map(
        params![nb_min_lat, nb_max_lat, nb_min_lon, nb_max_lon],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, f64>(4)?,
            ))
        },
    )?;
    for row in nb_iter {
        let (id, parent_id, name, clat, clon) = row?;
        let dist = coords.distance_meters_to(f64_to_micro(clat), f64_to_micro(clon));
        if best_nb.as_ref().is_none_or(|(d, _)| dist < *d) {
            best_nb = Some((
                dist,
                NearestPlace {
                    id,
                    name,
                    parent_id,
                    distance_km: meters_to_km_rounded(dist),
                },
            ));
        }
    }

    let ref_dist = [
        best_nb.as_ref().map(|(d, _)| *d),
        best_rpa.as_ref().map(|(d, _)| *d),
        best_mun.as_ref().map(|(d, _)| *d),
    ]
    .into_iter()
    .flatten()
    .min();

    let within_supported_area = ref_dist.is_some_and(|d| d <= MUNICIPALITY_MAX_RADIUS_M);
    let nearest_municipality = best_mun
        .filter(|(d, _)| *d <= MUNICIPALITY_MAX_RADIUS_M)
        .map(|(_, p)| p);
    let nearest_rpa = best_rpa
        .filter(|(d, _)| *d <= 20_000)
        .map(|(_, p)| p);
    let nearest_neighborhood = best_nb
        .filter(|(d, _)| *d <= 15_000)
        .map(|(_, p)| p);

    Ok(DeviceLocationResolution {
        within_supported_area,
        within_recife: within_supported_area,
        accuracy_ok: coords.accuracy_ok(),
        nearest_municipality,
        nearest_rpa,
        nearest_neighborhood,
        distance_km: ref_dist.map(meters_to_km_rounded),
    })
}

pub fn verify_device_in_territory(
    conn: &Connection,
    territory_id: &str,
    coords: Option<&RawDeviceCoords>,
    facility_id: Option<&str>,
) -> StoreResult<LocationVerification> {
    let Some(coords) = coords else {
        return Ok(LocationVerification {
            status: LocationVerificationStatus::NotProvided,
            matched: false,
            distance_km: None,
            accuracy_ok: false,
            detail: String::from("Localização do dispositivo não informada."),
        });
    };

    if !coords.accuracy_ok() {
        return Ok(LocationVerification {
            status: LocationVerificationStatus::GpsOutsideTarget,
            matched: false,
            distance_km: None,
            accuracy_ok: false,
            detail: format!("Precisão do GPS insuficiente (> {MAX_ACCEPTABLE_ACCURACY_M} m)."),
        });
    }

    // 1. Proximidade direta do equipamento (<= 2,5 km)
    if let Some(fid) = facility_id {
        let fac: Option<(Option<f64>, Option<f64>, String)> = conn
            .query_row(
                "SELECT lat, lon, name FROM public_facilities WHERE id = ?1",
                [fid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((Some(flat), Some(flon), fname)) = fac {
            let dist = coords.distance_meters_to(f64_to_micro(flat), f64_to_micro(flon));
            if dist <= 2_500 {
                return Ok(LocationVerification {
                    status: LocationVerificationStatus::GpsMatched,
                    matched: true,
                    distance_km: Some(meters_to_km_rounded(dist)),
                    accuracy_ok: true,
                    detail: format!("Presença confirmada por GPS nas proximidades de {fname}."),
                });
            }
        }
    }

    // 2. Território alvo e ancestralidade
    let terr: Option<(String, String, Option<f64>, Option<f64>)> = conn
        .query_row(
            "SELECT level, name, centroid_lat, centroid_lon FROM territories WHERE id = ?1",
            [territory_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((level, name, clat, clon)) = terr else {
        return Err(StoreError::NotFound(format!(
            "Território inexistente: {territory_id}"
        )));
    };

    let ancestry = get_territory_ancestry(conn, territory_id)?;
    let resolution = resolve_device_location(conn, coords)?;
    if resolution.within_supported_area
        && let Some(ref rpa) = resolution.nearest_rpa
        && ancestry.iter().any(|a| a == &rpa.id)
    {
        return Ok(LocationVerification {
            status: LocationVerificationStatus::GpsMatched,
            matched: true,
            distance_km: resolution.distance_km,
            accuracy_ok: true,
            detail: format!("Presença confirmada por GPS dentro de {}.", rpa.name),
        });
    }
    if resolution.within_supported_area
        && let Some(ref mun) = resolution.nearest_municipality
        && ancestry.iter().any(|a| a == &mun.id)
    {
        return Ok(LocationVerification {
            status: LocationVerificationStatus::GpsMatched,
            matched: true,
            distance_km: Some(mun.distance_km),
            accuracy_ok: true,
            detail: format!("Presença confirmada por GPS no município de {}.", mun.name),
        });
    }

    if let (Some(lat), Some(lon)) = (clat, clon) {
        let dist = coords.distance_meters_to(f64_to_micro(lat), f64_to_micro(lon));
        let max_m = level_match_radius_meters(&level);
        if dist <= max_m {
            return Ok(LocationVerification {
                status: LocationVerificationStatus::GpsMatched,
                matched: true,
                distance_km: Some(meters_to_km_rounded(dist)),
                accuracy_ok: true,
                detail: format!("Presença confirmada por GPS no raio territorial de {name}."),
            });
        }
        let km = meters_to_km_rounded(dist);
        return Ok(LocationVerification {
            status: LocationVerificationStatus::GpsOutsideTarget,
            matched: false,
            distance_km: Some(km),
            accuracy_ok: true,
            detail: format!(
                "Localização do dispositivo está a ~{km:.1} km de {name} (fora do raio esperado)."
            ),
        });
    }

    Ok(LocationVerification {
        status: LocationVerificationStatus::GpsOutsideTarget,
        matched: false,
        distance_km: resolution.distance_km,
        accuracy_ok: true,
        detail: String::from("Não foi possível confirmar presença do dispositivo neste território."),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogCityMatch {
    pub ibge_code: String,
    pub name: String,
    pub uf: String,
    pub state_name: String,
    pub distance_km: f64,
}

/// Encontra o município mais próximo no catálogo IBGE (`municipalities_catalog`) usando
/// exclusivamente o tipo opaco `RawDeviceCoords` em memória (jamais grava lat/lon).
pub fn find_nearest_catalog_municipality(
    conn: &Connection,
    coords: &RawDeviceCoords,
    max_radius_m: u64,
) -> StoreResult<Option<CatalogCityMatch>> {
    let (min_lat, max_lat, min_lon, max_lon) = compute_bounding_box(coords, max_radius_m);
    let mut stmt = conn.prepare(
        "SELECT ibge_code, name, uf, state_name, centroid_lat, centroid_lon
         FROM municipalities_catalog
         WHERE centroid_lat BETWEEN ?1 AND ?2
           AND centroid_lon BETWEEN ?3 AND ?4",
    )?;
    let mut best: Option<(u64, CatalogCityMatch)> = None;
    let rows = stmt.query_map(params![min_lat, max_lat, min_lon, max_lon], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, f64>(4)?,
            r.get::<_, f64>(5)?,
        ))
    })?;
    for row in rows {
        let (ibge_code, name, uf, state_name, clat, clon) = row?;
        let dist = coords.distance_meters_to(f64_to_micro(clat), f64_to_micro(clon));
        if best.as_ref().is_none_or(|(d, _)| dist < *d) {
            best = Some((
                dist,
                CatalogCityMatch {
                    ibge_code,
                    name,
                    uf,
                    state_name,
                    distance_km: meters_to_km_rounded(dist),
                },
            ));
        }
    }
    Ok(best.filter(|(d, _)| *d <= max_radius_m).map(|(_, m)| m))
}
