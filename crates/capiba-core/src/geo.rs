//! Checagem territorial de localização do dispositivo em aritmética inteira pura (micrograus).
//!
//! [`RawDeviceCoords`] é opaco (sem `Debug`, `Display` nem `Clone`), impedindo que
//! coordenadas GPS do cidadão vazem para logs, JSON ou banco de dados.

pub const MAX_ACCEPTABLE_ACCURACY_M: u32 = 3_000;
/// Raio máximo padrão (45 km) para vincular coordenadas GPS a um município brasileiro ativo.
pub const MUNICIPALITY_MAX_RADIUS_M: u64 = 45_000;
/// Alias mantido por compatibilidade com testes legados do piloto Recife.
pub const RECIFE_MAX_RADIUS_M: u64 = MUNICIPALITY_MAX_RADIUS_M;
/// Passo da grade grosseira para envelope de busca territorial (`0.1° = 100_000` micrograus).
pub const COARSE_ENVELOPE_GRID_MICRO: i64 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoError {
    OutOfRange,
}

impl GeoError {
    pub const fn message(self) -> &'static str {
        match self {
            Self::OutOfRange => "Coordenadas geográficas inválidas (lat em [-90, 90], lon em [-180, 180]).",
        }
    }
}

/// Coordenadas GPS em micrograus inteiros (`1 grau = 1_000_000 micrograus`).
///
/// Tipo opaco: não implementa `Debug`, `Display` nem `Clone`.
pub struct RawDeviceCoords {
    lat_micro: i64,
    lon_micro: i64,
    accuracy_m: Option<u32>,
}

impl RawDeviceCoords {
    /// Constrói a partir de micrograus inteiros validados.
    pub const fn from_microdegrees(
        lat_micro: i64,
        lon_micro: i64,
        accuracy_m: Option<u32>,
    ) -> Result<Self, GeoError> {
        if lat_micro < -90_000_000
            || lat_micro > 90_000_000
            || lon_micro < -180_000_000
            || lon_micro > 180_000_000
        {
            return Err(GeoError::OutOfRange);
        }
        Ok(Self {
            lat_micro,
            lon_micro,
            accuracy_m,
        })
    }

    pub const fn accuracy_ok(&self) -> bool {
        match self.accuracy_m {
            Some(m) => m <= MAX_ACCEPTABLE_ACCURACY_M,
            None => true,
        }
    }

    /// Retorna um envelope de busca `(min_lat_micro, max_lat_micro, min_lon_micro, max_lon_micro)`
    /// fechado e quantizado em grade grosseira de `0.1°` (`100_000` micrograus) que engloba o raio
    /// `radius_m` sem revelar a coordenada fina dentro da célula `0.1° × 0.1°`.
    pub fn coarse_search_envelope_micro(&self, radius_m: u64) -> (i64, i64, i64, i64) {
        let cell_lat_lo =
            self.lat_micro.div_euclid(COARSE_ENVELOPE_GRID_MICRO) * COARSE_ENVELOPE_GRID_MICRO;
        let cell_lat_hi = cell_lat_lo
            .saturating_add(COARSE_ENVELOPE_GRID_MICRO)
            .min(90_000_000);
        let cell_lon_lo =
            self.lon_micro.div_euclid(COARSE_ENVELOPE_GRID_MICRO) * COARSE_ENVELOPE_GRID_MICRO;
        let cell_lon_hi = cell_lon_lo
            .saturating_add(COARSE_ENVELOPE_GRID_MICRO)
            .min(180_000_000);

        let grid = COARSE_ENVELOPE_GRID_MICRO as u128;
        let delta_lat_raw = (u128::from(radius_m).saturating_mul(1_000_000))
            .div_ceil(110_000)
            .saturating_add(10);
        let delta_lat_grid = delta_lat_raw
            .div_ceil(grid)
            .saturating_mul(grid)
            .min(180_000_000) as i64;

        let min_lat = cell_lat_lo.saturating_sub(delta_lat_grid).max(-90_000_000);
        let max_lat = cell_lat_hi.saturating_add(delta_lat_grid).min(90_000_000);

        let max_abs_lat_deg =
            (min_lat.unsigned_abs().max(max_lat.unsigned_abs()) / 1_000_000) as usize;
        let cos_milli = cos_milli_for_lat_deg(max_abs_lat_deg);
        let delta_lon_raw = (u128::from(radius_m)
            .saturating_add(1)
            .saturating_mul(1_000_000_000))
        .div_ceil(111_132 * cos_milli);
        let delta_lon_grid = delta_lon_raw
            .div_ceil(grid)
            .saturating_mul(grid)
            .min(360_000_000) as i64;

        let min_lon = cell_lon_lo.saturating_sub(delta_lon_grid).max(-180_000_000);
        let max_lon = cell_lon_hi.saturating_add(delta_lon_grid).min(180_000_000);

        (min_lat, max_lat, min_lon, max_lon)
    }

    /// Verifica em aritmética inteira se o ponto alvo está dentro de `radius_m` metros.
    pub fn within_radius_m(
        &self,
        target_lat_micro: i64,
        target_lon_micro: i64,
        radius_m: u64,
    ) -> bool {
        approx_distance_meters(
            self.lat_micro,
            self.lon_micro,
            target_lat_micro,
            target_lon_micro,
        ) <= radius_m
    }

    /// Distância grosseira arredondada em quilômetros inteiros (evita oráculo de triangulação métrica).
    pub fn coarse_distance_km(&self, target_lat_micro: i64, target_lon_micro: i64) -> u64 {
        approx_distance_meters(
            self.lat_micro,
            self.lon_micro,
            target_lat_micro,
            target_lon_micro,
        )
        .saturating_add(500)
            / 1_000
    }

    #[cfg(test)]
    fn distance_meters_to(&self, target_lat_micro: i64, target_lon_micro: i64) -> u64 {
        approx_distance_meters(
            self.lat_micro,
            self.lon_micro,
            target_lat_micro,
            target_lon_micro,
        )
    }
}

/// Selo categórico seguro para persistência no banco e no `audit_ledger`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationVerificationStatus {
    NotProvided,
    GpsMatched,
    GpsOutsideTarget,
}

impl LocationVerificationStatus {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::NotProvided => "not_provided",
            Self::GpsMatched => "gps_matched",
            Self::GpsOutsideTarget => "gps_outside_target",
        }
    }
}

/// Raiz quadrada inteira exata (`floor(sqrt(n))`) via método de Newton sem float.
const fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let next = (x + n / x) / 2;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// `round(cos(deg) * 1000)` para `deg = 0..=36` (cobre todo o Brasil: +5,3°N a -33,8°S).
const COS_MILLI_LUT: [u128; 37] = [
    1000, 1000, 999, 999, 998, 996, 995, 993, 990, 988, // 0..9
    985, 982, 978, 974, 970, 966, 961, 956, 951, 946,   // 10..19
    940, 934, 927, 921, 914, 906, 899, 891, 883, 875,   // 20..29
    866, 857, 848, 839, 829, 819, 809,                  // 30..36
];

const fn cos_milli_for_lat_deg(abs_lat_deg: usize) -> u128 {
    if abs_lat_deg < COS_MILLI_LUT.len() {
        COS_MILLI_LUT[abs_lat_deg]
    } else if abs_lat_deg <= 50 {
        700
    } else {
        500
    }
}

/// Distância equiretangular inteira em metros (1 grau ≈ 111.132 m; `cos(lat)` inteiro por LUT).
pub fn approx_distance_meters(
    lat1_micro: i64,
    lon1_micro: i64,
    lat2_micro: i64,
    lon2_micro: i64,
) -> u64 {
    let dlat = lat1_micro.abs_diff(lat2_micro) as u128;
    let dlon = lon1_micro.abs_diff(lon2_micro) as u128;
    // 1 micrograu de latitude ≈ 0.111132 metros -> (dlat * 111_132) / 1_000_000
    let dy_m = (dlat.saturating_mul(111_132)) / 1_000_000;
    let avg_lat_deg = ((lat1_micro / 2 + lat2_micro / 2).unsigned_abs() / 1_000_000) as usize;
    let cos_milli = cos_milli_for_lat_deg(avg_lat_deg);
    let dx_m = (dlon.saturating_mul(111_132).saturating_mul(cos_milli)) / 1_000_000_000;
    let dist_sq = dy_m.saturating_mul(dy_m).saturating_add(dx_m.saturating_mul(dx_m));
    isqrt_u128(dist_sq) as u64
}

pub const fn level_match_radius_meters(level: &str) -> u64 {
    match level.as_bytes() {
        b"neighborhood" => 5_000,
        b"rpa_or_district" => 12_000,
        b"municipality" => MUNICIPALITY_MAX_RADIUS_M,
        b"state" => 450_000,
        b"country" => 5_000_000,
        _ => 12_000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brazil_wide_integer_distances_are_accurate() {
        // Recife Centro (-8.063, -34.871) vs Boa Viagem (-8.126, -34.901) ~ 7.7 km
        let recife = RawDeviceCoords::from_microdegrees(-8_063_000, -34_871_000, Some(30)).expect("ok");
        let dist_bv = recife.distance_meters_to(-8_126_000, -34_901_000);
        assert!((7_000..=8_500).contains(&dist_bv), "dist_bv={dist_bv}");

        // Porto Alegre Centro (-30.0346, -51.2177) vs Restinga (-30.1490, -51.1480) ~ 14.3 km
        let poa = RawDeviceCoords::from_microdegrees(-30_034_600, -51_217_700, Some(25)).expect("ok");
        let dist_poa = poa.distance_meters_to(-30_149_000, -51_148_000);
        assert!((13_500..=15_200).contains(&dist_poa), "dist_poa={dist_poa}");

        // Manaus (-3.1190, -60.0217) vs São Paulo (-23.5505, -46.6333) > 2.500 km
        let manaus = RawDeviceCoords::from_microdegrees(-3_119_000, -60_021_700, Some(20)).expect("ok");
        let dist_sp = manaus.distance_meters_to(-23_550_500, -46_633_300);
        assert!(dist_sp > 2_500_000, "dist_sp={dist_sp}");
    }

    #[test]
    fn coarse_search_envelope_is_quantized_non_revealing_and_encloses_radius() {
        let p1 = RawDeviceCoords::from_microdegrees(-8_063_123, -34_871_456, Some(20)).expect("ok");
        let p2 = RawDeviceCoords::from_microdegrees(-8_012_999, -34_899_001, Some(20)).expect("ok");

        // Ambos pertencem à mesma célula 0.1° (-8.1..-8.0, -34.9..-34.8) -> envelope idêntico
        for radius in [0_u64, 2_500, 15_000, 45_000, 65_000] {
            let e1 = p1.coarse_search_envelope_micro(radius);
            let e2 = p2.coarse_search_envelope_micro(radius);
            assert_eq!(e1, e2, "fine coords leaked for radius={radius}");
            assert_eq!(e1.0 % COARSE_ENVELOPE_GRID_MICRO, 0);
            assert_eq!(e1.1 % COARSE_ENVELOPE_GRID_MICRO, 0);
            assert_eq!(e1.2 % COARSE_ENVELOPE_GRID_MICRO, 0);
            assert_eq!(e1.3 % COARSE_ENVELOPE_GRID_MICRO, 0);
        }

        // Qualquer alvo dentro de radius_m deve estar contido no envelope retornado
        let poa = RawDeviceCoords::from_microdegrees(-30_034_600, -51_217_700, Some(10)).expect("ok");
        let env = poa.coarse_search_envelope_micro(45_000);
        for dlat in (-600_000..=600_000).step_by(50_000) {
            for dlon in (-600_000..=600_000).step_by(50_000) {
                let tlat = -30_034_600 + dlat;
                let tlon = -51_217_700 + dlon;
                if poa.within_radius_m(tlat, tlon, 45_000) {
                    assert!(
                        tlat >= env.0 && tlat <= env.1 && tlon >= env.2 && tlon <= env.3,
                        "point ({tlat}, {tlon}) escaped envelope {env:?}"
                    );
                }
            }
        }

        assert_eq!(p1.coarse_distance_km(-8_126_000, -34_901_000), 8);
        assert!(p1.within_radius_m(-8_126_000, -34_901_000, 10_000));
        assert!(!p1.within_radius_m(-8_126_000, -34_901_000, 5_000));
    }
}
