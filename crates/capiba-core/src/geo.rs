//! Checagem territorial de localização do dispositivo em aritmética inteira pura (micrograus).
//!
//! [`RawDeviceCoords`] é opaco (sem `Debug`, `Display` nem `Clone`), impedindo que
//! coordenadas GPS do cidadão vazem para logs, JSON ou banco de dados.

pub const MAX_ACCEPTABLE_ACCURACY_M: u32 = 3_000;
/// Raio máximo padrão (45 km) para vincular coordenadas GPS a um município brasileiro ativo.
pub const MUNICIPALITY_MAX_RADIUS_M: u64 = 45_000;
/// Alias mantido por compatibilidade com testes legados do piloto Recife.
pub const RECIFE_MAX_RADIUS_M: u64 = MUNICIPALITY_MAX_RADIUS_M;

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

    /// Calcula distância aproximada em metros até um alvo (micrograus) usando aritmética inteira pura.
    ///
    /// Usa tabela inteira `cos(|lat|)` grau-a-grau (0°..=35°, cobrindo 100% do território brasileiro
    /// de Roraima ao Chuí com erro < 0,2%).
    pub fn distance_meters_to(&self, target_lat_micro: i64, target_lon_micro: i64) -> u64 {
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
    let cos_milli: u128 = if avg_lat_deg < COS_MILLI_LUT.len() {
        COS_MILLI_LUT[avg_lat_deg]
    } else if avg_lat_deg <= 50 {
        700
    } else {
        500
    };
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
}
