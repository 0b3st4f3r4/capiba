/* Capiba PWA — Solar Astronomical Engine (NOAA / Meeus) + Official Brazilian Timezones + Solar Arc SVG
 * Zero external dependencies, 100% offline/DTN operation, and mathematical parity with the Rust backend.
 */

const AM_UTC_MINUS_5_IBGE = new Set([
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
  "1304062"  // Tabatinga
]);

export const UF_FALLBACK_COORDS = {
  AC: [-9.97499, -67.8243],
  AL: [-9.66599, -35.735],
  AM: [-3.11903, -60.0217],
  AP: [0.03493, -51.0694],
  BA: [-12.9714, -38.5014],
  CE: [-3.71722, -38.5433],
  DF: [-15.7939, -47.8828],
  ES: [-20.3155, -40.3128],
  GO: [-16.6869, -49.2648],
  MA: [-2.53073, -44.3068],
  MG: [-19.9167, -43.9345],
  MS: [-20.4697, -54.6201],
  MT: [-15.601, -56.0974],
  PA: [-1.45583, -48.5044],
  PB: [-7.11532, -34.861],
  PE: [-8.04756, -34.877],
  PI: [-5.08921, -42.8016],
  PR: [-25.4284, -49.2733],
  RJ: [-22.9068, -43.1729],
  RN: [-5.79448, -35.211],
  RO: [-8.76116, -63.9004],
  RR: [2.82351, -60.6758],
  RS: [-30.0346, -51.2177],
  SC: [-27.5954, -48.548],
  SE: [-10.9472, -37.0731],
  SP: [-23.5505, -46.6333],
  TO: [-10.2491, -48.3243]
};

const DEG2RAD = Math.PI / 180;
const RAD2DEG = 180 / Math.PI;

function remEuclid(a, m) {
  return ((a % m) + m) % m;
}

function clamp(v, lo, hi) {
  return Math.min(hi, Math.max(lo, v));
}

function round2(v) {
  return Math.round(v * 100) / 100;
}

function round4(v) {
  return Math.round(v * 10000) / 10000;
}

function pad2(n) {
  return String(Math.floor(Math.abs(n))).padStart(2, "0");
}

export function formatMinutesHHMM(minutes) {
  const total = Math.round(remEuclid(minutes, 1440)) % 1440;
  return `${pad2(Math.floor(total / 60))}:${pad2(total % 60)}`;
}

export function formatLocalTimeFromOffset(utcOffsetMinutes, nowDate = new Date()) {
  const localMs = nowDate.getTime() + utcOffsetMinutes * 60_000;
  const d = new Date(localMs);
  return {
    time: `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}`,
    date: `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`,
    minutesOfDay: d.getUTCHours() * 60 + d.getUTCMinutes() + d.getUTCSeconds() / 60
  };
}

/**
 * Resolves the official Brazilian timezone (Law 12.876/2013 and Decree 9.772/2019).
 */
export function resolveBrazilTimezone(uf, ibgeCode = "", lon = -45, nowDate = new Date()) {
  const ufUp = String(uf || "").trim().toUpperCase();
  const ibge = String(ibgeCode || "").trim();

  let iana = "America/Sao_Paulo";
  let offsetMin = -180;
  let officialName = "Horário Oficial de Brasília (BRT)";

  if (ibge === "2605459" || (lon > -33.2 && lon < -28.0)) {
    iana = "America/Noronha";
    offsetMin = -120;
    officialName = "Horário de Fernando de Noronha (FNT)";
  } else if (
    ufUp === "AC" ||
    (ufUp === "AM" && (AM_UTC_MINUS_5_IBGE.has(ibge) || (!ibge && lon < -67.5)))
  ) {
    iana = ufUp === "AC" ? "America/Rio_Branco" : "America/Eirunepe";
    offsetMin = -300;
    officialName = "Horário do Acre (ACT)";
  } else if (["AM", "RR", "RO", "MT", "MS"].includes(ufUp)) {
    const map = {
      AM: "America/Manaus",
      RR: "America/Boa_Vista",
      RO: "America/Porto_Velho",
      MT: "America/Cuiaba",
      MS: "America/Campo_Grande"
    };
    iana = map[ufUp] || "America/Manaus";
    offsetMin = -240;
    officialName = "Horário do Amazonas / Mato Grosso (AMT)";
  } else {
    const map = {
      PE: "America/Recife",
      CE: "America/Fortaleza",
      RN: "America/Fortaleza",
      PB: "America/Fortaleza",
      PI: "America/Fortaleza",
      MA: "America/Fortaleza",
      BA: "America/Bahia",
      AL: "America/Maceio",
      SE: "America/Maceio",
      PA: "America/Belem",
      AP: "America/Belem",
      TO: "America/Araguaina"
    };
    iana = map[ufUp] || "America/Sao_Paulo";
  }

  const sign = offsetMin >= 0 ? "+" : "-";
  const absH = Math.abs(Math.trunc(offsetMin / 60));
  const localNow = formatLocalTimeFromOffset(offsetMin, nowDate);

  return {
    iana_id: iana,
    utc_offset_minutes: offsetMin,
    utc_offset_label: `UTC${sign}${pad2(absH)}:00`,
    official_name: officialName,
    observes_dst: false,
    local_time_now: localNow.time,
    local_date_now: localNow.date
  };
}

function julianDayUtc(year, month, day, fracDay) {
  let y = year;
  let m = month;
  if (m <= 2) {
    y -= 1;
    m += 12;
  }
  const a = Math.floor(y / 100);
  const b = 2 - a + Math.floor(a / 4);
  return (
    Math.floor(365.25 * (y + 4716)) +
    Math.floor(30.6001 * (m + 1)) +
    day +
    b -
    1524.5 +
    fracDay
  );
}

function solarOrbitalVars(jd) {
  const t = (jd - 2451545.0) / 36525.0;
  const l0Deg = remEuclid(280.46646 + t * (36000.76983 + 0.0003032 * t), 360.0);
  const mDeg = 357.52911 + t * (35999.05029 - 0.0001537 * t);
  const mRad = mDeg * DEG2RAD;
  const l0Rad = l0Deg * DEG2RAD;

  const e = 0.016708634 - t * (0.000042037 + 0.0000001267 * t);
  const cDeg =
    Math.sin(mRad) * (1.914602 - t * (0.004817 + 0.000014 * t)) +
    Math.sin(2 * mRad) * (0.019993 - 0.000101 * t) +
    Math.sin(3 * mRad) * 0.000289;

  const trueLonDeg = l0Deg + cDeg;
  const trueAnomRad = (mDeg + cDeg) * DEG2RAD;
  const distanceAu = (1.000001018 * (1 - e * e)) / (1 + e * Math.cos(trueAnomRad));

  const omegaRad = (125.04 - 1934.136 * t) * DEG2RAD;
  const appLonRad = (trueLonDeg - 0.00569 - 0.00478 * Math.sin(omegaRad)) * DEG2RAD;

  const eps0Deg =
    23.0 + (26.0 + (21.448 - t * (46.815 + t * (0.00059 - t * 0.001813))) / 60.0) / 60.0;
  const epsRad = (eps0Deg + 0.00256 * Math.cos(omegaRad)) * DEG2RAD;

  const declRad = Math.asin(clamp(Math.sin(epsRad) * Math.sin(appLonRad), -1, 1));
  const declDeg = declRad * RAD2DEG;

  const yVar = Math.tan(epsRad / 2) ** 2;
  const eotRad =
    yVar * Math.sin(2 * l0Rad) -
    2 * e * Math.sin(mRad) +
    4 * e * yVar * Math.sin(mRad) * Math.cos(2 * l0Rad) -
    0.5 * yVar * yVar * Math.sin(4 * l0Rad) -
    1.25 * e * e * Math.sin(2 * mRad);
  const eotMin = 4.0 * (eotRad * RAD2DEG);

  return { declRad, declDeg, eotMin, distanceAu };
}

function hourAngleForZenithDeg(latRad, declRad, zenithDeg) {
  const cosHa =
    Math.cos(zenithDeg * DEG2RAD) / (Math.cos(latRad) * Math.cos(declRad)) -
    Math.tan(latRad) * Math.tan(declRad);
  return Math.acos(clamp(cosHa, -1, 1)) * RAD2DEG;
}

function parseYmd(dateStr, tzOffsetMin, nowDate) {
  if (typeof dateStr === "string" && /^\d{4}-\d{2}-\d{2}$/.test(dateStr.trim())) {
    const [y, m, d] = dateStr.trim().split("-").map(Number);
    if (y >= 1900 && y <= 2150 && m >= 1 && m <= 12 && d >= 1 && d <= 31) {
      const check = new Date(Date.UTC(y, m - 1, d));
      if (
        check.getUTCFullYear() === y &&
        check.getUTCMonth() === m - 1 &&
        check.getUTCDate() === d
      ) {
        return { year: y, month: m, day: d };
      }
    }
  }
  const local = formatLocalTimeFromOffset(tzOffsetMin, nowDate).date;
  const [y, m, d] = local.split("-").map(Number);
  return { year: y, month: m, day: d };
}

/**
 * Classifies the municipality's predominant biome combining UF and real coordinates
 * (1-to-1 parity with `classify_brazil_biome` in the Rust backend).
 */
export function classifyBrazilBiome(uf, lat = null, lon = null) {
  const code = String(uf || "").trim().toUpperCase();
  const fallback = UF_FALLBACK_COORDS[code] || [-14.235, -51.9253];
  const la = Number.isFinite(Number(lat)) && lat !== null ? Number(lat) : fallback[0];
  const lo = Number.isFinite(Number(lon)) && lon !== null ? Number(lon) : fallback[1];

  switch (code) {
    case "AC":
    case "AM":
    case "AP":
    case "PA":
    case "RO":
    case "RR":
      return "amazonia";
    case "TO":
      return la > -7.2 && lo < -48.5 ? "amazonia" : "cerrado";
    case "MA":
      return lo < -45.2 && la > -5.5 ? "amazonia" : "cerrado";
    case "MT":
      if (la > -13.0) return "amazonia";
      if (la < -16.0 && lo < -56.2) return "pantanal";
      return "cerrado";
    case "MS":
      return lo < -55.8 && la > -22.2 ? "pantanal" : "cerrado";
    case "DF":
    case "GO":
      return "cerrado";
    case "PI":
      return lo < -43.5 && la < -7.5 ? "cerrado" : "caatinga";
    case "CE":
      return "caatinga";
    case "RN":
      return lo > -35.6 && la < -5.3 ? "mata-atlantica" : "caatinga";
    case "PB":
      return lo > -35.45 ? "mata-atlantica" : "caatinga";
    case "PE":
      return lo > -35.65 ? "mata-atlantica" : "caatinga";
    case "AL":
      return lo > -36.45 ? "mata-atlantica" : "caatinga";
    case "SE":
      return lo > -37.55 ? "mata-atlantica" : "caatinga";
    case "BA":
      if (lo > -39.8 && la < -12.0) return "mata-atlantica";
      if (lo < -44.0) return "cerrado";
      return "caatinga";
    case "MG":
      if (lo > -44.0 && la < -17.5) return "mata-atlantica";
      if (la > -16.5 && lo > -44.5) return "caatinga";
      return "cerrado";
    case "ES":
    case "RJ":
    case "SP":
    case "PR":
    case "SC":
      return "mata-atlantica";
    case "RS":
      return la > -29.2 && lo > -53.0 ? "mata-atlantica" : "pampa";
    default:
      return "mata-atlantica";
  }
}

function dayOfYear(year, month, day) {
  const start = Date.UTC(year, 0, 1);
  const cur = Date.UTC(year, month - 1, day);
  return Math.floor((cur - start) / 86_400_000) + 1;
}

/**
 * Computes exact solar ephemeris (NOAA / Meeus) for any coordinate and date.
 */
export function computeSolarEphemeris(
  latDeg,
  lonDeg,
  tzOffsetMin,
  dateStr = null,
  nowDate = new Date()
) {
  const { year, month, day } = parseYmd(dateStr, tzOffsetMin, nowDate);
  const fracNoonUtc = (12.0 - tzOffsetMin / 60.0) / 24.0;
  const jdNoon = julianDayUtc(year, month, day, fracNoonUtc);
  const orb = solarOrbitalVars(jdNoon);
  const latRad = latDeg * DEG2RAD;

  const haSun = hourAngleForZenithDeg(latRad, orb.declRad, 90.833);
  const haCivil = hourAngleForZenithDeg(latRad, orb.declRad, 96.0);
  const haGolden = hourAngleForZenithDeg(latRad, orb.declRad, 84.0);

  const solarNoonMin = 720.0 - 4.0 * lonDeg - orb.eotMin + tzOffsetMin;
  const sunriseMin = solarNoonMin - haSun * 4.0;
  const sunsetMin = solarNoonMin + haSun * 4.0;
  const civilDawnMin = solarNoonMin - haCivil * 4.0;
  const civilDuskMin = solarNoonMin + haCivil * 4.0;
  const goldenMorningEndMin = solarNoonMin - haGolden * 4.0;
  const goldenEveningStartMin = solarNoonMin + haGolden * 4.0;

  const dayLengthMinutes = Math.round(clamp(haSun * 8.0, 0, 1440));
  const dayLengthLabel = `${Math.floor(dayLengthMinutes / 60)}h ${pad2(dayLengthMinutes % 60)}min`;
  const solarNoonAltitudeDeg = clamp(90.0 - Math.abs(latDeg - orb.declDeg), 0, 90);

  const nowFrac =
    (nowDate.getUTCHours() + nowDate.getUTCMinutes() / 60 + nowDate.getUTCSeconds() / 3600) / 24;
  const jdNow = julianDayUtc(
    nowDate.getUTCFullYear(),
    nowDate.getUTCMonth() + 1,
    nowDate.getUTCDate(),
    nowFrac
  );
  const orbNow = solarOrbitalVars(jdNow);
  const localNowMin = formatLocalTimeFromOffset(tzOffsetMin, nowDate).minutesOfDay;
  const tst = remEuclid(localNowMin + orbNow.eotMin + 4.0 * lonDeg - tzOffsetMin, 1440.0);
  const haNowDeg = tst / 4.0 < 0 ? tst / 4.0 + 180.0 : tst / 4.0 - 180.0;
  const haNowRad = haNowDeg * DEG2RAD;
  const cosZ = clamp(
    Math.sin(latRad) * Math.sin(orbNow.declRad) +
      Math.cos(latRad) * Math.cos(orbNow.declRad) * Math.cos(haNowRad),
    -1,
    1
  );
  const zenithRad = Math.acos(cosZ);
  const rawElev = 90.0 - zenithRad * RAD2DEG;
  let refraction = 0;
  if (rawElev <= 85 && rawElev > 5) {
    const te = Math.tan(rawElev * DEG2RAD);
    refraction = (58.1 / te - 0.07 / te ** 3 + 0.000086 / te ** 5) / 3600.0;
  } else if (rawElev <= 5 && rawElev > -0.575) {
    refraction =
      (1735.0 +
        rawElev * (-518.2 + rawElev * (103.4 + rawElev * (-12.79 + rawElev * 0.711)))) /
      3600.0;
  } else if (rawElev <= -0.575) {
    refraction = -20.774 / Math.tan(rawElev * DEG2RAD) / 3600.0;
  }
  const currentElevationDeg = rawElev + refraction;

  const denom = Math.cos(latRad) * Math.sin(zenithRad);
  let currentAzimuthDeg = 180.0;
  if (Math.abs(denom) >= 1e-6) {
    const cosAz = clamp((Math.sin(latRad) * cosZ - Math.sin(orbNow.declRad)) / denom, -1, 1);
    const azBase = Math.acos(cosAz) * RAD2DEG;
    currentAzimuthDeg =
      haNowDeg > 0 ? remEuclid(azBase + 180.0, 360.0) : remEuclid(540.0 - azBase, 360.0);
  }

  let solarPhase = "night";
  let solarPhaseLabel = "Noite";
  if (localNowMin < civilDawnMin || localNowMin >= civilDuskMin) {
    solarPhase = "night";
    solarPhaseLabel = "Noite";
  } else if (localNowMin < sunriseMin + 30) {
    solarPhase = "dawn";
    solarPhaseLabel = "Aurora / Nascer do Sol";
  } else if (localNowMin < solarNoonMin - 75) {
    solarPhase = "morning";
    solarPhaseLabel = "Manhã";
  } else if (localNowMin <= solarNoonMin + 75) {
    solarPhase = "noon";
    solarPhaseLabel = "Zênite Solar";
  } else if (localNowMin < sunsetMin - 35) {
    solarPhase = "afternoon";
    solarPhaseLabel = "Tarde";
  } else {
    solarPhase = "dusk";
    solarPhaseLabel = "Crepúsculo / Pôr do Sol";
  }

  const dayProgressPct =
    localNowMin >= sunriseMin && localNowMin <= sunsetMin && sunsetMin > sunriseMin
      ? round2(clamp(((localNowMin - sunriseMin) / (sunsetMin - sunriseMin)) * 100, 0, 100))
      : null;

  const doy = dayOfYear(year, month, day);
  const hemisphere =
    Math.abs(latDeg) < 0.5
      ? "Linha do Equador"
      : latDeg < 0
      ? "Hemisfério Sul"
      : "Hemisfério Norte";

  let seasonLabel = "Regime Equatorial (fotoperíodo quase constante ~12h)";
  if (Math.abs(latDeg) >= 5.0) {
    if (latDeg < 0) {
      if (doy >= 80 && doy <= 171) seasonLabel = "Outono Austral";
      else if (doy >= 172 && doy <= 265) seasonLabel = "Inverno Austral";
      else if (doy >= 266 && doy <= 354) seasonLabel = "Primavera Austral";
      else seasonLabel = "Verão Austral";
    } else {
      if (doy >= 80 && doy <= 171) seasonLabel = "Primavera Boreal";
      else if (doy >= 172 && doy <= 265) seasonLabel = "Verão Boreal";
      else if (doy >= 266 && doy <= 354) seasonLabel = "Outono Boreal";
      else seasonLabel = "Inverno Boreal";
    }
  }

  const formattedDate = `${year}-${pad2(month)}-${pad2(day)}`;
  const declSign = orb.declDeg >= 0 ? "+" : "";
  const solsticeEquinoxNote = `A ${Math.abs(latDeg).toFixed(2)}° de latitude (${hemisphere}), a inclinação axial da Terra (23,44°) produz declinação solar de ${declSign}${orb.declDeg.toFixed(2)}° nesta data e altura máxima do Sol de ${solarNoonAltitudeDeg.toFixed(1)}° ao meio-dia solar (${formatMinutesHHMM(solarNoonMin)}).`;

  return {
    date: formattedDate,
    day_of_year: doy,
    latitude: round4(latDeg),
    longitude: round4(lonDeg),
    hemisphere,
    sunrise_local: formatMinutesHHMM(sunriseMin),
    solar_noon_local: formatMinutesHHMM(solarNoonMin),
    sunset_local: formatMinutesHHMM(sunsetMin),
    civil_dawn_local: formatMinutesHHMM(civilDawnMin),
    civil_dusk_local: formatMinutesHHMM(civilDuskMin),
    golden_hour_morning_end: formatMinutesHHMM(goldenMorningEndMin),
    golden_hour_evening_start: formatMinutesHHMM(goldenEveningStartMin),
    sunrise_minutes: round2(sunriseMin),
    solar_noon_minutes: round2(solarNoonMin),
    sunset_minutes: round2(sunsetMin),
    day_length_minutes: dayLengthMinutes,
    day_length_label: dayLengthLabel,
    solar_declination_deg: round2(orb.declDeg),
    equation_of_time_min: round2(orb.eotMin),
    solar_noon_altitude_deg: round2(solarNoonAltitudeDeg),
    current_elevation_deg: round2(currentElevationDeg),
    current_azimuth_deg: round2(currentAzimuthDeg),
    solar_phase: solarPhase,
    solar_phase_label: solarPhaseLabel,
    day_progress_pct: dayProgressPct,
    season_label: seasonLabel,
    earth_sun_distance_au: round4(orb.distanceAu),
    solstice_equinox_note: solsticeEquinoxNote
  };
}

function escapeXml(raw) {
  return String(raw ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Renders the clean editorial SVG diagram of the daily solar arc (sunrise -> zenith -> sunset).
 */
export function renderSolarArcSvg(solar) {
  if (!solar) return "";
  const w = 440;
  const h = 152;
  const horizonY = 114;
  const startX = 48;
  const endX = 392;
  const midX = (startX + endX) / 2;
  const maxAltRatio = clamp((solar.solar_noon_altitude_deg || 60) / 90, 0.35, 1);
  const peakY = Math.round(horizonY - 82 * maxAltRatio);
  const ctrlY = Math.round(horizonY - 164 * maxAltRatio);

  // Point along the quadratic Bezier curve P(t) for the day's solar progress
  const hasDaySun = solar.day_progress_pct !== null && solar.day_progress_pct !== undefined;
  const t = hasDaySun ? clamp(solar.day_progress_pct / 100, 0, 1) : 0.5;
  const invT = 1 - t;
  const sunX = round2(invT * invT * startX + 2 * invT * t * midX + t * t * endX);
  const sunY = round2(invT * invT * horizonY + 2 * invT * t * ctrlY + t * t * horizonY);

  const sunriseLbl = escapeXml(solar.sunrise_local || "--:--");
  const noonLbl = escapeXml(solar.solar_noon_local || "--:--");
  const sunsetLbl = escapeXml(solar.sunset_local || "--:--");
  const noonAltLbl = escapeXml(Number(solar.solar_noon_altitude_deg || 0).toFixed(0));

  const orbMarkup = hasDaySun
    ? `<circle class="solar-arc-sun-halo" cx="${sunX}" cy="${sunY}" r="14"/>
       <circle class="solar-arc-sun" cx="${sunX}" cy="${sunY}" r="7.5"/>`
    : `<circle class="solar-arc-moon" cx="${midX}" cy="${Math.min(horizonY + 18, h - 14)}" r="6.5"/>`;

  return `
    <svg class="solar-arc-svg" viewBox="0 0 ${w} ${h}" role="img" aria-label="Arco solar diário: nascer às ${sunriseLbl}, zênite às ${noonLbl} e pôr do sol às ${sunsetLbl}">
      <line class="solar-arc-horizon" x1="20" y1="${horizonY}" x2="${w - 20}" y2="${horizonY}" />
      <line class="solar-arc-meridian" x1="${midX}" y1="${peakY - 6}" x2="${midX}" y2="${horizonY}" />
      <path class="solar-arc-fill" d="M ${startX} ${horizonY} Q ${midX} ${ctrlY} ${endX} ${horizonY} Z" />
      <path class="solar-arc-track" d="M ${startX} ${horizonY} Q ${midX} ${ctrlY} ${endX} ${horizonY}" />
      <circle class="solar-arc-anchor" cx="${startX}" cy="${horizonY}" r="4" />
      <circle class="solar-arc-anchor" cx="${endX}" cy="${horizonY}" r="4" />
      ${orbMarkup}
      <text class="solar-arc-label" x="${startX}" y="${horizonY + 20}" text-anchor="middle">Nascer ${sunriseLbl}</text>
      <text class="solar-arc-label solar-arc-label--peak" x="${midX}" y="${Math.max(peakY - 12, 16)}" text-anchor="middle">Zênite ${noonLbl} · ${noonAltLbl}°</text>
      <text class="solar-arc-label" x="${endX}" y="${horizonY + 20}" text-anchor="middle">Pôr ${sunsetLbl}</text>
    </svg>
  `;
}

/* Native Safe Channel v2 facade (zero-log ECDH P-256 + HKDF-SHA256 + AES-GCM-256 + AAD + trial decryption) */
const SAFE_CHANNEL_BORROWED_TTL_MS = 5 * 60 * 1000;
export const SAFE_CHANNEL_VERSION = 2;
export const SAFE_CHANNEL_PAD_STEPS = Object.freeze([128, 512, 1024, 2048, 4096]);
const SAFE_CHANNEL_MAX_PAYLOAD_B64_LEN = 8192;
const SAFE_CHANNEL_PBKDF2_MIN_ITERATIONS = 200_000;
const SAFE_CHANNEL_EPK_RAW_LEN = 65;
const SAFE_CHANNEL_IV_LEN = 12;
const SAFE_CHANNEL_GCM_TAG_LEN = 16;

const safeChannelVolatileState = {
  lastEnvelope: null,
  purgeTimerId: null
};

function requireWebCrypto() {
  if (typeof crypto === "undefined" || !crypto.subtle) {
    throw new Error("WebCrypto (HTTPS) obrigatório para o Canal Seguro Nativo v2.");
  }
  return crypto.subtle;
}

function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function bytesToBase64Url(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(b64Url) {
  const clean = String(b64Url || "").trim().replace(/-/g, "+").replace(/_/g, "/");
  if (!clean || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) {
    return null;
  }
  const padLen = (4 - (clean.length % 4)) % 4;
  try {
    const binary = atob(clean + "=".repeat(padLen));
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function normalizeSuperBucket(bucket) {
  const n = Math.trunc(Number(bucket));
  if (!Number.isFinite(n) || n < 0 || n > 7) {
    throw new Error(`superBucket inválido (${bucket}): deve estar entre 0 e 7.`);
  }
  return n;
}

function normalizeDayEpoch(dayEpoch) {
  const n = Math.trunc(Number(dayEpoch));
  if (!Number.isFinite(n) || n < 0) {
    throw new Error(`dayEpoch inválido (${dayEpoch}): deve ser inteiro não negativo.`);
  }
  return n;
}

function selectSafeChannelPadLen(requiredLen, minPadBytes = 128) {
  if (requiredLen > 4096) {
    throw new Error(`Mensagem excede limite máximo do Canal Seguro (${requiredLen} > 4096 B).`);
  }
  const floor = Math.max(128, Math.min(4096, Number(minPadBytes) || 128), requiredLen);
  for (const step of SAFE_CHANNEL_PAD_STEPS) {
    if (step >= floor) return step;
  }
  throw new Error(`Tamanho acolchoado excede o teto de 4096 B (${floor} B).`);
}

function buildSafeChannelHkdfInfo(superBucket, dayEpoch) {
  return new TextEncoder().encode(`capiba:safe-channel:v2|${superBucket}|${dayEpoch}`);
}

function buildSafeChannelAad(version, epkRaw, superBucket, dayEpoch) {
  return concatBytes(
    new Uint8Array([version & 0xff]),
    epkRaw,
    new TextEncoder().encode(`${superBucket}|${dayEpoch}`)
  );
}

function extractRawP256PublicKeyFromJwk(jwk) {
  if (!jwk || typeof jwk !== "object" || !jwk.x || !jwk.y) {
    throw new Error("Chave pública P-256 JWK inválida (ausência de coordenadas x/y).");
  }
  const x = base64UrlToBytes(jwk.x);
  const y = base64UrlToBytes(jwk.y);
  if (!x || !y || x.length !== 32 || y.length !== 32) {
    throw new Error("Coordenadas x/y da chave P-256 devem ter exatamente 32 bytes.");
  }
  const raw = new Uint8Array(SAFE_CHANNEL_EPK_RAW_LEN);
  raw[0] = 0x04;
  raw.set(x, 1);
  raw.set(y, 33);
  return raw;
}

async function resolveRecipientPublicKey(recipientPub) {
  const subtle = requireWebCrypto();
  if (recipientPub instanceof Uint8Array || recipientPub instanceof ArrayBuffer) {
    const raw = recipientPub instanceof Uint8Array ? recipientPub : new Uint8Array(recipientPub);
    if (raw.length !== SAFE_CHANNEL_EPK_RAW_LEN || raw[0] !== 0x04) {
      throw new Error("Chave pública P-256 bruta deve ter 65 bytes não comprimidos (0x04 || X || Y).");
    }
    const key = await subtle.importKey("raw", raw, { name: "ECDH", namedCurve: "P-256" }, true, []);
    return { key, raw: new Uint8Array(raw) };
  }
  if (typeof recipientPub === "string") {
    const raw = base64UrlToBytes(recipientPub);
    if (!raw || raw.length !== SAFE_CHANNEL_EPK_RAW_LEN || raw[0] !== 0x04) {
      throw new Error("Chave pública P-256 Base64url inválida.");
    }
    const key = await subtle.importKey("raw", raw, { name: "ECDH", namedCurve: "P-256" }, true, []);
    return { key, raw };
  }
  if (typeof CryptoKey !== "undefined" && recipientPub instanceof CryptoKey) {
    const raw = new Uint8Array(await subtle.exportKey("raw", recipientPub));
    if (raw.length !== SAFE_CHANNEL_EPK_RAW_LEN || raw[0] !== 0x04) {
      throw new Error("Chave pública CryptoKey P-256 inválida.");
    }
    return { key: recipientPub, raw };
  }
  if (recipientPub && typeof recipientPub === "object" && recipientPub.kty === "EC") {
    const raw = extractRawP256PublicKeyFromJwk(recipientPub);
    const key = await subtle.importKey("jwk", recipientPub, { name: "ECDH", namedCurve: "P-256" }, true, []);
    return { key, raw };
  }
  throw new Error("Formato de chave pública ECDH P-256 não suportado.");
}

async function resolveRecipientPrivateAndPublicRaw(recipientPrivateKey, recipientPublicKey = null) {
  const subtle = requireWebCrypto();
  let privInput = recipientPrivateKey;
  let pubInput = recipientPublicKey;
  if (privInput && typeof privInput === "object" && privInput.privateKey) {
    pubInput = pubInput || privInput.publicKey || null;
    privInput = privInput.privateKey;
  }

  let privateKey;
  let recipientPkRaw = null;
  if (typeof CryptoKey !== "undefined" && privInput instanceof CryptoKey) {
    privateKey = privInput;
    if (pubInput) {
      recipientPkRaw = (await resolveRecipientPublicKey(pubInput)).raw;
    } else if (privInput.extractable) {
      const jwk = await subtle.exportKey("jwk", privInput);
      recipientPkRaw = extractRawP256PublicKeyFromJwk(jwk);
    } else {
      throw new Error("Informe recipientPublicKey quando recipientPrivateKey não for exportável.");
    }
  } else if (privInput && typeof privInput === "object" && privInput.kty === "EC" && privInput.d) {
    recipientPkRaw = pubInput
      ? (await resolveRecipientPublicKey(pubInput)).raw
      : extractRawP256PublicKeyFromJwk(privInput);
    privateKey = await subtle.importKey("jwk", privInput, { name: "ECDH", namedCurve: "P-256" }, false, [
      "deriveBits"
    ]);
  } else {
    throw new Error("Chave privada ECDH P-256 inválida para decifragem do Canal Seguro.");
  }
  return { privateKey, recipientPkRaw };
}

async function deriveSafeChannelAesKey(sharedBits, epkRaw, recipientPkRaw, superBucket, dayEpoch, usage) {
  const subtle = requireWebCrypto();
  const ikm = await subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
  const salt = concatBytes(epkRaw, recipientPkRaw);
  const info = buildSafeChannelHkdfInfo(superBucket, dayEpoch);
  return subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    [usage]
  );
}

/* GF(256) arithmetic (AES polynomial x^8 + x^4 + x^3 + x + 1 = 0x11b) for Shamir 2-of-3 over 32B */
function gf256Mul(a, b) {
  let x = a & 0xff;
  let y = b & 0xff;
  let res = 0;
  for (let i = 0; i < 8; i += 1) {
    if (y & 1) res ^= x;
    const hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi) x ^= 0x1b;
    y >>= 1;
  }
  return res;
}

function gf256Pow(base, exp) {
  let result = 1;
  let b = base & 0xff;
  let e = exp;
  while (e > 0) {
    if (e & 1) result = gf256Mul(result, b);
    b = gf256Mul(b, b);
    e >>= 1;
  }
  return result;
}

function gf256Inv(a) {
  if ((a & 0xff) === 0) throw new Error("Divisão por zero em GF(256).");
  return gf256Pow(a, 254);
}

export function wipeSafeChannelMemory() {
  if (safeChannelVolatileState.purgeTimerId !== null && typeof clearTimeout === "function") {
    clearTimeout(safeChannelVolatileState.purgeTimerId);
  }
  safeChannelVolatileState.purgeTimerId = null;
  safeChannelVolatileState.lastEnvelope = null;
}

export function scheduleBorrowedDeviceAutoPurge(ttlMs = SAFE_CHANNEL_BORROWED_TTL_MS, onPurged = null) {
  wipeSafeChannelMemory();
  const clamped = Math.min(Math.max(1000, Number(ttlMs) || SAFE_CHANNEL_BORROWED_TTL_MS), SAFE_CHANNEL_BORROWED_TTL_MS);
  if (typeof setTimeout === "function") {
    safeChannelVolatileState.purgeTimerId = setTimeout(() => {
      wipeSafeChannelMemory();
      if (typeof onPurged === "function") onPurged();
    }, clamped);
  }
  return clamped;
}

export async function computeSafeChannelSuperBucket(
  recipientSeed,
  dayEpoch = Math.floor(Date.now() / 86_400_000)
) {
  const subtle = requireWebCrypto();
  const normDayEpoch = normalizeDayEpoch(dayEpoch);
  const raw = new TextEncoder().encode(`${String(recipientSeed || "").trim()}:${normDayEpoch}`);
  const digest = new Uint8Array(await subtle.digest("SHA-256", raw));
  return Number(digest[0] & 0x07);
}

export async function encryptSafeChannelEnvelope(
  plaintext,
  recipientEcdhPublicKey,
  {
    superBucket = 0,
    dayEpoch = Math.floor(Date.now() / 86_400_000),
    minPadBytes = 128
  } = {}
) {
  const subtle = requireWebCrypto();
  const normBucket = normalizeSuperBucket(superBucket);
  const normDayEpoch = normalizeDayEpoch(dayEpoch);
  const msgBytes =
    plaintext instanceof Uint8Array
      ? plaintext
      : new TextEncoder().encode(String(plaintext ?? ""));
  if (msgBytes.length + 2 > 4096) {
    throw new Error(
      `Mensagem excede limite máximo de 4094 bytes úteis no Canal Seguro (${msgBytes.length} bytes).`
    );
  }

  const targetLen = selectSafeChannelPadLen(msgBytes.length + 2, minPadBytes);
  const { key: peerPub, raw: recipientPkRaw } = await resolveRecipientPublicKey(recipientEcdhPublicKey);
  const ephemeral = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const epkRaw = new Uint8Array(await subtle.exportKey("raw", ephemeral.publicKey));
  const sharedBits = await subtle.deriveBits(
    { name: "ECDH", public: peerPub },
    ephemeral.privateKey,
    256
  );
  const aesKey = await deriveSafeChannelAesKey(
    sharedBits,
    epkRaw,
    recipientPkRaw,
    normBucket,
    normDayEpoch,
    "encrypt"
  );

  const padded = new Uint8Array(targetLen);
  padded[0] = (msgBytes.length >> 8) & 0xff;
  padded[1] = msgBytes.length & 0xff;
  padded.set(msgBytes, 2);
  if (targetLen > msgBytes.length + 2) {
    crypto.getRandomValues(padded.subarray(msgBytes.length + 2));
  }

  const iv = crypto.getRandomValues(new Uint8Array(SAFE_CHANNEL_IV_LEN));
  const aad = buildSafeChannelAad(SAFE_CHANNEL_VERSION, epkRaw, normBucket, normDayEpoch);
  const cipher = new Uint8Array(
    await subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: SAFE_CHANNEL_GCM_TAG_LEN * 8 },
      aesKey,
      padded
    )
  );

  const envelopeBytes = concatBytes(new Uint8Array([SAFE_CHANNEL_VERSION]), epkRaw, iv, cipher);
  const payloadB64Url = bytesToBase64Url(envelopeBytes);
  if (payloadB64Url.length > SAFE_CHANNEL_MAX_PAYLOAD_B64_LEN) {
    throw new Error("Envelope binário excedeu o limite máximo de 8192 bytes Base64url.");
  }

  safeChannelVolatileState.lastEnvelope = {
    version: SAFE_CHANNEL_VERSION,
    payloadB64: payloadB64Url,
    paddedLen: targetLen
  };
  return {
    version: SAFE_CHANNEL_VERSION,
    super_bucket: normBucket,
    day_epoch: normDayEpoch,
    payload_b64: payloadB64Url,
    padded_len: targetLen
  };
}

export async function decryptSafeChannelEnvelope(
  payloadB64Url,
  recipientPrivateKey,
  {
    superBucket = 0,
    dayEpoch = Math.floor(Date.now() / 86_400_000),
    recipientPublicKey = null
  } = {}
) {
  const subtle = requireWebCrypto();
  const normBucket = normalizeSuperBucket(superBucket);
  const normDayEpoch = normalizeDayEpoch(dayEpoch);
  const bytes = base64UrlToBytes(payloadB64Url);
  const minEnvelopeLen =
    1 + SAFE_CHANNEL_EPK_RAW_LEN + SAFE_CHANNEL_IV_LEN + 2 + SAFE_CHANNEL_GCM_TAG_LEN;
  if (!bytes || bytes.length < minEnvelopeLen) {
    return null;
  }

  const version = bytes[0];
  if (version !== SAFE_CHANNEL_VERSION) {
    return null;
  }
  const epkRaw = bytes.subarray(1, 1 + SAFE_CHANNEL_EPK_RAW_LEN);
  if (epkRaw[0] !== 0x04) {
    return null;
  }
  const iv = bytes.subarray(
    1 + SAFE_CHANNEL_EPK_RAW_LEN,
    1 + SAFE_CHANNEL_EPK_RAW_LEN + SAFE_CHANNEL_IV_LEN
  );
  const ctWithTag = bytes.subarray(1 + SAFE_CHANNEL_EPK_RAW_LEN + SAFE_CHANNEL_IV_LEN);

  const { privateKey, recipientPkRaw } = await resolveRecipientPrivateAndPublicRaw(
    recipientPrivateKey,
    recipientPublicKey
  );

  let epkPub;
  try {
    epkPub = await subtle.importKey("raw", epkRaw, { name: "ECDH", namedCurve: "P-256" }, false, []);
  } catch {
    return null;
  }

  let plainBuf;
  try {
    const sharedBits = await subtle.deriveBits({ name: "ECDH", public: epkPub }, privateKey, 256);
    const aesKey = await deriveSafeChannelAesKey(
      sharedBits,
      epkRaw,
      recipientPkRaw,
      normBucket,
      normDayEpoch,
      "decrypt"
    );
    const aad = buildSafeChannelAad(version, epkRaw, normBucket, normDayEpoch);
    plainBuf = await subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: SAFE_CHANNEL_GCM_TAG_LEN * 8 },
      aesKey,
      ctWithTag
    );
  } catch (err) {
    if (err?.name === "OperationError" || err?.name === "DataError") {
      return null;
    }
    throw err;
  }

  const plain = new Uint8Array(plainBuf);
  if (plain.length < 2 || plain.length > 4096 || !SAFE_CHANNEL_PAD_STEPS.includes(plain.length)) {
    return null;
  }
  const msgLen = (plain[0] << 8) | plain[1];
  if (msgLen + 2 > plain.length) {
    return null;
  }
  return new TextDecoder().decode(plain.subarray(2, 2 + msgLen));
}

export async function deriveSafeChannelPassphraseKey(
  words6,
  pin,
  { salt = null, iterations = 210_000 } = {}
) {
  const subtle = requireWebCrypto();
  const wordList = Array.isArray(words6)
    ? words6.map((w) => String(w || "").trim().toLowerCase()).filter(Boolean)
    : String(words6 || "")
        .trim()
        .toLowerCase()
        .split(/\s+/)
        .filter(Boolean);
  if (wordList.length < 6) {
    throw new Error("A frase de recuperação do Canal Seguro requer 6 palavras válidas.");
  }
  const normPin = String(pin ?? "").trim();
  if (!normPin) {
    throw new Error("Informe um PIN numérico/alfanumérico para derivação da chave de recuperação.");
  }
  const effIterations = Math.max(SAFE_CHANNEL_PBKDF2_MIN_ITERATIONS, Math.trunc(Number(iterations) || 0));

  let saltBytes;
  if (salt instanceof Uint8Array) {
    saltBytes = salt;
  } else if (typeof salt === "string" && salt.trim()) {
    saltBytes = base64UrlToBytes(salt) || new TextEncoder().encode(salt.trim());
  } else {
    if (typeof crypto === "undefined" || typeof crypto.getRandomValues !== "function") {
      throw new Error("CSPRNG (crypto.getRandomValues) obrigatório para gerar sal PBKDF2.");
    }
    saltBytes = crypto.getRandomValues(new Uint8Array(16));
  }

  const passMaterial = new TextEncoder().encode(
    `capiba:safe-channel:passphrase:v2|${wordList.slice(0, 6).join(" ")}|${normPin}`
  );
  const baseKey = await subtle.importKey("raw", passMaterial, "PBKDF2", false, ["deriveBits"]);
  const derivedBits = await subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations: effIterations },
    baseKey,
    256
  );
  const keyBytes = new Uint8Array(derivedBits);
  return {
    keyBytes,
    keyB64Url: bytesToBase64Url(keyBytes),
    saltB64Url: bytesToBase64Url(saltBytes),
    iterations: effIterations
  };
}

export function splitSafeChannelSecret2of3(secret32) {
  if (typeof crypto === "undefined" || typeof crypto.getRandomValues !== "function") {
    throw new Error("CSPRNG (crypto.getRandomValues) obrigatório para divisão 2-de-3.");
  }
  const secretBytes =
    secret32 instanceof Uint8Array ? secret32 : base64UrlToBytes(secret32);
  if (!secretBytes || secretBytes.length !== 32) {
    throw new Error("O segredo para divisão 2-de-3 deve ter exatamente 32 bytes.");
  }
  const slope = crypto.getRandomValues(new Uint8Array(32));
  const shares = [1, 2, 3].map((x) => {
    const raw = new Uint8Array(33);
    raw[0] = x;
    for (let i = 0; i < 32; i += 1) {
      raw[i + 1] = secretBytes[i] ^ gf256Mul(slope[i], x);
    }
    return {
      index: x,
      shareBytes: raw,
      shareB64Url: bytesToBase64Url(raw)
    };
  });
  slope.fill(0);
  return shares;
}

function parseRecoveryShare(shareInput) {
  let raw = null;
  if (shareInput instanceof Uint8Array) {
    raw = shareInput;
  } else if (typeof shareInput === "string") {
    raw = base64UrlToBytes(shareInput);
  } else if (shareInput && typeof shareInput === "object") {
    if (shareInput.shareBytes instanceof Uint8Array) {
      raw = shareInput.shareBytes;
    } else if (typeof shareInput.shareB64Url === "string") {
      raw = base64UrlToBytes(shareInput.shareB64Url);
    }
  }
  if (!raw || raw.length !== 33 || raw[0] < 1 || raw[0] > 3) {
    throw new Error("Fragmento 2-de-3 inválido (esperado 33 bytes com índice 1..3).");
  }
  return { x: raw[0], y: raw.subarray(1) };
}

export function recoverSafeChannelSecret2of3(shareA, shareB) {
  const a = parseRecoveryShare(shareA);
  const b = parseRecoveryShare(shareB);
  if (a.x === b.x) {
    throw new Error("A recuperação 2-de-3 exige dois fragmentos distintos.");
  }
  const denomInv = gf256Inv(a.x ^ b.x);
  const l1 = gf256Mul(b.x, denomInv);
  const l2 = gf256Mul(a.x, denomInv);
  const secretBytes = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    secretBytes[i] = gf256Mul(a.y[i], l1) ^ gf256Mul(b.y[i], l2);
  }
  return {
    secretBytes,
    secretB64Url: bytesToBase64Url(secretBytes)
  };
}

export async function sendSafeChannelMessage(
  packet,
  { borrowedDevice = true, baseUrl = "", wipeImmediately = false } = {}
) {
  if (!packet || typeof packet !== "object") {
    throw new Error("Pacote do Canal Seguro ausente.");
  }
  const payloadStr = String(packet.payload_b64 || "").trim();
  if (!payloadStr || payloadStr.length > SAFE_CHANNEL_MAX_PAYLOAD_B64_LEN) {
    throw new Error("payload_b64 inválido ou acima do teto do Canal Seguro (8192 B).");
  }
  if (packet.padded_len != null && (Number(packet.padded_len) < 128 || Number(packet.padded_len) > 4096)) {
    throw new Error("padded_len fora da faixa segura (128..4096 B).");
  }
  const resp = await fetch(`${baseUrl}/api/safe-channel/messages`, {
    method: "POST",
    cache: "no-store",
    credentials: "omit",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(packet)
  });
  if (wipeImmediately) {
    wipeSafeChannelMemory();
  } else if (borrowedDevice) {
    scheduleBorrowedDeviceAutoPurge(SAFE_CHANNEL_BORROWED_TTL_MS);
  }
  if (!resp.ok) throw new Error(`Falha ao enviar pacote no Canal Seguro (HTTP ${resp.status}).`);
  return resp.json();
}

export async function pollSafeChannelFeed(
  bucket,
  { afterBucketSeq = null, afterSeq = 0, limit = 16, baseUrl = "" } = {}
) {
  const normBucket = normalizeSuperBucket(bucket);
  const cursor = Math.max(0, Math.trunc(Number(afterBucketSeq ?? afterSeq) || 0));
  const qs = new URLSearchParams({
    bucket: String(normBucket),
    after_seq: String(cursor),
    limit: String(Math.min(64, Math.max(1, Math.trunc(Number(limit) || 16))))
  });
  const resp = await fetch(`${baseUrl}/api/safe-channel/feed?${qs.toString()}`, {
    method: "GET",
    cache: "no-store",
    credentials: "omit"
  });
  if (!resp.ok) throw new Error(`Falha ao ler Canal Seguro (HTTP ${resp.status}).`);
  return resp.json();
}

export async function trialDecryptSafeChannelFeed(
  feed,
  recipientPrivateKey,
  { superBucket = null, dayEpoch = null, recipientPublicKey = null } = {}
) {
  const entries = Array.isArray(feed) ? feed : Array.isArray(feed?.entries) ? feed.entries : [];
  const defaultBucket =
    superBucket !== null && superBucket !== undefined
      ? superBucket
      : feed?.super_bucket ?? 0;
  const fallbackDayEpoch =
    dayEpoch !== null && dayEpoch !== undefined
      ? dayEpoch
      : Math.floor(Date.now() / 86_400_000);
  const decrypted = [];
  for (const entry of entries) {
    if (!entry || !entry.payload_b64) continue;
    const entryBucket = entry.super_bucket ?? defaultBucket;
    const entryDayEpoch = entry.day_epoch ?? fallbackDayEpoch;
    const plaintext = await decryptSafeChannelEnvelope(entry.payload_b64, recipientPrivateKey, {
      superBucket: entryBucket,
      dayEpoch: entryDayEpoch,
      recipientPublicKey
    });
    if (plaintext !== null) {
      const bSeq = entry.bucket_seq ?? entry.seq ?? null;
      decrypted.push({
        seq: bSeq,
        bucket_seq: bSeq,
        super_bucket: Number(entryBucket),
        day_epoch: Number(entryDayEpoch),
        plaintext
      });
    }
  }
  return decrypted;
}
