/* Capiba PWA — Banco Híbrido Soberano de Imagens do Hero por Cidade + Fallback Editorial por Bioma/UF */

import { $ } from "./state.js";
import { state } from "./state.js";
import { apiRequest, createSlotSignal, resolveApiUrl } from "./api.js";
import { classifyBrazilBiome } from "./solar-ephemeris.js";

const UF_TO_BIOME = {
  AC: "amazonia",
  AM: "amazonia",
  AP: "amazonia",
  PA: "amazonia",
  RO: "amazonia",
  RR: "amazonia",
  TO: "amazonia",
  AL: "caatinga",
  BA: "caatinga",
  CE: "caatinga",
  PB: "caatinga",
  PE: "caatinga",
  PI: "caatinga",
  RN: "caatinga",
  SE: "caatinga",
  DF: "cerrado",
  GO: "cerrado",
  MA: "cerrado",
  MG: "cerrado",
  MT: "cerrado",
  MS: "pantanal",
  ES: "mata-atlantica",
  PR: "mata-atlantica",
  RJ: "mata-atlantica",
  SC: "mata-atlantica",
  SP: "mata-atlantica",
  RS: "pampa"
};

const BIOME_SVGS = {
  amazonia: `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
    <circle class="biome-accent" cx="980" cy="86" r="34"/>
    <path class="biome-layer-far" d="M0 245 Q220 190 420 225 T840 205 T1200 220 L1200 360 L0 360 Z"/>
    <path class="biome-layer-mid" d="M460 360 C500 265 565 215 640 240 C700 185 785 190 835 235 C900 175 995 180 1055 230 C1105 195 1160 200 1200 225 L1200 360 Z"/>
    <path class="biome-layer-near" d="M0 308 Q310 278 620 315 T1200 296 L1200 360 L0 360 Z"/>
  </svg>`,
  caatinga: `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
    <circle class="biome-accent" cx="970" cy="84" r="38"/>
    <path class="biome-layer-far" d="M0 260 L340 260 L435 182 L585 182 L670 250 L835 250 L920 198 L1045 198 L1130 246 L1200 246 L1200 360 L0 360 Z"/>
    <path class="biome-layer-mid" d="M0 295 Q340 265 690 292 T1200 272 L1200 360 L0 360 Z"/>
    <path class="biome-layer-near" d="M980 315 L980 212 M980 256 L955 256 L955 232 M980 246 L1004 246 L1004 224" stroke="currentColor" stroke-width="10" stroke-linecap="round" fill="none"/>
  </svg>`,
  cerrado: `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
    <circle class="biome-accent" cx="965" cy="92" r="32"/>
    <path class="biome-layer-far" d="M0 248 L470 248 L525 188 L885 188 L945 245 L1200 245 L1200 360 L0 360 Z"/>
    <path class="biome-layer-mid" d="M0 282 Q380 254 760 282 T1200 268 L1200 360 L0 360 Z"/>
    <path class="biome-layer-near" d="M0 322 Q440 296 860 320 T1200 308 L1200 360 L0 360 Z"/>
  </svg>`,
  "mata-atlantica": `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
    <circle class="biome-accent" cx="990" cy="88" r="28"/>
    <path class="biome-layer-far" d="M0 265 Q190 195 360 242 T710 176 T1035 208 L1200 186 L1200 360 L0 360 Z"/>
    <path class="biome-layer-mid" d="M0 290 Q280 232 540 274 T940 226 T1200 256 L1200 360 L0 360 Z"/>
    <path class="biome-layer-near" d="M0 326 Q350 285 700 318 T1200 298 L1200 360 L0 360 Z"/>
  </svg>`,
  pampa: `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
    <circle class="biome-accent" cx="980" cy="108" r="34"/>
    <path class="biome-layer-far" d="M0 252 Q320 218 640 246 T1200 232 L1200 360 L0 360 Z"/>
    <path class="biome-layer-mid" d="M0 288 Q360 252 740 282 T1200 266 L1200 360 L0 360 Z"/>
    <path class="biome-layer-near" d="M0 322 Q420 298 840 318 T1200 305 L1200 360 L0 360 Z"/>
  </svg>`,
  pantanal: `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
    <circle class="biome-accent" cx="955" cy="96" r="34"/>
    <path class="biome-layer-far" d="M0 258 L620 258 C680 235 760 238 820 258 L1200 258 L1200 360 L0 360 Z"/>
    <path class="biome-layer-mid" d="M0 292 Q310 278 620 294 T1200 286 L1200 360 L0 360 Z"/>
    <path class="biome-layer-near" d="M980 295 L980 218 M980 220 Q950 202 935 218 M980 220 Q1010 202 1025 218" stroke="currentColor" stroke-width="5" stroke-linecap="round" fill="none"/>
  </svg>`,
  brasil: `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
    <circle class="biome-accent" cx="975" cy="90" r="32"/>
    <path class="biome-layer-far" d="M0 255 Q300 210 600 242 T1200 215 L1200 360 L0 360 Z"/>
    <path class="biome-layer-mid" d="M0 292 Q360 256 720 286 T1200 268 L1200 360 L0 360 Z"/>
    <path class="biome-layer-near" d="M0 325 Q420 298 860 322 T1200 308 L1200 360 L0 360 Z"/>
  </svg>`
};

const BIOME_LABELS = {
  amazonia: "Amazônia",
  caatinga: "Caatinga",
  cerrado: "Cerrado",
  "mata-atlantica": "Mata Atlântica",
  pampa: "Pampa",
  pantanal: "Pantanal",
  brasil: "Brasil"
};

function hashCitySeed(str) {
  let h = 2166136261;
  const s = String(str || "brasil");
  for (let i = 0; i < s.length; i += 1) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function seededNorm(seed, salt) {
  const mixed = Math.imul(seed ^ (salt * 2654435761), 2246822519) >>> 0;
  return (mixed % 1000) / 1000;
}

function collectGeoRings(geoJson) {
  const rings = [];
  if (!geoJson || typeof geoJson !== "object") return rings;
  const pushGeom = (geom) => {
    if (!geom) return;
    if (geom.type === "Polygon" && Array.isArray(geom.coordinates?.[0])) {
      rings.push(geom.coordinates[0]);
    } else if (geom.type === "MultiPolygon" && Array.isArray(geom.coordinates)) {
      geom.coordinates.forEach((poly) => {
        if (Array.isArray(poly?.[0])) rings.push(poly[0]);
      });
    }
  };
  if (Array.isArray(geoJson.features)) {
    geoJson.features.forEach((f) => pushGeom(f?.geometry));
  }
  if (!rings.length && geoJson.layers && typeof geoJson.layers === "object") {
    Object.values(geoJson.layers).forEach((arr) => {
      if (Array.isArray(arr)) arr.forEach((f) => pushGeom(f?.geometry));
    });
  }
  return rings;
}

function projectCitySilhouettePath(geoJson) {
  const rings = collectGeoRings(geoJson);
  if (!rings.length) return "";

  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;

  for (const ring of rings) {
    for (const pt of ring) {
      if (!Array.isArray(pt) || pt.length < 2) continue;
      const x = Number(pt[0]);
      const y = Number(pt[1]);
      if (!Number.isFinite(x) || !Number.isFinite(y)) continue;
      if (x < minX) minX = x;
      if (x > maxX) maxX = x;
      if (y < minY) minY = y;
      if (y > maxY) maxY = y;
    }
  }
  if (!Number.isFinite(minX) || maxX <= minX || maxY <= minY) return "";

  const boxX = 780;
  const boxY = 48;
  const boxW = 330;
  const boxH = 212;
  const spanX = maxX - minX;
  const spanY = maxY - minY;
  const scale = Math.min(boxW / spanX, boxH / spanY);
  const offsetX = boxX + (boxW - spanX * scale) / 2;
  const offsetY = boxY + (boxH - spanY * scale) / 2;

  const maxRings = rings.slice(0, 12);
  const perRingBudget = Math.max(8, Math.floor(120 / maxRings.length));
  const parts = [];

  for (const ring of maxRings) {
    if (ring.length < 3) continue;
    const step = Math.max(1, Math.floor(ring.length / perRingBudget));
    const cmds = [];
    for (let i = 0; i < ring.length; i += step) {
      const pt = ring[i];
      const px = (offsetX + (Number(pt[0]) - minX) * scale).toFixed(1);
      const py = (offsetY + (maxY - Number(pt[1])) * scale).toFixed(1);
      cmds.push(`${cmds.length === 0 ? "M" : "L"}${px} ${py}`);
    }
    if (cmds.length >= 3) {
      parts.push(`${cmds.join(" ")} Z`);
    }
  }
  return parts.join(" ");
}

function buildCityUniqueBiomeSvg(biome, municipality = null, geoJson = null) {
  const seedKey = municipality
    ? `${municipality.ibge_code || ""}|${municipality.id || ""}|${municipality.name || ""}`
    : biome;
  const seed = hashCitySeed(seedKey);
  const shiftA = Math.round((seededNorm(seed, 1) - 0.5) * 44);
  const shiftB = Math.round((seededNorm(seed, 2) - 0.5) * 28);
  const treeX = Math.round(920 + seededNorm(seed, 3) * 140);
  const contourD = projectCitySilhouettePath(geoJson);
  const contourTag = contourD
    ? `<path class="biome-city-contour" d="${contourD}"/>`
    : "";

  switch (biome) {
    case "amazonia":
      return `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
        <circle class="biome-accent" cx="980" cy="86" r="34"/>
        ${contourTag}
        <path class="biome-layer-far" d="M0 ${242 + shiftB} Q220 ${186 + shiftA} 420 ${224 - shiftB} T840 ${204 + shiftB} T1200 220 L1200 360 L0 360 Z"/>
        <path class="biome-layer-mid" d="M${450 + shiftA} 360 C${495 + shiftA} 265 ${565 + shiftA} 215 640 240 C700 185 785 190 835 235 C900 175 995 180 1055 230 C1105 195 1160 200 1200 225 L1200 360 Z"/>
        <path class="biome-layer-near" d="M0 ${306 + Math.round(shiftB / 2)} Q310 278 620 ${314 - Math.round(shiftB / 2)} T1200 296 L1200 360 L0 360 Z"/>
      </svg>`;
    case "caatinga":
      return `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
        <circle class="biome-accent" cx="970" cy="84" r="38"/>
        ${contourTag}
        <path class="biome-layer-far" d="M0 260 L${330 + shiftA} 260 L${425 + shiftA} ${182 + shiftB} L${575 + shiftA} ${182 + shiftB} L${665 + shiftA} 250 L${835 - shiftB} 250 L${920 - shiftB} ${196 - Math.round(shiftB / 2)} L${1045 - shiftB} ${196 - Math.round(shiftB / 2)} L1130 246 L1200 246 L1200 360 L0 360 Z"/>
        <path class="biome-layer-mid" d="M0 295 Q${340 + shiftA} ${264 + Math.round(shiftB / 2)} 690 292 T1200 272 L1200 360 L0 360 Z"/>
        <path class="biome-layer-near" d="M${treeX} 315 L${treeX} 212 M${treeX} 256 L${treeX - 25} 256 L${treeX - 25} 232 M${treeX} 246 L${treeX + 24} 246 L${treeX + 24} 224" stroke="currentColor" stroke-width="10" stroke-linecap="round" fill="none"/>
      </svg>`;
    case "cerrado":
      return `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
        <circle class="biome-accent" cx="965" cy="92" r="32"/>
        ${contourTag}
        <path class="biome-layer-far" d="M0 248 L${465 + shiftA} 248 L${520 + shiftA} ${188 + shiftB} L${880 + shiftA} ${188 + shiftB} L${940 + shiftA} 245 L1200 245 L1200 360 L0 360 Z"/>
        <path class="biome-layer-mid" d="M0 282 Q${380 - shiftA} 254 760 ${282 + Math.round(shiftB / 2)} T1200 268 L1200 360 L0 360 Z"/>
        <path class="biome-layer-near" d="M0 322 Q440 296 860 320 T1200 308 L1200 360 L0 360 Z"/>
      </svg>`;
    case "mata-atlantica":
      return `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
        <circle class="biome-accent" cx="990" cy="88" r="28"/>
        ${contourTag}
        <path class="biome-layer-far" d="M0 265 Q${190 + shiftA} ${194 + shiftB} ${360 + shiftA} 242 T${710 + shiftB} ${176 - Math.round(shiftB / 2)} T1035 208 L1200 186 L1200 360 L0 360 Z"/>
        <path class="biome-layer-mid" d="M0 290 Q280 ${232 - shiftB} 540 274 T940 226 T1200 256 L1200 360 L0 360 Z"/>
        <path class="biome-layer-near" d="M0 326 Q350 285 700 318 T1200 298 L1200 360 L0 360 Z"/>
      </svg>`;
    case "pampa":
      return `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
        <circle class="biome-accent" cx="980" cy="108" r="34"/>
        ${contourTag}
        <path class="biome-layer-far" d="M0 ${252 + shiftB} Q${320 + shiftA} 218 640 ${246 - shiftB} T1200 232 L1200 360 L0 360 Z"/>
        <path class="biome-layer-mid" d="M0 288 Q${360 - shiftA} 252 740 282 T1200 266 L1200 360 L0 360 Z"/>
        <path class="biome-layer-near" d="M0 322 Q420 298 840 318 T1200 305 L1200 360 L0 360 Z"/>
      </svg>`;
    case "pantanal":
      return `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
        <circle class="biome-accent" cx="955" cy="96" r="34"/>
        ${contourTag}
        <path class="biome-layer-far" d="M0 258 L${610 + shiftA} 258 C${670 + shiftA} ${234 + shiftB} ${755 + shiftA} ${236 + shiftB} ${815 + shiftA} 258 L1200 258 L1200 360 L0 360 Z"/>
        <path class="biome-layer-mid" d="M0 292 Q310 278 620 294 T1200 286 L1200 360 L0 360 Z"/>
        <path class="biome-layer-near" d="M${treeX} 295 L${treeX} 218 M${treeX} 220 Q${treeX - 30} 202 ${treeX - 45} 218 M${treeX} 220 Q${treeX + 30} 202 ${treeX + 45} 218" stroke="currentColor" stroke-width="5" stroke-linecap="round" fill="none"/>
      </svg>`;
    default:
      return `<svg viewBox="0 0 1200 360" preserveAspectRatio="xMidYMax slice" focusable="false">
        <circle class="biome-accent" cx="975" cy="90" r="32"/>
        ${contourTag}
        <path class="biome-layer-far" d="M0 255 Q${300 + shiftA} ${210 + shiftB} 600 242 T1200 215 L1200 360 L0 360 Z"/>
        <path class="biome-layer-mid" d="M0 292 Q360 256 720 286 T1200 268 L1200 360 L0 360 Z"/>
        <path class="biome-layer-near" d="M0 325 Q420 298 860 322 T1200 308 L1200 360 L0 360 Z"/>
      </svg>`;
  }
}

let manifestPromise = null;
let heroRequestSeq = 0;
let activeRenderedCityKey = "";
let activeRenderedStatus = "none";
let lastAppliedSolar = null;
let lastHeroMunicipality = null;
let lastHeroGeoJson = null;
let lastHeroCityKey = "";

export function isEcoHeroActive() {
  if (typeof document !== "undefined" && document.documentElement?.dataset?.ecoMode === "on") {
    return true;
  }
  const conn = typeof navigator !== "undefined" ? navigator.connection || navigator.mozConnection || navigator.webkitConnection : null;
  if (!conn) return false;
  if (conn.saveData === true) return true;
  const eff = String(conn.effectiveType || "").toLowerCase();
  return eff === "slow-2g" || eff === "2g";
}

function syncLoadPhotoBtn(visible) {
  const btn = $("#city-hero-load-photo-btn");
  if (!btn) return;
  btn.hidden = !visible;
}

function applyEcoHeroNotice() {
  const box = $("#city-hero-credit");
  const textEl = $("#city-hero-credit-text");
  const linkEl = $("#city-hero-credit-link");
  if (!box || !textEl || !linkEl) return;
  textEl.textContent = "Modo Eco · Arte vetorial do bioma (zero download de foto)";
  linkEl.removeAttribute("href");
  linkEl.textContent = "";
  linkEl.hidden = true;
  syncLoadPhotoBtn(true);
  box.hidden = false;
}

function applyCityArtNotice(municipality, biome) {
  const box = $("#city-hero-credit");
  const textEl = $("#city-hero-credit-text");
  const linkEl = $("#city-hero-credit-link");
  if (!box || !textEl || !linkEl) return;

  const cityName = String(municipality?.name || "").trim() || "este município";
  const biomeLabel = BIOME_LABELS[biome] || "Brasil";
  textEl.textContent = `Paisagem exclusiva de ${cityName} · Bioma ${biomeLabel} (sem foto livre no Wikimedia)`;
  linkEl.href = "https://commons.wikimedia.org/wiki/Special:UploadWizard";
  linkEl.textContent = "Contribuir foto";
  linkEl.hidden = false;
  syncLoadPhotoBtn(false);
  box.hidden = false;
}

export function getBiomeForUf(uf) {
  const code = String(uf || "").trim().toUpperCase();
  return UF_TO_BIOME[code] || "brasil";
}

function loadHeroManifest() {
  if (!manifestPromise) {
    manifestPromise = fetch("./assets/hero/manifest.json", { cache: "no-cache" })
      .then((res) => (res.ok ? res.json() : null))
      .catch(() => null);
  }
  return manifestPromise;
}

function resolveSafeSelfImageUrl(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return null;
  if (s.startsWith("./assets/hero/")) return s;
  if (s.startsWith("/assets/hero/") || s.startsWith("/api/territories/")) {
    return resolveApiUrl(s);
  }
  return null;
}

function resolveSafeManifestFile(fileRef) {
  const clean = String(fileRef || "")
    .trim()
    .replace(/^\/+/, "")
    .replace(/^\.\//, "");
  if (!clean || clean.includes("..") || clean.includes("://")) return null;
  return `./assets/hero/${clean}`;
}

function applyHeroCredit(meta) {
  const box = $("#city-hero-credit");
  const textEl = $("#city-hero-credit-text");
  const linkEl = $("#city-hero-credit-link");
  if (!box || !textEl || !linkEl) return;

  const credit = String(meta?.credit || "").trim();
  const license = String(meta?.license || "").trim();
  const pageUrl = String(meta?.page_url || "").trim();

  const parts = [];
  if (credit) parts.push(`Foto: ${credit}`);
  else parts.push("Foto: Acervo cívico");
  if (license) parts.push(license);

  textEl.textContent = parts.join(" · ");

  if (pageUrl.startsWith("https://")) {
    linkEl.href = pageUrl;
    linkEl.textContent = "Fonte";
    linkEl.hidden = false;
  } else {
    linkEl.removeAttribute("href");
    linkEl.textContent = "";
    linkEl.hidden = true;
  }
  syncLoadPhotoBtn(false);
  box.hidden = false;
}

function clearHeroCredit() {
  const box = $("#city-hero-credit");
  const textEl = $("#city-hero-credit-text");
  const linkEl = $("#city-hero-credit-link");
  if (textEl) textEl.textContent = "";
  if (linkEl) {
    linkEl.removeAttribute("href");
    linkEl.textContent = "";
    linkEl.hidden = true;
  }
  syncLoadPhotoBtn(false);
  if (box) box.hidden = true;
}

function positionBiomeCelestialOrb(stage, solar) {
  const orb = stage?.querySelector("#city-hero-biome-art .biome-accent");
  if (!orb || !solar) return;
  const pct = solar.day_progress_pct;
  if (pct !== null && pct !== undefined && Number.isFinite(Number(pct))) {
    const t = Math.min(1, Math.max(0, Number(pct) / 100));
    // Arco limpo sobre o quadrante direito do hero (x: 560..1110, y: 175 -> 62 -> 175)
    const cx = Math.round(560 + t * 550);
    const arcHeight = Math.sin(t * Math.PI);
    const cy = Math.round(176 - arcHeight * 116);
    orb.setAttribute("cx", String(cx));
    orb.setAttribute("cy", String(cy));
    orb.setAttribute("r", String(Math.round(28 + arcHeight * 8)));
  } else {
    // Fase noturna: astro discreto elevado à direita
    orb.setAttribute("cx", "1015");
    orb.setAttribute("cy", "76");
    orb.setAttribute("r", "24");
  }
}

export function applyHeroBiomeAndSolar(biomeKey, solar = null) {
  const stage = $("#city-hero-stage");
  if (!stage) return;
  if (solar) {
    lastAppliedSolar = solar;
  }
  const targetBiome = biomeKey && BIOME_LABELS[biomeKey] ? biomeKey : stage.dataset.heroBiome || "brasil";
  renderBiomeBackdrop(stage, targetBiome, lastHeroMunicipality, lastHeroGeoJson);
  if (solar?.solar_phase) {
    stage.dataset.solarPhase = String(solar.solar_phase);
  }
  positionBiomeCelestialOrb(stage, solar || lastAppliedSolar);
}

function renderBiomeBackdrop(stage, biome, municipality = null, geoJson = null, forceRedraw = false) {
  const artHost = $("#city-hero-biome-art");
  const munKey = municipality ? `${municipality.ibge_code || ""}|${municipality.id || ""}` : "";
  const geoTag = geoJson ? "1" : "0";
  if (
    !forceRedraw &&
    stage.dataset.heroBiome === biome &&
    stage.dataset.heroArtCity === munKey &&
    stage.dataset.heroArtGeo === geoTag &&
    artHost &&
    artHost.childElementCount > 0
  ) {
    return;
  }
  stage.dataset.heroBiome = biome;
  stage.dataset.heroArtCity = munKey;
  stage.dataset.heroArtGeo = geoTag;
  if (artHost) {
    artHost.innerHTML = buildCityUniqueBiomeSvg(biome, municipality, geoJson);
    if (lastAppliedSolar) {
      positionBiomeCelestialOrb(stage, lastAppliedSolar);
    }
  }
}

export function updateHeroCitySilhouette(municipality, geoJson) {
  const stage = $("#city-hero-stage");
  if (!stage || !municipality) return;
  const munKey = `${municipality.id || ""}|${municipality.ibge_code || ""}|${municipality.uf || ""}`;
  lastHeroMunicipality = municipality;
  lastHeroGeoJson = geoJson || null;
  lastHeroCityKey = munKey;
  const biome = stage.dataset.heroBiome || getBiomeForUf(municipality.uf);
  renderBiomeBackdrop(stage, biome, municipality, lastHeroGeoJson, true);
}

function loadHeroPhotoIntoStage(stage, imgEl, seq, safeUrl, meta, biome = "brasil") {
  imgEl.onload = () => {
    if (seq !== heroRequestSeq) return;
    imgEl.hidden = false;
    stage.dataset.heroPhoto = "loaded";
    activeRenderedStatus = "loaded";
    applyHeroCredit(meta);
  };
  imgEl.onerror = () => {
    if (seq !== heroRequestSeq) return;
    imgEl.hidden = true;
    imgEl.removeAttribute("src");
    stage.dataset.heroPhoto = "fallback";
    activeRenderedStatus = "fallback";
    applyCityArtNotice(lastHeroMunicipality, biome);
  };
  imgEl.src = safeUrl;
}

export async function updateCityHeroVisual(municipality, options = {}) {
  const stage = $("#city-hero-stage");
  const imgEl = $("#city-hero-bg-img");
  if (!stage || !imgEl || !municipality) return;

  const munId = String(municipality.id || "").trim();
  const ibgeCode = String(municipality.ibge_code || "").trim();
  const uf = String(municipality.uf || "").trim().toUpperCase();
  const cityKey = `${munId}|${ibgeCode}|${uf}`;
  if (cityKey !== lastHeroCityKey) {
    lastHeroGeoJson = null;
    lastHeroCityKey = cityKey;
  }
  lastHeroMunicipality = municipality;

  const forcePhoto = Boolean(options?.forcePhoto);
  const biome = classifyBrazilBiome(
    uf,
    municipality.centroid_lat ?? null,
    municipality.centroid_lon ?? null
  );

  renderBiomeBackdrop(stage, biome, municipality, lastHeroGeoJson);

  if (isEcoHeroActive() && !forcePhoto) {
    heroRequestSeq += 1;
    imgEl.onload = null;
    imgEl.onerror = null;
    imgEl.hidden = true;
    imgEl.removeAttribute("src");
    stage.dataset.heroPhoto = "eco";
    activeRenderedCityKey = cityKey;
    activeRenderedStatus = "eco";
    applyEcoHeroNotice();
    return;
  }

  if (
    !forcePhoto &&
    cityKey === activeRenderedCityKey &&
    (activeRenderedStatus === "loaded" || activeRenderedStatus === "loading")
  ) {
    return;
  }

  activeRenderedCityKey = cityKey;
  activeRenderedStatus = "loading";
  const seq = ++heroRequestSeq;
  const signal = createSlotSignal("city-hero-image");

  imgEl.onload = null;
  imgEl.onerror = null;
  imgEl.hidden = true;
  stage.dataset.heroPhoto = "loading";
  clearHeroCredit();

  // 1. Curadoria local específica da cidade (prioridade máxima, zero rede)
  const manifest = await loadHeroManifest();
  if (seq !== heroRequestSeq) return;

  const cityEntry =
    (ibgeCode && manifest?.cities?.[ibgeCode]) ||
    (munId && manifest?.cities?.[munId]) ||
    null;

  if (cityEntry?.file) {
    const manifestUrl = resolveSafeManifestFile(cityEntry.file);
    if (manifestUrl) {
      loadHeroPhotoIntoStage(stage, imgEl, seq, manifestUrl, cityEntry, biome);
      return;
    }
  }

  // 2. Proxy soberano de imagens no backend (busca foto própria da cidade no Wikidata/Wikipedia/Commons)
  if (munId && state.connectionMode === "online") {
    try {
      const meta = await apiRequest(
        `/api/territories/${encodeURIComponent(munId)}/hero-image/meta`,
        { signal, timeoutMs: 15000 }
      );
      if (seq !== heroRequestSeq) return;

      const safeImgUrl = meta?.available ? resolveSafeSelfImageUrl(meta.image_url) : null;
      if (safeImgUrl) {
        loadHeroPhotoIntoStage(stage, imgEl, seq, safeImgUrl, meta, biome);
        return;
      }
    } catch (err) {
      if (err?.name === "AbortError" || seq !== heroRequestSeq) return;
    }
  }

  // 3. Sem foto própria da cidade: NUNCA reutilizar foto de outra cidade/capital (ex.: Recife/praia no interior).
  // Renderiza paisagem vetorial exclusiva do bioma + contorno geográfico IBGE da própria cidade.
  stage.dataset.heroPhoto = "fallback";
  activeRenderedStatus = "fallback";
  applyCityArtNotice(municipality, biome);
}

export function refreshCityHeroEcoState() {
  if (lastHeroMunicipality) {
    updateCityHeroVisual(lastHeroMunicipality);
  }
}

export function bindHeroEcoControls() {
  const btn = $("#city-hero-load-photo-btn");
  if (!btn || btn.dataset.bound === "1") return;
  btn.dataset.bound = "1";
  btn.addEventListener("click", () => {
    if (lastHeroMunicipality) {
      updateCityHeroVisual(lastHeroMunicipality, { forcePhoto: true });
    }
  });
}
