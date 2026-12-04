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

let manifestPromise = null;
let heroRequestSeq = 0;
let activeRenderedCityKey = "";
let activeRenderedStatus = "none";
let lastAppliedSolar = null;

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
  if (biomeKey && BIOME_SVGS[biomeKey]) {
    renderBiomeBackdrop(stage, biomeKey);
  }
  if (solar?.solar_phase) {
    stage.dataset.solarPhase = String(solar.solar_phase);
  }
  positionBiomeCelestialOrb(stage, solar || lastAppliedSolar);
}

function renderBiomeBackdrop(stage, biome) {
  const artHost = $("#city-hero-biome-art");
  if (stage.dataset.heroBiome === biome && artHost && artHost.childElementCount > 0) {
    return;
  }
  stage.dataset.heroBiome = biome;
  if (artHost) {
    artHost.innerHTML = BIOME_SVGS[biome] || BIOME_SVGS.brasil;
    if (lastAppliedSolar) {
      positionBiomeCelestialOrb(stage, lastAppliedSolar);
    }
  }
}

function loadHeroPhotoIntoStage(stage, imgEl, seq, safeUrl, meta) {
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
    clearHeroCredit();
  };
  imgEl.src = safeUrl;
}

export async function updateCityHeroVisual(municipality) {
  const stage = $("#city-hero-stage");
  const imgEl = $("#city-hero-bg-img");
  if (!stage || !imgEl || !municipality) return;

  const munId = String(municipality.id || "").trim();
  const ibgeCode = String(municipality.ibge_code || "").trim();
  const uf = String(municipality.uf || "").trim().toUpperCase();
  const cityKey = `${munId}|${ibgeCode}|${uf}`;
  const biome = classifyBrazilBiome(
    uf,
    municipality.centroid_lat ?? null,
    municipality.centroid_lon ?? null
  );

  renderBiomeBackdrop(stage, biome);

  if (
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
  const ufEntry = (uf && manifest?.ufs?.[uf]) || null;

  if (cityEntry?.file) {
    const manifestUrl = resolveSafeManifestFile(cityEntry.file);
    if (manifestUrl) {
      loadHeroPhotoIntoStage(stage, imgEl, seq, manifestUrl, cityEntry);
      return;
    }
  }

  // 2. Proxy soberano de imagens no backend (tenta foto própria da cidade antes do fallback estadual)
  if (munId && state.connectionMode === "online") {
    try {
      const meta = await apiRequest(
        `/api/territories/${encodeURIComponent(munId)}/hero-image/meta`,
        { signal, timeoutMs: 9000 }
      );
      if (seq !== heroRequestSeq) return;

      const safeImgUrl = meta?.available ? resolveSafeSelfImageUrl(meta.image_url) : null;
      if (safeImgUrl) {
        loadHeroPhotoIntoStage(stage, imgEl, seq, safeImgUrl, meta);
        return;
      }
    } catch (err) {
      if (err?.name === "AbortError" || seq !== heroRequestSeq) return;
    }
  }

  // 3. Fallback estadual curado (27 UFs offline ou cidade interiorana sem foto no Wikimedia)
  if (ufEntry?.file) {
    const ufUrl = resolveSafeManifestFile(ufEntry.file);
    if (ufUrl) {
      loadHeroPhotoIntoStage(stage, imgEl, seq, ufUrl, ufEntry);
      return;
    }
  }

  // 4. Fallback vetorial editorial por Bioma/UF
  stage.dataset.heroPhoto = "fallback";
  activeRenderedStatus = "fallback";
}
