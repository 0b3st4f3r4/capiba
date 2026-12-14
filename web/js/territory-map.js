/* Capiba PWA — Interactive Territorial SVG Map, GeoJSON Layers, Hero Stage & Neighborhood Selector */

import { $, nav, showToast, state } from "./state.js";
import { escapeHtml, formatNumber, normalizeSearchText } from "./format.js";
import { formatSignalCount, UF_THEMES } from "./uf-theme.js";
import { updateCityHeroVisual } from "./city-hero-bank.js";
import { classifyBrazilBiome } from "./solar-ephemeris.js";
import { applyRegionalMicrocopy, getBiomeSeasonalContext } from "./regional-voice.js";

const MY_PLACES_KEY = "capiba_my_places_v1";

function loadMyPlaces() {
  try {
    const raw = window.localStorage.getItem(MY_PLACES_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.slice(0, 4) : [];
  } catch {
    return [];
  }
}

function saveMyPlaces(items) {
  try {
    window.localStorage.setItem(MY_PLACES_KEY, JSON.stringify(items.slice(0, 4)));
  } catch {
    // Optional storage
  }
}

function renderTerritoryQuickSummary(dossier = null, provenance = null) {
  const host = $("#territory-quick-summary");
  const mun = state.activeMunicipality;
  if (!host || !mun) return;

  const biome = classifyBrazilBiome(mun.uf, mun.centroid_lat ?? null, mun.centroid_lon ?? null);
  const seasonal = getBiomeSeasonalContext(biome, new Date(), { uf: mun.uf });
  const sigCount = Array.isArray(dossier?.signals) ? dossier.signals.length : 0;
  const anomalyCount = Number(dossier?.flagged_anomaly_count || 0);
  const sourcesText = provenance
    ? `${provenance.ingested_sources} fontes públicas oficiais conectadas`
    : "Dados oficiais IBGE, Censo e rede pública ativos";
  const alertText =
    sigCount > 0
      ? `${formatSignalCount(sigCount, mun.uf)} neste recorte${anomalyCount > 0 ? ` (${anomalyCount} em revisão)` : ""}`
      : `Nenhum relato aberto neste recorte (${seasonal})`;

  const activeId = state.selectedTerritoryId || state.selectedRpaId || mun.id;
  const activeLabel = dossier?.territory?.name || mun.name;
  const places = loadMyPlaces();
  const isSaved = places.some((p) => p.municipalityId === mun.id && p.territoryId === activeId);

  const placesChipsHtml = places
    .map(
      (p) =>
        `<button type="button" class="chip js-my-place-jump${p.territoryId === activeId ? " active" : ""}" data-mun-id="${escapeHtml(p.municipalityId)}" data-terr-id="${escapeHtml(p.territoryId)}" title="Ir direto para ${escapeHtml(p.label)}">${escapeHtml(p.label)} (${escapeHtml(p.uf)})</button>`
    )
    .join("");

  host.innerHTML = `
    <div class="quick-summary-grid">
      <div class="quick-summary-item">
        <span class="quick-summary-kicker">O que já está auditado</span>
        <p class="quick-summary-text">${escapeHtml(sourcesText)}</p>
      </div>
      <div class="quick-summary-item">
        <span class="quick-summary-kicker">Clima &amp; alertas da rua</span>
        <p class="quick-summary-text">${escapeHtml(alertText)}</p>
      </div>
      <div class="quick-summary-item">
        <span class="quick-summary-kicker">Meus Lugares (salvo só no seu aparelho)</span>
        <div class="my-places-bar">
          <button type="button" id="btn-toggle-my-place" class="btn btn-secondary btn-sm">
            ${isSaved ? `★ Fixado: ${escapeHtml(activeLabel)}` : `☆ Fixar "${escapeHtml(activeLabel)}"`}
          </button>
          ${placesChipsHtml}
        </div>
      </div>
    </div>
  `;
  host.hidden = false;

  $("#btn-toggle-my-place")?.addEventListener("click", () => {
    const current = loadMyPlaces();
    const idx = current.findIndex((p) => p.municipalityId === mun.id && p.territoryId === activeId);
    if (idx >= 0) {
      current.splice(idx, 1);
      saveMyPlaces(current);
      showToast(`"${activeLabel}" removido de Meus Lugares.`);
    } else {
      current.unshift({
        municipalityId: mun.id,
        territoryId: activeId,
        label: activeLabel,
        uf: mun.uf || ""
      });
      saveMyPlaces(current);
      showToast(`"${activeLabel}" fixado em Meus Lugares (100% local).`);
    }
    renderTerritoryQuickSummary(dossier, provenance);
  });

  host.querySelectorAll(".js-my-place-jump").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const mId = btn.dataset.munId;
      const tId = btn.dataset.terrId;
      if (!mId) return;
      if (state.activeMunicipality?.id !== mId) {
        await nav.selectActiveMunicipality(mId);
      }
      if (tId && tId !== mId) {
        await selectRpa(tId);
      }
    });
  });
}

export function normalizeTerrName(str) {
  return normalizeSearchText(str);
}

export function isRuralTerritory(terr) {
  if (!terr) return false;
  const meta = terr.metadata || {};
  if (meta.zone_kind === "rural") return true;
  if (String(meta.situacao || "").toLowerCase().includes("rural")) return true;
  if (meta.layer_kind === "rural") return true;
  const name = normalizeTerrName(terr.name || "");
  return /\b(zona rural|rural|povoado|sitio|fazenda|assentamento|quilombo|aldeia|comunidade rural|engenho|distrito rural)\b/.test(
    name
  );
}

const rpaLookupCache = new WeakMap();
const granularByIdCache = new WeakMap();

function getRpaLookup(rpasList) {
  let cached = rpaLookupCache.get(rpasList);
  if (cached && cached.len === rpasList.length) {
    return cached;
  }
  const rpaById = new Map();
  const rpaByCode = new Map();
  const rpaByNormName = new Map();
  for (let i = 0; i < rpasList.length; i += 1) {
    const r = rpasList[i];
    if (!r) continue;
    rpaById.set(r.id, r);
    if (r.ibge_code) {
      rpaByCode.set(String(r.ibge_code).trim(), r.id);
    }
    if (r.name) {
      rpaByNormName.set(normalizeTerrName(r.name), r.id);
    }
  }
  cached = { len: rpasList.length, rpaById, rpaByCode, rpaByNormName };
  rpaLookupCache.set(rpasList, cached);
  return cached;
}

function getGranularById(granularList) {
  let cached = granularByIdCache.get(granularList);
  if (cached && cached.len === granularList.length) {
    return cached.byId;
  }
  const byId = new Map();
  for (let i = 0; i < granularList.length; i += 1) {
    const d = granularList[i];
    if (d && d.id) byId.set(d.id, d);
  }
  granularByIdCache.set(granularList, { len: granularList.length, byId });
  return byId;
}

function isRuralFeature(feature) {
  const props = feature?.properties || {};
  if (props.zone_kind === "rural" || props.layer_kind === "rural") return true;
  const tid = extractFeatureTerritoryId(feature);
  const terr = getGranularById(getGranularDivisions()).get(tid);
  if (terr) return isRuralTerritory(terr);
  return isRuralTerritory({ name: props.name || props.short_name || "", metadata: props });
}

let lastGranularCache = null;

export function getGranularDivisions(
  neighborhoods = state.neighborhoods,
  censusTracts = state.censusTracts
) {
  const nb = Array.isArray(neighborhoods) ? neighborhoods : null;
  const ct = Array.isArray(censusTracts) ? censusTracts : null;
  const nbLen = nb ? nb.length : 0;
  const ctLen = ct ? ct.length : 0;
  if (
    lastGranularCache &&
    lastGranularCache.nb === nb &&
    lastGranularCache.ct === ct &&
    lastGranularCache.nbLen === nbLen &&
    lastGranularCache.ctLen === ctLen
  ) {
    return lastGranularCache.result;
  }
  const map = new Map();
  if (nb) {
    for (let i = 0; i < nb.length; i += 1) {
      const item = nb[i];
      if (item && item.id && !map.has(item.id)) map.set(item.id, item);
    }
  }
  if (ct) {
    for (let i = 0; i < ct.length; i += 1) {
      const item = ct[i];
      if (item && item.id && !map.has(item.id)) map.set(item.id, item);
    }
  }
  const result = Array.from(map.values()).sort((a, b) => {
    const ra = isRuralTerritory(a) ? 1 : 0;
    const rb = isRuralTerritory(b) ? 1 : 0;
    if (ra !== rb) return ra - rb;
    return String(a.name || "").localeCompare(String(b.name || ""), "pt-BR");
  });
  lastGranularCache = { nb, ct, nbLen, ctLen, result };
  return result;
}

export function resolveParentRpaId(item, rpasList = state.rpas, granularList = null) {
  if (!item || !Array.isArray(rpasList) || rpasList.length === 0) return null;
  const { rpaById, rpaByCode, rpaByNormName } = getRpaLookup(rpasList);

  const props = item.properties || null;
  const tid = props ? extractFeatureTerritoryId(item) : String(item.id || "");
  if (tid && rpaById.has(tid)) {
    return tid;
  }

  const allGranular = granularList || getGranularDivisions();
  const terrObj = props ? getGranularById(allGranular).get(tid) || null : item;
  const meta = terrObj?.metadata || {};

  const directParentCandidates = [
    terrObj?.parent_id,
    props?.district_id,
    props?.parent_id
  ];
  for (const cand of directParentCandidates) {
    if (cand && rpaById.has(cand)) return cand;
  }

  const ibgeRaw = String(terrObj?.ibge_code || props?.ibge_code || "").trim();
  const distCodeCandidates = [
    meta.cd_dist,
    props?.cd_dist,
    ibgeRaw.length >= 15 ? ibgeRaw.slice(0, 9) : ""
  ];
  for (const code of distCodeCandidates) {
    const clean = String(code || "").trim();
    if (clean && rpaByCode.has(clean)) return rpaByCode.get(clean);
  }

  const distNameCandidates = [meta.distrito, props?.district_name];
  for (const dname of distNameCandidates) {
    const norm = normalizeTerrName(dname);
    if (norm && rpaByNormName.has(norm)) return rpaByNormName.get(norm);
  }

  return null;
}

export function getDivisionsForRpa(rpaId) {
  const granular = getGranularDivisions();
  if (!rpaId || rpaId === state.activeMunicipality?.id) {
    return granular;
  }
  return granular.filter((d) => resolveParentRpaId(d, state.rpas, granular) === rpaId);
}

function getGeoJsonLayerBuckets() {
  const gj = state.geoJson || {};
  const layers = gj.layers || null;
  const rawFeatures = Array.isArray(gj.features) ? gj.features : [];
  const districtFeatures =
    Array.isArray(layers?.districts) && layers.districts.length >= 2
      ? layers.districts
      : rawFeatures.filter(
          (f) =>
            f?.properties?.level === "rpa_or_district" ||
            f?.properties?.level === "distritos" ||
            f?.properties?.level === "subdistritos" ||
            f?.properties?.layer_kind === "district"
        );
  const granularFeatures = layers
    ? [...(layers.neighborhoods || []), ...(layers.rural || [])]
    : rawFeatures.filter(
        (f) =>
          f?.properties?.level !== "rpa_or_district" &&
          f?.properties?.level !== "distritos" &&
          f?.properties?.level !== "subdistritos" &&
          f?.properties?.layer_kind !== "district"
      );
  return {
    districtFeatures,
    granularFeatures,
    allRawFeatures: rawFeatures
  };
}

function canClusterFeaturesIntoRpas(granularFeatures, granularList) {
  if (!state.rpas.length || !Array.isArray(granularFeatures) || granularFeatures.length === 0) {
    return false;
  }
  const distinctRpas = new Set();
  granularFeatures.forEach((f) => {
    const rid = resolveParentRpaId(f, state.rpas, granularList);
    if (rid) distinctRpas.add(rid);
  });
  return distinctRpas.size >= 2;
}

function resolveFeatureCanonicalId(feature) {
  const rawId = extractFeatureTerritoryId(feature);
  if (!feature) return rawId;
  const props = feature.properties || {};
  const isDistFeat =
    props.level === "rpa_or_district" ||
    props.level === "distritos" ||
    props.level === "subdistritos" ||
    props.layer_kind === "district";
  if (!isDistFeat || !state.rpas.length) return rawId;
  if (state.rpas.some((r) => r.id === rawId)) return rawId;
  const code = String(props.ibge_code || "").trim();
  if (code) {
    const byCode = state.rpas.find((r) => String(r.ibge_code || "").trim() === code);
    if (byCode) return byCode.id;
  }
  const norm = normalizeTerrName(props.name || props.short_name || "");
  if (norm) {
    const byName = state.rpas.find((r) => normalizeTerrName(r.name) === norm);
    if (byName) return byName.id;
  }
  return rawId;
}

function getEffectiveMapLayerMode() {
  const { districtFeatures, granularFeatures } = getGeoJsonLayerBuckets();
  const granular = getGranularDivisions();
  const canClusterFromGranular = canClusterFeaturesIntoRpas(granularFeatures, granular);
  const hasDistrictLayer =
    (state.rpas.length > 0 && districtFeatures.length >= 2) || canClusterFromGranular;
  const hasGranularLayer = granularFeatures.length > 0;

  if (!hasDistrictLayer) return "neighborhood";
  if (!hasGranularLayer) return "district";
  if (state.mapLayerMode === "district" || state.mapLayerMode === "neighborhood") {
    return state.mapLayerMode;
  }
  const activeId = state.selectedTerritoryId || state.selectedRpaId;
  const isGranularActive = granular.some((d) => d.id === activeId);
  if (isGranularActive) return "neighborhood";
  if (districtFeatures.length >= 2 || granularFeatures.length > 18) {
    return "district";
  }
  return "neighborhood";
}


export function renderCityHeroStage(dossier = null, provenance = null) {
  const mun = state.activeMunicipality;
  if (!mun) return;

  updateCityHeroVisual(mun);

  const ufMeta = UF_THEMES[String(mun.uf || "").toUpperCase()];
  const stateLabelEl = $("#hero-state-label");
  if (stateLabelEl) {
    stateLabelEl.textContent = ufMeta ? `${mun.uf} · ${ufMeta.name}` : `${mun.uf || "Brasil"}`;
  }
  const paletteEl = $("#hero-palette-desc");
  if (paletteEl) {
    paletteEl.textContent = ufMeta ? ufMeta.paletteDesc : "Cores oficiais por estado";
  }
  const cityNameEl = $("#hero-city-name");
  if (cityNameEl) {
    cityNameEl.textContent = mun.name;
  }
  const ibgeEl = $("#hero-ibge-code");
  if (ibgeEl) {
    ibgeEl.textContent = mun.ibge_code ? `IBGE ${mun.ibge_code}` : "Brasil";
  }

  const granular = getGranularDivisions();
  const scopePill = $("#hero-scope-pill");
  if (scopePill) {
    const activeId = state.selectedTerritoryId || state.selectedRpaId || mun.id;
    if (activeId === mun.id) {
      scopePill.textContent = "Município inteiro";
    } else {
      const activeDiv = granular.find((d) => d.id === activeId);
      if (activeDiv) {
        const parentRpaId = resolveParentRpaId(activeDiv, state.rpas, granular);
        const parentRpa = state.rpas.find((r) => r.id === parentRpaId);
        const ruralTag = isRuralTerritory(activeDiv) && !/rural/i.test(activeDiv.name) ? " · Zona Rural" : "";
        scopePill.textContent = parentRpa
          ? `Recorte: ${parentRpa.name} › ${activeDiv.name}${ruralTag}`
          : `Recorte: ${activeDiv.name}${ruralTag}`;
      } else {
        const activeRpa = state.rpas.find((r) => r.id === activeId);
        const subName = dossier?.territory?.name || activeRpa?.name || "Recorte territorial";
        const rpaRuralTag = activeRpa && isRuralTerritory(activeRpa) ? " · Distrito Rural" : "";
        scopePill.textContent = `Recorte: ${subName}${rpaRuralTag}`;
      }
    }
  }

  const popEl = $("#hero-kpi-pop");
  const popSubEl = $("#hero-kpi-pop-sub");
  if (popEl) {
    popEl.textContent = mun.population != null ? formatNumber(mun.population, 0) : "—";
  }
  if (popSubEl) {
    popSubEl.textContent = mun.population != null ? "habitantes · Censo 2022" : "Censo IBGE 2022";
  }

  const divCount = Array.isArray(state.geoJson?.features) ? state.geoJson.features.length : 0;
  const divEl = $("#hero-kpi-divisions");
  const divSubEl = $("#hero-kpi-divisions-sub");
  const ruralCount = granular.filter(isRuralTerritory).length;
  const urbanCount = granular.length - ruralCount;
  if (divEl) {
    const totalShown = granular.length > 0 || state.rpas.length > 0
      ? Math.max(granular.length, state.rpas.length, divCount)
      : Math.max(divCount, 1);
    divEl.textContent = formatNumber(totalShown, 0);
  }
  if (divSubEl) {
    if (state.rpas.length > 0 && granular.length > 0) {
      const parts = [`${state.rpas.length} regiões/distritos`];
      if (urbanCount > 0) parts.push(`${urbanCount} urbanos`);
      if (ruralCount > 0) parts.push(`${ruralCount} rurais`);
      divSubEl.textContent = parts.join(" · ");
    } else if (state.rpas.length > 0) {
      divSubEl.textContent = `${state.rpas.length} regiões / distritos (IBGE)`;
    } else if (ruralCount > 0 && urbanCount === 0) {
      divSubEl.textContent = "setores / localidades rurais (IBGE)";
    } else if (state.neighborhoods[0]?.level === "census_tract") {
      divSubEl.textContent = "setores censitários (IBGE)";
    } else if (granular.length > 0) {
      divSubEl.textContent = ruralCount > 0
        ? `${urbanCount} bairros · ${ruralCount} rurais (IBGE)`
        : "bairros oficiais (IBGE)";
    } else {
      divSubEl.textContent = "malha municipal (IBGE)";
    }
  }

  if (dossier) {
    const facCount = (dossier.facilities || []).length;
    const authCount = (dossier.authorities || []).length;
    const sigCount = (dossier.signals || []).length;

    const netEl = $("#hero-kpi-network");
    const netSubEl = $("#hero-kpi-network-sub");
    if (netEl) netEl.textContent = formatNumber(facCount + authCount, 0);
    if (netSubEl) netSubEl.textContent = `${facCount} equip. · ${authCount} órgãos`;

    const sigEl = $("#hero-kpi-signals");
    const sigSubEl = $("#hero-kpi-signals-sub");
    if (sigEl) sigEl.textContent = formatSignalCount(sigCount, mun.uf);
    if (sigSubEl) {
      sigSubEl.textContent = provenance
        ? `${provenance.ingested_sources} fontes oficiais`
        : "Auditoria em tempo real";
    }
  }

  applyRegionalMicrocopy(mun);
  renderTerritoryQuickSummary(dossier, provenance);
}

function extractFeatureTerritoryId(feature) {
  const props = feature.properties || {};
  return String(props.territory_id || props.id || feature.id || "");
}

function extractFeatureLabel(feature) {
  const props = feature.properties || {};
  return String(props.short_name || props.rpa_label || props.name || extractFeatureTerritoryId(feature));
}

function iterCoords(geometry, cb) {
  if (!geometry || !geometry.coordinates) return;
  if (geometry.type === "Polygon") {
    geometry.coordinates.forEach((ring) => ring.forEach(cb));
  } else if (geometry.type === "MultiPolygon") {
    geometry.coordinates.forEach((poly) => poly.forEach((ring) => ring.forEach(cb)));
  }
}

export function renderRpaSvgMap() {
  const container = $("#rpa-map-container");
  if (!container) return;

  const { districtFeatures, granularFeatures, allRawFeatures } = getGeoJsonLayerBuckets();
  const granular = getGranularDivisions();
  const boundsPool =
    districtFeatures.length > 0 || granularFeatures.length > 0
      ? [...districtFeatures, ...granularFeatures]
      : allRawFeatures;

  if (!Array.isArray(boundsPool) || boundsPool.length === 0) {
    container.innerHTML = `<p class="empty-state">Use os botões de região abaixo para explorar o território.</p>`;
    return;
  }

  let minLon = Infinity;
  let maxLon = -Infinity;
  let minLat = Infinity;
  let maxLat = -Infinity;

  boundsPool.forEach((f) => {
    iterCoords(f.geometry, ([lon, lat]) => {
      if (lon < minLon) minLon = lon;
      if (lon > maxLon) maxLon = lon;
      if (lat < minLat) minLat = lat;
      if (lat > maxLat) maxLat = lat;
    });
  });

  if (!Number.isFinite(minLon)) {
    container.innerHTML = `<p class="empty-state">Geometria indisponível; use os botões de região abaixo.</p>`;
    return;
  }

  const midLatRad = (((minLat + maxLat) / 2) * Math.PI) / 180;
  const lonScale = Math.cos(midLatRad);
  const geoWidth = Math.max((maxLon - minLon) * lonScale, 0.001);
  const geoHeight = Math.max(maxLat - minLat, 0.001);

  const svgWidth = 360;
  const pad = 18;
  const drawWidth = svgWidth - pad * 2;
  const drawHeight = Math.round((geoHeight / geoWidth) * drawWidth);
  const svgHeight = drawHeight + pad * 2;

  const project = ([lon, lat]) => {
    const x = pad + (((lon - minLon) * lonScale) / geoWidth) * drawWidth;
    const y = pad + ((maxLat - lat) / geoHeight) * drawHeight;
    return [Number(x.toFixed(2)), Number(y.toFixed(2))];
  };

  const ringToPath = (ring) =>
    ring
      .map((coord, idx) => {
        const [x, y] = project(coord);
        return `${idx === 0 ? "M" : "L"}${x},${y}`;
      })
      .join(" ") + " Z";

  const featurePathD = (geom) => {
    if (geom?.type === "Polygon") {
      return geom.coordinates.map(ringToPath).join(" ");
    }
    if (geom?.type === "MultiPolygon") {
      return geom.coordinates.map((poly) => poly.map(ringToPath).join(" ")).join(" ");
    }
    return "";
  };

  const featureCentroid = (geom) => {
    let sumX = 0;
    let sumY = 0;
    let count = 0;
    iterCoords(geom, (coord) => {
      const [x, y] = project(coord);
      sumX += x;
      sumY += y;
      count += 1;
    });
    return count ? [sumX / count, sumY / count] : [svgWidth / 2, svgHeight / 2];
  };

  const canClusterFromGranular = canClusterFeaturesIntoRpas(granularFeatures, granular);
  const hasDistrictLayer =
    (state.rpas.length > 0 && districtFeatures.length >= 2) || canClusterFromGranular;
  const hasGranularLayer = granularFeatures.length > 0;
  const canToggleLayers = hasDistrictLayer && hasGranularLayer;
  const effectiveMode = getEffectiveMapLayerMode();

  const activeTargetId = state.selectedTerritoryId || state.selectedRpaId;
  const isWholeMunicipality = Boolean(
    state.activeMunicipality && activeTargetId === state.activeMunicipality.id
  );
  const activeGranularObj = granular.find((d) => d.id === activeTargetId);
  const selectedRpaForHighlight =
    state.rpas.find((r) => r.id === state.selectedRpaId)?.id ||
    (activeGranularObj ? resolveParentRpaId(activeGranularObj, state.rpas, granular) : null);

  const mappedRpaIds = new Set();
  let shapesHtml = "";
  let renderedCount = 0;
  let hasRuralRendered = false;
  let hasUrbanRendered = false;

  if (effectiveMode === "district" && hasDistrictLayer) {
    if (districtFeatures.length >= 2) {
      renderedCount = districtFeatures.length;
      const denseMap = districtFeatures.length > 18;
      const ultraDenseMap = districtFeatures.length > 120;
      const hasActive = districtFeatures.some((ft) => {
        const ftId = resolveFeatureCanonicalId(ft);
        return ftId === activeTargetId || ftId === selectedRpaForHighlight;
      });
      shapesHtml = districtFeatures
        .map((f, idx) => {
          const id = resolveFeatureCanonicalId(f);
          mappedRpaIds.add(id);
          const label = extractFeatureLabel(f);
          const active = id === activeTargetId || id === selectedRpaForHighlight;
          const rpaObj = state.rpas.find((r) => r.id === id);
          const ruralCls =
            (f.properties?.zone_kind === "rural" || (rpaObj && isRuralTerritory(rpaObj)))
              ? "is-rural"
              : "";
          if (ruralCls) hasRuralRendered = true;
          else hasUrbanRendered = true;
          const d = featurePathD(f.geometry);
          const [cx, cy] = featureCentroid(f.geometry);
          const labelCls = denseMap
            ? "rpa-label dense-selected"
            : `rpa-label ${active ? "active" : ""}`;
          const labelMarkup =
            !denseMap || active
              ? `<text class="${labelCls}" x="${cx.toFixed(1)}" y="${cy.toFixed(1)}">${escapeHtml(label)}</text>`
              : "";
          const hasTabStop = (hasActive && active) || (!hasActive && idx === 0);
          return `
            <g data-rpa-id="${escapeHtml(id)}">
              <path
                class="rpa-shape ${denseMap ? "dense" : ""} ${ultraDenseMap ? "ultra-dense" : ""} ${ruralCls} ${active ? "active" : ""}"
                d="${escapeHtml(d)}"
                role="button"
                tabindex="${hasTabStop ? "0" : "-1"}"
                aria-label="Selecionar ${escapeHtml(label)}"
                data-rpa-id="${escapeHtml(id)}"
                data-label="${escapeHtml(label)}"
              ><title>${escapeHtml(label)}</title></path>
              ${labelMarkup}
            </g>
          `;
        })
        .join("");
    } else {
      // Aggregate neighborhoods by RPA/District into clickable map clusters
      const clusters = new Map();
      const unassigned = [];
      granularFeatures.forEach((f) => {
        const parentRpa = resolveParentRpaId(f, state.rpas, granular);
        if (parentRpa) {
          mappedRpaIds.add(parentRpa);
          if (!clusters.has(parentRpa)) clusters.set(parentRpa, []);
          clusters.get(parentRpa).push(f);
        } else {
          unassigned.push(f);
        }
      });

      const rpaById = new Map(state.rpas.map((r) => [r.id, r]));
      const clusterEntries = Array.from(clusters.entries());
      renderedCount = clusterEntries.length + unassigned.length;
      const hasActiveCluster =
        clusterEntries.some(([rid]) => rid === selectedRpaForHighlight || rid === activeTargetId) ||
        unassigned.some((f) => extractFeatureTerritoryId(f) === activeTargetId);

      const clusterMarkup = clusterEntries
        .map(([rid, feats], idx) => {
          const rpaObj = rpaById.get(rid);
          const rpaName = rpaObj?.name || rid;
          const active = rid === selectedRpaForHighlight || rid === activeTargetId;
          let sumX = 0;
          let sumY = 0;
          const paths = feats
            .map((f) => {
              const d = featurePathD(f.geometry);
              const [fx, fy] = featureCentroid(f.geometry);
              sumX += fx;
              sumY += fy;
              return `<path class="rpa-shape ultra-dense ${active ? "active" : ""}" d="${escapeHtml(d)}"/>`;
            })
            .join("");
          const cx = feats.length ? (sumX / feats.length).toFixed(1) : (svgWidth / 2).toFixed(1);
          const cy = feats.length ? (sumY / feats.length).toFixed(1) : (svgHeight / 2).toFixed(1);
          const shortRpa = rpaName.split("—")[0].trim();
          const hasTabStop = (hasActiveCluster && active) || (!hasActiveCluster && idx === 0);
          return `
            <g
              class="rpa-cluster ${active ? "active" : ""}"
              role="button"
              tabindex="${hasTabStop ? "0" : "-1"}"
              aria-label="Selecionar ${escapeHtml(rpaName)} (${feats.length} divisões)"
              data-rpa-id="${escapeHtml(rid)}"
              data-label="${escapeHtml(rpaName)}"
            >
              <title>${escapeHtml(rpaName)} (${feats.length} divisões)</title>
              ${paths}
              <text class="rpa-label dense-selected ${active ? "active" : ""}" x="${cx}" y="${cy}">${escapeHtml(shortRpa)}</text>
            </g>
          `;
        })
        .join("");

      const unassignedMarkup = unassigned
        .map((f, uIdx) => {
          const id = extractFeatureTerritoryId(f);
          const label = extractFeatureLabel(f);
          const active = id === activeTargetId;
          const d = featurePathD(f.geometry);
          const hasTabStop = !hasActiveCluster && clusterEntries.length === 0 && uIdx === 0;
          return `
            <g data-rpa-id="${escapeHtml(id)}">
              <path
                class="rpa-shape ultra-dense ${isRuralFeature(f) ? "is-rural" : ""} ${active ? "active" : ""}"
                d="${escapeHtml(d)}"
                role="button"
                tabindex="${hasTabStop ? "0" : "-1"}"
                aria-label="Selecionar ${escapeHtml(label)}"
                data-rpa-id="${escapeHtml(id)}"
                data-label="${escapeHtml(label)}"
              ><title>${escapeHtml(label)}</title></path>
            </g>
          `;
        })
        .join("");

      shapesHtml = clusterMarkup + unassignedMarkup;
    }
  } else {
    // Detailed view: Urban neighborhoods + Rural zones / tracts (and unsubdivided districts)
    const renderFeatures = granularFeatures.length > 0 ? [...granularFeatures] : [...allRawFeatures];
    if (districtFeatures.length >= 2 && granularFeatures.length > 0) {
      const coveredDists = new Set();
      granularFeatures.forEach((f) => {
        const pid = resolveParentRpaId(f, state.rpas, granular);
        if (pid) coveredDists.add(pid);
      });
      districtFeatures.forEach((df) => {
        const did = resolveFeatureCanonicalId(df);
        if (did && !coveredDists.has(did)) renderFeatures.push(df);
      });
    }

    // Painter's algorithm: unsubdivided districts -> rural tracts (large) -> urban neighborhoods (smaller center, on top)
    const districtBucket = [];
    const ruralBucket = [];
    const urbanBucket = [];
    const ruralFlags = new WeakMap();
    for (const f of renderFeatures) {
      const p = f?.properties || {};
      const isRural = isRuralFeature(f);
      ruralFlags.set(f, isRural);
      if (p.level === "rpa_or_district" || p.layer_kind === "district") {
        districtBucket.push(f);
      } else if (isRural) {
        ruralBucket.push(f);
      } else {
        urbanBucket.push(f);
      }
    }
    const orderedFeatures = [...districtBucket, ...ruralBucket, ...urbanBucket];

    renderedCount = orderedFeatures.length;
    const denseMap = orderedFeatures.length > 18;
    const ultraDenseMap = orderedFeatures.length > 120;
    const hasActiveFeatureInMap = orderedFeatures.some((ft) => {
      const ftId = resolveFeatureCanonicalId(ft);
      return ftId === activeTargetId || ftId === state.selectedRpaId;
    });
    const rpaIdSet = new Set((state.rpas || []).map((r) => r.id));

    shapesHtml = orderedFeatures
      .map((f, idx) => {
        const id = resolveFeatureCanonicalId(f);
        const label = extractFeatureLabel(f);
        const parentRpa = resolveParentRpaId(f, state.rpas, granular);
        if (parentRpa) mappedRpaIds.add(parentRpa);
        if (rpaIdSet.has(id)) mappedRpaIds.add(id);

        const active = id === activeTargetId || id === state.selectedRpaId;
        const inSelectedRpa =
          !active &&
          selectedRpaForHighlight &&
          parentRpa === selectedRpaForHighlight;
        const ruralFlag = ruralFlags.get(f) ?? false;
        if (ruralFlag) hasRuralRendered = true;
        else hasUrbanRendered = true;
        const ruralCls = ruralFlag ? "is-rural" : "";
        const d = featurePathD(f.geometry);

        let labelMarkup = "";
        if (!denseMap || active) {
          const [cx, cy] = featureCentroid(f.geometry);
          const labelCls = denseMap
            ? "rpa-label dense-selected"
            : `rpa-label ${active ? "active" : ""}`;
          labelMarkup = `<text class="${labelCls}" x="${cx.toFixed(1)}" y="${cy.toFixed(1)}">${escapeHtml(label)}</text>`;
        }

        const hasSelectedTabStop =
          (hasActiveFeatureInMap && active) || (!hasActiveFeatureInMap && idx === 0);

        return `
          <g data-rpa-id="${escapeHtml(id)}">
            <path
              class="rpa-shape ${denseMap ? "dense" : ""} ${ultraDenseMap ? "ultra-dense" : ""} ${ruralCls} ${inSelectedRpa ? "in-selected-rpa" : ""} ${active ? "active" : ""}"
              d="${escapeHtml(d)}"
              role="button"
              tabindex="${hasSelectedTabStop ? "0" : "-1"}"
              aria-label="Selecionar ${escapeHtml(label)}"
              data-rpa-id="${escapeHtml(id)}"
              data-label="${escapeHtml(label)}"
            ><title>${escapeHtml(label)}</title></path>
            ${labelMarkup}
          </g>
        `;
      })
      .join("");
  }

  const cityLabel = state.activeMunicipality
    ? `${state.activeMunicipality.name}/${state.activeMunicipality.uf}`
    : "território";
  const layerSource = state.geoJson?.source ? ` · ${state.geoJson.source}` : "";
  const activeRpaObj = selectedRpaForHighlight
    ? state.rpas.find((r) => r.id === selectedRpaForHighlight)
    : null;
  const scopeHudHtml =
    activeGranularObj && activeRpaObj
      ? `<button type="button" class="map-hud-pill map-hud-reset-scope" id="btn-map-back-rpa" data-target-id="${escapeHtml(activeRpaObj.id)}" title="Voltar para ${escapeHtml(activeRpaObj.name)}">← ${escapeHtml(activeRpaObj.name)}</button>`
      : !isWholeMunicipality && state.activeMunicipality
        ? `<button type="button" class="map-hud-pill map-hud-reset-scope" id="btn-map-whole-city" title="Voltar para visão do município inteiro">← Município inteiro</button>`
        : `<span class="map-hud-pill map-hud-status">Município inteiro · Clique no mapa</span>`;

  const layerSwitchHtml = canToggleLayers
    ? `<div class="map-layer-switch" role="group" aria-label="Nível do mapa">
         <button type="button" class="map-layer-btn ${effectiveMode === "district" ? "active" : ""}" data-layer-mode="district" aria-pressed="${effectiveMode === "district"}">RPA / Distrito</button>
         <button type="button" class="map-layer-btn ${effectiveMode === "neighborhood" ? "active" : ""}" data-layer-mode="neighborhood" aria-pressed="${effectiveMode === "neighborhood"}">Bairro / Rural</button>
       </div>`
    : "";

  const unmappedRpas =
    state.rpas.length > 0
      ? state.rpas.filter((r) => !mappedRpaIds.has(r.id))
      : [];
  const coverageNoteHtml =
    unmappedRpas.length > 0 && unmappedRpas.length < state.rpas.length
      ? `<p class="map-coverage-note">
           A malha vetorial atual cobre apenas parte da área urbana/sede. Os demais distritos e áreas rurais (<strong>${escapeHtml(unmappedRpas.map((r) => r.name).join(", "))}</strong>) podem ser abertos nos botões abaixo ou no seletor.
         </p>`
      : "";

  const zoneLegendHtml =
    hasRuralRendered && hasUrbanRendered
      ? `<div class="map-zone-legend" aria-label="Legenda de zonas">
           <span class="map-zone-legend-item"><span class="map-zone-swatch is-urban" aria-hidden="true"></span>Sede / Urbano</span>
           <span class="map-zone-legend-item"><span class="map-zone-swatch is-rural" aria-hidden="true"></span>Zona Rural / Distrito</span>
         </div>`
      : "";

  const captionEntity =
    effectiveMode === "district" ? "regiões / distritos agregados" : "divisões territoriais";

  container.innerHTML = `
    <div class="map-hud-top">
      ${scopeHudHtml}
      ${layerSwitchHtml}
      <div class="map-hud-controls" role="group" aria-label="Controles de zoom do mapa">
        <button type="button" class="map-hud-btn" data-map-zoom="in" aria-label="Aproximar mapa" title="Aproximar">+</button>
        <button type="button" class="map-hud-btn" data-map-zoom="out" aria-label="Afastar mapa" title="Afastar">−</button>
        <button type="button" class="map-hud-btn" data-map-zoom="reset" aria-label="Centralizar mapa" title="Centralizar">⌖</button>
      </div>
    </div>
    <svg class="territory-svg ${isWholeMunicipality ? "whole-municipality" : ""} ${state.mapZoom > 1 ? "is-zoomed" : ""}" viewBox="0 0 ${svgWidth} ${svgHeight}" role="group" aria-label="Mapa territorial de ${escapeHtml(cityLabel)}">
      <g class="map-viewport" transform="translate(${state.mapPanX} ${state.mapPanY}) scale(${state.mapZoom})">
        ${shapesHtml}
      </g>
    </svg>
    <div id="map-hover-tooltip" class="map-hover-tooltip" hidden role="status"></div>
    <p class="map-layer-caption">${escapeHtml(renderedCount)} ${escapeHtml(captionEntity)}${escapeHtml(layerSource)}</p>
    ${zoneLegendHtml}
    ${coverageNoteHtml}
  `;

  const svgEl = container.querySelector(".territory-svg");
  const viewportEl = container.querySelector(".map-viewport");
  const tooltipEl = container.querySelector("#map-hover-tooltip");
  let suppressClickAfterDrag = false;

  const applyViewportTransform = () => {
    if (viewportEl) {
      viewportEl.setAttribute(
        "transform",
        `translate(${Number(state.mapPanX.toFixed(2))} ${Number(state.mapPanY.toFixed(2))}) scale(${Number(state.mapZoom.toFixed(3))})`
      );
    }
    svgEl?.classList.toggle("is-zoomed", state.mapZoom > 1.01);
  };

  container.querySelector("#btn-map-whole-city")?.addEventListener("click", () => {
    if (state.activeMunicipality) selectRpa(state.activeMunicipality.id);
  });
  container.querySelector("#btn-map-back-rpa")?.addEventListener("click", (ev) => {
    const targetId = ev.currentTarget.dataset.targetId;
    if (targetId) selectRpa(targetId);
  });
  container.querySelectorAll("[data-layer-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.mapLayerMode = btn.dataset.layerMode || "auto";
      renderRpaSvgMap();
    });
  });

  container.querySelectorAll("[data-map-zoom]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const action = btn.dataset.mapZoom;
      const oldZoom = state.mapZoom || 1;
      let nextZoom = oldZoom;
      if (action === "in") nextZoom = Math.min(6, oldZoom * 1.45);
      else if (action === "out") nextZoom = Math.max(1, oldZoom / 1.45);
      else if (action === "reset") nextZoom = 1;

      if (nextZoom <= 1.02) {
        state.mapZoom = 1;
        state.mapPanX = 0;
        state.mapPanY = 0;
      } else {
        const cx = svgWidth / 2;
        const cy = svgHeight / 2;
        state.mapPanX = cx - ((cx - state.mapPanX) / oldZoom) * nextZoom;
        state.mapPanY = cy - ((cy - state.mapPanY) / oldZoom) * nextZoom;
        state.mapZoom = nextZoom;
      }
      applyViewportTransform();
    });
  });

  if (svgEl) {
    let dragging = false;
    let startClientX = 0;
    let startClientY = 0;
    let startPanX = 0;
    let startPanY = 0;
    const activePointers = new Map();
    let pinchStartDist = 0;
    let pinchStartZoom = 1;

    const pointerDist = (p1, p2) => Math.hypot(p1.x - p2.x, p1.y - p2.y);

    svgEl.addEventListener("pointerdown", (ev) => {
      activePointers.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
      if (activePointers.size === 2) {
        const pts = Array.from(activePointers.values());
        pinchStartDist = Math.max(pointerDist(pts[0], pts[1]), 1);
        pinchStartZoom = state.mapZoom || 1;
        dragging = false;
        svgEl.classList.remove("is-panning");
        return;
      }
      if (state.mapZoom <= 1.01 || (ev.pointerType === "mouse" && ev.button !== 0)) return;
      dragging = true;
      suppressClickAfterDrag = false;
      startClientX = ev.clientX;
      startClientY = ev.clientY;
      startPanX = state.mapPanX;
      startPanY = state.mapPanY;
      svgEl.classList.add("is-panning");
    });

    svgEl.addEventListener("pointermove", (ev) => {
      if (activePointers.has(ev.pointerId)) {
        activePointers.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
      }
      if (activePointers.size === 2) {
        const pts = Array.from(activePointers.values());
        const dist = pointerDist(pts[0], pts[1]);
        const nextZoom = Math.min(6, Math.max(1, pinchStartZoom * (dist / pinchStartDist)));
        if (nextZoom <= 1.02) {
          state.mapZoom = 1;
          state.mapPanX = 0;
          state.mapPanY = 0;
        } else {
          const cx = svgWidth / 2;
          const cy = svgHeight / 2;
          const oldZoom = state.mapZoom || 1;
          state.mapPanX = cx - ((cx - state.mapPanX) / oldZoom) * nextZoom;
          state.mapPanY = cy - ((cy - state.mapPanY) / oldZoom) * nextZoom;
          state.mapZoom = nextZoom;
        }
        suppressClickAfterDrag = true;
        applyViewportTransform();
        if (tooltipEl) tooltipEl.hidden = true;
        return;
      }

      if (dragging) {
        const dxClient = ev.clientX - startClientX;
        const dyClient = ev.clientY - startClientY;
        if (Math.hypot(dxClient, dyClient) > 5) {
          suppressClickAfterDrag = true;
          const rect = svgEl.getBoundingClientRect();
          const scaleX = svgWidth / Math.max(rect.width, 1);
          const scaleY = svgHeight / Math.max(rect.height, 1);
          state.mapPanX = startPanX + dxClient * scaleX;
          state.mapPanY = startPanY + dyClient * scaleY;
          applyViewportTransform();
          if (tooltipEl) tooltipEl.hidden = true;
          return;
        }
      }

      if (ev.pointerType === "touch") {
        if (tooltipEl) tooltipEl.hidden = true;
        return;
      }

      const shape = ev.target?.closest?.(".rpa-cluster, .rpa-shape");
      if (shape && tooltipEl) {
        const label = shape.dataset.label || "";
        const rect = container.getBoundingClientRect();
        const x = Math.min(Math.max(ev.clientX - rect.left + 12, 10), Math.max(rect.width - 170, 10));
        const y = Math.max(ev.clientY - rect.top - 42, 48);
        tooltipEl.innerHTML = `<strong>${escapeHtml(label)}</strong><span>Abrir dossiê territorial</span>`;
        tooltipEl.style.left = `${Math.round(x)}px`;
        tooltipEl.style.top = `${Math.round(y)}px`;
        tooltipEl.hidden = false;
      } else if (tooltipEl) {
        tooltipEl.hidden = true;
      }
    });

    const endDrag = (ev) => {
      if (ev?.pointerId !== undefined) {
        activePointers.delete(ev.pointerId);
      }
      if (dragging) {
        dragging = false;
        svgEl.classList.remove("is-panning");
      }
    };
    svgEl.addEventListener("pointerup", endDrag);
    svgEl.addEventListener("pointercancel", endDrag);
    svgEl.addEventListener("pointerleave", (ev) => {
      endDrag(ev);
      if (tooltipEl) tooltipEl.hidden = true;
    });
  }

  const shapeNodes = Array.from(container.querySelectorAll(".rpa-cluster, path.rpa-shape[data-rpa-id]"));
  shapeNodes.forEach((shape, idx) => {
    const handleSelect = () => {
      if (suppressClickAfterDrag) {
        suppressClickAfterDrag = false;
        return;
      }
      const rpaId = shape.dataset.rpaId;
      if (rpaId) selectRpa(rpaId);
    };
    shape.addEventListener("click", handleSelect);
    shape.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        handleSelect();
      } else if (ev.key === "ArrowRight" || ev.key === "ArrowDown") {
        ev.preventDefault();
        const next = shapeNodes[(idx + 1) % shapeNodes.length];
        if (next) {
          shapeNodes.forEach((s) => s.setAttribute("tabindex", s === next ? "0" : "-1"));
          next.focus();
        }
      } else if (ev.key === "ArrowLeft" || ev.key === "ArrowUp") {
        ev.preventDefault();
        const prev = shapeNodes[(idx - 1 + shapeNodes.length) % shapeNodes.length];
        if (prev) {
          shapeNodes.forEach((s) => s.setAttribute("tabindex", s === prev ? "0" : "-1"));
          prev.focus();
        }
      }
    });
  });
}

export function renderRpaChips() {
  const container = $("#rpa-chips");
  if (!container) return;

  const mun = state.activeMunicipality;
  const activeId = state.selectedTerritoryId || state.selectedRpaId;
  const granular = getGranularDivisions();
  const chips = [];

  if (mun) {
    chips.push(`
      <button
        type="button"
        class="chip ${activeId === mun.id ? "active" : ""}"
        data-rpa-id="${escapeHtml(mun.id)}"
      >
        Município inteiro
      </button>
    `);
  }

  if (state.rpas.length > 0) {
    state.rpas.forEach((rpa) => {
      const isSelected = rpa.id === activeId || rpa.id === state.selectedRpaId;
      const isRuralDist =
        isRuralTerritory(rpa) &&
        !(rpa.metadata && rpa.metadata.is_seat_district === true) &&
        normalizeTerrName(rpa.name) !== normalizeTerrName(mun?.name || "");
      const subCount = getDivisionsForRpa(rpa.id).length;
      const tag = isRuralDist
        ? `<span class="chip-zone-tag">Rural</span>`
        : subCount > 0
          ? `<span class="chip-zone-tag">${escapeHtml(subCount)}</span>`
          : "";
      chips.push(`
        <button
          type="button"
          class="chip ${isSelected ? "active" : ""}"
          data-rpa-id="${escapeHtml(rpa.id)}"
        >
          ${escapeHtml(rpa.name)}${tag}
        </button>
      `);
    });
  } else if (granular.length > 0) {
    const maxChips = 18;
    const subset = granular.slice(0, maxChips);
    const activeNb = granular.find((b) => b.id === activeId);
    if (activeNb && !subset.some((b) => b.id === activeNb.id)) {
      subset.unshift(activeNb);
    }
    subset.forEach((nb) => {
      const ruralTag =
        isRuralTerritory(nb) && !/rural/i.test(nb.name)
          ? `<span class="chip-zone-tag">Rural</span>`
          : "";
      chips.push(`
        <button
          type="button"
          class="chip ${nb.id === activeId ? "active" : ""}"
          data-rpa-id="${escapeHtml(nb.id)}"
        >
          ${escapeHtml(nb.name)}${ruralTag}
        </button>
      `);
    });
    if (granular.length > maxChips) {
      const subUnitLabel =
        granular[0]?.level === "census_tract"
          ? "setores no seletor abaixo"
          : "bairros/localidades no seletor abaixo";
      chips.push(
        `<span class="badge badge-muted">+${escapeHtml(granular.length - maxChips)} ${escapeHtml(subUnitLabel)}</span>`
      );
    }
  }

  container.innerHTML = chips.join("");

  container.querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", () => selectRpa(chip.dataset.rpaId));
  });
}

export function syncNeighborhoodSelectOptions() {
  const neighborhoodBlock = $("#neighborhood-filter-block");
  const neighborhoodSelect = $("#neighborhood-select");
  if (!neighborhoodSelect) return;

  const mun = state.activeMunicipality;
  const granular = getGranularDivisions();
  if (neighborhoodBlock) {
    neighborhoodBlock.hidden = granular.length === 0;
    const lbl = neighborhoodBlock.querySelector('label[for="neighborhood-select"]');
    if (lbl) {
      const hasRural = granular.some(isRuralTerritory);
      if (granular.length > 0 && granular.every((d) => d.level === "census_tract")) {
        lbl.textContent = hasRural
          ? "Filtrar por setor urbano ou zona rural (IBGE)"
          : "Filtrar por setor censitário oficial (IBGE)";
      } else {
        lbl.textContent = "Filtrar por bairro, localidade ou zona rural";
      }
    }
  }

  if (granular.length === 0) {
    neighborhoodSelect.innerHTML = `<option value="">Sem subdivisões de bairro cadastradas</option>`;
    return;
  }

  const activeRpa = state.rpas.find((r) => r.id === state.selectedRpaId) || null;
  const activeGranular = granular.find((d) => d.id === state.selectedTerritoryId) || null;
  const scopeRpa =
    activeRpa ||
    (activeGranular
      ? state.rpas.find((r) => r.id === resolveParentRpaId(activeGranular, state.rpas, granular)) || null
      : null);

  const renderGroupOpts = (items) =>
    items
      .map((d) => `<option value="${escapeHtml(d.id)}">${escapeHtml(d.name)}</option>`)
      .join("");

  const parts = [];
  if (scopeRpa) {
    const scoped = getDivisionsForRpa(scopeRpa.id);
    if (scoped.length === 0) {
      parts.push(
        `<option value="">Todo o recorte: ${escapeHtml(scopeRpa.name)} (área rural / sem subdivisões de bairro)</option>`
      );
      neighborhoodSelect.innerHTML = parts.join("");
      neighborhoodSelect.value = "";
      return;
    }
    const urban = scoped.filter((d) => !isRuralTerritory(d));
    const rural = scoped.filter(isRuralTerritory);
    parts.push(
      `<option value="">Todos de ${escapeHtml(scopeRpa.name)} (${escapeHtml(scoped.length)} divisões)</option>`
    );
    if (urban.length > 0 && rural.length > 0) {
      parts.push(`<optgroup label="Bairros Urbanos">${renderGroupOpts(urban)}</optgroup>`);
      parts.push(
        `<optgroup label="Zona Rural · Povoados e Setores">${renderGroupOpts(rural)}</optgroup>`
      );
    } else {
      parts.push(renderGroupOpts(scoped));
    }
  } else {
    const munName = mun?.name || "Município";
    parts.push(
      `<option value="">Todo o município: ${escapeHtml(munName)} (${escapeHtml(granular.length)} bairros e localidades)</option>`
    );
    if (state.rpas.length > 0) {
      const grouped = new Map(state.rpas.map((r) => [r.id, []]));
      const unassigned = [];
      for (const d of granular) {
        const pid = resolveParentRpaId(d, state.rpas, granular);
        if (pid && grouped.has(pid)) grouped.get(pid).push(d);
        else unassigned.push(d);
      }
      for (const rpa of state.rpas) {
        const list = grouped.get(rpa.id) || [];
        if (list.length > 0) {
          parts.push(
            `<optgroup label="${escapeHtml(rpa.name)} (${escapeHtml(list.length)})">${renderGroupOpts(list)}</optgroup>`
          );
        }
      }
      if (unassigned.length > 0) {
        const unUrban = unassigned.filter((d) => !isRuralTerritory(d));
        const unRural = unassigned.filter(isRuralTerritory);
        if (unUrban.length > 0) {
          parts.push(
            `<optgroup label="Bairros sem distrito vinculado">${renderGroupOpts(unUrban)}</optgroup>`
          );
        }
        if (unRural.length > 0) {
          parts.push(
            `<optgroup label="Zona Rural · Povoados e Setores">${renderGroupOpts(unRural)}</optgroup>`
          );
        }
      }
    } else {
      const urban = granular.filter((d) => !isRuralTerritory(d));
      const rural = granular.filter(isRuralTerritory);
      if (urban.length > 0 && rural.length > 0) {
        parts.push(`<optgroup label="Bairros Urbanos">${renderGroupOpts(urban)}</optgroup>`);
        parts.push(
          `<optgroup label="Zona Rural · Povoados e Setores">${renderGroupOpts(rural)}</optgroup>`
        );
      } else {
        parts.push(renderGroupOpts(granular));
      }
    }
  }

  neighborhoodSelect.innerHTML = parts.join("");
  neighborhoodSelect.value =
    activeGranular && neighborhoodSelect.querySelector(`option[value="${CSS.escape(activeGranular.id)}"]`)
      ? activeGranular.id
      : "";
}

export async function selectRpa(rpaId) {
  const munId = state.activeMunicipality?.id || null;
  const isRpa = state.rpas.some((r) => r.id === rpaId);
  const granular = getGranularDivisions();
  const granObj = granular.find((n) => n.id === rpaId) || null;
  const targetId = rpaId || munId;

  if (isRpa || (munId && targetId === munId)) {
    state.selectedRpaId = targetId;
  } else if (granObj) {
    const resolvedParent = resolveParentRpaId(granObj, state.rpas, granular);
    state.selectedRpaId = resolvedParent || (state.rpas.length === 0 ? targetId : munId);
  }
  state.selectedTerritoryId = targetId;

  syncNeighborhoodSelectOptions();
  renderRpaChips();
  renderRpaSvgMap();
  renderCityHeroStage();
  if (targetId) {
    await nav.loadTerritoryDossier(targetId);
  }
}
