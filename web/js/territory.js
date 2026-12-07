/* Capiba PWA — Território, Seletor Nacional IBGE, GPS Auto-City, Mapa SVG e Dossiê Territorial */

import {
  BRANCH_LABELS,
  FACILITY_TYPE_LABELS,
  SPHERE_LABELS,
  TERRITORY_LEVEL_LABELS,
  TIER_LABELS,
  $,
  beginAppLoading,
  closeModalDialog,
  endAppLoading,
  isModalDialogOpen,
  nav,
  openModalDialog,
  renderErrorState,
  renderSkeletonRows,
  showToast,
  state
} from "./state.js";
import {
  escapeHtml,
  formatAlgedonicPriority,
  formatIndicatorLabel,
  formatMathHtml,
  formatNumber,
  loadBadgeClass,
  outcomeBadgeClass,
  renderAxisBar,
  shortHash,
  tierBadgeClass,
  verdictBadgeClass
} from "./format.js";
import { apiRequest, createSlotSignal } from "./api.js";
import { applyUfTheme, formatSignalCount, getSignalTerm, UF_THEMES } from "./uf-theme.js";
import { getBiomeForUf, updateCityHeroVisual, updateHeroCitySilhouette } from "./city-hero-bank.js";
import { classifyBrazilBiome } from "./solar-ephemeris.js";
import { loadCityWiki } from "./city-wiki.js";
import { applyRegionalMicrocopy, getBiomeSeasonalContext } from "./regional-voice.js";
import { decodeLevel1PackedByte, wasmDiagnoseTrajectory } from "./wasm-verifier.js";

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
    // Storage opcional
  }
}

function renderTerritoryQuickSummary(dossier = null, provenance = null) {
  const host = $("#territory-quick-summary");
  const mun = state.activeMunicipality;
  if (!host || !mun) return;

  const biome = classifyBrazilBiome(mun.uf, mun.centroid_lat ?? null, mun.centroid_lon ?? null);
  const seasonal = getBiomeSeasonalContext(biome);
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
        await selectActiveMunicipality(mId);
      }
      if (tId && tId !== mId) {
        await selectRpa(tId);
      }
    });
  });
}

export function normalizeTerrName(str) {
  return String(str || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .trim()
    .toLowerCase();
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

function isRuralFeature(feature) {
  const props = feature?.properties || {};
  if (props.zone_kind === "rural" || props.layer_kind === "rural") return true;
  const tid = extractFeatureTerritoryId(feature);
  const terr = getGranularDivisions().find((d) => d.id === tid);
  if (terr) return isRuralTerritory(terr);
  return isRuralTerritory({ name: props.name || props.short_name || "", metadata: props });
}

export function getGranularDivisions(
  neighborhoods = state.neighborhoods,
  censusTracts = state.censusTracts
) {
  const map = new Map();
  for (const item of [...(neighborhoods || []), ...(censusTracts || [])]) {
    if (item && item.id && !map.has(item.id)) {
      map.set(item.id, item);
    }
  }
  return Array.from(map.values()).sort((a, b) => {
    const ra = isRuralTerritory(a) ? 1 : 0;
    const rb = isRuralTerritory(b) ? 1 : 0;
    if (ra !== rb) return ra - rb;
    return String(a.name || "").localeCompare(String(b.name || ""), "pt-BR");
  });
}

export function resolveParentRpaId(item, rpasList = state.rpas, granularList = null) {
  if (!item || !Array.isArray(rpasList) || rpasList.length === 0) return null;
  const rpaById = new Map(rpasList.map((r) => [r.id, r]));
  const rpaByCode = new Map(
    rpasList
      .filter((r) => r.ibge_code)
      .map((r) => [String(r.ibge_code).trim(), r.id])
  );
  const rpaByNormName = new Map(
    rpasList
      .filter((r) => r.name)
      .map((r) => [normalizeTerrName(r.name), r.id])
  );

  const props = item.properties || null;
  const tid = props ? extractFeatureTerritoryId(item) : String(item.id || "");
  if (tid && rpaById.has(tid)) {
    return tid;
  }

  const allGranular = granularList || getGranularDivisions();
  const terrObj = props ? allGranular.find((d) => d.id === tid) || null : item;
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
      // Agrega bairros por RPA/Distrito em clusters clicáveis no mapa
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
    // Visão detalhada: Bairros Urbanos + Zona Rural / Setores (e distritos sem subdivisões)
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

    // Painter's algorithm: distritos sem subdivisão -> setores rurais (grandes) -> bairros urbanos (menores no centro, acima)
    const paintOrder = (f) => {
      const p = f?.properties || {};
      if (p.level === "rpa_or_district" || p.layer_kind === "district") return 0;
      if (isRuralFeature(f)) return 1;
      return 2;
    };
    renderFeatures.sort((a, b) => paintOrder(a) - paintOrder(b));

    renderedCount = renderFeatures.length;
    const denseMap = renderFeatures.length > 18;
    const ultraDenseMap = renderFeatures.length > 120;
    const hasActiveFeatureInMap = renderFeatures.some((ft) => {
      const ftId = resolveFeatureCanonicalId(ft);
      return ftId === activeTargetId || ftId === state.selectedRpaId;
    });

    shapesHtml = renderFeatures
      .map((f, idx) => {
        const id = resolveFeatureCanonicalId(f);
        const label = extractFeatureLabel(f);
        const parentRpa = resolveParentRpaId(f, state.rpas, granular);
        if (parentRpa) mappedRpaIds.add(parentRpa);
        if (state.rpas.some((r) => r.id === id)) mappedRpaIds.add(id);

        const active = id === activeTargetId || id === state.selectedRpaId;
        const inSelectedRpa =
          !active &&
          selectedRpaForHighlight &&
          parentRpa === selectedRpaForHighlight;
        const ruralFlag = isRuralFeature(f);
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
    <svg class="territory-svg ${isWholeMunicipality ? "whole-municipality" : ""} ${state.mapZoom > 1 ? "is-zoomed" : ""}" viewBox="0 0 ${svgWidth} ${svgHeight}" role="img" aria-label="Mapa territorial de ${escapeHtml(cityLabel)}">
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

export function syncBairroSelectOptions() {
  const bairroBlock = $("#bairro-filter-block");
  const bairroSelect = $("#bairro-select");
  if (!bairroSelect) return;

  const mun = state.activeMunicipality;
  const granular = getGranularDivisions();
  if (bairroBlock) {
    bairroBlock.hidden = granular.length === 0;
    const lbl = bairroBlock.querySelector('label[for="bairro-select"]');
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
    bairroSelect.innerHTML = `<option value="">Sem subdivisões de bairro cadastradas</option>`;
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
      bairroSelect.innerHTML = parts.join("");
      bairroSelect.value = "";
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

  bairroSelect.innerHTML = parts.join("");
  bairroSelect.value =
    activeGranular && bairroSelect.querySelector(`option[value="${CSS.escape(activeGranular.id)}"]`)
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

  syncBairroSelectOptions();
  renderRpaChips();
  renderRpaSvgMap();
  renderCityHeroStage();
  if (targetId) {
    await loadTerritoryDossier(targetId);
  }
}

export async function loadTerritoryDossier(territoryId) {
  const card = $("#territory-dossier-card");
  if (!card) return;
  renderSkeletonRows(card, 4);

  try {
    const slotSignal = createSlotSignal("dossier");
    const munId = state.activeMunicipality?.id || territoryId;
    const [dossierRes, provRes, amendRes, repRes, trajRes] = await Promise.allSettled([
      apiRequest(`/api/territories/${encodeURIComponent(territoryId)}/dossier`, { signal: slotSignal }),
      apiRequest(`/api/territories/${encodeURIComponent(munId)}/provenance`, { signal: slotSignal }),
      apiRequest(`/api/capital/amendments?territory_id=${encodeURIComponent(munId)}&limit=10`, { signal: slotSignal }),
      apiRequest(`/api/reputation/territory/${encodeURIComponent(territoryId)}`, { signal: slotSignal }),
      apiRequest(`/api/lakehouse/trajectories/${encodeURIComponent(territoryId)}`, { signal: slotSignal })
    ]);
    if (dossierRes.status !== "fulfilled") {
      throw dossierRes.reason;
    }
    const dossier = dossierRes.value;
    const provFailed = provRes.status === "rejected";
    const amendFailed = amendRes.status === "rejected";
    const provenance = provRes.status === "fulfilled" ? provRes.value : null;
    const amendments =
      amendRes.status === "fulfilled" && Array.isArray(amendRes.value) ? amendRes.value : [];
    const territoryRep = repRes.status === "fulfilled" ? repRes.value : null;
    const trajReport = trajRes.status === "fulfilled" ? trajRes.value : null;
    const t = dossier.territory;

    const indicatorYears = (dossier.indicators || [])
      .map((ind) => Number(ind.reference_year))
      .filter((y) => Number.isFinite(y) && y > 0);
    const indicatorsWindowLabel = indicatorYears.length
      ? (() => {
          const minY = Math.min(...indicatorYears);
          const maxY = Math.max(...indicatorYears);
          return minY === maxY ? String(minY) : `${minY}–${maxY}`;
        })()
      : null;

    const indicatorsHtml =
      dossier.indicators && dossier.indicators.length > 0
        ? `<div class="metrics-grid">
            ${dossier.indicators
              .map(
                (ind) => `
              <div class="metric-box">
                <span class="metric-label">${escapeHtml(formatIndicatorLabel(ind.metric_key))}</span>
                <span class="metric-value">${escapeHtml(formatNumber(ind.metric_value, ind.unit))}</span>
                <span class="metric-meta">
                  ${escapeHtml(ind.source_name)} (${escapeHtml(ind.reference_period || ind.reference_year)})
                  ${ind.is_provisional ? ' · <span class="badge badge-gold">Provisório</span>' : ""}
                </span>
              </div>
            `
              )
              .join("")}
          </div>`
        : `<p class="empty-state">Nenhum indicador IBGE registrado diretamente neste recorte.</p>`;

    const sigTerm = getSignalTerm(state.activeMunicipality?.uf);
    const facBreakdownEntries = Object.entries(dossier.facilities_by_type || {});
    const facSummaryHtml =
      facBreakdownEntries.length > 0
        ? `<div class="chip-list">
            ${facBreakdownEntries
              .map(
                ([type, count]) =>
                  `<span class="badge badge-primary">${escapeHtml(FACILITY_TYPE_LABELS[type] || type)}: ${escapeHtml(count)}</span>`
              )
              .join("")}
          </div>`
        : "";

    const facilitiesHtml =
      dossier.facilities && dossier.facilities.length > 0
        ? `<ul class="item-list">
            ${dossier.facilities
              .slice(0, 12)
              .map(
                (f) => `
              <li class="item-row">
                <div class="item-head">
                  <strong>${escapeHtml(f.name)}</strong>
                  <span class="badge badge-muted">${escapeHtml(FACILITY_TYPE_LABELS[f.facility_type] || f.facility_type)} · ${escapeHtml(SPHERE_LABELS[f.managing_sphere] || f.managing_sphere)}</span>
                </div>
                ${f.address ? `<div class="item-meta">${escapeHtml(f.address)}</div>` : ""}
                <div class="btn-row" style="margin-top:0.45rem;">
                  <button
                    type="button"
                    class="btn btn-secondary btn-sm js-report-facility"
                    data-territory-id="${escapeHtml(f.territory_id)}"
                    data-facility-id="${escapeHtml(f.id)}"
                    data-domain="${escapeHtml(f.policy_domain_code || "")}"
                  >
                    Relatar ${escapeHtml(sigTerm.singular)} neste equipamento
                  </button>
                </div>
              </li>
            `
              )
              .join("")}
          </ul>`
        : `<p class="empty-state">Nenhum equipamento público cadastrado neste recorte.</p>`;

    const authoritiesHtml =
      dossier.authorities && dossier.authorities.length > 0
        ? `<ul class="item-list">
            ${dossier.authorities
              .map((a) => {
                const isCt = a.unit_kind === "tutelary_council";
                const channels = a.official_channels || {};
                const channelText = Object.entries(channels)
                  .map(([k, v]) => `${k}: ${v}`)
                  .join(" · ");
                return `
                  <li class="item-row">
                    <div class="item-head">
                      <strong>${escapeHtml(a.name)}</strong>
                      <span class="badge ${isCt ? "badge-accent" : "badge-primary"}">
                        ${escapeHtml(BRANCH_LABELS[a.branch] || a.branch)} · SLA ${escapeHtml(a.sla_days)}d
                      </span>
                    </div>
                    <div class="item-meta">
                      Esfera: ${escapeHtml(SPHERE_LABELS[a.scope_level] || a.scope_level)}
                      ${!a.can_receive_direct_dispatch ? ' · <span class="badge badge-judicial">Somente referência — inércia judicial</span>' : ""}
                    </div>
                    ${channelText ? `<div class="item-meta">${escapeHtml(channelText)}</div>` : ""}
                  </li>
                `;
              })
              .join("")}
          </ul>`
        : `<p class="empty-state">Nenhuma autoridade vinculada diretamente.</p>`;

    const orgsHtml =
      dossier.community_orgs && dossier.community_orgs.length > 0
        ? `<ul class="item-list">
            ${dossier.community_orgs
              .map(
                (org) => `
              <li class="item-row">
                <div class="item-head">
                  <strong>${escapeHtml(org.name)}</strong>
                  <span class="badge ${org.verification_status === "verified" ? "badge-success" : "badge-muted"}">
                    ${org.verification_status === "verified" ? "Verificada" : escapeHtml(org.verification_status)}
                  </span>
                </div>
                <div class="item-meta">Tipo: ${escapeHtml(org.org_type)}</div>
              </li>
            `
              )
              .join("")}
          </ul>`
        : `<p class="empty-state">Nenhuma organização popular cadastrada neste território.</p>`;

    const signalsHtml =
      dossier.signals && dossier.signals.length > 0
        ? `<ul class="item-list">
            ${dossier.signals
              .map(
                (sig) => `
              <li class="item-row item-row--interactive">
                <button type="button" class="item-row-btn js-open-signal" data-signal-id="${escapeHtml(sig.id)}">
                  <div class="item-head">
                    <strong class="mono">${escapeHtml(sig.protocol_code)}</strong>
                    <span class="badge ${tierBadgeClass(sig.trust_tier)}">${escapeHtml(TIER_LABELS[sig.trust_tier] || sig.trust_tier)}</span>
                  </div>
                  <div class="u-mt-xs">${escapeHtml(sig.summary)}</div>
                  <div class="item-meta">
                    ${escapeHtml(formatAlgedonicPriority(sig.algedonic_score))} · Estágio ${escapeHtml(sig.current_escalation_stage)} · Corroborações: ${escapeHtml(sig.citizen_corroborations)} cidadãos / ${escapeHtml(sig.org_corroborations)} OSCs
                  </div>
                </button>
              </li>
            `
              )
              .join("")}
          </ul>`
        : `<p class="empty-state empty-state--epistemic">${escapeHtml(sigTerm.Nenhum)} ${escapeHtml(sigTerm.singular)} ${escapeHtml(sigTerm.comunitario)} ${escapeHtml(sigTerm.registrado)} neste território ainda.</p>`;

    const provenanceHtml = provFailed
      ? `<p class="error-state-msg">Falha ao consultar a proveniência oficial neste momento.</p>`
      : provenance
      ? (() => {
          const provStatusLabel = {
            ingested: "Ingerido",
            measured_zero: "Zero medido (sem penalidade)",
            inapplicable: "Não aplicável",
            entity_omission_verified: "Omissão verificada",
            connector_pending: "Não auditado",
            source_unavailable: "Fonte indisponível"
          };
          const provStatusClass = {
            ingested: "badge-success",
            measured_zero: "badge-primary",
            inapplicable: "badge-muted",
            entity_omission_verified: "badge-danger",
            connector_pending: "badge-muted",
            source_unavailable: "badge-gold"
          };
          const axesRows = (provenance.axes_summary || [])
            .map(
              (ax) => `
              <li class="item-row">
                <div class="item-head">
                  <strong>${escapeHtml(ax.axis_label)}</strong>
                  <span class="badge ${ax.entity_omissions_verified > 0 ? "badge-danger" : ax.ingested > 0 || ax.measured_zero > 0 ? "badge-success" : "badge-muted"}">
                    ${escapeHtml(ax.ingested)} ingeridas${ax.measured_zero > 0 ? ` · ${escapeHtml(ax.measured_zero)} zero medido` : ""}${ax.inapplicable > 0 ? ` · ${escapeHtml(ax.inapplicable)} não aplicável` : ""}${ax.entity_omissions_verified > 0 ? ` · ${escapeHtml(ax.entity_omissions_verified)} omissões` : ""}${ax.pending_connectors > 0 ? ` · ${escapeHtml(ax.pending_connectors)} pendentes` : ""}
                  </span>
                </div>
              </li>`
            )
            .join("");
          const srcRows = (provenance.sources || [])
            .slice(0, 12)
            .map(
              (s) => `
              <li class="item-row">
                <div class="item-head">
                  <strong>Eixo ${escapeHtml(s.axis_code)} · ${escapeHtml(s.source_label)}</strong>
                  <span class="badge ${provStatusClass[s.status] || "badge-muted"}">
                    ${escapeHtml(provStatusLabel[s.status] || s.status)} (${escapeHtml(s.records_count || 0)})
                  </span>
                </div>
                <div class="item-meta">
                  ${escapeHtml(s.detail || "")}
                  ${s.payload_sha256 ? ` · SHA-256 <span class="mono">${escapeHtml(shortHash(s.payload_sha256))}</span>` : ""}
                </div>
              </li>`
            )
            .join("");
          return `
            <div class="chip-list" style="margin-bottom:0.5rem;">
              <span class="badge badge-success">Ingeridas: ${escapeHtml(provenance.ingested_sources)}</span>
              <span class="badge badge-primary">Zero medido (sem penalidade): ${escapeHtml(provenance.measured_zero_sources ?? 0)}</span>
              <span class="badge badge-muted">Não aplicável: ${escapeHtml(provenance.inapplicable_sources ?? 0)}</span>
              <span class="badge ${provenance.entity_omissions_verified > 0 ? "badge-danger" : "badge-muted"}">Omissões verificadas: ${escapeHtml(provenance.entity_omissions_verified)}</span>
              <span class="badge badge-muted">Pendentes (não penalizam nota): ${escapeHtml(provenance.pending_connectors)}</span>
              ${provenance.unavailable_sources > 0 ? `<span class="badge badge-gold">Indisponíveis: ${escapeHtml(provenance.unavailable_sources)}</span>` : ""}
            </div>
            <ul class="item-list">${axesRows}</ul>
            ${srcRows ? `<details style="margin-top:0.5rem;"><summary class="item-meta" style="cursor:pointer;">Ver fontes oficiais registradas (${escapeHtml((provenance.sources || []).length)})</summary><ul class="item-list" style="margin-top:0.4rem;">${srcRows}</ul></details>` : ""}
          `;
        })()
      : `<p class="empty-state">Proveniência oficial ainda não carregada para este município.</p>`;

    const repOi = territoryRep?.official_outcome_index || null;
    const repLoad = territoryRep?.structural_load || null;
    const repBlind = repOi?.epistemic_blind_spot || null;
    const repD1 = territoryRep?.disclosure_level1 || null;
    const repData = territoryRep?.reputation || null;
    const ppmToPctStr = (ppm) =>
      ppm !== null && ppm !== undefined ? `${(Number(ppm) / 10000).toFixed(1)}%` : "—";

    let decodedCue = null;
    if (repD1?.packed_byte !== undefined && repD1?.packed_byte !== null) {
      try {
        decodedCue = decodeLevel1PackedByte(repD1.packed_byte);
      } catch {
        decodedCue = null;
      }
    }

    const repAlertsHtml = (() => {
      const pills = [];
      if (repD1?.vital_alert) {
        pills.push(`<span class="badge badge-danger">Alerta Vital Crítico</span>`);
      }
      if (repD1?.opacity_alert) {
        pills.push(
          `<span class="badge badge-danger">Opacidade Verificada${repOi?.opacity_penalty_pct ? ` (-${escapeHtml(repOi.opacity_penalty_pct)} p.p.)` : ""}</span>`
        );
      }
      if (repD1?.blind_spot_warning) {
        pills.push(`<span class="badge badge-gold">Ponto Cego Epistêmico</span>`);
      }
      if (!pills.length) {
        if (!repOi || Number(repOi.audited_metrics_count || 0) === 0) {
          pills.push(
            `<span class="badge badge-muted">Arquivo em formação (0 métricas oficiais auditadas — ausência ≠ aprovação)</span>`
          );
        } else {
          pills.push(`<span class="badge badge-success">Sem Alerta Vital ou Opacidade</span>`);
        }
      }
      return pills.join(" ");
    })();

    const repMengLabel =
      repBlind?.meng_abs_bias_ppm == null
        ? "Viés Meng: não estimável (0 sinais)"
        : `Viés Meng: -${escapeHtml(ppmToPctStr(repBlind.meng_abs_bias_ppm))}`;

    const level1DossierHtml = repD1
      ? `
        <section class="level1-cue-panel" aria-label="Nível 1 — Leitura Rápida do Território (<=10 bits/s)">
          <div class="level1-cue-header">
            <strong>Nível 1 · 1 Olhar (&le;10 bits/s)</strong>
            <span class="badge badge-muted">
              ${
                decodedCue
                  ? `8 bits/cue · ${escapeHtml(decodedCue.regime)} · Eixo ${escapeHtml(decodedCue.binding_axis)}`
                  : "Decisão Síncrona"
              }
            </span>
          </div>
          <div class="level1-cue-grid">
            <div class="level1-cue-item">
              <span class="level1-cue-label">Regime / Veredicto</span>
              <strong class="level1-cue-value">
                <span class="badge ${repData ? verdictBadgeClass(repData.verdict) : "badge-muted"}">${escapeHtml(repD1.regime_label || repData?.verdict_label || "Em apuração")}</span>
              </strong>
            </div>
            <div class="level1-cue-item">
              <span class="level1-cue-label">Eixo Limitante</span>
              <strong class="level1-cue-value">${escapeHtml(repD1.binding_axis || repOi?.binding_axis || "Sem gargalo ativo")}</strong>
            </div>
            <div class="level1-cue-item">
              <span class="level1-cue-label">Alerta Vital / Opacidade</span>
              <div class="level1-cue-value">${repAlertsHtml}</div>
            </div>
            <div class="level1-cue-item">
              <span class="level1-cue-label">Cobertura Codd</span>
              <strong class="level1-cue-value">${escapeHtml(repD1.codd_coverage_label || "Não auditado")}</strong>
            </div>
          </div>
        </section>
      `
      : "";

    const blindSpotDossierHtml =
      repBlind && repBlind.warning
        ? `
        <div class="eca-banner" style="margin-bottom:0.85rem;" role="note">
          <h3 style="margin:0 0 0.25rem;">${escapeHtml(repBlind.label || "Alerta de Ponto Cego Epistêmico")}</h3>
          <p style="margin:0 0 0.35rem;">${escapeHtml(repBlind.detail)}</p>
          <div class="chip-list" style="margin:0;">
            <span class="badge badge-danger">Vulnerabilidade oficial: ${escapeHtml(repBlind.official_vulnerability_markers)}</span>
            <span class="badge badge-gold">Sinais cívicos: ${escapeHtml(repBlind.signals_count)}</span>
            <span class="badge badge-muted">Piso estrutural ≥ ${escapeHtml(repBlind.structural_vulnerability_lower_bound ?? repBlind.chao2_total_lower_bound)} (${escapeHtml(repBlind.estimator_kind || "marcadores oficiais")}) · ${repMengLabel}</span>
          </div>
        </div>
      `
        : "";

    const fmtIdebAnchorBasis = (basis) => {
      switch (basis) {
        case "inep_municipal_target":
          return "Meta municipal INEP";
        case "pne_meta_7_national":
          return "PNE Meta 7 nacional";
        case "mixed_municipal_and_pne_meta_7":
          return "Mista municipal + PNE";
        default:
          return basis || "";
      }
    };

    const leontiefDossierHtml = repOi
      ? (() => {
          const ind = repOi.indicators || {};
          const worstLoa = ind.worst_loa_function || null;
          const solvency = repOi.fiscal_solvency || null;
          const lowStab = Array.isArray(ind.low_stability_flags) ? ind.low_stability_flags : [];
          const truncated = Array.isArray(repOi.truncated_sources) ? repOi.truncated_sources : [];
          const overlapped = Array.isArray(repOi.tied_or_overlapping_axes)
            ? repOi.tied_or_overlapping_axes
            : [];
          const breached = Array.isArray(repOi.independently_breached_axes)
            ? repOi.independently_breached_axes
            : [];
          const anchorLabel = fmtIdebAnchorBasis(ind.ideb_anchor_basis);
          return `
        <div class="section-block">
          <h3>Superfícies Não-Compensáveis (Dobra Leontief) &amp; Carga Estrutural</h3>
          <div class="chip-list" style="margin-top:0;margin-bottom:0.35rem;">
            <span class="badge ${outcomeBadgeClass(repOi)}">${escapeHtml(repOi.verdict_label)}</span>
            <span class="badge badge-muted">Codd: ${escapeHtml(repOi.audited_metrics_count ?? 0)} auditada(s) · ${escapeHtml(repOi.not_audited_sources_count ?? 0)} pendente(s)</span>
            ${repOi.critical_vital_alert ? `<span class="badge badge-danger">${formatMathHtml("Alerta Vital Crítico (S_vital)")}</span>` : ""}
            ${repOi.opacity_alert ? `<span class="badge badge-danger">Alerta de Opacidade (-${escapeHtml(repOi.opacity_penalty_pct)} p.p.)</span>` : ""}
            ${repOi.binding_axis_inconclusive ? `<span class="badge badge-gold">Eixo limitante inconclusivo (${escapeHtml(overlapped.join(", ") || "sobreposição")})</span>` : ""}
            ${breached.length ? `<span class="badge badge-danger">Pisos violados: ${escapeHtml(breached.join(", "))}</span>` : ""}
            ${anchorLabel ? `<span class="badge badge-muted">Âncora IDEB: ${escapeHtml(anchorLabel)}</span>` : ""}
            ${ind.loa_budget_basis === "dca_committed" ? `<span class="badge badge-gold">Pago / Empenhado (base DCA — LOA indisponível)</span>` : ""}
            ${truncated.length ? `<span class="badge badge-danger">Fonte(s) truncada(s): ${escapeHtml(truncated.join(", "))}</span>` : ""}
            ${repLoad ? `<span class="badge ${loadBadgeClass(repLoad.level)}">${escapeHtml(repLoad.label)} · ${formatMathHtml(`v_struct ${ppmToPctStr(repLoad.v_struct_ppm)} × v_op ${ppmToPctStr(repLoad.v_op_ppm)}`)}</span>` : ""}
          </div>
          <div class="item-meta u-text-muted" style="margin-bottom:0.5rem;">
            Taxa descritiva (não comparativa): <strong>${repOi.final_score_pct !== null && repOi.final_score_pct !== undefined ? `${escapeHtml(repOi.final_score_pct)}%` : "Não auditado"}</strong>
            ${ind.population_total != null ? ` · Pop.: ${escapeHtml(formatNumber(ind.population_total))}` : ""}
            ${ind.live_births_n != null ? ` · Nascidos vivos: ${escapeHtml(formatNumber(ind.live_births_n))}` : ""}
            ${` · Equipamentos CNES/Escolas: ${escapeHtml(formatNumber(ind.cnes_facilities_n ?? 0))}/${escapeHtml(formatNumber(ind.school_facilities_n ?? 0))}`}
          </div>
          <div class="axis-list">
            ${renderAxisBar("Eixo Vital (S_vital · Mortalidade, Saneamento & CNES)", repOi.s_vital_pct, repOi.binding_axis === "vital", "Não auditado")}
            ${renderAxisBar("Eixo Epistêmico (S_epi · IDEB, Alfabetização, Escolas & Proveniência)", repOi.s_epi_pct, repOi.binding_axis === "epistemic", "Não auditado")}
            ${renderAxisBar("Eixo Governança (S_gov · LOA, PNCP & Cultura pós-opacidade)", repOi.s_gov_pct, repOi.binding_axis === "governance", "Não auditado")}
          </div>
          ${
            worstLoa
              ? `<p class="item-meta" style="margin-top:0.35rem;">
                  Pior função LOA (${escapeHtml(worstLoa.code)}): <strong>${escapeHtml(worstLoa.execution_pct)}%</strong> ·
                  ${escapeHtml(worstLoa.budget_share_pct)}% da dotação (${worstLoa.is_material ? "material ≥ 5%" : "rubrica residual < 5% — não penaliza piso material"})
                </p>`
              : ""
          }
          ${
            lowStab.length
              ? `<p class="item-meta" style="margin-top:0.3rem;">
                  <span class="badge badge-gold">Baixa estabilidade estatística: ${escapeHtml(lowStab.join(", "))}</span>
                </p>`
              : ""
          }
          ${
            solvency && (solvency.capag_grade || solvency.transfers_plus_amendments_to_rcl_pct != null)
              ? `<div class="chip-list" style="margin-top:0.35rem;">
                  <span class="badge badge-primary">Nota CAPAG (${escapeHtml(solvency.capag_scale_kind || "ordinal")}): ${escapeHtml(solvency.capag_grade || "N/D")}</span>
                  ${solvency.capag_ind2_poupanca != null ? `<span class="badge badge-muted">Poupança Corrente: ${escapeHtml(formatNumber(solvency.capag_ind2_poupanca))}</span>` : ""}
                  ${solvency.capag_ind3_liquidez != null ? `<span class="badge badge-muted">Liquidez: ${escapeHtml(formatNumber(solvency.capag_ind3_liquidez))}</span>` : ""}
                  ${solvency.transfers_plus_amendments_to_rcl_pct != null ? `<span class="badge badge-muted">(Emendas+Transf.)/RCL: ${escapeHtml(formatNumber(solvency.transfers_plus_amendments_to_rcl_pct))}%</span>` : ""}
                  ${solvency.soft_budget_dependency_alert ? `<span class="badge badge-gold">Alerta: dependência orçamentária branda (DEC-040(b))</span>` : ""}
                </div>`
              : ""
          }
          ${repLoad?.explanation ? `<p class="item-meta" style="margin-top:0.4rem;">${escapeHtml(repLoad.explanation)}</p>` : ""}
        </div>
      `;
        })()
      : "";

    const trajPoints = Array.isArray(trajReport?.points) ? trajReport.points : [];
    let wasmTrajDiag = null;
    if (trajPoints.length >= 2) {
      wasmTrajDiag = await wasmDiagnoseTrajectory(
        trajPoints.map((pt) => ({
          s_epi: pt.s_epi_ppm ?? null,
          s_vital: pt.absorbed ? null : (pt.s_vital_ppm ?? null),
          s_gov: pt.s_gov_ppm ?? null,
          theta_basin: pt.theta_basin_ppm ?? null,
          absorbed: Boolean(pt.absorbed),
          reserve: pt.reserve_known ? (pt.reserve_i64 ?? 0) : 0
        }))
      );
    }
    const trajectoryDossierHtml = trajPoints.length
      ? (() => {
          const span = `${trajPoints[0].valid_year}..${trajPoints[trajPoints.length - 1].valid_year}`;
          const diagBadge =
            wasmTrajDiag && wasmTrajDiag.ok
              ? `<span class="badge ${wasmTrajDiag.verified_by === "wasm" ? "badge-success" : "badge-muted"}">WASM: ${escapeHtml(wasmTrajDiag.binding_axis || "None")}${wasmTrajDiag.absorbed ? ` · Absorvido passo ${escapeHtml(wasmTrajDiag.ruinStep ?? "?")}` : ""} (${escapeHtml(wasmTrajDiag.verified_by)})</span>`
              : trajPoints.length >= 2
                ? `<span class="badge badge-danger">Erro diagnóstico WASM (${escapeHtml(wasmTrajDiag?.error || "falha no contrato ABI")})</span>`
                : `<span class="badge badge-muted">Diagnóstico longitudinal WASM requer ≥ 2 anos reais (sem teatro de 1 passo)</span>`;
          const rows = trajPoints
            .map(
              (pt) => `
              <li class="item-row">
                <div class="item-head">
                  <strong>Ano ${escapeHtml(pt.valid_year)}</strong>
                  <span class="badge ${pt.absorbed ? "badge-danger" : "badge-primary"}">${pt.absorbed ? "Absorvido" : "Ativo"}</span>
                </div>
                <div class="item-meta">
                  ${formatMathHtml("S_epi:")} ${escapeHtml(ppmToPctStr(pt.s_epi_ppm))} ·
                  ${formatMathHtml("S_vital:")} ${escapeHtml(ppmToPctStr(pt.s_vital_ppm))} ·
                  ${formatMathHtml("S_gov:")} ${escapeHtml(ppmToPctStr(pt.s_gov_ppm))} ·
                  Θ<sub>basin</sub>: ${escapeHtml(ppmToPctStr(pt.theta_basin_ppm))} ·
                  Reserva: ${pt.reserve_known ? escapeHtml(formatNumber(pt.reserve_i64)) : "Desconhecida (Codd)"}
                </div>
                <div class="item-meta">
                  Bitemporal: ex_ante ${escapeHtml(ppmToPctStr(pt.bitemporal_ex_ante_ppm))} ·
                  kairos ${escapeHtml(ppmToPctStr(pt.bitemporal_kairos_ppm))} ·
                  ex_post ${escapeHtml(ppmToPctStr(pt.bitemporal_ex_post_ppm))} ·
                  responsabilidade ${escapeHtml(ppmToPctStr(pt.bitemporal_responsibility_ppm))}
                </div>
              </li>`
            )
            .join("");
          return `
            <details class="dossier-accordion">
              <summary class="dossier-accordion-summary">
                <span>Trajetória Bitemporal Multi-Ano (Lakehouse Ouro · ${escapeHtml(span)})</span>
                <span class="dossier-accordion-meta">${diagBadge}</span>
              </summary>
              <div class="dossier-accordion-body">
                <ul class="item-list">${rows}</ul>
              </div>
            </details>
          `;
        })()
      : "";

    const amendmentsHtml = amendFailed
      ? `<p class="error-state-msg">Falha ao consultar emendas parlamentares neste momento.</p>`
      : amendments.length > 0
        ? `<ul class="item-list">
            ${amendments
              .map(
                (am) => `
              <li class="item-row">
                <div class="item-head">
                  <strong>${escapeHtml(am.parliamentarian_name)}${am.party_acronym ? ` (${escapeHtml(am.party_acronym)})` : ""}</strong>
                  <span class="badge badge-primary">${escapeHtml(formatNumber(am.allocated_brl, "brl"))} · ${escapeHtml(am.fiscal_year)}</span>
                </div>
                <div class="item-meta">${escapeHtml(am.domain_label)} · ${escapeHtml(am.source_name)}</div>
                <div>${escapeHtml(am.purpose)}</div>
              </li>
            `
              )
              .join("")}
          </ul>`
        : `<p class="empty-state">Nenhuma emenda parlamentar federal (TransfereGov/MGI) vinculada a este município na base atual.</p>`;

    card.innerHTML = `
      <div class="item-head">
        <div>
          <h2 class="card-title" style="margin-bottom:0.15rem;">${escapeHtml(t.name)}</h2>
          <p class="card-subtitle" style="margin:0;">
            Nível: ${escapeHtml(TERRITORY_LEVEL_LABELS[t.level] || formatIndicatorLabel(t.level))} ${t.ibge_code ? `· IBGE ${escapeHtml(t.ibge_code)}` : ""}
          </p>
        </div>
        <button type="button" class="btn btn-primary btn-sm js-new-signal-territory" data-territory-id="${escapeHtml(t.id)}">
          Enviar ${escapeHtml(sigTerm.singular)} aqui
        </button>
      </div>
      ${
        dossier.data_resolution_note
          ? `<div class="chip-list" style="margin:0.35rem 0 0.5rem;">
              <span class="badge badge-gold">Resolução de dados: ${escapeHtml(dossier.data_resolution_note)}</span>
            </div>`
          : ""
      }

      ${level1DossierHtml}

      <div class="section-block">
        <h3>Indicadores Socioeconômicos &amp; Resultados (IBGE / INEP / SIM${indicatorsWindowLabel ? ` · Janela real: ${escapeHtml(indicatorsWindowLabel)}` : ""})</h3>
        ${indicatorsHtml}
      </div>

      ${blindSpotDossierHtml}
      ${leontiefDossierHtml}
      ${trajectoryDossierHtml}

      <details class="dossier-accordion">
        <summary class="dossier-accordion-summary">
          <span>Proveniência Oficial dos 6 Eixos (Zero Dado Sintético)</span>
          <span class="dossier-accordion-meta">
            ${
              provenance
                ? `<span class="badge ${provenance.entity_omissions_verified > 0 ? "badge-danger" : "badge-success"}">${escapeHtml(provenance.ingested_sources)} ingeridas</span>`
                : `<span class="badge badge-muted">Auditoria</span>`
            }
          </span>
        </summary>
        <div class="dossier-accordion-body">
          ${provenanceHtml}
        </div>
      </details>

      <details class="dossier-accordion">
        <summary class="dossier-accordion-summary">
          <span>Emendas Parlamentares Reais — TransfereGov/MGI</span>
          <span class="dossier-accordion-meta">
            <span class="badge ${amendments.length > 0 ? "badge-primary" : "badge-muted"}">${escapeHtml(amendments.length)}</span>
          </span>
        </summary>
        <div class="dossier-accordion-body">
          ${amendmentsHtml}
        </div>
      </details>

      <details class="dossier-accordion">
        <summary class="dossier-accordion-summary">
          <span>Rede Pública e Comunitária</span>
          <span class="dossier-accordion-meta">
            <span class="badge ${(dossier.facilities || []).length > 0 ? "badge-primary" : "badge-muted"}">${escapeHtml((dossier.facilities || []).length)}</span>
          </span>
        </summary>
        <div class="dossier-accordion-body">
          ${facSummaryHtml}
          ${facilitiesHtml}
        </div>
      </details>

      <details class="dossier-accordion">
        <summary class="dossier-accordion-summary">
          <span>Conselho Tutelar &amp; Autoridades Responsáveis</span>
          <span class="dossier-accordion-meta">
            <span class="badge ${(dossier.authorities || []).length > 0 ? "badge-primary" : "badge-muted"}">${escapeHtml((dossier.authorities || []).length)}</span>
          </span>
        </summary>
        <div class="dossier-accordion-body">
          ${authoritiesHtml}
        </div>
      </details>

      <details class="dossier-accordion">
        <summary class="dossier-accordion-summary">
          <span>Organizações Populares Locais</span>
          <span class="dossier-accordion-meta">
            <span class="badge ${(dossier.community_orgs || []).length > 0 ? "badge-primary" : "badge-muted"}">${escapeHtml((dossier.community_orgs || []).length)}</span>
          </span>
        </summary>
        <div class="dossier-accordion-body">
          ${orgsHtml}
        </div>
      </details>

      <details class="dossier-accordion"${(dossier.signals || []).length > 0 ? " open" : ""}>
        <summary class="dossier-accordion-summary">
          <span>${escapeHtml(sigTerm.Plural)} ${escapeHtml(sigTerm.Comunitarios)} no Território</span>
          <span class="dossier-accordion-meta">
            ${Number(dossier.flagged_anomaly_count || 0) > 0 ? `<span class="badge badge-gold">${escapeHtml(dossier.flagged_anomaly_count)} anomalia(s) em quarentena</span> ` : ""}
            <span class="badge ${(dossier.signals || []).length > 0 ? "badge-accent" : "badge-muted"}">${escapeHtml((dossier.signals || []).length)}</span>
          </span>
        </summary>
        <div class="dossier-accordion-body">
          ${signalsHtml}
          <p class="item-meta" role="note" style="margin-top:0.5rem;">
            Nota de exclusão de quadro (DEC-033): ausência de relato digital não significa ausência de demanda em áreas com menor conectividade.
          </p>
        </div>
      </details>
    `;

    renderCityHeroStage(dossier, provenance);
    loadCityWiki(state.activeMunicipality, dossier, provenance, territoryRep);

    card.querySelector(".js-new-signal-territory")?.addEventListener("click", (ev) => {
      const tid = ev.currentTarget.dataset.territoryId;
      nav.prefillSignalForm({ territoryId: tid });
      nav.switchTab("sinal");
    });

    card.querySelectorAll(".js-report-facility").forEach((btn) => {
      btn.addEventListener("click", () => {
        nav.prefillSignalForm({
          territoryId: btn.dataset.territoryId,
          facilityId: btn.dataset.facilityId,
          domainCode: btn.dataset.domain
        });
        nav.switchTab("sinal");
      });
    });

    card.querySelectorAll(".js-open-signal").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedSignalId = btn.dataset.signalId;
        nav.switchTab("curadoria", { subtab: "sinais" });
        nav.loadSignalDetail(state.selectedSignalId, { scrollIntoViewOnMobile: true });
      });
    });
  } catch (err) {
    if (err?.kind === "aborted") return;
    renderErrorState(card, {
      title: "Erro ao carregar dossiê territorial",
      message: err.message,
      kind: err?.kind || "",
      onRetry: () => loadTerritoryDossier(territoryId)
    });
    if (state.activeMunicipality) {
      loadCityWiki(state.activeMunicipality, null, null, null);
    }
  }
}

export function populateTerritorySelects() {
  const mun = state.activeMunicipality;
  const munLabel = mun ? `${mun.name}/${mun.uf}` : "Município";
  const granular = getGranularDivisions();
  const rpaById = new Map(state.rpas.map((r) => [r.id, r]));

  const buildOptions = (includeAll) => {
    const parts = [];
    if (includeAll) {
      parts.push(`<option value="">Todos os territórios de ${escapeHtml(munLabel)}</option>`);
    } else {
      parts.push(`<option value="">Selecione o território (${escapeHtml(munLabel)})…</option>`);
    }
    if (mun) {
      parts.push(
        `<optgroup label="Município">` +
          `<option value="${escapeHtml(mun.id)}">${escapeHtml(mun.name)} (${escapeHtml(mun.uf)}) — Município inteiro</option>` +
          `</optgroup>`
      );
    }
    if (state.rpas.length) {
      parts.push(
        `<optgroup label="Regiões / Distritos">` +
          state.rpas
            .map((r) => `<option value="${escapeHtml(r.id)}">${escapeHtml(r.name)}</option>`)
            .join("") +
          `</optgroup>`
      );
    }
    if (granular.length) {
      const urban = granular.filter((d) => !isRuralTerritory(d));
      const rural = granular.filter(isRuralTerritory);
      const formatDivOpt = (d) => {
        const pid = resolveParentRpaId(d, state.rpas, granular);
        const parentName = pid ? rpaById.get(pid)?.name : null;
        const suffix = parentName ? ` (${parentName})` : "";
        return `<option value="${escapeHtml(d.id)}">${escapeHtml(d.name)}${escapeHtml(suffix)}</option>`;
      };
      if (urban.length) {
        const urbanLabel =
          urban[0]?.level === "census_tract"
            ? "Setores Urbanos de"
            : "Bairros Urbanos de";
        parts.push(
          `<optgroup label="${urbanLabel} ${escapeHtml(mun ? mun.name : "Município")}">` +
            urban.map(formatDivOpt).join("") +
            `</optgroup>`
        );
      }
      if (rural.length) {
        parts.push(
          `<optgroup label="Zona Rural · Povoados e Setores">` +
            rural.map(formatDivOpt).join("") +
            `</optgroup>`
        );
      }
    }
    return parts.join("");
  };

  const sigTerr = $("#signal-territory");
  if (sigTerr) sigTerr.innerHTML = buildOptions(false);

  const filterTerr = $("#filter-territory");
  if (filterTerr) filterTerr.innerHTML = buildOptions(true);

  const regTerr = $("#reg-territory");
  if (regTerr) regTerr.innerHTML = buildOptions(false);

  const editTerr = $("#edit-territory");
  if (editTerr) editTerr.innerHTML = buildOptions(false);

  const govbrTerr = $("#govbr-complete-territory");
  if (govbrTerr) govbrTerr.innerHTML = buildOptions(false);

  const stayTerr = $("#stay-territory");
  if (stayTerr) stayTerr.innerHTML = buildOptions(false);

  const vaultTerr = $("#vault-territory");
  if (vaultTerr) {
    const opts = buildOptions(false).replace(
      /<option value="">[^<]*<\/option>/,
      `<option value="">Nenhum território específico (opcional)</option>`
    );
    vaultTerr.innerHTML = opts;
  }

  if (state.citizen) {
    nav.syncEditProfileForm?.();
  }
}

export function populateDomainSelect() {
  const select = $("#signal-domain");
  if (!select) return;
  select.innerHTML =
    `<option value="">Selecione o tema / macrocampo…</option>` +
    state.domains
      .map(
        (d) =>
          `<option value="${escapeHtml(d.code)}">${escapeHtml(d.popular_label)} (LOA ${escapeHtml(d.loa_function_code)})</option>`
      )
      .join("");
}

function formatCompactPop(pop) {
  if (pop === null || pop === undefined || pop <= 0) return "";
  if (pop >= 1_000_000) {
    return `${(pop / 1_000_000).toLocaleString("pt-BR", { minimumFractionDigits: 1, maximumFractionDigits: 1 })} mi`;
  }
  if (pop >= 1_000) {
    return `${Math.round(pop / 1_000).toLocaleString("pt-BR")} mil`;
  }
  return formatNumber(pop, 0);
}

export function renderActiveCitiesChips() {
  const container = $("#active-cities-chips");
  if (!container) return;
  const heading = $("#active-cities-heading");
  if (!state.municipalities.length) {
    if (heading) heading.innerHTML = `<strong>Municípios ativos nesta instância:</strong>`;
    container.innerHTML = `<span class="badge badge-muted">Nenhum município ativo ainda.</span>`;
    return;
  }
  const sorted = [...state.municipalities].sort(
    (a, b) =>
      (b.population ?? -1) - (a.population ?? -1) ||
      String(a.name || "").localeCompare(String(b.name || ""), "pt-BR")
  );
  const topSorted = sorted.slice(0, 12);
  if (heading) {
    heading.innerHTML = `<strong>Municípios em destaque (top ${topSorted.length} de ${sorted.length} ativos · use a busca abaixo para todos os 5.571):</strong>`;
  }
  container.innerHTML = topSorted
    .map((m) => {
      const active = state.activeMunicipality?.id === m.id;
      const compactPop = formatCompactPop(m.population);
      const titlePop = m.population ? ` — ${formatNumber(m.population, 0)} hab.` : "";
      return `
        <button type="button" class="chip ${active ? "active" : ""}" data-city-id="${escapeHtml(m.id)}" title="${escapeHtml(m.name)}/${escapeHtml(m.uf)}${escapeHtml(titlePop)}">
          ${escapeHtml(m.name)}/${escapeHtml(m.uf)}${compactPop ? ` <span class="chip-pop">${escapeHtml(compactPop)}</span>` : ""}
        </button>
      `;
    })
    .join("");
  container.querySelectorAll("button[data-city-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const cityId = btn.dataset.cityId;
      const targetMun = state.municipalities.find((m) => m.id === cityId);
      const loadingLabel = targetMun
        ? `Carregando ${targetMun.name}/${targetMun.uf}…`
        : "Carregando dados do território…";
      window.sessionStorage.setItem("capiba_manual_city", "1");
      closeModalDialog($("#city-drawer"));
      beginAppLoading(loadingLabel);
      try {
        await selectActiveMunicipality(cityId);
      } finally {
        endAppLoading();
      }
    });
  });
}

export async function searchNationalCities() {
  const listEl = $("#city-search-results");
  if (!listEl) return;
  const q = $("#city-search-input")?.value.trim() || "";
  const uf = $("#city-uf-select")?.value || "";
  const params = new URLSearchParams({ limit: "30" });
  if (q) params.set("q", q);
  if (uf) params.set("uf", uf);

  renderSkeletonRows(listEl, 3, true);
  try {
    const items = await apiRequest(`/api/municipalities/search?${params.toString()}`, {
      signal: createSlotSignal("city-search")
    });
    if (!items.length) {
      listEl.innerHTML = `<li class="empty-state">Nenhuma cidade encontrada para "${escapeHtml(q || uf)}".</li>`;
      return;
    }
    listEl.innerHTML = items
      .map((c) => {
        const isActive = Boolean(c.active_territory_id);
        const popLabel = c.population != null ? `${formatNumber(c.population, 0)} hab. · ` : "";
        return `
          <li class="item-row">
            <div class="item-head">
              <div>
                <strong>${escapeHtml(c.name)} / ${escapeHtml(c.uf)}</strong>
                <div class="item-meta">${escapeHtml(popLabel)}${escapeHtml(c.state_name)} · ${escapeHtml(c.region_name)} · IBGE ${escapeHtml(c.ibge_code)}</div>
              </div>
              <button
                type="button"
                class="btn ${isActive ? "btn-secondary" : "btn-primary"} btn-sm"
                data-activate-ibge="${escapeHtml(c.ibge_code)}"
                data-activate-name="${escapeHtml(c.name)}"
                data-activate-uf="${escapeHtml(c.uf)}"
                data-active-id="${escapeHtml(c.active_territory_id || "")}"
              >
                ${isActive ? "Abrir cidade" : "Ativar cidade"}
              </button>
            </div>
          </li>
        `;
      })
      .join("");

    listEl.querySelectorAll("button[data-activate-ibge]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const activeId = btn.dataset.activeId || "";
        const cityName = btn.dataset.activateName || "";
        const cityUf = btn.dataset.activateUf || "";
        const cityLabel = cityName && cityUf ? `${cityName}/${cityUf}` : cityName || "cidade";
        if (activeId) {
          btn.disabled = true;
          btn.textContent = "Abrindo…";
          window.sessionStorage.setItem("capiba_manual_city", "1");
          closeModalDialog($("#city-drawer"));
          beginAppLoading(`Carregando ${cityLabel}…`);
          try {
            if (!state.municipalities.some((m) => m.id === activeId)) {
              state.municipalities = await apiRequest("/api/municipalities");
              renderActiveCitiesChips();
            }
            await selectActiveMunicipality(activeId);
            showToast(`${cityLabel} aberto no Capiba.`);
          } catch (err) {
            showToast(`Erro ao abrir cidade: ${err.message}`);
            btn.disabled = false;
            btn.textContent = "Abrir cidade";
          } finally {
            endAppLoading();
          }
          return;
        }

        if (!state.citizen) {
          showToast("Entre com seu CPF único para ativar um novo município.");
          nav.openAuthDrawer("login");
          return;
        }

        btn.disabled = true;
        btn.textContent = "Ativando…";
        closeModalDialog($("#city-drawer"));
        beginAppLoading(`Ativando e carregando ${cityLabel}…`);
        try {
          const rep = await apiRequest("/api/municipalities/activate", {
            method: "POST",
            body: {
              ibge_code: btn.dataset.activateIbge,
              name: cityName,
              uf: cityUf
            }
          });
          showToast(`${rep.name}/${rep.uf} pronto no Capiba!`);
          window.sessionStorage.setItem("capiba_manual_city", "1");
          state.municipalities = await apiRequest("/api/municipalities");
          renderActiveCitiesChips();
          await selectActiveMunicipality(rep.territory_id);
        } catch (err) {
          showToast(`Erro ao ativar cidade: ${err.message}`);
          btn.disabled = false;
          btn.textContent = "Tentar novamente";
        } finally {
          endAppLoading();
        }
      });
    });
  } catch (err) {
    if (err?.kind === "aborted") return;
    renderErrorState(listEl, {
      title: "Erro ao buscar cidades",
      message: err.message,
      kind: err?.kind || "",
      asListItem: true,
      onRetry: searchNationalCities
    });
  }
}

export async function selectActiveMunicipality(municipalityId, preferredTerritoryId = null) {
  const mun = state.municipalities.find((m) => m.id === municipalityId) || state.municipalities[0];
  if (!mun) return;
  state.activeMunicipality = mun;
  state.loadedTabs = {};
  const onboardingModal = $("#onboarding-modal");
  const previewUf =
    isModalDialogOpen(onboardingModal) ? $("#onboarding-uf-select")?.value : "";
  if (!previewUf) {
    applyUfTheme(mun.uf);
  }
  beginAppLoading(`Carregando ${mun.name}/${mun.uf}…`);
  try {
    document.title = `Capiba · ${mun.name}/${mun.uf} — Comuns de Contrapoder Cívico`;
    window.localStorage.setItem("capiba_active_municipality", mun.id);

    const titleEl = $("#brand-city-title");
    if (titleEl) titleEl.textContent = `Capiba · ${mun.name}/${mun.uf}`;
    const dockToggle = $("#service-dock-toggle");
    if (dockToggle) {
      const label = `Capiba · ${mun.name}/${mun.uf} — Serviços`;
      dockToggle.setAttribute("aria-label", `Abrir serviços de ${mun.name}/${mun.uf}`);
      dockToggle.setAttribute("title", label);
    }
    const headerCityTxt = $("#header-city-text");
    if (headerCityTxt) headerCityTxt.textContent = `${mun.name}/${mun.uf} ▾`;
    const topbarCityLabel = $("#topbar-city-label");
    if (topbarCityLabel) topbarCityLabel.textContent = `${mun.name}/${mun.uf}`;
    const recifeOpt = $("#opt-conecta-recife-156");
    if (recifeOpt) {
      recifeOpt.hidden = mun.id !== "br-pe-recife";
      if (recifeOpt.hidden && $("#signal-ext-channel")?.value === "conecta_recife_156") {
        $("#signal-ext-channel").value = "ouvidoria_156";
      }
    }
    const mapTitle = $("#map-card-title");
    if (mapTitle) mapTitle.textContent = `Mapa de ${mun.name}/${mun.uf}`;

    const [rpasRes, nbRes, tractsRes, orgsRes, geoRes, refFacRes] = await Promise.allSettled([
      apiRequest(`/api/territories?root_id=${encodeURIComponent(mun.id)}&level=rpa_or_district`),
      apiRequest(`/api/territories?root_id=${encodeURIComponent(mun.id)}&level=neighborhood`),
      apiRequest(`/api/territories?root_id=${encodeURIComponent(mun.id)}&level=census_tract`),
      apiRequest(`/api/community-orgs?territory_id=${encodeURIComponent(mun.id)}&verified_only=true`),
      apiRequest(`/api/territories/${encodeURIComponent(mun.id)}/geojson`),
      apiRequest(`/api/facilities?territory_id=${encodeURIComponent(mun.id)}&facility_type=cras`)
    ]);

    state.rpas = rpasRes.status === "fulfilled" ? rpasRes.value : [];
    state.neighborhoods = nbRes.status === "fulfilled" ? nbRes.value : [];
    state.censusTracts =
      tractsRes.status === "fulfilled" && Array.isArray(tractsRes.value) ? tractsRes.value : [];
    state.verifiedOrgs = orgsRes.status === "fulfilled" ? orgsRes.value : [];
    state.geoJson = geoRes.status === "fulfilled" ? geoRes.value : null;
    updateHeroCitySilhouette(mun, state.geoJson);

    if (
      state.geoJson?.territories_updated === true ||
      ((state.geoJson?.layers?.rural?.length || 0) > 0 && state.censusTracts.length === 0)
    ) {
      const [rpas2Res, nb2Res, tracts2Res] = await Promise.allSettled([
        apiRequest(`/api/territories?root_id=${encodeURIComponent(mun.id)}&level=rpa_or_district`),
        apiRequest(`/api/territories?root_id=${encodeURIComponent(mun.id)}&level=neighborhood`),
        apiRequest(`/api/territories?root_id=${encodeURIComponent(mun.id)}&level=census_tract`)
      ]);
      if (rpas2Res.status === "fulfilled" && Array.isArray(rpas2Res.value)) {
        state.rpas = rpas2Res.value;
      }
      if (nb2Res.status === "fulfilled" && Array.isArray(nb2Res.value)) {
        state.neighborhoods = nb2Res.value;
      }
      if (tracts2Res.status === "fulfilled" && Array.isArray(tracts2Res.value)) {
        state.censusTracts = tracts2Res.value;
      }
    }

    state.mapLayerMode = "auto";
    state.mapZoom = 1;
    state.mapPanX = 0;
    state.mapPanY = 0;
    renderCityHeroStage();

    const refOptions =
      refFacRes.status === "fulfilled" && Array.isArray(refFacRes.value)
        ? `<option value="">Nenhum equipamento específico</option>` +
          refFacRes.value
            .map((f) => `<option value="${escapeHtml(f.id)}">${escapeHtml(f.name)}</option>`)
            .join("")
        : null;
    if (refOptions) {
      const refFacSel = $("#reg-ref-facility");
      if (refFacSel) refFacSel.innerHTML = refOptions;
      const govbrRefFacSel = $("#govbr-complete-ref-facility");
      if (govbrRefFacSel) govbrRefFacSel.innerHTML = refOptions;
      const editRefFacSel = $("#edit-ref-facility");
      if (editRefFacSel) {
        editRefFacSel.innerHTML = refOptions;
        if (state.citizen?.reference_facility_id) {
          editRefFacSel.value = state.citizen.reference_facility_id;
        }
      }
    }

    syncBairroSelectOptions();
    populateTerritorySelects();
    renderActiveCitiesChips();
    renderRpaChips();
    renderRpaSvgMap();

    const isUserLocationCity =
      Boolean(state.detectedLocationCityId) && state.detectedLocationCityId === mun.id;
    const locationPreferredId =
      preferredTerritoryId || (isUserLocationCity ? state.detectedLocationTerritoryId : null);
    const granularAll = getGranularDivisions();
    const hasValidLocationTarget =
      Boolean(locationPreferredId) &&
      (state.rpas.some((r) => r.id === locationPreferredId) ||
        granularAll.some((n) => n.id === locationPreferredId));
    const initialTarget = hasValidLocationTarget ? locationPreferredId : mun.id;
    await selectRpa(initialTarget);
    const sigTerr = $("#signal-territory");
    if (sigTerr) {
      sigTerr.value = initialTarget;
      await nav.populateSignalFacilities(initialTarget);
    }
    nav.refreshAlgedonicNotifications();
    if (!$("#panel-reputacao")?.hidden) {
      nav.switchRepSubtab(state.activeRepSubtab || "vitrine", { updateHash: false });
    }
    if (!$("#panel-curadoria")?.hidden) {
      nav.switchCurSubtab(state.activeCurSubtab || "sinais", { updateHash: false });
    }
  } finally {
    endAppLoading();
  }
}

export function autoDetectHomeCityFromLocation({
  silent = true,
  statusSelector = "#city-gps-status",
  onDetected = null,
  onFailed = null
} = {}) {
  const statusEl = $(statusSelector);
  if (!navigator.geolocation) {
    const msg = "Este navegador não suporta geolocalização. Escolha estado e cidade manualmente.";
    if (!silent && statusEl) {
      statusEl.textContent = msg;
    }
    if (onFailed) onFailed(msg);
    return;
  }

  if (!silent && statusEl) {
    statusEl.textContent = "Detectando sua cidade pela localização do dispositivo…";
  }

  navigator.geolocation.getCurrentPosition(
    async (pos) => {
      const lat = pos.coords.latitude;
      const lon = pos.coords.longitude;
      const accuracy_m = pos.coords.accuracy;
      state.deviceLocation = { lat, lon, accuracy_m };
      if (!silent) {
        beginAppLoading("Detectando e carregando sua cidade…");
      }
      try {
        const res = await apiRequest("/api/location/auto-city", {
          method: "POST",
          body: { lat, lon, accuracy_m }
        });
        if (res.detected && res.municipality_id) {
          state.detectedLocationCityId = res.municipality_id;
          state.detectedLocationTerritoryId = res.preferred_territory_id || null;
          if (res.uf) applyUfTheme(res.uf);
          state.municipalities = await apiRequest("/api/municipalities");
          const changedCity = state.activeMunicipality?.id !== res.municipality_id;
          const changedSub = Boolean(
            res.preferred_territory_id && state.selectedTerritoryId !== res.preferred_territory_id
          );
          if (!silent && $("#city-drawer")) closeModalDialog($("#city-drawer"));
          if (changedCity || changedSub) {
            await selectActiveMunicipality(res.municipality_id, res.preferred_territory_id);
          } else {
            renderActiveCitiesChips();
          }
          const label = res.uf ? `${res.municipality_name}/${res.uf}` : res.municipality_name;
          const msg = res.auto_activated
            ? `Cidade detectada e ativada: ${label} (GPS não armazenado).`
            : `Localização detectada: ${label} (GPS não armazenado).`;
          if (statusEl) statusEl.textContent = msg;
          if (!silent || changedCity) showToast(msg);
          if (onDetected) onDetected(res);
        } else if (!silent) {
          const msg = res.detail || "Não foi possível identificar sua cidade automaticamente.";
          if (statusEl) statusEl.textContent = msg;
          showToast(msg);
          if (onFailed) onFailed(msg);
        }
      } catch (err) {
        const msg = `Erro ao detectar cidade: ${err.message}`;
        if (!silent && statusEl) {
          statusEl.textContent = msg;
        }
        if (onFailed) onFailed(msg);
      } finally {
        if (!silent) {
          endAppLoading();
        }
      }
    },
    (geoErr) => {
      const msg = `Não foi possível obter sua localização (${geoErr.message}). Escolha estado e cidade manualmente.`;
      if (!silent) {
        if (statusEl) statusEl.textContent = msg;
        showToast(msg);
      }
      if (onFailed) onFailed(msg);
    },
    { enableHighAccuracy: false, timeout: 8000, maximumAge: 300000 }
  );
}

export function populateOnboardingUfSelect() {
  const ufSel = $("#onboarding-uf-select");
  if (!ufSel || !state.states.length) return;
  const current = ufSel.value;
  ufSel.innerHTML =
    `<option value="">Escolha um estado…</option>` +
    state.states
      .map((s) => `<option value="${escapeHtml(s.uf)}">${escapeHtml(s.uf)} — ${escapeHtml(s.name)}</option>`)
      .join("");
  if (current) ufSel.value = current;
}

export function openOnboardingModal() {
  populateOnboardingUfSelect();
  closeModalDialog($("#city-drawer"));
  closeModalDialog($("#auth-drawer"));
  openModalDialog($("#onboarding-modal"), "#btn-onboarding-gps");
}

let onboardingFetchSeq = 0;

function normalizeFold(s) {
  return String(s || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim();
}

function renderOnboardingCityOptions(citySel, confirmBtn, uf, items, isPartial = false) {
  const previousVal = citySel.value;
  if (!items.length) {
    citySel.innerHTML = isPartial
      ? `<option value="">Buscando municípios de ${escapeHtml(uf)}…</option>`
      : `<option value="">Nenhuma cidade encontrada em ${escapeHtml(uf)}</option>`;
    citySel.disabled = isPartial;
    if (confirmBtn) confirmBtn.disabled = true;
    return;
  }

  const labelSuffix = isPartial ? " (carregando todas…)" : "";
  citySel.innerHTML =
    `<option value="">Selecione uma cidade de ${escapeHtml(uf)} (${escapeHtml(items.length)}${labelSuffix})…</option>` +
    items
      .map((c) => {
        const pop = c.population != null ? ` · ${formatNumber(c.population, 0)} hab.` : "";
        return `<option value="${escapeHtml(c.ibge_code)}" data-name="${escapeHtml(c.name)}" data-uf="${escapeHtml(c.uf)}" data-active-id="${escapeHtml(c.active_territory_id || "")}">${escapeHtml(c.name)}${escapeHtml(pop)}</option>`;
      })
      .join("");
  if (previousVal && items.some((c) => String(c.ibge_code) === previousVal)) {
    citySel.value = previousVal;
  }
  citySel.disabled = false;
  if (confirmBtn) confirmBtn.disabled = !citySel.value;
}

async function loadOnboardingCitiesForUf(uf, filterQuery = "") {
  const citySel = $("#onboarding-city-select");
  const confirmBtn = $("#btn-onboarding-confirm");
  if (!citySel) return;
  const seq = ++onboardingFetchSeq;
  if (!uf) {
    citySel.disabled = true;
    citySel.innerHTML = `<option value="">Selecione um estado acima primeiro…</option>`;
    if (confirmBtn) confirmBtn.disabled = true;
    return;
  }

  const normQ = normalizeFold(filterQuery);
  const localMatches = state.municipalities
    .filter((m) => m.uf === uf && m.ibge_code && (!normQ || normalizeFold(m.name).includes(normQ)))
    .map((m) => ({
      ibge_code: m.ibge_code,
      name: m.name,
      uf: m.uf,
      population: m.population,
      active_territory_id: m.id
    }));

  if (localMatches.length > 0) {
    renderOnboardingCityOptions(citySel, confirmBtn, uf, localMatches, true);
  } else {
    citySel.disabled = true;
    citySel.innerHTML = `<option value="">Carregando municípios de ${escapeHtml(uf)}…</option>`;
    if (confirmBtn) confirmBtn.disabled = true;
  }

  try {
    const params = new URLSearchParams({ uf, limit: "1000" });
    if (filterQuery.trim()) params.set("q", filterQuery.trim());
    const items = await apiRequest(`/api/municipalities/search?${params.toString()}`);
    if (seq !== onboardingFetchSeq) return;
    renderOnboardingCityOptions(citySel, confirmBtn, uf, items, false);
  } catch (err) {
    if (seq !== onboardingFetchSeq) return;
    if (localMatches.length > 0) {
      renderOnboardingCityOptions(citySel, confirmBtn, uf, localMatches, false);
    } else {
      citySel.innerHTML = `<option value="">Erro ao carregar cidades: ${escapeHtml(err.message)}</option>`;
    }
  }
}

export function detectDeviceLocation(targetSelectSelector, statusElSelector = null) {
  const statusEl = statusElSelector ? $(statusElSelector) : null;
  if (!("geolocation" in navigator)) {
    showToast("Este navegador não suporta geolocalização (GPS).");
    return;
  }
  if (statusEl) statusEl.textContent = "Obtendo localização do dispositivo…";
  navigator.geolocation.getCurrentPosition(
    async (pos) => {
      const lat = pos.coords.latitude;
      const lon = pos.coords.longitude;
      const accuracy_m = pos.coords.accuracy;
      state.deviceLocation = { lat, lon, accuracy_m };
      try {
        const res = await apiRequest("/api/location/resolve", {
          method: "POST",
          body: { lat, lon, accuracy_m }
        });
        const detected = res.nearest_neighborhood || res.nearest_rpa || res.nearest_municipality;
        if ((res.within_supported_area || res.within_recife) && detected) {
          const sel = $(targetSelectSelector);
          if (sel) {
            sel.value = detected.id;
            sel.dispatchEvent(new Event("change"));
          }
          const parentInfo =
            res.nearest_rpa && detected.id !== res.nearest_rpa.id
              ? ` (${res.nearest_rpa.name})`
              : res.nearest_municipality && detected.id !== res.nearest_municipality.id
                ? ` (${res.nearest_municipality.name})`
                : "";
          const msg = `GPS verificado: ${detected.name}${parentInfo} · coordenadas não armazenadas.`;
          if (statusEl) statusEl.textContent = msg;
          showToast(msg);
        } else {
          const msg =
            "Dispositivo fora dos municípios ativos (ative sua cidade no topo ou declare estadia temporária; GPS nunca armazenado).";
          if (statusEl) statusEl.textContent = msg;
          showToast(msg);
        }
      } catch (err) {
        if (statusEl) statusEl.textContent = `Erro ao resolver região: ${err.message}`;
      }
    },
    (geoErr) => {
      const msg = `Não foi possível obter GPS (${geoErr.message}). Você pode selecionar o território manualmente.`;
      if (statusEl) statusEl.textContent = msg;
      showToast(msg);
    },
    { enableHighAccuracy: false, timeout: 8000, maximumAge: 60000 }
  );
}

export function bindTerritoryEvents() {
  $("#header-city-btn")?.addEventListener("click", () => {
    closeModalDialog($("#auth-drawer"));
    const drawer = $("#city-drawer");
    if (drawer) {
      openModalDialog(drawer, "#city-search-input");
      searchNationalCities();
    }
  });
  $("#hero-btn-city")?.addEventListener("click", () => {
    closeModalDialog($("#auth-drawer"));
    const drawer = $("#city-drawer");
    if (drawer) {
      openModalDialog(drawer, "#city-search-input");
      searchNationalCities();
    }
  });
  $("#hero-btn-signal")?.addEventListener("click", () => {
    const tid = state.selectedTerritoryId || state.activeMunicipality?.id || "";
    nav.prefillSignalForm({ territoryId: tid });
    nav.switchTab("sinal");
  });
  $("#btn-close-city")?.addEventListener("click", () => {
    closeModalDialog($("#city-drawer"));
  });

  const dismissOnboardingModal = () => {
    closeModalDialog($("#onboarding-modal"));
    try {
      window.localStorage.setItem("capiba_onboarding_done", "manual");
    } catch {
      // Storage opcional
    }
    if (state.activeMunicipality?.uf) {
      applyUfTheme(state.activeMunicipality.uf);
    }
  };

  $("#btn-close-onboarding")?.addEventListener("click", dismissOnboardingModal);
  $("#btn-onboarding-skip")?.addEventListener("click", dismissOnboardingModal);

  $("#btn-onboarding-gps")?.addEventListener("click", () => {
    const gpsBtn = $("#btn-onboarding-gps");
    if (gpsBtn) gpsBtn.disabled = true;
    const gpsStatus = $("#onboarding-gps-status");
    if (gpsStatus) gpsStatus.textContent = "Solicitando permissão de localização ao navegador…";
    window.sessionStorage.removeItem("capiba_manual_city");
    autoDetectHomeCityFromLocation({
      silent: false,
      statusSelector: "#onboarding-gps-status",
      onDetected: () => {
        try {
          window.localStorage.setItem("capiba_onboarding_done", "gps");
        } catch {
          // Storage opcional
        }
        closeModalDialog($("#onboarding-modal"));
        if (gpsBtn) gpsBtn.disabled = false;
      },
      onFailed: () => {
        if (gpsBtn) gpsBtn.disabled = false;
      }
    });
  });

  let onboardingFilterTimer = null;
  $("#onboarding-uf-select")?.addEventListener("change", (ev) => {
    const uf = ev.target.value;
    const filterInput = $("#onboarding-city-filter");
    if (filterInput) {
      filterInput.value = "";
      filterInput.disabled = !uf;
    }
    if (uf) {
      applyUfTheme(uf);
    } else if (state.activeMunicipality?.uf) {
      applyUfTheme(state.activeMunicipality.uf);
    }
    loadOnboardingCitiesForUf(uf, "");
  });

  $("#onboarding-city-filter")?.addEventListener("input", (ev) => {
    const uf = $("#onboarding-uf-select")?.value || "";
    const q = ev.target.value || "";
    window.clearTimeout(onboardingFilterTimer);
    onboardingFilterTimer = window.setTimeout(() => {
      if (uf) loadOnboardingCitiesForUf(uf, q);
    }, 180);
  });

  $("#onboarding-city-select")?.addEventListener("change", (ev) => {
    const confirmBtn = $("#btn-onboarding-confirm");
    if (confirmBtn) confirmBtn.disabled = !ev.target.value;
  });

  $("#onboarding-manual-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const citySel = $("#onboarding-city-select");
    const confirmBtn = $("#btn-onboarding-confirm");
    const opt = citySel?.selectedOptions?.[0];
    if (!opt || !opt.value) return;

    const ibgeCode = opt.value;
    const name = opt.dataset.name || "";
    const uf = opt.dataset.uf || "";
    let targetTerritoryId = opt.dataset.activeId || "";

    if (!targetTerritoryId && !state.citizen) {
      closeModalDialog($("#onboarding-modal"));
      showToast(
        "Entre com seu CPF único para ativar um novo município (ou escolha uma cidade já ativa para navegar sem login)."
      );
      nav.openAuthDrawer("login");
      return;
    }

    if (confirmBtn) {
      confirmBtn.disabled = true;
      confirmBtn.textContent = "Abrindo cidade…";
    }
    const cityLabel = name && uf ? `${name}/${uf}` : name || "cidade";
    closeModalDialog($("#onboarding-modal"));
    beginAppLoading(targetTerritoryId ? `Carregando ${cityLabel}…` : `Ativando e carregando ${cityLabel}…`);
    try {
      if (!targetTerritoryId) {
        const rep = await apiRequest("/api/municipalities/activate", {
          method: "POST",
          body: { ibge_code: ibgeCode, name, uf }
        });
        targetTerritoryId = rep.territory_id;
        state.municipalities = await apiRequest("/api/municipalities");
      }
      window.sessionStorage.setItem("capiba_manual_city", "1");
      try {
        window.localStorage.setItem("capiba_onboarding_done", "manual");
      } catch {
        // Storage opcional
      }
      await selectActiveMunicipality(targetTerritoryId);
      showToast(`${name}/${uf} selecionado.`);
    } catch (err) {
      showToast(`Erro ao abrir cidade: ${err.message}`);
    } finally {
      endAppLoading();
      if (confirmBtn) {
        confirmBtn.disabled = !citySel?.value;
        confirmBtn.textContent = "Abrir cidade selecionada";
      }
    }
  });
  $("#btn-city-search")?.addEventListener("click", searchNationalCities);
  $("#btn-city-detect-gps")?.addEventListener("click", () => {
    window.sessionStorage.removeItem("capiba_manual_city");
    autoDetectHomeCityFromLocation({ silent: false });
  });
  $("#city-uf-select")?.addEventListener("change", searchNationalCities);
  let citySearchTimer = null;
  $("#city-search-input")?.addEventListener("input", () => {
    window.clearTimeout(citySearchTimer);
    citySearchTimer = window.setTimeout(searchNationalCities, 180);
  });
  $("#city-search-input")?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      window.clearTimeout(citySearchTimer);
      searchNationalCities();
    }
  });

  $("#bairro-select")?.addEventListener("change", (ev) => {
    const bairroId = ev.target.value;
    if (bairroId) {
      selectRpa(bairroId);
    } else {
      const fallbackId =
        (state.rpas.some((r) => r.id === state.selectedRpaId) && state.selectedRpaId) ||
        state.activeMunicipality?.id ||
        state.selectedRpaId;
      if (fallbackId) {
        selectRpa(fallbackId);
      }
    }
  });
}
