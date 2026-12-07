/* Capiba PWA — Territory Selector, National IBGE Catalog, GPS Auto-City & Onboarding */

import {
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
import { escapeHtml, formatNumber } from "./format.js";
import { apiRequest } from "./api.js";
import { applyUfTheme } from "./uf-theme.js";
import { getBiomeForUf, updateHeroCitySilhouette } from "./city-hero-bank.js";
import {
  getDivisionsForRpa,
  getGranularDivisions,
  isRuralTerritory,
  normalizeTerrName,
  renderCityHeroStage,
  renderRpaChips,
  renderRpaSvgMap,
  resolveParentRpaId,
  selectRpa,
  syncNeighborhoodSelectOptions
} from "./territory-map.js";
import { loadTerritoryDossier } from "./territory-dossier.js";

export {
  getDivisionsForRpa,
  getGranularDivisions,
  isRuralTerritory,
  loadTerritoryDossier,
  normalizeTerrName,
  renderCityHeroStage,
  renderRpaChips,
  renderRpaSvgMap,
  resolveParentRpaId,
  selectRpa,
  syncNeighborhoodSelectOptions
};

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

    syncNeighborhoodSelectOptions();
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
    if (!$("#panel-reputation")?.hidden) {
      nav.switchRepSubtab(state.activeRepSubtab || "overview", { updateHash: false });
    }
    if (!$("#panel-curation")?.hidden) {
      nav.switchCurSubtab(state.activeCurSubtab || "signals", { updateHash: false });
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
    nav.switchTab("signal");
  });
  $("#btn-close-city")?.addEventListener("click", () => {
    closeModalDialog($("#city-drawer"));
  });

  const dismissOnboardingModal = () => {
    closeModalDialog($("#onboarding-modal"));
    try {
      window.localStorage.setItem("capiba_onboarding_done", "manual");
    } catch {
      // Optional storage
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
          // Optional storage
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
        // Optional storage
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

  $("#neighborhood-select")?.addEventListener("change", (ev) => {
    const neighborhoodId = ev.target.value;
    if (neighborhoodId) {
      selectRpa(neighborhoodId);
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
