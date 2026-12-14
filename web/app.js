/* Capiba PWA — ES Module Orchestrator (Zero-build · National · 5,571 municipalities)
 * Registers cross-module callbacks, connects UI panels, manages hash routes and resilient mode.
 */

import {
  $,
  beginAppLoading,
  bindRovingTablist,
  closeModalDialog,
  endAppLoading,
  isModalDialogOpen,
  nav,
  openModalDialog,
  registerNav,
  state
} from "./js/state.js";
import { escapeHtml } from "./js/format.js";
import {
  apiRequest,
  getApiBaseUrl,
  loadRuntimeConfigJson,
  probeApiHealth,
  setApiBaseUrlOverride
} from "./js/api.js";
import {
  UF_THEMES,
  restoreSavedColorMode,
  restoreSavedUfTheme,
  toggleColorMode
} from "./js/uf-theme.js";
import {
  bindAuthEvents,
  handleGovBrCallbackParams,
  loadGovBrConfig,
  openAuthDrawer,
  renderSignalAuthBar,
  restoreAuthSession,
  syncEditProfileForm,
  updateEditHousingFieldsVisibility,
  updateHousingFieldsVisibility
} from "./js/auth.js";
import {
  autoDetectHomeCityFromLocation,
  bindTerritoryEvents,
  detectDeviceLocation,
  loadTerritoryDossier,
  openOnboardingModal,
  populateDomainSelect,
  populateOnboardingUfSelect,
  populateTerritorySelects,
  searchNationalCities,
  selectActiveMunicipality,
  selectRpa
} from "./js/territory.js";
import {
  bindSignalEvents,
  loadSimilarSignals,
  populateSignalFacilities,
  prefillSignalForm,
  refreshCarcaraUi,
  refreshOfflineQueueBar
} from "./js/signals.js";
import { bindReputationEvents, loadReputationRankings } from "./js/reputation.js";
import {
  bindCapitalEvents,
  loadCapitalTraceability,
  loadSilentHighValueAuditQueue,
  switchCapitalSubtab
} from "./js/capital.js";
import {
  bindOmniboxEvents,
  closeLocalInstallModal,
  openLocalInstallModal,
  refreshOmniboxLabels
} from "./js/omnibox.js";
import {
  bindAlgedonicNotificationsEvents,
  refreshAlgedonicNotifications,
  setAlgedonicDockOpen
} from "./js/notifications.js";
import {
  bindCurationEvents,
  loadOfficialChannelFormOptions,
  loadSignalDetail,
  loadSignalsList,
  refreshLedgerAudit
} from "./js/curation.js";
import { bindMapBrEvents, loadStatesOverview, populateCompareCitySelects } from "./js/map-br.js";
import {
  bindAccessibilityEvents,
  restoreAccessibilityPrefs,
  setA11yDockOpen,
  stopSpeechReading
} from "./js/accessibility.js";
import { bindVaultEvents } from "./js/vault.js";
import { bindFederationEvents, loadFederationAndLakehousePanel } from "./js/federation.js";
import { loadCapibaWasm, verifyWasmAbiHandshake } from "./js/wasm-verifier.js";
import { bindGlossaryEvents, initCivicJourneySelector } from "./js/glossary.js";
import { bindFaunaEvents } from "./js/fauna.js";
import { bindHeroEcoControls, refreshCityHeroEcoState } from "./js/city-hero-bank.js";
import { applyRegionalMicrocopy } from "./js/regional-voice.js";

let suppressHashUpdate = false;
let waitingServiceWorker = null;
let compactSyncRaf = null;

function syncTopbarCompactTabs() {
  const navEl = document.querySelector(".tab-nav");
  const navInner = navEl?.querySelector(".tab-nav-inner");
  const topbarInner = document.querySelector(".app-topbar-inner");
  const leftEl = document.querySelector(".app-topbar-left");
  const rightEl = document.querySelector(".app-topbar-right");
  if (!navEl || !navInner || !topbarInner) return;

  if (window.innerWidth < 768) {
    navEl.classList.remove("is-compact", "is-measuring");
    return;
  }

  navEl.classList.add("is-measuring");
  navEl.classList.remove("is-compact");

  const leftW = leftEl ? leftEl.getBoundingClientRect().width : 0;
  const rightW = rightEl ? rightEl.getBoundingClientRect().width : 0;
  const neededWidth = navInner.scrollWidth;
  const availableWidth = topbarInner.clientWidth - leftW - rightW - 28;
  const shouldCompact = neededWidth > availableWidth;

  navEl.classList.toggle("is-compact", shouldCompact);
  window.requestAnimationFrame(() => {
    navEl.classList.remove("is-measuring");
  });
}

function scheduleTopbarCompactSync() {
  if (compactSyncRaf !== null) {
    window.cancelAnimationFrame(compactSyncRaf);
  }
  compactSyncRaf = window.requestAnimationFrame(() => {
    compactSyncRaf = null;
    syncTopbarCompactTabs();
  });
}

function buildHashRoute(tabName, subtab = null) {
  if (tabName === "reputation") {
    return `#reputation/${subtab || state.activeRepSubtab || "overview"}`;
  }
  if (tabName === "curation") {
    return `#curation/${subtab || state.activeCurSubtab || "signals"}`;
  }
  if (tabName === "signal") {
    return "#signal";
  }
  const munId = state.activeMunicipality?.id || "";
  const terrId = state.selectedTerritoryId || state.selectedRpaId || "";
  if (munId && terrId && terrId !== munId) {
    return `#territory/${encodeURIComponent(munId)}/${encodeURIComponent(terrId)}`;
  }
  if (munId) {
    return `#territory/${encodeURIComponent(munId)}`;
  }
  return "#territory";
}

function updateUrlHash(tabName, subtab = null) {
  if (suppressHashUpdate) return;
  const targetHash = buildHashRoute(tabName, subtab);
  if (window.location.hash !== targetHash) {
    try {
      window.history.pushState(null, "", targetHash);
    } catch {
      window.location.hash = targetHash;
    }
  }
}

function getMunCacheKey() {
  return state.activeMunicipality?.id || "_global";
}

function ensureRepSubtabData(subtab) {
  if (state.connectionMode !== "online" || navigator.onLine === false) return;
  const cacheKey = `${getMunCacheKey()}:rep:${subtab}`;
  if (state.loadedTabs[cacheKey]) return;
  state.loadedTabs[cacheKey] = true;

  if (subtab === "overview") {
    loadReputationRankings();
  } else if (subtab === "audit3") {
    loadSilentHighValueAuditQueue();
  } else if (subtab === "capital") {
    loadCapitalTraceability();
  } else if (subtab === "brazil") {
    loadStatesOverview();
    populateCompareCitySelects();
  }
}

function ensureCurSubtabData(subtab) {
  if (state.connectionMode !== "online" || navigator.onLine === false) return;
  const cacheKey = `${getMunCacheKey()}:cur:${subtab}`;
  if (state.loadedTabs[cacheKey]) return;
  state.loadedTabs[cacheKey] = true;

  if (subtab === "signals") {
    loadSignalsList();
  } else if (subtab === "channels") {
    loadOfficialChannelFormOptions();
  } else if (subtab === "federation") {
    loadFederationAndLakehousePanel();
  }
}

export function switchRepSubtab(subtabName, { updateHash = true } = {}) {
  const valid = ["overview", "audit3", "capital", "brazil"];
  const normalized = valid.includes(subtabName) ? subtabName : "overview";
  state.activeRepSubtab = normalized;

  document.querySelectorAll(".js-rep-subtab").forEach((btn) => {
    const active = btn.dataset.repSubtab === normalized;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.setAttribute("tabindex", active ? "0" : "-1");
  });
  valid.forEach((key) => {
    const panel = $(`#rep-subpanel-${key}`);
    if (panel) panel.hidden = key !== normalized;
  });

  ensureRepSubtabData(normalized);
  if (updateHash) updateUrlHash("reputation", normalized);
}

export function switchCurSubtab(subtabName, { updateHash = true } = {}) {
  const valid = ["signals", "vault", "channels", "federation"];
  const normalized = valid.includes(subtabName) ? subtabName : "signals";
  state.activeCurSubtab = normalized;

  document.querySelectorAll(".js-cur-subtab").forEach((btn) => {
    const active = btn.dataset.curSubtab === normalized;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.setAttribute("tabindex", active ? "0" : "-1");
  });
  valid.forEach((key) => {
    const panel = $(`#cur-subpanel-${key}`);
    if (panel) panel.hidden = key !== normalized;
  });

  const fedRefreshBtn = $("#btn-refresh-federation-panel");
  if (fedRefreshBtn) {
    fedRefreshBtn.hidden = normalized !== "federation";
  }

  ensureCurSubtabData(normalized);
  if (updateHash) updateUrlHash("curation", normalized);
}

function switchTab(tabName, { subtab = null, updateHash = true } = {}) {
  const validTabs = ["territory", "reputation", "signal", "curation"];
  const targetTab = validTabs.includes(tabName) ? tabName : "territory";

  stopSpeechReading();
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === targetTab;
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.setAttribute("tabindex", active ? "0" : "-1");
  });
  scheduleTopbarCompactSync();
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.hidden = panel.id !== `panel-${targetTab}`;
  });

  if (targetTab === "reputation") {
    switchRepSubtab(subtab || state.activeRepSubtab || "overview", { updateHash: false });
  } else if (targetTab === "signal") {
    renderSignalAuthBar();
    if (state.connectionMode === "online" && navigator.onLine !== false) {
      loadSimilarSignals();
    }
  } else if (targetTab === "curation") {
    if (state.connectionMode === "online" && navigator.onLine !== false) {
      refreshLedgerAudit();
    }
    switchCurSubtab(subtab || state.activeCurSubtab || "signals", { updateHash: false });
  }

  if (updateHash) {
    updateUrlHash(targetTab, subtab);
  }
}

function openOmniboxModal() {
  setServiceDockOpen(false);
  setAlgedonicDockOpen(false);
  setA11yDockOpen(false);
  openModalDialog($("#omnibox-dialog"), "#omnibox-input");
}

function applyHashRoute() {
  const raw = (window.location.hash || "").replace(/^#/, "").trim();
  if (!raw) return;
  const parts = raw.split("/").map((p) => decodeURIComponent(p));
  const [section, arg1, arg2] = parts;

  suppressHashUpdate = true;
  try {
    if (section === "reputation") {
      switchTab("reputation", { subtab: arg1 || "overview", updateHash: false });
    } else if (section === "curation") {
      if (arg1 && arg1.startsWith("sig-")) {
        switchTab("curation", { subtab: "signals", updateHash: false });
        loadSignalDetail(arg1);
      } else {
        switchTab("curation", { subtab: arg1 || "signals", updateHash: false });
      }
    } else if (section === "signal") {
      switchTab("signal", { updateHash: false });
    } else if (section === "territory") {
      switchTab("territory", { updateHash: false });
      if (arg1 && state.municipalities.some((m) => m.id === arg1) && state.activeMunicipality?.id !== arg1) {
        selectActiveMunicipality(arg1, arg2 || null);
      } else if (arg2 && arg2 !== state.selectedTerritoryId) {
        selectRpa(arg2);
      }
    }
  } finally {
    suppressHashUpdate = false;
  }
}

registerNav({
  switchTab,
  switchRepSubtab,
  switchCurSubtab,
  openOmniboxModal,
  openAuthDrawer,
  syncEditProfileForm,
  renderSignalAuthBar,
  selectActiveMunicipality,
  loadTerritoryDossier,
  searchNationalCities,
  detectDeviceLocation,
  prefillSignalForm,
  populateSignalFacilities,
  refreshCarcaraUi,
  refreshOfflineQueueBar,
  loadSimilarSignals,
  loadReputationRankings,
  loadSilentHighValueAuditQueue,
  loadCapitalTraceability,
  switchCapitalSubtab,
  loadStatesOverview,
  populateCompareCitySelects,
  refreshLedgerAudit,
  loadSignalsList,
  loadSignalDetail,
  loadOfficialChannelFormOptions,
  loadFederationAndLakehousePanel,
  refreshAlgedonicNotifications,
  openA11yDock: () => {
    setServiceDockOpen(false);
    setAlgedonicDockOpen(false);
    setA11yDockOpen(true);
  }
});

function setServiceDockOpen(open) {
  const menu = $("#service-dock-menu");
  const toggle = $("#service-dock-toggle");
  if (!menu || !toggle) return;
  if (open) {
    setA11yDockOpen(false);
    setAlgedonicDockOpen(false);
  }
  menu.hidden = !open;
  toggle.setAttribute("aria-expanded", open ? "true" : "false");
}

function updateConnectionBanner() {
  const banner = $("#api-status-banner");
  const titleEl = $("#api-status-title");
  const textEl = $("#api-status-text");
  const connectBtn = $("#btn-api-connect-node");
  if (!banner || !titleEl || !textEl) return;

  if (state.connectionMode === "online") {
    banner.hidden = true;
    return;
  }

  banner.hidden = false;
  if (state.connectionMode === "static_only") {
    titleEl.textContent = "Modo Estático (sem servidor capiba-api)";
    textEl.textContent =
      "Cofre Temporal (SHA-256 local), Fila Offline DTN, Acessibilidade AAA e Temas das 27 UFs continuam operacionais.";
    if (connectBtn) connectBtn.hidden = false;
    const topCity = $("#topbar-city-label");
    if (topCity) topCity.textContent = "Modo estático";
    const heroCity = $("#hero-city-name");
    if (heroCity && heroCity.textContent.includes("Carregando")) {
      heroCity.textContent = "Capiba · Brasil (Modo Estático)";
    }
    const mapBox = $("#rpa-map-container");
    if (mapBox && mapBox.textContent.includes("Aguardando")) {
      mapBox.innerHTML = `<p class="empty-state">Conecte um nó <code>capiba-api</code> ou rode localmente para explorar mapas IBGE.</p>`;
    }
    const notifStats = $("#algedonic-notif-stats");
    if (notifStats) notifStats.textContent = "Indisponível no modo estático.";
    const govbrNote = $("#govbr-status-note");
    if (govbrNote) govbrNote.textContent = "Indisponível sem servidor capiba-api conectado.";
    const ledgerSummary = $("#ledger-audit-summary");
    if (ledgerSummary) ledgerSummary.textContent = "Conecte um servidor capiba-api para auditar eventos do ledger.";
  } else {
    titleEl.textContent = "Sem conexão com o servidor";
    textEl.textContent =
      "Operando com dados em cache e Fila Offline DTN. Você pode enviar relatos para envio automático ao reconectar.";
    if (connectBtn) connectBtn.hidden = true;
  }
}

function populateLocalUfFallback() {
  const localUfs = Object.entries(UF_THEMES).map(([uf, meta]) => ({ uf, name: meta.name }));
  if (!state.states.length) {
    state.states = localUfs;
  }
  const ufSel = $("#city-uf-select");
  if (ufSel && ufSel.options.length <= 1) {
    ufSel.innerHTML =
      `<option value="">Todos os 27 Estados</option>` +
      state.states
        .map((s) => `<option value="${escapeHtml(s.uf)}">${escapeHtml(s.uf)} — ${escapeHtml(s.name)}</option>`)
        .join("");
  }
  populateOnboardingUfSelect();
}

function bindGlobalNavigation() {
  const mainTablist = document.querySelector(".tab-nav-inner");
  bindRovingTablist(mainTablist, (btn) => switchTab(btn.dataset.tab));
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  const repSubtablist = document.querySelector("#panel-reputation .section-subtabs");
  bindRovingTablist(repSubtablist, (btn) => switchRepSubtab(btn.dataset.repSubtab));
  document.querySelectorAll(".js-rep-subtab").forEach((btn) => {
    btn.addEventListener("click", () => switchRepSubtab(btn.dataset.repSubtab));
  });

  const curSubtablist = document.querySelector("#panel-curation .section-subtabs");
  bindRovingTablist(curSubtablist, (btn) => switchCurSubtab(btn.dataset.curSubtab));
  document.querySelectorAll(".js-cur-subtab").forEach((btn) => {
    btn.addEventListener("click", () => switchCurSubtab(btn.dataset.curSubtab));
  });

  const dockToggle = $("#service-dock-toggle");
  dockToggle?.addEventListener("click", () => {
    const menu = $("#service-dock-menu");
    if (menu) setServiceDockOpen(menu.hidden);
  });

  $("#btn-close-service-dock")?.addEventListener("click", () => {
    setServiceDockOpen(false);
    $("#service-dock-toggle")?.focus();
  });
  $("#header-theme-btn")?.addEventListener("click", () => toggleColorMode());
  $("#header-auth-btn")?.addEventListener("click", () => setServiceDockOpen(false));
  $("#header-fauna-btn")?.addEventListener("click", () => setServiceDockOpen(false));
  $("#header-ledger-btn")?.addEventListener("click", () => {
    setServiceDockOpen(false);
    switchTab("curation", { subtab: "signals" });
  });
  $("#service-dock-omnibox-btn")?.addEventListener("click", () => openOmniboxModal());
  $("#topbar-omnibox-btn")?.addEventListener("click", () => openOmniboxModal());
  $("#btn-close-omnibox")?.addEventListener("click", () => closeModalDialog($("#omnibox-dialog")));
  $("#service-dock-gps-btn")?.addEventListener("click", () => {
    setServiceDockOpen(false);
    openOnboardingModal();
  });

  $("#topbar-city-btn")?.addEventListener("click", () => {
    setServiceDockOpen(false);
    setAlgedonicDockOpen(false);
    setA11yDockOpen(false);
    openModalDialog($("#city-drawer"), "#city-search-input");
    searchNationalCities();
  });

  $("#btn-api-local-install")?.addEventListener("click", () => openLocalInstallModal());
  $("#btn-api-retry")?.addEventListener("click", () => bootstrapBackendData());
  $("#btn-api-connect-node")?.addEventListener("click", () => {
    const wrap = $("#api-node-config-wrap");
    if (wrap) {
      wrap.hidden = !wrap.hidden;
      if (!wrap.hidden) {
        const inp = $("#api-node-url-input");
        if (inp) {
          inp.value = getApiBaseUrl();
          inp.focus();
        }
      }
    }
  });
  $("#btn-api-node-save")?.addEventListener("click", () => {
    const raw = $("#api-node-url-input")?.value || "";
    const normalized = setApiBaseUrlOverride(raw);
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.controller?.postMessage({
        type: "CAPIBA_SET_API_ORIGIN",
        apiBaseUrl: normalized
      });
    }
    bootstrapBackendData();
  });

  $("#btn-sw-apply-update")?.addEventListener("click", () => {
    if (waitingServiceWorker) {
      waitingServiceWorker.postMessage({ type: "CAPIBA_SKIP_WAITING" });
    } else {
      window.location.reload();
    }
  });

  document.addEventListener("click", (ev) => {
    const dock = $("#service-dock");
    const menu = $("#service-dock-menu");
    if (dock && menu && !menu.hidden && !dock.contains(ev.target)) {
      setServiceDockOpen(false);
    }
  });

  // Close <dialog> when clicking on ::backdrop
  [
    "#city-drawer",
    "#auth-drawer",
    "#onboarding-modal",
    "#local-install-modal",
    "#omnibox-dialog",
    "#fauna-catalog-dialog"
  ].forEach((sel) => {
    const dlg = $(sel);
    dlg?.addEventListener("click", (ev) => {
      if (ev.target === dlg) {
        closeModalDialog(dlg);
      }
    });
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      const dockMenu = $("#service-dock-menu");
      if (dockMenu && !dockMenu.hidden) {
        const insideMenu = dockMenu.contains(document.activeElement);
        setServiceDockOpen(false);
        if (insideMenu) $("#service-dock-toggle")?.focus();
      }
      [
        "#city-drawer",
        "#auth-drawer",
        "#onboarding-modal",
        "#local-install-modal",
        "#omnibox-dialog",
        "#fauna-catalog-dialog"
      ].forEach((sel) => {
        const dlg = $(sel);
        if (dlg && isModalDialogOpen(dlg) && dlg.tagName !== "DIALOG") {
          closeModalDialog(dlg);
        }
      });
    }
  });

  window.addEventListener("hashchange", () => applyHashRoute());

  window.addEventListener("resize", scheduleTopbarCompactSync);
  if (typeof window.ResizeObserver === "function") {
    const ro = new window.ResizeObserver(() => scheduleTopbarCompactSync());
    const topbarInner = document.querySelector(".app-topbar-inner");
    const leftEl = document.querySelector(".app-topbar-left");
    const rightEl = document.querySelector(".app-topbar-right");
    if (topbarInner) ro.observe(topbarInner);
    if (leftEl) ro.observe(leftEl);
    if (rightEl) ro.observe(rightEl);
  }

  document.addEventListener("capiba:uf-changed", () => {
    renderSignalAuthBar();
    refreshOfflineQueueBar();
    refreshOmniboxLabels();
    if (state.activeMunicipality) {
      applyRegionalMicrocopy(state.activeMunicipality);
    }
    scheduleTopbarCompactSync();
  });

  document.addEventListener("capiba:prefs-changed", () => {
    refreshCityHeroEcoState();
    if (state.activeMunicipality) {
      applyRegionalMicrocopy(state.activeMunicipality);
    }
  });
}

function setupServiceWorkerUpdates() {
  if (!("serviceWorker" in navigator)) return;

  const postApiOriginToSw = (sw) => {
    sw?.postMessage({
      type: "CAPIBA_SET_API_ORIGIN",
      apiBaseUrl: getApiBaseUrl()
    });
  };

  let refreshing = false;
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    postApiOriginToSw(navigator.serviceWorker.controller);
    if (waitingServiceWorker && !refreshing) {
      refreshing = true;
      window.location.reload();
    }
  });

  navigator.serviceWorker.addEventListener("message", (event) => {
    if (event.data?.type === "CAPIBA_DTN_SYNC_COMPLETE") {
      refreshOfflineQueueBar();
    }
  });

  postApiOriginToSw(navigator.serviceWorker.controller);

  navigator.serviceWorker
    .register("./sw.js", { updateViaCache: "none" })
    .then((reg) => {
      postApiOriginToSw(reg.active || reg.waiting || reg.installing);
      if (reg.waiting) {
        waitingServiceWorker = reg.waiting;
        const banner = $("#sw-update-banner");
        if (banner) banner.hidden = false;
      }
      reg.addEventListener("updatefound", () => {
        const installing = reg.installing;
        if (!installing) return;
        installing.addEventListener("statechange", () => {
          if (installing.state === "installed" && navigator.serviceWorker.controller) {
            waitingServiceWorker = installing;
            const banner = $("#sw-update-banner");
            if (banner) banner.hidden = false;
          }
        });
      });
      reg.update().catch(() => {});
    })
    .catch(() => {});

  navigator.serviceWorker.ready
    .then((reg) => postApiOriginToSw(reg.active || navigator.serviceWorker.controller))
    .catch(() => {});
}

async function bootstrapBackendData() {
  beginAppLoading("Carregando dados territoriais…");
  let onboardingChoice = null;
  try {
    const probe = await probeApiHealth(6000);
    state.connectionMode = probe.mode;
    updateConnectionBanner();

    if (probe.mode === "static_only") {
      populateLocalUfFallback();
      populateDomainSelect();
      refreshOfflineQueueBar();
      return;
    }

    const [statesRes, munsRes, domainsRes] = await Promise.allSettled([
      apiRequest("/api/states"),
      apiRequest("/api/municipalities"),
      apiRequest("/api/domains")
    ]);

    state.states = statesRes.status === "fulfilled" && Array.isArray(statesRes.value) ? statesRes.value : [];
    state.municipalities = munsRes.status === "fulfilled" && Array.isArray(munsRes.value) ? munsRes.value : [];
    state.domains = domainsRes.status === "fulfilled" && Array.isArray(domainsRes.value) ? domainsRes.value : [];

    populateLocalUfFallback();
    onboardingChoice = window.localStorage.getItem("capiba_onboarding_done");

    populateDomainSelect();
    refreshOfflineQueueBar();

    if (probe.ok) {
      refreshLedgerAudit();
      refreshAlgedonicNotifications();
      loadGovBrConfig();
      await restoreAuthSession();
    }

    const savedCityId = window.localStorage.getItem("capiba_active_municipality");
    const initialMun =
      state.municipalities.find((m) => m.id === savedCityId) ||
      state.municipalities[0];

    if (initialMun) {
      await selectActiveMunicipality(initialMun.id);
    } else {
      const [rpasRes, nbRes, orgsRes, refFacRes] = await Promise.allSettled([
        apiRequest("/api/territories?level=rpa_or_district"),
        apiRequest("/api/territories?level=neighborhood"),
        apiRequest("/api/community-orgs?verified_only=true"),
        apiRequest("/api/facilities?facility_type=cras")
      ]);
      state.rpas = rpasRes.status === "fulfilled" ? rpasRes.value : [];
      state.neighborhoods = nbRes.status === "fulfilled" ? nbRes.value : [];
      state.verifiedOrgs = orgsRes.status === "fulfilled" ? orgsRes.value : [];
      if (refFacRes.status === "fulfilled" && Array.isArray(refFacRes.value)) {
        const refOptions =
          `<option value="">Nenhum equipamento específico</option>` +
          refFacRes.value
            .map((f) => `<option value="${escapeHtml(f.id)}">${escapeHtml(f.name)}</option>`)
            .join("");
        if ($("#reg-ref-facility")) $("#reg-ref-facility").innerHTML = refOptions;
        if ($("#edit-ref-facility")) $("#edit-ref-facility").innerHTML = refOptions;
        if ($("#govbr-complete-ref-facility")) $("#govbr-complete-ref-facility").innerHTML = refOptions;
      }
      populateTerritorySelects();
    }
  } finally {
    endAppLoading();
  }

  applyHashRoute();

  if (state.connectionMode === "online" && !onboardingChoice && !window.location.hash) {
    openOnboardingModal();
  }

  handleGovBrCallbackParams();

  if (
    state.connectionMode === "online" &&
    onboardingChoice === "gps" &&
    !window.sessionStorage.getItem("capiba_manual_city")
  ) {
    autoDetectHomeCityFromLocation({ silent: true });
  }
}

async function init() {
  restoreSavedColorMode();
  restoreSavedUfTheme();
  restoreAccessibilityPrefs();
  bindGlobalNavigation();
  bindAccessibilityEvents({
    onOpen: () => {
      setServiceDockOpen(false);
      setAlgedonicDockOpen(false);
    }
  });
  bindAlgedonicNotificationsEvents({
    onOpen: () => {
      setServiceDockOpen(false);
      setA11yDockOpen(false);
    }
  });
  bindOmniboxEvents();
  bindAuthEvents();
  bindTerritoryEvents();
  bindSignalEvents();
  bindReputationEvents();
  bindCapitalEvents();
  bindCurationEvents();
  bindVaultEvents();
  bindFederationEvents();
  bindMapBrEvents();
  bindGlossaryEvents();
  bindFaunaEvents();
  initCivicJourneySelector(switchTab);
  bindHeroEcoControls();
  updateHousingFieldsVisibility();
  updateEditHousingFieldsVisibility();
  loadCapibaWasm("./wasm/capiba_wasm.wasm")
    .then(() => verifyWasmAbiHandshake())
    .catch(() => {});

  await loadRuntimeConfigJson();
  setupServiceWorkerUpdates();
  syncTopbarCompactTabs();
  await bootstrapBackendData();
  scheduleTopbarCompactSync();
}

init();
