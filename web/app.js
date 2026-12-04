/* Capiba PWA — Orquestrador ES Module (Zero-build · Nacional · 5.570 municípios)
 * Registra callbacks de navegação entre módulos, conecta os painéis da UI e dispara o bootstrap inicial.
 */

import { $, beginAppLoading, endAppLoading, registerNav, state } from "./js/state.js";
import { escapeHtml } from "./js/format.js";
import { apiRequest } from "./js/api.js";
import { restoreSavedColorMode, restoreSavedUfTheme, toggleColorMode } from "./js/uf-theme.js";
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
  refreshOfflineQueueBar
} from "./js/signals.js";
import { bindReputationEvents, loadReputationRankings } from "./js/reputation.js";
import {
  bindCapitalEvents,
  loadCapitalTraceability,
  loadSilentHighValueAuditQueue,
  switchCapitalSubtab
} from "./js/capital.js";
import { bindOmniboxEvents, closeLocalInstallModal, refreshOmniboxLabels } from "./js/omnibox.js";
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
  isReducedMotionActive,
  restoreAccessibilityPrefs,
  setA11yDockOpen,
  stopSpeechReading
} from "./js/accessibility.js";
import { bindVaultEvents } from "./js/vault.js";
import { loadCapibaWasm, verifyWasmAbiHandshake } from "./js/wasm-verifier.js";

function switchTab(tabName) {
  stopSpeechReading();
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.hidden = panel.id !== `panel-${tabName}`;
  });

  if (tabName === "reputacao") {
    loadReputationRankings();
    loadSilentHighValueAuditQueue();
    loadCapitalTraceability();
    loadStatesOverview();
    populateCompareCitySelects();
  } else if (tabName === "sinal") {
    renderSignalAuthBar();
    loadSimilarSignals();
  } else if (tabName === "curadoria") {
    refreshLedgerAudit();
    loadSignalsList();
    loadOfficialChannelFormOptions();
  }
}

registerNav({
  switchTab,
  openAuthDrawer,
  syncEditProfileForm,
  renderSignalAuthBar,
  selectActiveMunicipality,
  selectRpa,
  loadTerritoryDossier,
  openOnboardingModal,
  searchNationalCities,
  detectDeviceLocation,
  prefillSignalForm,
  populateSignalFacilities,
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

function bindGlobalNavigation() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  const dockToggle = $("#service-dock-toggle");
  dockToggle?.addEventListener("click", () => {
    const menu = $("#service-dock-menu");
    if (menu) setServiceDockOpen(menu.hidden);
  });

  const resetDockTilt = () => {
    if (!dockToggle) return;
    dockToggle.style.removeProperty("--dock-rx");
    dockToggle.style.removeProperty("--dock-ry");
    dockToggle.style.removeProperty("--dock-mx");
    dockToggle.style.removeProperty("--dock-my");
  };
  dockToggle?.addEventListener("pointermove", (ev) => {
    if (ev.pointerType === "touch") return;
    if (isReducedMotionActive()) return;
    const rect = dockToggle.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const px = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
    const py = Math.max(0, Math.min(1, (ev.clientY - rect.top) / rect.height));
    const rx = ((0.5 - py) * 24).toFixed(2);
    const ry = ((px - 0.5) * 24).toFixed(2);
    dockToggle.style.setProperty("--dock-rx", `${rx}deg`);
    dockToggle.style.setProperty("--dock-ry", `${ry}deg`);
    dockToggle.style.setProperty("--dock-mx", `${(px * 100).toFixed(1)}%`);
    dockToggle.style.setProperty("--dock-my", `${(py * 100).toFixed(1)}%`);
  });
  dockToggle?.addEventListener("pointerleave", resetDockTilt);
  dockToggle?.addEventListener("blur", resetDockTilt);

  let activeGlintCard = null;
  document.addEventListener(
    "pointermove",
    (ev) => {
      if (ev.pointerType === "touch") return;
      if (isReducedMotionActive()) return;
      const target =
        ev.target instanceof Element ? ev.target.closest(".bento-kpi, .service-dock-item") : null;
      if (activeGlintCard && activeGlintCard !== target) {
        activeGlintCard.style.removeProperty("--glint-x");
        activeGlintCard.style.removeProperty("--glint-y");
      }
      activeGlintCard = target;
      if (!target) return;
      const rect = target.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const gx = (((ev.clientX - rect.left) / rect.width) * 100).toFixed(1);
      const gy = (((ev.clientY - rect.top) / rect.height) * 100).toFixed(1);
      target.style.setProperty("--glint-x", `${gx}%`);
      target.style.setProperty("--glint-y", `${gy}%`);
    },
    { passive: true }
  );
  $("#btn-close-service-dock")?.addEventListener("click", () => {
    setServiceDockOpen(false);
    $("#service-dock-toggle")?.focus();
  });
  $("#header-theme-btn")?.addEventListener("click", () => toggleColorMode());
  $("#header-city-btn")?.addEventListener("click", () => setServiceDockOpen(false));
  $("#header-auth-btn")?.addEventListener("click", () => setServiceDockOpen(false));
  $("#header-ledger-btn")?.addEventListener("click", () => {
    setServiceDockOpen(false);
    switchTab("curadoria");
  });
  $("#service-dock-omnibox-btn")?.addEventListener("click", () => {
    setServiceDockOpen(false);
    $("#omnibox-stage")?.scrollIntoView({ behavior: "smooth", block: "center" });
    $("#omnibox-input")?.focus();
  });
  $("#service-dock-gps-btn")?.addEventListener("click", () => {
    setServiceDockOpen(false);
    openOnboardingModal();
  });

  document.addEventListener("click", (ev) => {
    const dock = $("#service-dock");
    const menu = $("#service-dock-menu");
    if (dock && menu && !menu.hidden && !dock.contains(ev.target)) {
      setServiceDockOpen(false);
    }
  });

  ["#city-drawer", "#auth-drawer"].forEach((sel) => {
    const drawer = $(sel);
    drawer?.addEventListener("click", (ev) => {
      if (ev.target === drawer) {
        drawer.hidden = true;
      }
    });
  });

  const onboardingModal = $("#onboarding-modal");
  onboardingModal?.addEventListener("click", (ev) => {
    if (ev.target === onboardingModal) {
      $("#btn-close-onboarding")?.click();
    }
  });

  const localInstallModal = $("#local-install-modal");
  localInstallModal?.addEventListener("click", (ev) => {
    if (ev.target === localInstallModal) {
      closeLocalInstallModal();
    }
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      const dockMenu = $("#service-dock-menu");
      if (dockMenu && !dockMenu.hidden) {
        const insideMenu = dockMenu.contains(document.activeElement);
        setServiceDockOpen(false);
        if (insideMenu) $("#service-dock-toggle")?.focus();
      }
      const city = $("#city-drawer");
      const auth = $("#auth-drawer");
      const onboarding = $("#onboarding-modal");
      const localInstall = $("#local-install-modal");
      if (city) city.hidden = true;
      if (auth) auth.hidden = true;
      if (onboarding && !onboarding.hidden) {
        $("#btn-close-onboarding")?.click();
      }
      if (localInstall && !localInstall.hidden) {
        closeLocalInstallModal();
      }
    }
  });

  document.addEventListener("capiba:uf-changed", () => {
    renderSignalAuthBar();
    refreshOfflineQueueBar();
    refreshOmniboxLabels();
  });
}

async function init() {
  restoreSavedColorMode();
  restoreSavedUfTheme();
  restoreAccessibilityPrefs();
  beginAppLoading("Carregando dados territoriais…");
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
  bindMapBrEvents();
  updateHousingFieldsVisibility();
  updateEditHousingFieldsVisibility();
  loadCapibaWasm("./wasm/capiba_wasm.wasm")
    .then(() => verifyWasmAbiHandshake())
    .catch(() => {});

  if ("serviceWorker" in navigator) {
    const hadController = Boolean(navigator.serviceWorker.controller);
    let reloadedForSw = false;
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (hadController && !reloadedForSw) {
        reloadedForSw = true;
        window.location.reload();
      }
    });
    navigator.serviceWorker
      .register("./sw.js", { updateViaCache: "none" })
      .then((reg) => reg.update().catch(() => {}))
      .catch(() => {});
  }

  let onboardingChoice = null;
  try {
    const [statesRes, munsRes, domainsRes] = await Promise.allSettled([
      apiRequest("/api/states"),
      apiRequest("/api/municipalities"),
      apiRequest("/api/domains")
    ]);

    state.states = statesRes.status === "fulfilled" ? statesRes.value : [];
    state.municipalities = munsRes.status === "fulfilled" ? munsRes.value : [];
    state.domains = domainsRes.status === "fulfilled" ? domainsRes.value : [];

    const ufSel = $("#city-uf-select");
    if (ufSel && state.states.length) {
      ufSel.innerHTML =
        `<option value="">Todos os 27 Estados</option>` +
        state.states
          .map((s) => `<option value="${escapeHtml(s.uf)}">${escapeHtml(s.uf)} — ${escapeHtml(s.name)}</option>`)
          .join("");
    }
    populateOnboardingUfSelect();
    onboardingChoice = window.localStorage.getItem("capiba_onboarding_done");

    populateDomainSelect();
    refreshLedgerAudit();
    refreshOfflineQueueBar();
    refreshAlgedonicNotifications();
    loadStatesOverview();
    loadGovBrConfig();
    await restoreAuthSession();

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
      if (refFacRes.status === "fulfilled") {
        const emptyOpt = `<option value="">Nenhum equipamento específico</option>`;
        if ($("#reg-ref-facility")) $("#reg-ref-facility").innerHTML = emptyOpt;
        if ($("#edit-ref-facility")) $("#edit-ref-facility").innerHTML = emptyOpt;
        if ($("#govbr-complete-ref-facility")) $("#govbr-complete-ref-facility").innerHTML = emptyOpt;
      }
      populateTerritorySelects();
    }
  } finally {
    endAppLoading();
  }

  if (!onboardingChoice) {
    openOnboardingModal();
  }

  handleGovBrCallbackParams();

  if (onboardingChoice === "gps" && !window.sessionStorage.getItem("capiba_manual_city")) {
    autoDetectHomeCityFromLocation({ silent: true });
  }
}

init();
