/* Capiba PWA — Shared state, domain labels, defensive UI helpers & navigation bridge */

import { escapeHtml } from "./format.js";

export const state = {
  states: [],
  statesOverview: [],
  selectedOverviewUf: null,
  municipalities: [],
  activeMunicipality: null,
  rpas: [],
  neighborhoods: [],
  censusTracts: [],
  domains: [],
  verifiedOrgs: [],
  cityAuthorities: [],
  geoJson: null,
  mapLayerMode: "auto",
  selectedRpaId: null,
  selectedTerritoryId: null,
  selectedSignalId: null,
  selectedSignalDetail: null,
  lastDossier: null,
  cityWiki: null,
  activeWikiSurface: "all",
  wikiSearchQuery: "",
  wikiSolarDate: null,
  citizen: null,
  deviceLocation: null,
  detectedLocationCityId: null,
  detectedLocationTerritoryId: null,
  reputationItems: [],
  selectedReputationKey: null,
  activeCapitalTab: "contracts",
  activeRepSubtab: "overview",
  activeCurSubtab: "signals",
  connectionMode: "online",
  loadedTabs: {},
  mapZoom: 1,
  mapPanX: 0,
  mapPanY: 0
};

export const DOMAIN_LABELS = {
  infancia_juventude: "Infância, Juventude e Conselho Tutelar",
  educacao: "Creches, Escolas e Educação",
  saude: "Postos de Saúde, Hospitais e Saúde Mental",
  assistencia_social: "CRAS, CREAS, Benefícios e Direitos Humanos",
  cultura_esporte_lazer: "Cultura, Esporte e Lazer Comunitário",
  infraestrutura_saneamento_habitacao: "Água, Esgoto, Drenagem, Moradia e Ruas",
  mobilidade_transporte: "Ônibus, Metrô, Calçadas e Trânsito",
  seguranca_ordem_publica: "Segurança Comunitária e Ordem Pública",
  meio_ambiente_defesa_civil: "Meio Ambiente, Encostas, Árvores e Clima",
  orcamento_integridade_administracao: "Obras Paradas, Orçamento, Ouvidoria e Conduta"
};

export const RACI_LABELS = {
  primary_executor: "Quem executa o serviço",
  articulator_requester: "Quem articula e solicita",
  legislative_oversight: "Quem fiscaliza (Legislativo)",
  legal_guarantor: "Garantia de direitos (MP / Defensoria)",
  audit_control: "Controle de contas e auditoria",
  judicial_forum_ref: "Justiça (quando necessário)"
};

export const STAGE_TITLES = {
  1: "Etapa 1 — Atendimento direto (Órgão + Conselho/CT)",
  2: "Etapa 2 — Cobrança pública, Controle Interno & Bancada",
  3: "Etapa 3 — Acionamento jurídico e de contas (MP / Defensoria / TCE)",
  4: "Etapa 4 — Escalonamento estadual ou federal"
};

export const TIER_LABELS = {
  logged: "Registrado",
  flagged_anomaly: "Muitos relatos de uma vez (em revisão)",
  corroborated: "Confirmado por vizinhos",
  alert_ready: "Pronto para alerta",
  dispatched: "Enviado ao órgão",
  response_under_review: "Resposta em análise",
  escalated: "Encaminhado a instância superior",
  resolved_confirmed: "Resolvido e validado pela comunidade"
};

export const FACILITY_TYPE_LABELS = {
  ct_headquarters: "Conselho Tutelar",
  school: "Escola",
  daycare: "Creche",
  cras: "CRAS",
  creas: "CREAS",
  ubs: "UBS / Posto de Saúde",
  caps: "CAPS",
  hospital_or_upa: "Hospital / UPA",
  cultural_space: "Espaço Cultural",
  sports_space: "Esporte e Lazer",
  security_unit: "Segurança",
  osc: "OSC / Organização Popular",
  other: "Outro"
};

export const SPHERE_LABELS = {
  sub_municipal: "Submunicipal (Região / CT)",
  municipal: "Municipal",
  state: "Estadual",
  federal: "Federal (União)",
  community_nonprofit: "Comunitária / OSC"
};

export const BRANCH_LABELS = {
  executive: "Executivo",
  legislative: "Legislativo",
  judiciary: "Judiciário",
  public_prosecutor: "Ministério Público",
  public_defender: "Defensoria Pública",
  audit_and_control: "Controle / Contas",
  participatory_council: "Conselho / CT"
};

export const TERRITORY_LEVEL_LABELS = {
  country: "País",
  state: "Estado (UF)",
  municipality: "Município",
  rpa_or_district: "Região / Distrito",
  neighborhood: "Bairro",
  census_tract: "Setor Censitário"
};

export const INDICATOR_LABELS = {
  populacao_total: "População total",
  populacao_0_17: "Crianças e adolescentes (0–17 anos)",
  populacao_0_3: "Primeira infância (0–3 anos)",
  domicilios_ocupados: "Domicílios ocupados",
  renda_media_domiciliar_sm: "Renda média domiciliar (SM)",
  renda_domiciliar_media: "Renda média domiciliar",
  renda_domiciliar_per_capita_brl: "Renda domiciliar per capita",
  pib_municipal_mil_brl: "PIB municipal",
  pib_municipal_brl: "PIB municipal",
  pib_per_capita_brl: "PIB per capita",
  idh_municipal: "IDH municipal",
  idhm: "IDHM",
  receita_orcamentaria_brl: "Receita orçamentária",
  despesa_empenhada_brl: "Despesa empenhada",
  despesa_paga_brl: "Despesa paga",
  taxa_esgotamento_adequado_pct: "Esgotamento sanitário adequado (%)",
  saneamento_adequado_pct: "Saneamento básico adequado (%)",
  taxa_alfabetizacao_pct: "Taxa de alfabetização 15+ (%)",
  taxa_abastecimento_agua_pct: "Abastecimento de água (%)",
  taxa_coleta_lixo_pct: "Coleta de lixo (%)",
  ideb_anos_iniciais: "IDEB Anos Iniciais (Rede Pública)",
  ideb_early_years: "IDEB Anos Iniciais (Rede Pública)",
  ideb_anos_finais: "IDEB Anos Finais (Rede Pública)",
  ideb_late_years: "IDEB Anos Finais (Rede Pública)",
  taxa_mortalidade_infantil: "Mortalidade Infantil",
  infant_mortality_rate: "Mortalidade Infantil",
  adequate_sanitation_pct: "Saneamento básico adequado (%)",
  literacy_rate_pct: "Taxa de alfabetização 15+ (%)",
  household_per_capita_income_brl: "Renda domiciliar per capita",
  equipamentos_por_10k_0_17: "Equipamentos por 10 mil (0–17 anos)",
  habitantes_por_ct: "Habitantes por Conselho Tutelar",
  indice_cobertura_rede_protecao: "Cobertura da rede de proteção",
  oscs_por_100k_hab: "OSCs por 100 mil habitantes",
  populacao_0_17_por_ct: "Crianças e jovens por Conselho Tutelar",
  populacao_0_17_por_equipamento: "Crianças e jovens por equipamento"
};

export const OFFICIAL_DOMAIN_SUFFIXES = [
  ".gov.br",
  ".leg.br",
  ".mp.br",
  ".jus.br",
  ".def.br",
  ".tc.br"
];

export const $ = (selector) => document.querySelector(selector);

let toastTimer = null;

export function showToast(message) {
  const el = $("#toast");
  if (!el) return;
  el.textContent = message;
  el.hidden = false;
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    el.hidden = true;
  }, 3600);
}

export async function copyTextWithFeedback(
  text,
  successMessage = "Copiado!",
  fallbackMessage = "Não foi possível copiar automaticamente."
) {
  try {
    await navigator.clipboard.writeText(String(text ?? ""));
    showToast(successMessage);
    return true;
  } catch {
    showToast(fallbackMessage);
    return false;
  }
}

let loadingDepth = 0;
let loadingStartedAt = 0;
let loadingMinTimer = null;
let loadingHideTimer = null;
const MIN_LOADING_VISIBLE_MS = 300;

export function beginAppLoading(label = "Carregando dados do território…") {
  if (loadingDepth === 0) {
    loadingStartedAt = performance.now();
  }
  loadingDepth += 1;
  window.clearTimeout(loadingMinTimer);
  window.clearTimeout(loadingHideTimer);
  const overlay = $("#app-loading-overlay");
  const labelEl = $("#app-loading-label");
  if (labelEl && label) {
    labelEl.textContent = label;
  }
  if (overlay) {
    overlay.hidden = false;
    overlay.classList.remove("is-hidden");
    overlay.setAttribute("aria-busy", "true");
    if (typeof overlay.showPopover === "function") {
      if (!overlay.hasAttribute("popover")) {
        overlay.setAttribute("popover", "manual");
      }
      try {
        if (!overlay.matches(":popover-open")) {
          overlay.showPopover();
        }
      } catch {
        // Silent fallback for position: fixed with z-index
      }
    }
  }
}

export function endAppLoading() {
  loadingDepth = Math.max(0, loadingDepth - 1);
  if (loadingDepth > 0) return;
  const overlay = $("#app-loading-overlay");
  if (!overlay) return;

  const finishHide = () => {
    if (loadingDepth > 0) return;
    overlay.classList.add("is-hidden");
    overlay.setAttribute("aria-busy", "false");
    window.clearTimeout(loadingHideTimer);
    loadingHideTimer = window.setTimeout(() => {
      if (loadingDepth === 0) {
        if (typeof overlay.hidePopover === "function") {
          try {
            if (overlay.matches(":popover-open")) {
              overlay.hidePopover();
            }
          } catch {
            // Ignore if popover was already closed
          }
        }
        overlay.hidden = true;
      }
    }, 220);
  };

  const remaining = Math.max(0, MIN_LOADING_VISIBLE_MS - (performance.now() - loadingStartedAt));
  window.clearTimeout(loadingMinTimer);
  if (remaining > 0) {
    loadingMinTimer = window.setTimeout(finishHide, remaining);
  } else {
    finishHide();
  }
}

/* Native <dialog> helpers with focus restoration and fallback */
const dialogReturnFocus = new WeakMap();

export function isModalDialogOpen(el) {
  if (!el) return false;
  return el.tagName === "DIALOG" ? Boolean(el.open) : !el.hidden;
}

export function openModalDialog(el, focusSelector = null) {
  if (!el) return;
  if (document.activeElement instanceof HTMLElement && !el.contains(document.activeElement)) {
    dialogReturnFocus.set(el, document.activeElement);
  }
  if (el.tagName === "DIALOG" && typeof el.showModal === "function") {
    if (!el.open) {
      el.showModal();
    }
  } else {
    el.hidden = false;
  }
  if (focusSelector) {
    const target = el.querySelector(focusSelector);
    if (target instanceof HTMLElement) {
      window.requestAnimationFrame(() => target.focus());
    }
  }
}

export function closeModalDialog(el) {
  if (!el) return;
  if (el.tagName === "DIALOG" && typeof el.close === "function") {
    if (el.open) {
      el.close();
    }
  } else {
    el.hidden = true;
  }
  const prev = dialogReturnFocus.get(el);
  if (prev instanceof HTMLElement && document.contains(prev)) {
    prev.focus();
  }
  dialogReturnFocus.delete(el);
}

/* Standardized defensive states (Skeleton + Error with Retry) */
export function renderSkeletonRows(container, count = 4, asList = false) {
  if (!container) return;
  const rows = Array.from({ length: count }, () => `
    <div class="skeleton-row" aria-hidden="true">
      <div class="skeleton-line skeleton-line--med"></div>
      <div class="skeleton-line skeleton-line--short"></div>
    </div>
  `).join("");
  container.innerHTML = asList
    ? `<li class="skeleton-stack" aria-busy="true" aria-label="Carregando…">${rows}</li>`
    : `<div class="skeleton-stack" aria-busy="true" aria-label="Carregando…">${rows}</div>`;
}

export function renderErrorState(
  container,
  {
    title = "Não foi possível carregar os dados",
    message = "Verifique sua conexão e tente novamente.",
    kind = "",
    onRetry = null,
    asListItem = false
  } = {}
) {
  if (!container) return;
  const hint =
    kind === "static_no_api"
      ? "Este site está em modo estático sem servidor capiba-api conectado."
      : message;
  const retryId = `retry-${Math.random().toString(36).slice(2, 9)}`;
  const inner = `
    <div class="error-state" role="alert">
      <p class="error-state-title">${escapeHtml(title)}</p>
      <p class="error-state-msg">${escapeHtml(hint)}</p>
      ${onRetry ? `<button type="button" id="${retryId}" class="btn btn-secondary btn-sm">Tentar novamente</button>` : ""}
    </div>
  `;
  container.innerHTML = asListItem ? `<li>${inner}</li>` : inner;
  if (onRetry) {
    container.querySelector(`#${retryId}`)?.addEventListener("click", () => onRetry());
  }
}

/* Roving tabindex + arrow keys for role="tablist" */
export function bindRovingTablist(tablistEl, onSelect) {
  if (!tablistEl || tablistEl.dataset.rovingBound === "true") return;
  tablistEl.dataset.rovingBound = "true";
  const getTabs = () =>
    Array.from(tablistEl.querySelectorAll('[role="tab"]:not([hidden])'));

  tablistEl.addEventListener("keydown", (ev) => {
    const tabs = getTabs();
    if (!tabs.length) return;
    const idx = tabs.indexOf(document.activeElement);
    if (idx < 0) return;

    let nextIdx = -1;
    if (ev.key === "ArrowRight" || ev.key === "ArrowDown") {
      nextIdx = (idx + 1) % tabs.length;
    } else if (ev.key === "ArrowLeft" || ev.key === "ArrowUp") {
      nextIdx = (idx - 1 + tabs.length) % tabs.length;
    } else if (ev.key === "Home") {
      nextIdx = 0;
    } else if (ev.key === "End") {
      nextIdx = tabs.length - 1;
    }
    if (nextIdx >= 0) {
      ev.preventDefault();
      const target = tabs[nextIdx];
      tabs.forEach((t) => t.setAttribute("tabindex", t === target ? "0" : "-1"));
      target.focus();
      if (typeof onSelect === "function") {
        onSelect(target);
      } else {
        target.click();
      }
    }
  });
}

/* Lightweight cross-module callback registry to avoid circular imports */
export const nav = {
  switchTab: () => {},
  switchRepSubtab: () => {},
  switchCurSubtab: () => {},
  openOmniboxModal: () => {},
  openAuthDrawer: () => {},
  renderSignalAuthBar: () => {},
  selectActiveMunicipality: async () => {},
  loadTerritoryDossier: async () => {},
  searchNationalCities: async () => {},
  detectDeviceLocation: () => {},
  prefillSignalForm: async () => {},
  populateSignalFacilities: async () => {},
  loadSimilarSignals: async () => {},
  loadReputationRankings: async () => {},
  loadSilentHighValueAuditQueue: async () => {},
  loadCapitalTraceability: async () => {},
  switchCapitalSubtab: () => {},
  loadStatesOverview: async () => {},
  populateCompareCitySelects: () => {},
  refreshLedgerAudit: async () => {},
  loadSignalsList: async () => {},
  loadSignalDetail: async () => {},
  loadOfficialChannelFormOptions: async () => {},
  refreshAlgedonicNotifications: async () => {},
  openA11yDock: () => {}
};

export function registerNav(handlers) {
  Object.assign(nav, handlers);
}
