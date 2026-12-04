/* Capiba PWA — Estado compartilhado, labels de domínio, DOM helpers e registro de navegação */

export const state = {
  states: [],
  statesOverview: [],
  selectedOverviewUf: null,
  municipalities: [],
  activeMunicipality: null,
  rpas: [],
  neighborhoods: [],
  domains: [],
  verifiedOrgs: [],
  cityAuthorities: [],
  geoJson: null,
  selectedRpaId: null,
  selectedTerritoryId: null,
  selectedSignalId: null,
  selectedSignalDetail: null,
  lastDossier: null,
  authToken: window.localStorage.getItem("capiba_auth_token") || null,
  citizen: null,
  deviceLocation: null,
  detectedLocationCityId: null,
  detectedLocationTerritoryId: null,
  reputationItems: [],
  selectedReputationKey: null,
  activeCapitalTab: "contracts",
  mapZoom: 1,
  mapPanX: 0,
  mapPanY: 0
};

export const DOMAIN_LABELS = {
  educacao_infantil_basica: "Educação Infantil e Básica",
  saude_atencao_primaria: "Saúde e Atenção Primária",
  assistencia_social_protecao: "Assistência Social e Proteção",
  direitos_crianca_adolescente: "Direitos da Criança e Adolescente",
  saneamento_agua_residuos: "Saneamento, Água e Resíduos",
  habitacao_regularizacao: "Habitação e Regularização",
  mobilidade_transporte: "Mobilidade e Transporte",
  cultura_esporte_lazer: "Cultura, Esporte e Lazer",
  seguranca_cidadania: "Segurança e Cidadania",
  transparencia_orcamento: "Transparência e Orçamento"
};

export const RACI_LABELS = {
  primary_executor: "Executor Primário",
  articulator_requester: "Articulador / Requisitante",
  legislative_oversight: "Fiscalização Legislativa",
  legal_guarantor: "Garantidor Jurídico (MP / Defensoria)",
  audit_control: "Controle Interno / Contas",
  judicial_forum_ref: "Foro Judicial Competente"
};

export const STAGE_TITLES = {
  1: "Estágio 1 — Operacional (Execução + Conselho/CT)",
  2: "Estágio 2 — Controle Político, Interno & Top-3 TSE",
  3: "Estágio 3 — Provocação Jurídica & Contas (MP/DPE/TCE)",
  4: "Estágio 4 — Escalonamento Federativo / Sistêmico"
};

export const TIER_LABELS = {
  logged: "Registrado",
  flagged_anomaly: "Anomalia / Burst",
  corroborated: "Corroborado",
  alert_ready: "Pronto p/ Alerta",
  dispatched: "Despachado",
  response_under_review: "Resposta em Revisão",
  escalated: "Escalonado",
  resolved_confirmed: "Resolvido e Confirmado"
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
  ideb_anos_finais: "IDEB Anos Finais (Rede Pública)",
  taxa_mortalidade_infantil: "Mortalidade Infantil",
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

export function showToast(message) {
  const el = $("#toast");
  if (!el) return;
  el.textContent = message;
  el.hidden = false;
  window.clearTimeout(showToast._timer);
  showToast._timer = window.setTimeout(() => {
    el.hidden = true;
  }, 3600);
}

let loadingDepth = 0;
let loadingHideTimer = null;

export function beginAppLoading(label = "Carregando dados do território…") {
  loadingDepth += 1;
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
  }
}

export function endAppLoading() {
  loadingDepth = Math.max(0, loadingDepth - 1);
  if (loadingDepth > 0) return;
  const overlay = $("#app-loading-overlay");
  if (!overlay) return;
  overlay.classList.add("is-hidden");
  overlay.setAttribute("aria-busy", "false");
  window.clearTimeout(loadingHideTimer);
  loadingHideTimer = window.setTimeout(() => {
    if (loadingDepth === 0) {
      overlay.hidden = true;
    }
  }, 290);
}

/* Registrador leve de callbacks entre módulos para evitar imports circulares */
export const nav = {
  switchTab: () => {},
  openAuthDrawer: () => {},
  renderSignalAuthBar: () => {},
  selectActiveMunicipality: async () => {},
  searchNationalCities: async () => {},
  detectDeviceLocation: () => {},
  prefillSignalForm: async () => {},
  populateSignalFacilities: async () => {},
  loadSimilarSignals: async () => {},
  loadReputationRankings: async () => {},
  loadSilentHighValueAuditQueue: async () => {},
  loadCapitalTraceability: async () => {},
  loadStatesOverview: async () => {},
  populateCompareCitySelects: () => {},
  refreshLedgerAudit: async () => {},
  loadSignalsList: async () => {},
  loadSignalDetail: async () => {},
  loadOfficialChannelFormOptions: async () => {}
};

export function registerNav(handlers) {
  Object.assign(nav, handlers);
}
