/* Capiba PWA — Regional Voice & Territorial Proximity (27 UFs · 6 Biomes · 5,571 municipalities)
 * Maintains compliance with Brazilian Law 15.263/2025 (Plain Language & VOLP) in the citizen layer,
 * preserving technical/legal terms in official dossiers and honoring the UF_THEMES contract.
 */

import { $ } from "./state.js";
import { normalizeSearchText } from "./format.js";

const NORTE_UFS = new Set(["AC", "AM", "AP", "PA", "RO", "RR", "TO"]);
const NORDESTE_UFS = new Set(["AL", "BA", "CE", "MA", "PB", "PE", "PI", "RN", "SE"]);
const CENTRO_OESTE_UFS = new Set(["DF", "GO", "MT", "MS"]);

const participatoryFallbackState = {
  disabledUfs: new Set(),
  disabledBiomes: new Set()
};

function normalizeUfCode(uf) {
  return String(uf || "").trim().toUpperCase();
}

function normalizeBiomeKey(biomeKey) {
  return normalizeSearchText(biomeKey).replace(/[\s_]+/g, "-");
}

function normalizeCitySlug(name) {
  return normalizeSearchText(name)
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

export function applyParticipatoryFallbackState(payload = {}) {
  const rawUfs = Array.isArray(payload?.disabledUfs)
    ? payload.disabledUfs
    : Array.isArray(payload?.disabled_ufs)
      ? payload.disabled_ufs
      : [];
  const rawBiomes = Array.isArray(payload?.disabledBiomes)
    ? payload.disabledBiomes
    : Array.isArray(payload?.disabled_biomes)
      ? payload.disabled_biomes
      : [];

  participatoryFallbackState.disabledUfs.clear();
  participatoryFallbackState.disabledBiomes.clear();

  for (const uf of rawUfs) {
    const norm = normalizeUfCode(uf);
    if (norm) participatoryFallbackState.disabledUfs.add(norm);
  }
  for (const biome of rawBiomes) {
    const norm = normalizeBiomeKey(biome);
    if (norm) participatoryFallbackState.disabledBiomes.add(norm);
  }

  const directives = Array.isArray(payload?.fallback_directives)
    ? payload.fallback_directives
    : Array.isArray(payload?.localized_fallbacks)
      ? payload.localized_fallbacks
      : [];
  for (const dir of directives) {
    if (!dir || dir.fallback_to_neutral_plain_language === false) continue;
    const normUf = normalizeUfCode(dir.uf);
    const normBiome = normalizeBiomeKey(dir.biome_key || dir.biomeKey);
    if (normUf) participatoryFallbackState.disabledUfs.add(normUf);
    if (normBiome) participatoryFallbackState.disabledBiomes.add(normBiome);
  }

  return getParticipatoryFallbackState();
}

export function getParticipatoryFallbackState() {
  return {
    disabledUfs: Array.from(participatoryFallbackState.disabledUfs),
    disabledBiomes: Array.from(participatoryFallbackState.disabledBiomes)
  };
}

export function shouldFallbackToNeutralPlainLanguage({ uf = "", biomeKey = "" } = {}) {
  const normUf = normalizeUfCode(uf);
  const normBiome = normalizeBiomeKey(biomeKey);
  if (normUf && participatoryFallbackState.disabledUfs.has(normUf)) {
    return true;
  }
  if (normBiome && participatoryFallbackState.disabledBiomes.has(normBiome)) {
    return true;
  }
  return false;
}

export function isRegionalVoiceEnabled() {
  if (typeof document === "undefined") return true;
  return document.documentElement?.dataset?.regionalVoice !== "off";
}

export function getTerritoryDivisionLabels(uf, cityName, options = {}) {
  const code = normalizeUfCode(uf);
  if (!isRegionalVoiceEnabled() || shouldFallbackToNeutralPlainLanguage({ uf: code, biomeKey: options?.biomeKey })) {
    return {
      unit: "Região ou Bairro",
      mapPrompt:
        "Escolha uma região ou bairro no mapa, ou use os filtros abaixo para consultar dados do Censo IBGE 2022, escolas, postos de saúde e Conselho Tutelar."
    };
  }
  const norm = normalizeCitySlug(cityName);

  if (norm === "recife") {
    return {
      unit: "RPA ou Bairro",
      mapPrompt:
        "Alterne entre visão por RPA (Região Político-Administrativa) ou Bairro/Zona Rural no mapa, ou filtre abaixo para ver dados do Censo IBGE 2022, escolas, postos de saúde e Conselho Tutelar."
    };
  }
  if (norm === "sao-paulo" && code === "SP") {
    return {
      unit: "Subprefeitura ou Distrito",
      mapPrompt:
        "Alterne entre visão por Subprefeitura/Distrito ou Bairro no mapa, ou filtre abaixo para ver dados do Censo IBGE 2022, rede pública e Conselho Tutelar."
    };
  }
  if (code === "DF" || (norm === "rio-de-janeiro" && code === "RJ")) {
    return {
      unit: "Região Administrativa ou Bairro",
      mapPrompt:
        "Alterne entre visão por Região Administrativa ou Bairro no mapa, ou filtre abaixo para consultar Censo IBGE 2022, rede pública e Conselho Tutelar."
    };
  }
  if (norm === "belo-horizonte" || norm === "fortaleza" || norm === "curitiba") {
    return {
      unit: "Regional ou Bairro",
      mapPrompt:
        "Alterne entre visão por Regional ou Bairro no mapa, ou filtre abaixo para consultar Censo IBGE 2022, rede pública e Conselho Tutelar."
    };
  }
  if (NORTE_UFS.has(code)) {
    return {
      unit: "Bairro, Distrito ou Comunidade",
      mapPrompt:
        "Alterne entre visão por Distrito/Região ou Bairro, Comunidade e Zona Rural no mapa, ou filtre abaixo para consultar Censo IBGE 2022, rede pública e Conselho Tutelar."
    };
  }
  return {
    unit: "Região, Distrito ou Bairro",
    mapPrompt:
      "Alterne entre visão por Região/Distrito ou Bairro/Zona Rural no mapa, ou use os filtros abaixo para consultar Censo IBGE 2022, rede pública e Conselho Tutelar."
  };
}

export function getCorroborationLabel(uf, options = {}) {
  const code = normalizeUfCode(uf);
  if (!isRegionalVoiceEnabled() || shouldFallbackToNeutralPlainLanguage({ uf: code, biomeKey: options?.biomeKey })) {
    return "Eu também";
  }
  if (code === "MG") return "Aqui também, uai";
  if (code === "RS") return "Por aqui também, tchê";
  if (NORDESTE_UFS.has(code)) return "Aqui também tá assim";
  if (NORTE_UFS.has(code)) return "Confirmo daqui";
  if (CENTRO_OESTE_UFS.has(code)) return "Aqui também acontece";
  if (code) return "Eu também vejo isso";
  return "Eu também";
}

export function getBiomeSeasonalContext(biomeKey, date = new Date(), options = {}) {
  const normBiome = normalizeBiomeKey(biomeKey);
  if (!isRegionalVoiceEnabled() || shouldFallbackToNeutralPlainLanguage({ uf: options?.uf, biomeKey: normBiome })) {
    return "Monitoramento contínuo pelos dados públicos oficiais e relatos da comunidade";
  }
  const month = date.getMonth(); // 0 = Jan, 11 = Dec
  switch (normBiome) {
    case "amazonia":
      return month <= 4 || month === 11
        ? "Época de cheias e chuvas fortes · atenção a drenagem, igarapés e transporte fluvial"
        : "Período de vazante / estiagem · atenção a abastecimento, fumaça e acesso às comunidades";
    case "caatinga":
      return month >= 1 && month <= 5
        ? "Quadra chuvosa · atenção a barragens, drenagem urbana e cisternas"
        : "Estação seca no semiárido · atenção a abastecimento de água e proteção contra calor extremo";
    case "cerrado":
      return month >= 4 && month <= 8
        ? "Estação seca · atenção a baixa umidade, queimadas e saúde respiratória"
        : "Período chuvoso · atenção a enxurradas, erosão e manutenção de vias";
    case "mata-atlantica":
      return month >= 10 || month <= 3
        ? "Meses de chuvas intensas e calor · atenção a encostas, drenagem e arborização"
        : "Estação mais amena · atenção a manutenção preventiva de encostas e rede de saúde";
    case "pampa":
      return month >= 4 && month <= 8
        ? "Frentes frias e inverno · atenção a aquecimento, escolas e proteção social"
        : "Primavera/verão · atenção a temporais rápidos e infraestrutura rural";
    case "pantanal":
      return month >= 10 || month <= 3
        ? "Cheia da planície · atenção a acessos rurais, escolas e saúde"
        : "Estiagem pantaneira · alerta máximo contra incêndios e falta d'água";
    default:
      return "Monitoramento territorial contínuo pelos dados públicos e relatos da comunidade";
  }
}

export function getBiomeInfraHint(biomeKey, options = {}) {
  const normBiome = normalizeBiomeKey(biomeKey);
  if (!isRegionalVoiceEnabled() || shouldFallbackToNeutralPlainLanguage({ uf: options?.uf, biomeKey: normBiome })) {
    return "Ex.: falta de água, buraco na rua, falta de remédio no posto de saúde ou escola sem estrutura";
  }
  switch (normBiome) {
    case "amazonia":
      return "Ex.: ponte de madeira, igarapé entupido, falta de água ou posto de saúde sem médico";
    case "caatinga":
      return "Ex.: falta d'água na rede, cisterna, calçamento, escola ou posto de saúde";
    case "cerrado":
      return "Ex.: falta de ônibus, rua sem asfalto, queimada urbana ou creche sem vaga";
    case "pantanal":
      return "Ex.: estrada alagada, drenagem, abastecimento ou transporte escolar";
    case "pampa":
      return "Ex.: escola sem aquecimento, buraco na via, posto de saúde ou transporte";
    default:
      return "Ex.: deslizamento em encosta, bueiro entupido, falta de remédio na UBS ou ônibus";
  }
}

export function buildSolarGreeting({ cityName, solarPhase, demonym, uf = "", biomeKey = "" }) {
  const safeCity = String(cityName || "").trim();
  if (!safeCity) return "";
  const fallbackNeutral = shouldFallbackToNeutralPlainLanguage({ uf, biomeKey });
  const regional = isRegionalVoiceEnabled() && !fallbackNeutral;
  const prefixMap = regional
    ? {
        dawn: `Amanhecer em ${safeCity}`,
        morning: `Bom dia, ${safeCity}`,
        noon: `Sol alto em ${safeCity}`,
        afternoon: `Boa tarde, ${safeCity}`,
        dusk: `Fim de tarde em ${safeCity}`,
        night: `Boa noite, ${safeCity}`
      }
    : {
        dawn: `Amanhecer em ${safeCity}`,
        morning: `Manhã em ${safeCity}`,
        noon: `Meio-dia em ${safeCity}`,
        afternoon: `Tarde em ${safeCity}`,
        dusk: `Entardecer em ${safeCity}`,
        night: `Noite em ${safeCity}`
      };

  const base = prefixMap[solarPhase] || `Panorama de ${safeCity}`;
  if (fallbackNeutral) {
    return base;
  }
  const demonymClean = String(demonym || "").trim();
  const demonymPart =
    demonymClean && demonymClean.toLowerCase() !== safeCity.toLowerCase()
      ? ` · Território ${demonymClean}`
      : "";
  return `${base}${demonymPart}`;
}

export function applyRegionalMicrocopy(municipality, { solarPhase = "", demonym = "", biomeKey = "" } = {}) {
  if (typeof document === "undefined" || !municipality) return;
  const uf = normalizeUfCode(municipality.uf);
  const cityName = String(municipality.name || "").trim();
  const resolvedBiome = biomeKey || municipality.biome_key || municipality.biomeKey || "";
  const divisions = getTerritoryDivisionLabels(uf, cityName, { biomeKey: resolvedBiome });

  const mapSubEl = $("#map-card-subtitle");
  if (mapSubEl) {
    mapSubEl.textContent = divisions.mapPrompt;
  }

  const greetingEl = $("#hero-solar-greeting");
  if (greetingEl) {
    const greeting = buildSolarGreeting({
      cityName,
      solarPhase,
      demonym,
      uf,
      biomeKey: resolvedBiome
    });
    if (greeting) {
      greetingEl.textContent = greeting;
      greetingEl.hidden = false;
    } else {
      greetingEl.hidden = true;
    }
  }

  const citySlug = normalizeCitySlug(cityName) || "municipio";
  const ufSlug = uf ? uf.toLowerCase() : "br";
  const orgPlaceholder = cityName
    ? `Ex.: Prefeitura de ${cityName}, Câmara Municipal, Secretaria de Saúde`
    : "Ex.: Prefeitura do município, Câmara Municipal, Secretaria de Saúde";

  ["#reg-pep-org", "#govbr-complete-pep-org", "#edit-pep-org"].forEach((sel) => {
    const el = $(sel);
    if (el) el.placeholder = orgPlaceholder;
  });

  const csrInput = $("#csr-entity-id");
  if (csrInput) {
    csrInput.placeholder = `Ex.: CNPJ 00.000.000/0001-91 ou br-${ufSlug}-${citySlug}`;
  }

  const confirmText = getCorroborationLabel(uf, { biomeKey: resolvedBiome });
  document.querySelectorAll("[data-corroborate-label]").forEach((el) => {
    el.textContent = confirmText;
  });
}

export const LIVED_TERRITORY_LABELS = Object.freeze({
  comunidade: "Comunidade / Povoado",
  territorio: "Território Vivido",
  bacia: "Bacia / Vale / Igarapé",
  regiao_de_saude: "Região de Saúde / Microrregião",
  sertao: "Sertão / Semiárido",
  zona_rural: "Zona Rural / Sítio",
  distrito: "Distrito / Vila",
  quilombo: "Território Quilombola",
  aldeia: "Aldeia / Terra Indígena",
  assentamento: "Assentamento / Área Agrária"
});

export function getLivedTerritoryLabel(key) {
  const norm = normalizeSearchText(key).replace(/\s+/g, "_");
  return LIVED_TERRITORY_LABELS[norm] || String(key || "Território");
}
