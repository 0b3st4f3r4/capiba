/* Capiba PWA — Living Territory Encyclopedia (3 Surfaces: Vital, Epistemic & Governance)
 * Integrates sovereign backend data (/api/territories/{id}/wiki) with offline astronomical engine
 * (solar-ephemeris.js) and reflects biome, climate, timezone, and solar cycle in the city hero.
 */

import { $, bindRovingTablist, state } from "./state.js";
import { apiRequest, createSlotSignal } from "./api.js";
import { escapeHtml, formatMathHtml, formatNumber, normalizeSearchText as normalizeSearch } from "./format.js";
import { applyHeroBiomeAndSolar } from "./city-hero-bank.js";
import { applyRegionalMicrocopy } from "./regional-voice.js";
import { isPlainGuideActive } from "./accessibility.js";
import {
  UF_FALLBACK_COORDS,
  classifyBrazilBiome,
  computeSolarEphemeris,
  formatLocalTimeFromOffset,
  renderSolarArcSvg,
  resolveBrazilTimezone
} from "./solar-ephemeris.js";

let wikiRequestSeq = 0;
let activeClockInterval = null;
let activeClockTzOffset = null;
let clockVisibilityBound = false;
let currentWikiData = null;
let currentSolarDateOverride = null;

function stopLocalClock() {
  if (activeClockInterval !== null) {
    clearInterval(activeClockInterval);
    activeClockInterval = null;
  }
}

function updateLocalClockDisplay() {
  if (activeClockTzOffset === null) return;
  const nowLocal = formatLocalTimeFromOffset(activeClockTzOffset, new Date());
  const heroClock = $("#hero-atmo-clock");
  if (heroClock) heroClock.textContent = nowLocal.time;
  const obsClock = $("#wiki-solar-live-clock");
  if (obsClock) obsClock.textContent = nowLocal.time;
}

function ensureClockVisibilityListener() {
  if (clockVisibilityBound || typeof document === "undefined") return;
  clockVisibilityBound = true;
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      stopLocalClock();
    } else if (activeClockTzOffset !== null) {
      updateLocalClockDisplay();
      if (activeClockInterval === null) {
        activeClockInterval = setInterval(updateLocalClockDisplay, 30_000);
      }
    }
  });
}

function startLocalClock(tzOffsetMin) {
  stopLocalClock();
  activeClockTzOffset = tzOffsetMin;
  ensureClockVisibilityListener();
  updateLocalClockDisplay();
  if (typeof document === "undefined" || !document.hidden) {
    activeClockInterval = setInterval(updateLocalClockDisplay, 30_000);
  }
}

function formatHumanCacheStatus(raw) {
  const key = String(raw || "").trim().toLowerCase();
  if (!key) return "";
  if (key === "fresh" || key === "hit" || key === "live") return "Dados atualizados";
  if (key === "stale" || key === "cached" || key === "warm") return "Cópia local recente";
  if (key.includes("offline")) return "Modo sem internet (local)";
  if (key === "miss") return "Consulta direta";
  return raw;
}

function provenanceBadgeClass(tier) {
  switch (tier) {
    case "astronomical_exact":
    case "official_api":
    case "db_official":
      return "badge-success";
    case "community_wiki":
      return "badge-primary";
    default:
      return "badge-muted";
  }
}

function provenanceTierLabel(tier) {
  switch (tier) {
    case "astronomical_exact":
      return "Cálculo Astronômico Exato";
    case "official_api":
      return "API Oficial";
    case "db_official":
      return "Banco Oficial Capiba";
    case "community_wiki":
      return "Wikipédia / Wikidata";
    case "biome_reference":
      return "Referência Científica Regional";
    default:
      return "Referência";
  }
}

function safeExternalLink(url, label) {
  const s = String(url || "").trim();
  if (!s.startsWith("https://")) return "";
  return `<a class="wiki-source-link" href="${escapeHtml(s)}" target="_blank" rel="noopener noreferrer">${escapeHtml(label)}</a>`;
}

function formatMetricVal(key, val) {
  if (val === null || val === undefined) return "—";
  if (key.endsWith("_brl")) return formatNumber(val, "brl");
  if (key.endsWith("_pct")) return formatNumber(val, "pct");
  if (key.startsWith("ideb_")) return Number(val).toFixed(1).replace(".", ",");
  if (key === "infant_mortality_rate" || key === "taxa_mortalidade_infantil") return `${Number(val).toFixed(1).replace(".", ",")} ‰`;
  return formatNumber(val, 0);
}

const WIKI_METRIC_LABELS = {
  populacao_total: "População (Censo 2022)",
  infant_mortality_rate: "Mortalidade Infantil",
  adequate_sanitation_pct: "Saneamento Adequado",
  equipamentos_saude_cnes: "Equipamentos de Saúde (CNES)",
  ideb_early_years: "IDEB Anos Iniciais",
  ideb_late_years: "IDEB Anos Finais",
  literacy_rate_pct: "Alfabetização (15+)",
  escolas_e_creches: "Escolas e Creches",
  divisoes_territoriais: "Divisões Territoriais",
  fontes_oficiais_ingeridas: "Fontes Oficiais Ingeridas",
  omissoes_verificadas: "Omissões Verificadas",
  pib_per_capita_brl: "PIB per capita",
  household_per_capita_income_brl: "Renda Domiciliar per capita",
  loa_autorizado_brl: "LOA Autorizada",
  loa_pago_brl: "LOA Paga",
  loa_execucao_pct: "Execução Orçamentária LOA",
  contratos_pncp_qtd: "Contratos Públicos (PNCP)",
  contratos_pncp_brl: "Volume Contratos PNCP",
  autoridades_ativas: "Órgãos & Autoridades",
  conselhos_tutelares: "Conselhos Tutelares",
  espacos_cultura_esporte: "Espaços Cultura & Esporte",
  oscs_cadastradas: "OSCs Cadastradas",
  oscs_verificadas: "OSCs Verificadas"
};

const DOSSIER_DUPLICATE_METRIC_KEYS = new Set([
  "populacao_total",
  "infant_mortality_rate",
  "adequate_sanitation_pct",
  "ideb_early_years",
  "ideb_late_years",
  "literacy_rate_pct",
  "pib_per_capita_brl",
  "household_per_capita_income_brl",
  "divisoes_territoriais",
  "fontes_oficiais_ingeridas",
  "omissoes_verificadas",
  "autoridades_ativas",
  "oscs_cadastradas"
]);

const KOPPEN_HERO_LABELS = {
  "As / Am": {
    label: "Tropical litorâneo (As/Am)",
    title: "Köppen As/Am: clima tropical quente e úmido com verão mais seco e chuvas de outono-inverno (típico do litoral do Nordeste)"
  },
  "Af / Am": {
    label: "Equatorial úmido (Af/Am)",
    title: "Köppen Af/Am: clima equatorial quente e chuvoso o ano inteiro ou com curta estação menos chuvosa"
  },
  BSh: {
    label: "Semiárido quente (BSh)",
    title: "Köppen BSh: clima semiárido quente com alta insolação e chuvas concentradas em poucos meses"
  },
  "Aw / Cwa": {
    label: "Tropical sazonal (Aw/Cwa)",
    title: "Köppen Aw/Cwa: clima tropical com verão chuvoso e inverno seco"
  },
  "Cwa / Aw": {
    label: "Tropical de altitude (Cwa/Aw)",
    title: "Köppen Cwa/Aw: clima tropical/subtropical de altitude com verão chuvoso e inverno seco"
  },
  Aw: {
    label: "Tropical de savana (Aw)",
    title: "Köppen Aw: clima tropical com verão quente e chuvoso e inverno seco"
  },
  As: {
    label: "Tropical verão seco (As)",
    title: "Köppen As: clima tropical com verão seco e chuvas de outono-inverno"
  },
  Am: {
    label: "Tropical úmido (Am)",
    title: "Köppen Am: clima tropical de monção, quente e úmido com estação seca curta"
  },
  Af: {
    label: "Equatorial úmido (Af)",
    title: "Köppen Af: clima equatorial quente e chuvoso sem estação seca definida"
  },
  Cfa: {
    label: "Subtropical úmido (Cfa)",
    title: "Köppen Cfa: clima subtropical com chuvas bem distribuídas e verão quente"
  },
  "Cfa / Cfb": {
    label: "Subtropical úmido (Cfa/Cfb)",
    title: "Köppen Cfa/Cfb: clima subtropical úmido ou temperado de altitude com chuvas bem distribuídas"
  },
  Cfb: {
    label: "Temperado oceânico (Cfb)",
    title: "Köppen Cfb: clima temperado/subtropical de altitude com verões amenos"
  },
  Cwa: {
    label: "Tropical de altitude (Cwa)",
    title: "Köppen Cwa: clima subtropical/tropical de altitude com inverno seco e verão quente"
  },
  Cwb: {
    label: "Subtropical de altitude (Cwb)",
    title: "Köppen Cwb: clima subtropical de altitude com inverno seco e verão ameno"
  }
};

function formatKoppenHero(rawKoppen) {
  const clean = String(rawKoppen || "").trim();
  if (!clean) {
    return { label: "Clima regional", title: "Classificação climática regional" };
  }
  if (KOPPEN_HERO_LABELS[clean]) {
    return KOPPEN_HERO_LABELS[clean];
  }
  const label = /^clima\b/i.test(clean) ? clean : `Clima ${clean}`;
  return { label, title: `Classificação climática: ${clean}` };
}

function buildIbgeCitiesUrl(uf, cityName) {
  const ufLow = String(uf || "").trim().toLowerCase();
  const slug = normalizeSearch(cityName)
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  if (!ufLow || !slug) return null;
  return `https://cidades.ibge.gov.br/brasil/${encodeURIComponent(ufLow)}/${encodeURIComponent(slug)}`;
}

function buildOfflineFallbackWiki(municipality, dossier = null, provenance = null, territoryRep = null) {
  const uf = String(municipality?.uf || "").trim().toUpperCase();
  const cityName = String(municipality?.name || "Brasil");
  const ibgeCode = municipality?.ibge_code ? String(municipality.ibge_code) : null;
  const fallbackCoord = UF_FALLBACK_COORDS[uf] || [-14.235, -51.9253];
  const lat = Number(dossier?.territory?.centroid_lat ?? municipality?.centroid_lat ?? fallbackCoord[0]);
  const lon = Number(dossier?.territory?.centroid_lon ?? municipality?.centroid_lon ?? fallbackCoord[1]);
  const now = new Date();
  const tz = resolveBrazilTimezone(uf, ibgeCode || "", lon, now);
  const solar = computeSolarEphemeris(lat, lon, tz.utc_offset_minutes, tz.local_date_now, now);
  const biomeKey = classifyBrazilBiome(uf, lat, lon);
  const biomeNames = {
    amazonia: "Amazônia",
    caatinga: "Caatinga",
    cerrado: "Cerrado",
    "mata-atlantica": "Mata Atlântica",
    pampa: "Pampa",
    pantanal: "Pantanal",
    brazil: "Biomas do Brasil"
  };
  const biomeName = biomeNames[biomeKey] || "Biomas do Brasil";
  const oi = territoryRep?.official_outcome_index || null;

  const indMap = {};
  for (const ind of dossier?.indicators || []) {
    if (indMap[ind.metric_key] === undefined) indMap[ind.metric_key] = ind.metric_value;
  }

  const vitalMetrics = {};
  if (indMap.populacao_total !== undefined) vitalMetrics.populacao_total = indMap.populacao_total;
  const mortVal = indMap.infant_mortality_rate ?? indMap.taxa_mortalidade_infantil;
  const sanVal = indMap.adequate_sanitation_pct ?? indMap.saneamento_adequado_pct;
  if (mortVal !== undefined) vitalMetrics.infant_mortality_rate = mortVal;
  if (sanVal !== undefined) vitalMetrics.adequate_sanitation_pct = sanVal;

  const eduMetrics = {};
  const idebEarlyVal = indMap.ideb_early_years ?? indMap.ideb_anos_iniciais;
  const idebLateVal = indMap.ideb_late_years ?? indMap.ideb_anos_finais;
  const litVal = indMap.literacy_rate_pct ?? indMap.taxa_alfabetizacao_pct;
  if (idebEarlyVal !== undefined) eduMetrics.ideb_early_years = idebEarlyVal;
  if (idebLateVal !== undefined) eduMetrics.ideb_late_years = idebLateVal;
  if (litVal !== undefined) eduMetrics.literacy_rate_pct = litVal;
  if (provenance) {
    eduMetrics.fontes_oficiais_ingeridas = provenance.ingested_sources ?? 0;
    eduMetrics.omissoes_verificadas = provenance.entity_omissions_verified ?? 0;
  }

  const econMetrics = {};
  if (indMap.pib_per_capita_brl !== undefined) econMetrics.pib_per_capita_brl = indMap.pib_per_capita_brl;
  const incVal = indMap.household_per_capita_income_brl ?? indMap.renda_domiciliar_per_capita_brl;
  if (incVal !== undefined) econMetrics.household_per_capita_income_brl = incVal;

  const instMetrics = {
    autoridades_ativas: (dossier?.authorities || []).length,
    oscs_cadastradas: (dossier?.community_orgs || []).length
  };
  const smallCellSuppressed = Boolean(
    dossier?.small_cell_suppressed ||
      dossier?.coercion_protection?.small_cell_protection_active ||
      (Array.isArray(dossier?.signals) && dossier.signals.some((s) => Boolean(s?.small_cell_suppressed)))
  );

  return {
    requested_territory_id: dossier?.territory?.id || municipality?.id || "",
    municipality_id: municipality?.id || "",
    city_name: cityName,
    uf,
    state_name: uf,
    ibge_code: ibgeCode,
    coordinates: [Number(lat.toFixed(4)), Number(lon.toFixed(4))],
    lead_summary: `${cityName} (${uf}) em modo offline/DTN: efemérides solares calculadas localmente em tempo real com coordenadas do município e dados locais em cache.`,
    wikipedia_url: null,
    wikidata_qid: null,
    timezone: tz,
    cache_status: "offline-pwa-fallback",
    small_cell_suppressed: smallCellSuppressed,
    generated_at: now.toISOString(),
    surfaces: {
      vital: {
        score_ppm: oi?.s_vital_ppm ?? null,
        score_pct: oi?.s_vital_pct ?? null,
        is_binding: oi?.binding_axis === "vital",
        critical_vital_alert: Boolean(oi?.critical_vital_alert),
        biome_key: biomeKey,
        biome_name: biomeName,
        koppen_code: "Clima Regional",
        climate_summary: "Conecte-se ao servidor Capiba para sincronizar classificação climática, hidrografia, geologia e espécies georreferenciadas (GBIF).",
        hydrography_basin: "Bacia Regional (ANA)",
        geology_province: "Província Geológica (CPRM/SGB)",
        altitude_m: null,
        solar,
        climate: {
          title: "Clima & Atmosfera (Modo Offline)",
          summary: "Resumo climático completo sincronizado sob demanda quando o nó Capiba estiver online.",
          highlights: ["Efemérides solares e fuso horário continuam ativos 100% offline."],
          source_label: "Modo Offline / DTN",
          source_url: null,
          provenance_tier: "biome_reference"
        },
        vegetation: {
          title: `Bioma ${biomeName}`,
          summary: "Cobertura vegetal e fitofisionomias completas sincronizadas via proxy soberano quando online.",
          highlights: [`Bioma regional estimado por UF: ${biomeName}`],
          source_label: "Referência Regional",
          source_url: null,
          provenance_tier: "biome_reference"
        },
        hydrography: {
          title: "Hidrografia & Recursos Hídricos",
          summary: "Dados detalhados de bacias e corpos d'água disponíveis ao sincronizar com o servidor Capiba.",
          highlights: [],
          source_label: "Referência Regional",
          source_url: null,
          provenance_tier: "biome_reference"
        },
        geology: {
          title: "Geologia & Relevo",
          summary: "Perfil geológico completo disponível ao sincronizar com o servidor Capiba.",
          highlights: [],
          source_label: "Referência Regional",
          source_url: null,
          provenance_tier: "biome_reference"
        },
        species: [],
        species_source_note: "Catálogo de espécies (GBIF + ICMBio) carregado ao conectar ao nó Capiba.",
        vital_metrics: vitalMetrics,
        surface_implications: [
          `Fotoperíodo calculado localmente: ${solar.day_length_label} (${solar.sunrise_local} → ${solar.sunset_local}).`
        ]
      },
      epistemic: {
        score_ppm: oi?.s_epi_ppm ?? null,
        score_pct: oi?.s_epi_pct ?? null,
        is_binding: oi?.binding_axis === "epistemic",
        opacity_alert: Boolean(oi?.opacity_alert),
        blind_spot_warning: Boolean(oi?.epistemic_blind_spot?.warning),
        foundation_date: null,
        demonym: null,
        area_km2: null,
        regional: {
          macroregion: "Brasil",
          uf,
          state_name: uf,
          mesorregiao: null,
          microrregiao: null,
          intermediate_region: null,
          immediate_region: null,
          source_label: "Modo Offline"
        },
        history: {
          title: `História de ${cityName}`,
          summary: "Seção histórica completa (IBGE + Wikipédia PT + Wikidata) sincronizada quando o servidor Capiba estiver acessível.",
          highlights: [],
          source_label: "Modo Offline",
          source_url: null,
          provenance_tier: "biome_reference"
        },
        geography: {
          title: `Geografia Regional de ${cityName}`,
          summary: `Coordenadas geográficas ${lat.toFixed(4)}°, ${lon.toFixed(4)}° (${solar.hemisphere}), fuso ${tz.iana_id} (${tz.utc_offset_label}).`,
          highlights: [],
          source_label: "Catálogo Local",
          source_url: null,
          provenance_tier: "db_official"
        },
        education_and_data: eduMetrics,
        surface_implications: [
          "A Superfície Epistêmica (S_epi) separa dados não auditados de omissões verificadas."
        ]
      },
      governance: {
        score_ppm: oi?.s_gov_ppm ?? null,
        score_pct: oi?.s_gov_pct ?? null,
        is_binding: oi?.binding_axis === "governance",
        economy: {
          title: `Economia de ${cityName}`,
          summary: "Indicadores econômicos oficiais e narrativa produtiva sincronizados via servidor Capiba.",
          highlights: [],
          source_label: "Banco Local / Offline",
          source_url: null,
          provenance_tier: "db_official"
        },
        culture: {
          title: `Cultura & Comunidade de ${cityName}`,
          summary: "Patrimônio cultural, manifestações e rede de OSCs sincronizados via servidor Capiba.",
          highlights: [],
          source_label: "Banco Local / Offline",
          source_url: null,
          provenance_tier: "db_official"
        },
        economic_and_fiscal_metrics: econMetrics,
        institutional_metrics: instMetrics,
        surface_implications: [
          "A Superfície de Governança (S_gov) integra orçamento real (LOA), contratos PNCP e rede de controle."
        ]
      }
    },
    sources: [
      {
        label: "Cálculo Astronômico Solar NOAA / Meeus (Offline)",
        kind: "astronomical_exact",
        url: null,
        status: "computed_offline"
      }
    ]
  };
}

/**
 * Immediately reflects real biome, mesoregion, climate, local timezone/time, and solar cycle
 * on the City Page Hero (`#city-hero-stage`).
 */
export function applyWikiToCityHero(wiki) {
  if (!wiki) return;
  const vital = wiki.surfaces?.vital;
  const epi = wiki.surfaces?.epistemic;
  const solar = vital?.solar;
  const tz = wiki.timezone;

  if (vital?.biome_key || solar) {
    applyHeroBiomeAndSolar(vital?.biome_key || null, solar || null);
  }

  const atmoBar = $("#city-hero-atmosphere");
  if (!atmoBar) return;

  const mesoEl = $("#hero-atmo-meso");
  const climateEl = $("#hero-atmo-climate");
  const tzEl = $("#hero-atmo-tz");
  const sunEl = $("#hero-atmo-sun");

  if (mesoEl) {
    const parts = [];
    if (epi?.regional?.mesorregiao) parts.push(`Mesorregião ${epi.regional.mesorregiao}`);
    else if (epi?.regional?.macroregion) parts.push(`Região ${epi.regional.macroregion}`);
    if (vital?.biome_name) parts.push(vital.biome_name);
    mesoEl.textContent = parts.join(" · ") || "—";
  }

  if (climateEl) {
    const formatted = formatKoppenHero(vital?.koppen_code);
    climateEl.textContent = formatted.label;
    climateEl.title = formatted.title;
  }

  if (tzEl && tz) {
    tzEl.innerHTML = `${escapeHtml(tz.utc_offset_label)} · <strong id="hero-atmo-clock" class="mono">${escapeHtml(tz.local_time_now)}</strong>`;
    startLocalClock(tz.utc_offset_minutes);
  }

  if (sunEl && solar) {
    sunEl.textContent = `Sol ${solar.sunrise_local} → ${solar.sunset_local} · ${solar.day_length_label} (${solar.solar_phase_label})`;
  }

  if (state.activeMunicipality) {
    applyRegionalMicrocopy(state.activeMunicipality, {
      solarPhase: solar?.solar_phase || "",
      demonym: epi?.demonym || ""
    });
  }

  atmoBar.hidden = false;
}

const SENSITIVE_MEMORY_METRIC_RE = /(signal|relato|denuncia|incidente|alerta|ocorrencia|corroboracao|conflito)/i;

function sanitizeInstitutionalMetrics(metricsObj, smallCellProtected) {
  const out = {};
  for (const [key, val] of Object.entries(metricsObj || {})) {
    if (key === "small_cell_suppressed" || key === "small_cell_protection_active") {
      continue;
    }
    if (smallCellProtected && SENSITIVE_MEMORY_METRIC_RE.test(key) && typeof val === "number") {
      out[key] = val >= 10 ? val : val >= 5 ? "≥ 5 (faixa segura)" : "Protegido (sigilo local)";
      continue;
    }
    out[key] = val;
  }
  return out;
}

function renderMetricsStrip(metricsObj) {
  const entries = Object.entries(metricsObj || {}).filter(
    ([key, val]) =>
      key !== "small_cell_suppressed" &&
      key !== "small_cell_protection_active" &&
      !DOSSIER_DUPLICATE_METRIC_KEYS.has(key) &&
      val !== null &&
      val !== undefined
  );
  if (entries.length === 0) {
    return "";
  }
  return `
    <div class="wiki-metrics-grid">
      ${entries
        .map(
          ([key, val]) => `
        <div class="wiki-metric-cell">
          <span class="wiki-metric-label">${escapeHtml(WIKI_METRIC_LABELS[key] || key)}</span>
          <strong class="wiki-metric-val">${escapeHtml(typeof val === "string" ? val : formatMetricVal(key, val))}</strong>
        </div>
      `
        )
        .join("")}
    </div>
  `;
}

function renderNarrativeChapter(chapterId, surfaceKey, iconLabel, section, extraHtml = "") {
  if (!section) return "";
  const highlightsHtml =
    Array.isArray(section.highlights) && section.highlights.length > 0
      ? `<ul class="wiki-highlights">
          ${section.highlights.map((h) => `<li>${formatMathHtml(h)}</li>`).join("")}
        </ul>`
      : "";
  const searchBlob = normalizeSearch(
    `${section.title} ${section.summary} ${(section.highlights || []).join(" ")} ${section.source_label}`
  );
  return `
    <article id="${escapeHtml(chapterId)}" class="wiki-article" data-wiki-surface="${escapeHtml(surfaceKey)}" data-wiki-search="${escapeHtml(searchBlob)}">
      <div class="wiki-article-head">
        <div>
          <span class="wiki-article-kicker">${escapeHtml(iconLabel)}</span>
          <h4 class="wiki-article-title">${escapeHtml(section.title)}</h4>
        </div>
        <span class="badge ${provenanceBadgeClass(section.provenance_tier)}">${escapeHtml(provenanceTierLabel(section.provenance_tier))}</span>
      </div>
      <p class="wiki-article-body">${formatMathHtml(section.summary)}</p>
      ${highlightsHtml}
      ${extraHtml}
      <footer class="wiki-article-foot">
        <span>Fonte: ${escapeHtml(section.source_label)}</span>
        ${safeExternalLink(section.source_url, "Abrir referência")}
      </footer>
    </article>
  `;
}

function renderSolarObservatoryBody(wiki, solar) {
  const tz = wiki.timezone;
  const azDir = (() => {
    const az = Number(solar.current_azimuth_deg || 0);
    const dirs = ["N", "NE", "L", "SE", "S", "SO", "O", "NO"];
    return dirs[Math.round(az / 45) % 8];
  })();
  const isSimulatedDate = Boolean(tz?.local_date_now && solar.date && solar.date !== tz.local_date_now);

  return `
      <div class="solar-obs-stage">
        <div class="solar-obs-arc-wrap" id="wiki-solar-arc-host">
          ${renderSolarArcSvg(solar)}
        </div>
        <div class="solar-obs-primary-kpis">
          <div class="solar-kpi-card">
            <span class="solar-kpi-label">Nascer do Sol</span>
            <strong class="solar-kpi-val mono">${escapeHtml(solar.sunrise_local)}</strong>
            <span class="solar-kpi-sub">Alvorada civil ${escapeHtml(solar.civil_dawn_local)}</span>
          </div>
          <div class="solar-kpi-card">
            <span class="solar-kpi-label">Meio-Dia Solar</span>
            <strong class="solar-kpi-val mono">${escapeHtml(solar.solar_noon_local)}</strong>
            <span class="solar-kpi-sub">Altura máx. ${escapeHtml(Number(solar.solar_noon_altitude_deg).toFixed(1))}°</span>
          </div>
          <div class="solar-kpi-card">
            <span class="solar-kpi-label">Pôr do Sol</span>
            <strong class="solar-kpi-val mono">${escapeHtml(solar.sunset_local)}</strong>
            <span class="solar-kpi-sub">Crepúsculo civil ${escapeHtml(solar.civil_dusk_local)}</span>
          </div>
          <div class="solar-kpi-card">
            <span class="solar-kpi-label">Duração do Dia</span>
            <strong class="solar-kpi-val mono">${escapeHtml(solar.day_length_label)}</strong>
            <span class="solar-kpi-sub">${escapeHtml(solar.season_label)}</span>
          </div>
        </div>
      </div>

      <div class="wiki-metrics-grid solar-detail-grid">
        <div class="wiki-metric-cell">
          <span class="wiki-metric-label">${isSimulatedDate ? "Fase Solar (hora atual)" : "Fase Solar Atual"}</span>
          <strong class="wiki-metric-val">${escapeHtml(solar.solar_phase_label)}</strong>
        </div>
        <div class="wiki-metric-cell">
          <span class="wiki-metric-label">Elevação &amp; Azimute (agora)</span>
          <strong class="wiki-metric-val mono">${escapeHtml(solar.current_elevation_deg)}° · ${escapeHtml(solar.current_azimuth_deg)}° (${escapeHtml(azDir)})</strong>
        </div>
        <div class="wiki-metric-cell">
          <span class="wiki-metric-label">Declinação Solar (δ)</span>
          <strong class="wiki-metric-val mono">${solar.solar_declination_deg >= 0 ? "+" : ""}${escapeHtml(solar.solar_declination_deg)}°</strong>
        </div>
        <div class="wiki-metric-cell">
          <span class="wiki-metric-label">Equação do Tempo</span>
          <strong class="wiki-metric-val mono">${solar.equation_of_time_min >= 0 ? "+" : ""}${escapeHtml(solar.equation_of_time_min)} min</strong>
        </div>
        <div class="wiki-metric-cell">
          <span class="wiki-metric-label">Distância Terra–Sol</span>
          <strong class="wiki-metric-val mono">${escapeHtml(solar.earth_sun_distance_au)} UA</strong>
        </div>
        <div class="wiki-metric-cell">
          <span class="wiki-metric-label">Hora Dourada</span>
          <strong class="wiki-metric-val mono">até ${escapeHtml(solar.golden_hour_morning_end)} · após ${escapeHtml(solar.golden_hour_evening_start)}</strong>
        </div>
      </div>

      <p class="wiki-solar-note">Hora solar local: <strong id="wiki-solar-live-clock" class="mono">${escapeHtml(tz?.local_time_now || "")}</strong> · ${escapeHtml(solar.solstice_equinox_note)} Fuso ${escapeHtml(tz.iana_id)} (${escapeHtml(tz.utc_offset_label)}) · ${escapeHtml(tz.official_name)} — sem horário de verão vigente.</p>
  `;
}

function renderSolarObservatoryArticle(wiki, solar) {
  const tz = wiki.timezone;
  const year = String(solar.date || tz?.local_date_now || "2026-01-01").slice(0, 4);
  const lat = Number(solar.latitude ?? wiki.coordinates?.[0] ?? -14);
  const isNorth = lat > 0.5;
  const junLabel = isNorth ? "Solstício Ver. (21/06)" : "Solstício Inv. (21/06)";
  const decLabel = isNorth ? "Solstício Inv. (21/12)" : "Solstício Ver. (21/12)";
  const presets = [
    [tz.local_date_now, "Hoje"],
    [`${year}-03-20`, "Equinócio (20/03)"],
    [`${year}-06-21`, junLabel],
    [`${year}-09-22`, "Equinócio (22/09)"],
    [`${year}-12-21`, decLabel]
  ];
  const searchBlob = normalizeSearch(
    `sol nascer por do sol astronomia fuso horario fotoperiodo declinacao equacao tempo crepusculo zenite ${tz?.iana_id} ${tz?.official_name} ${solar.season_label}`
  );

  return `
    <article id="wiki-ch-solar" class="wiki-article wiki-article--solar" data-wiki-surface="vital" data-wiki-search="${escapeHtml(searchBlob)}">
      <div class="wiki-article-head">
        <div>
          <span class="wiki-article-kicker">Astronomia · Posição na Terra &amp; Fuso Horário</span>
          <h4 class="wiki-article-title">Observatório Solar de ${escapeHtml(wiki.city_name)}</h4>
        </div>
        <span class="badge badge-success">NOAA / Meeus · Exato</span>
      </div>

      <div class="solar-obs-controls">
        <div class="solar-date-field">
          <label for="wiki-solar-date">Simular ou consultar dia do ano</label>
          <input type="date" id="wiki-solar-date" value="${escapeHtml(solar.date)}" />
        </div>
        <div class="solar-preset-row" role="group" aria-label="Datas astronômicas de referência">
          ${presets
            .map(([ymd, lbl]) => {
              const active = solar.date === ymd;
              return `<button type="button" class="chip js-solar-preset${active ? " active" : ""}" data-solar-date="${escapeHtml(ymd)}" aria-pressed="${active ? "true" : "false"}">${escapeHtml(lbl)}</button>`;
            })
            .join("")}
        </div>
      </div>

      <div id="wiki-solar-dynamic-body" aria-live="polite">
        ${renderSolarObservatoryBody(wiki, solar)}
      </div>
    </article>
  `;
}

function renderSpeciesArticle(vital) {
  const list = Array.isArray(vital.species) ? vital.species : [];
  const searchBlob = normalizeSearch(
    `especies biodiversidade fauna flora animais plantas aves mamiferos bioma ${vital.biome_name} ${list
      .map((s) => `${s.scientific_name} ${s.common_name || ""} ${s.group_label} ${s.ecological_role}`)
      .join(" ")}`
  );

  const cardsHtml =
    list.length > 0
      ? `<div class="species-grid">
          ${list
            .map(
              (sp) => `
            <div class="species-card">
              <div class="species-card-head">
                <div>
                  <strong class="species-common">${escapeHtml(sp.common_name || sp.scientific_name)}</strong>
                  <em class="species-sci">${escapeHtml(sp.scientific_name)}</em>
                </div>
                <span class="badge ${sp.kingdom === "Plantae" ? "badge-success" : "badge-primary"}">${escapeHtml(sp.group_label)}</span>
              </div>
              <p class="species-role">${escapeHtml(sp.ecological_role)}</p>
              <div class="species-meta">
                ${sp.conservation_status ? `<span class="badge badge-gold">${escapeHtml(sp.conservation_status)}</span>` : ""}
                ${sp.observation_count ? `<span class="badge badge-muted">GBIF: ${escapeHtml(sp.observation_count)} reg.</span>` : ""}
                <span class="species-src">${escapeHtml(sp.source_label)}</span>
                ${safeExternalLink(sp.source_url, "Táxon")}
              </div>
            </div>
          `
            )
            .join("")}
        </div>`
      : `<p class="empty-state">Nenhuma espécie catalogada neste modo.</p>`;

  return `
    <article id="wiki-ch-species" class="wiki-article" data-wiki-surface="vital" data-wiki-search="${escapeHtml(searchBlob)}">
      <div class="wiki-article-head">
        <div>
          <span class="wiki-article-kicker">Biodiversidade · Flora &amp; Fauna</span>
          <h4 class="wiki-article-title">Espécies Documentadas &amp; Bioma ${escapeHtml(vital.biome_name)}</h4>
        </div>
        <span class="badge badge-success">${escapeHtml(list.length)} espécies</span>
      </div>
      <p class="wiki-article-body">${escapeHtml(vital.species_source_note || "")}</p>
      ${cardsHtml}
    </article>
  `;
}

function renderSurfaceImplicationsBox(surfaceKey, title, implications, metricsObj, extraBannerHtml = "") {
  const plainGuide = isPlainGuideActive();
  const searchBlob = normalizeSearch(`${title} ${(implications || []).join(" ")}`);
  return `
    <article class="wiki-article wiki-article--synthesis" data-wiki-surface="${escapeHtml(surfaceKey)}" data-wiki-search="${escapeHtml(searchBlob)}">
      <div class="wiki-article-head">
        <div>
          <span class="wiki-article-kicker">${
            plainGuide ? "Síntese do Território · Pior Gargalo Real" : "Integração Estocológica · Piso de Leontief"
          }</span>
          <h4 class="wiki-article-title">${escapeHtml(title)}</h4>
        </div>
        <span class="badge badge-primary">Não-compensável</span>
      </div>
      ${extraBannerHtml}
      <ul class="wiki-highlights">
        ${(implications || []).map((imp) => `<li>${formatMathHtml(imp)}</li>`).join("")}
      </ul>
      ${renderMetricsStrip(metricsObj)}
    </article>
  `;
}

function applyWikiFilters(root) {
  if (!root) return;
  const activeSurface = state.activeWikiSurface || "all";
  const query = normalizeSearch(state.wikiSearchQuery || "");

  root.querySelectorAll(".js-wiki-surface-tab").forEach((btn) => {
    const selected = btn.dataset.wikiSurfaceTab === activeSurface;
    btn.classList.toggle("active", selected);
    btn.setAttribute("aria-selected", selected ? "true" : "false");
    btn.tabIndex = selected ? 0 : -1;
  });

  let visibleArticles = 0;
  root.querySelectorAll(".wiki-surface-group").forEach((group) => {
    const groupSurface = group.dataset.wikiGroup;
    const surfaceAllowed = activeSurface === "all" || activeSurface === groupSurface;
    let groupMatches = 0;
    group.querySelectorAll(".wiki-article").forEach((art) => {
      const hay = art.dataset.wikiSearch || "";
      const textMatch = !query || hay.includes(query);
      const show = surfaceAllowed && textMatch;
      art.hidden = !show;
      if (show) {
        groupMatches += 1;
        visibleArticles += 1;
      }
    });
    group.hidden = !surfaceAllowed || (query && groupMatches === 0);
  });

  const statusEl = root.querySelector("#wiki-filter-status");
  if (statusEl) {
    if (query) {
      statusEl.textContent = `${visibleArticles} verbete(s) encontrado(s) para "${state.wikiSearchQuery}".`;
      statusEl.hidden = false;
    } else {
      statusEl.textContent = "";
      statusEl.hidden = true;
    }
  }
}

function renderCityWikiMarkup(wiki, { dossier = null } = {}) {
  const host = $("#city-wiki-section");
  if (!host || !wiki) return;

  const plainGuide = isPlainGuideActive();
  const vital = wiki.surfaces.vital;
  const epi = wiki.surfaces.epistemic;
  const gov = wiki.surfaces.governance;
  const tz = wiki.timezone;
  const coords = wiki.coordinates || [0, 0];
  const smallCellProtected = Boolean(
    wiki.small_cell_suppressed ||
      gov?.small_cell_suppressed ||
      gov?.institutional_metrics?.small_cell_suppressed ||
      dossier?.small_cell_suppressed ||
      dossier?.coercion_protection?.small_cell_protection_active ||
      (Array.isArray(dossier?.signals) && dossier.signals.some((s) => Boolean(s?.small_cell_suppressed)))
  );
  const institutionalMemoryBannerHtml = smallCellProtected
    ? `<div class="eca-banner u-mt-xs" role="note" data-small-cell-protected="true">
        <strong>Memória institucional sob proteção local:</strong>
        registros sensíveis permanecem agregados ou suprimidos (sigilo local para evitar identificação de moradores) e seguem encaminhados aos órgãos de proteção.
      </div>`
    : "";
  const safeGovernanceMetrics = {
    ...(gov.economic_and_fiscal_metrics || {}),
    ...sanitizeInstitutionalMetrics(gov.institutional_metrics || {}, smallCellProtected)
  };

  const activeSolar = currentSolarDateOverride
    ? computeSolarEphemeris(coords[0], coords[1], tz.utc_offset_minutes, currentSolarDateOverride, new Date())
    : vital.solar;

  const infoboxItems = [
    ["Microrregião (IBGE)", epi.regional?.microrregiao],
    ["Região Imediata", epi.regional?.immediate_region],
    ["Região Intermediária", epi.regional?.intermediate_region],
    ["Bacia Hidrográfica", vital.hydrography_basin],
    ["Província Geológica", vital.geology_province],
    ["Coordenadas", `${Number(coords[0]).toFixed(4)}°, ${Number(coords[1]).toFixed(4)}°`],
    ["Altitude Média", vital.altitude_m != null ? `${Math.round(vital.altitude_m)} m` : null],
    ["Área Territorial", epi.area_km2 != null ? `${formatNumber(epi.area_km2, 1)} km²` : null],
    ["Fundação / Emancipação", epi.foundation_date],
    ["Gentílico", epi.demonym]
  ].filter(([, val]) => {
    const s = String(val ?? "").trim();
    return Boolean(s) && s !== "—";
  });

  const sourcesHtml = (wiki.sources || [])
    .map(
      (s) => `
      <li class="item-row">
        <div class="item-head">
          <strong>${escapeHtml(s.label)}</strong>
          <span class="badge ${provenanceBadgeClass(s.kind)}">${escapeHtml(s.status)}</span>
        </div>
        ${s.url ? `<div class="item-meta">${safeExternalLink(s.url, s.url)}</div>` : ""}
      </li>
    `
    )
    .join("");

  const infoboxSectionHtml = infoboxItems.length
    ? `
      <section class="wiki-infobox" aria-label="Ficha Enciclopédica da Cidade">
        <h3 class="wiki-infobox-title">Ficha Enciclopédica Complementar</h3>
        <dl class="wiki-infobox-grid">
          ${infoboxItems
            .map(
              ([lbl, val]) => `
            <div class="wiki-infobox-cell">
              <dt>${escapeHtml(lbl)}</dt>
              <dd>${escapeHtml(val)}</dd>
            </div>
          `
            )
            .join("")}
        </dl>
      </section>`
    : "";

  const vitalStatusBadgeHtml = vital.critical_vital_alert
    ? `<span class="badge badge-danger">Alerta Vital Crítico</span>`
    : vital.is_binding
      ? `<span class="badge badge-accent">Eixo Limitante</span>`
      : "";

  const epiStatusBadgeHtml = epi.opacity_alert
    ? `<span class="badge badge-danger">Opacidade Verificada</span>`
    : epi.blind_spot_warning
      ? `<span class="badge badge-gold">Ponto Cego</span>`
      : epi.is_binding
        ? `<span class="badge badge-accent">Eixo Limitante</span>`
        : "";

  const govStatusBadgeHtml = gov.is_binding
    ? `<span class="badge badge-accent">Eixo Limitante</span>`
    : "";

  host.innerHTML = `
    <article class="card city-wiki-card">
      <header class="city-wiki-header">
        <div>
          <div class="city-wiki-eyebrow">
            <span class="badge badge-primary">Enciclopédia Viva do Território</span>
            <span class="badge badge-muted">3 Superfícies · Soberania de Dados</span>
            ${wiki.cache_status ? `<span class="badge badge-muted" title="Status técnico: ${escapeHtml(wiki.cache_status)}">${escapeHtml(formatHumanCacheStatus(wiki.cache_status))}</span>` : ""}
          </div>
          <h2 class="city-wiki-title">${escapeHtml(wiki.city_name)} (${escapeHtml(wiki.uf)}) — Atlas &amp; Wiki das 3 Superfícies</h2>
          <p class="city-wiki-lead">${escapeHtml(wiki.lead_summary)}</p>
          <div class="alert alert-info u-mt-xs" role="note">
            <strong>Enciclopédia contextual:</strong> textos da Wikipédia/Wikidata não entram no cálculo de notas, alertas nem no ${
              plainGuide ? "encaminhamento aos órgãos responsáveis" : "encaminhamento RACI"
            }.
            <span class="item-meta">Subnotificação oficial esperada em territórios sem ouvidoria ativa ou com bloqueio de acesso.</span>
          </div>
        </div>
        <div class="city-wiki-ext-links">
          ${safeExternalLink(wiki.wikipedia_url, "Wikipédia PT")}
          ${safeExternalLink(buildIbgeCitiesUrl(wiki.uf, wiki.city_name), "IBGE Cidades")}
          ${wiki.wikidata_qid ? safeExternalLink(`https://www.wikidata.org/wiki/${encodeURIComponent(wiki.wikidata_qid)}`, `Wikidata ${wiki.wikidata_qid}`) : ""}
        </div>
      </header>

      ${infoboxSectionHtml}

      <div class="wiki-toolbar">
        <div class="wiki-surface-tabs" role="tablist" aria-label="Filtrar enciclopédia por superfície">
          <button type="button" role="tab" class="chip js-wiki-surface-tab active" data-wiki-surface-tab="all" aria-selected="true" tabindex="0">Todas as Superfícies</button>
          <button type="button" role="tab" class="chip js-wiki-surface-tab" data-wiki-surface-tab="vital" aria-selected="false" tabindex="-1">${formatMathHtml("Superfície Vital (S_vital)")}</button>
          <button type="button" role="tab" class="chip js-wiki-surface-tab" data-wiki-surface-tab="epistemic" aria-selected="false" tabindex="-1">${formatMathHtml("Superfície Epistêmica (S_epi)")}</button>
          <button type="button" role="tab" class="chip js-wiki-surface-tab" data-wiki-surface-tab="governance" aria-selected="false" tabindex="-1">${formatMathHtml("Superfície Governança (S_gov)")}</button>
        </div>
        <div class="wiki-search-wrap">
          <label for="wiki-search-input" class="sr-only">Buscar verbetes na enciclopédia da cidade</label>
          <input
            type="search"
            id="wiki-search-input"
            class="wiki-search-input"
            placeholder="Filtrar wiki: sol, clima, rios, espécies, geologia, história, economia…"
            value="${escapeHtml(state.wikiSearchQuery || "")}"
          />
        </div>
      </div>

      <nav class="wiki-toc" aria-label="Índice rápido de capítulos">
        <a class="wiki-toc-link" href="#wiki-ch-solar">Sol &amp; Fuso</a>
        <a class="wiki-toc-link" href="#wiki-ch-climate">Clima</a>
        <a class="wiki-toc-link" href="#wiki-ch-vegetation">Vegetação &amp; Bioma</a>
        <a class="wiki-toc-link" href="#wiki-ch-hydro">Hidrografia</a>
        <a class="wiki-toc-link" href="#wiki-ch-species">Espécies</a>
        <a class="wiki-toc-link" href="#wiki-ch-geology">Geologia</a>
        <a class="wiki-toc-link" href="#wiki-ch-history">História</a>
        <a class="wiki-toc-link" href="#wiki-ch-geography">Mesorregião &amp; IBGE</a>
        <a class="wiki-toc-link" href="#wiki-ch-economy">Economia</a>
        <a class="wiki-toc-link" href="#wiki-ch-culture">Cultura</a>
      </nav>

      <p id="wiki-filter-status" class="wiki-filter-status" aria-live="polite" hidden></p>

      <!-- VITAL SURFACE (S_vital) -->
      <section class="wiki-surface-group" data-wiki-group="vital" aria-label="Superfície Vital">
        <div class="wiki-surface-group-head wiki-surface-group-head--vital">
          <div>
            <span class="wiki-surface-group-kicker mono">${formatMathHtml("SUPERFÍCIE 1 · S_vital")}</span>
            <h3 class="wiki-surface-group-title">Superfície Vital — Sol, Clima, Água, Bioma, Espécies, Geologia &amp; Saúde</h3>
          </div>
          ${vitalStatusBadgeHtml}
        </div>

        ${renderSolarObservatoryArticle(wiki, activeSolar)}

        <div class="wiki-articles-grid">
          ${renderNarrativeChapter("wiki-ch-climate", "vital", "Climatologia · Köppen-Geiger", vital.climate)}
          ${renderNarrativeChapter("wiki-ch-vegetation", "vital", "Ecologia & Fitofisionomia", vital.vegetation)}
          ${renderNarrativeChapter("wiki-ch-hydro", "vital", "Recursos Hídricos · ANA", vital.hydrography)}
          ${renderNarrativeChapter("wiki-ch-geology", "vital", "Geociências · CPRM/SGB", vital.geology)}
        </div>

        ${renderSpeciesArticle(vital)}

        ${renderSurfaceImplicationsBox(
          "vital",
          "Como a ecologia, o sol e a geografia física definem a Superfície Vital",
          vital.surface_implications,
          vital.vital_metrics
        )}
      </section>

      <!-- EPISTEMIC SURFACE (S_epi) -->
      <section class="wiki-surface-group" data-wiki-group="epistemic" aria-label="Superfície Epistêmica">
        <div class="wiki-surface-group-head wiki-surface-group-head--epistemic">
          <div>
            <span class="wiki-surface-group-kicker mono">${formatMathHtml("SUPERFÍCIE 2 · S_epi")}</span>
            <h3 class="wiki-surface-group-title">Superfície Epistêmica — História, Mesorregião, Educação &amp; Transparência</h3>
          </div>
          ${epiStatusBadgeHtml}
        </div>

        <div class="wiki-articles-grid">
          ${renderNarrativeChapter("wiki-ch-history", "epistemic", "Memória Histórica & Formação", epi.history)}
          ${renderNarrativeChapter("wiki-ch-geography", "epistemic", "Divisão Regional IBGE", epi.geography)}
        </div>

        ${renderSurfaceImplicationsBox(
          "epistemic",
          "Como memória, geografia regional e dados auditáveis definem a Superfície Epistêmica",
          epi.surface_implications,
          epi.education_and_data
        )}
      </section>

      <!-- GOVERNANCE SURFACE (S_gov) -->
      <section class="wiki-surface-group" data-wiki-group="governance" aria-label="Superfície de Governança">
        <div class="wiki-surface-group-head wiki-surface-group-head--governance">
          <div>
            <span class="wiki-surface-group-kicker mono">${formatMathHtml("SUPERFÍCIE 3 · S_gov")}</span>
            <h3 class="wiki-surface-group-title">Superfície de Governança — Economia, Cultura, Orçamento &amp; Instituições</h3>
          </div>
          ${govStatusBadgeHtml}
        </div>

        <div class="wiki-articles-grid">
          ${renderNarrativeChapter("wiki-ch-economy", "governance", "Economia & Cadeias Produtivas", gov.economy)}
          ${renderNarrativeChapter("wiki-ch-culture", "governance", "Cultura, Identidade & Comuns", gov.culture)}
        </div>

        ${renderSurfaceImplicationsBox(
          "governance",
          "Como economia, cultura cívica e instituições definem a Superfície de Governança",
          gov.surface_implications,
          safeGovernanceMetrics,
          institutionalMemoryBannerHtml
        )}
      </section>

      <details class="dossier-accordion u-mt-md">
        <summary class="dossier-accordion-summary">
          <span>Fontes Consultadas &amp; Proveniência da Enciclopédia (Proxy Soberano)</span>
          <span class="dossier-accordion-meta">
            <span class="badge badge-muted">${escapeHtml((wiki.sources || []).length)} fontes</span>
          </span>
        </summary>
        <div class="dossier-accordion-body">
          <ul class="item-list">${sourcesHtml}</ul>
        </div>
      </details>
    </article>
  `;

  bindWikiInteractions(host, wiki);
  applyWikiFilters(host);
}

function bindWikiInteractions(host, wiki) {
  const selectSurfaceTab = (btn) => {
    state.activeWikiSurface = btn?.dataset?.wikiSurfaceTab || "all";
    applyWikiFilters(host);
  };

  const tablist = host.querySelector(".wiki-surface-tabs");
  if (tablist) {
    bindRovingTablist(tablist, selectSurfaceTab);
  }

  host.querySelectorAll(".js-wiki-surface-tab").forEach((btn) => {
    btn.addEventListener("click", () => selectSurfaceTab(btn));
  });

  const searchInput = host.querySelector("#wiki-search-input");
  if (searchInput) {
    searchInput.addEventListener("input", () => {
      state.wikiSearchQuery = searchInput.value;
      applyWikiFilters(host);
    });
  }

  host.querySelectorAll(".wiki-toc-link").forEach((link) => {
    link.addEventListener("click", (ev) => {
      const targetId = link.getAttribute("href")?.slice(1);
      if (!targetId) return;
      const targetEl = host.querySelector(`#${CSS.escape(targetId)}`);
      if (!targetEl) return;
      ev.preventDefault();
      // Ensure the clicked chapter's surface is visible
      const neededSurface = targetEl.dataset.wikiSurface;
      if (state.activeWikiSurface !== "all" && neededSurface && state.activeWikiSurface !== neededSurface) {
        state.activeWikiSurface = "all";
        applyWikiFilters(host);
      }
      targetEl.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  });

  // Update only the dynamic body of the Solar Observatory (without destroying DOM or losing focus)
  const recomputeSolarForDate = (ymd) => {
    if (!ymd || !/^\d{4}-\d{2}-\d{2}$/.test(ymd)) return;
    currentSolarDateOverride = ymd;
    state.wikiSolarDate = ymd;
    const coords = wiki.coordinates || [0, 0];
    const tz = wiki.timezone;
    const nextSolar = computeSolarEphemeris(
      coords[0],
      coords[1],
      tz.utc_offset_minutes,
      ymd,
      new Date()
    );
    const dynamicBody = host.querySelector("#wiki-solar-dynamic-body");
    if (dynamicBody) {
      dynamicBody.innerHTML = renderSolarObservatoryBody(wiki, nextSolar);
    }
    const inputEl = host.querySelector("#wiki-solar-date");
    if (inputEl && inputEl.value !== nextSolar.date) {
      inputEl.value = nextSolar.date;
    }
    host.querySelectorAll(".js-solar-preset").forEach((btn) => {
      const active = btn.dataset.solarDate === nextSolar.date;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
  };

  const dateInput = host.querySelector("#wiki-solar-date");
  if (dateInput) {
    dateInput.addEventListener("change", () => {
      recomputeSolarForDate(dateInput.value);
    });
  }

  host.querySelectorAll(".js-solar-preset").forEach((btn) => {
    btn.addEventListener("click", () => {
      recomputeSolarForDate(btn.dataset.solarDate);
    });
  });
}

/**
 * Loads and renders the Living Territory Encyclopedia for the active city/scope
 * and immediately updates the Hero atmospheric/solar visuals.
 */
export async function loadCityWiki(municipality, dossier = null, provenance = null, territoryRep = null) {
  const host = $("#city-wiki-section");
  if (!municipality) return;

  const seq = ++wikiRequestSeq;
  currentSolarDateOverride = null;
  state.wikiSolarDate = null;

  const sameCityLoaded = Boolean(currentWikiData && currentWikiData.municipality_id === municipality.id);

  // 1. Instant offline-first update of hero and solar data for 0ms response
  // (preserves rich atmosphere already loaded when switching only RPA/neighborhood within the same municipality)
  const fallbackWiki = buildOfflineFallbackWiki(municipality, dossier, provenance, territoryRep);
  if (!sameCityLoaded) {
    applyWikiToCityHero(fallbackWiki);
  }

  const targetId = dossier?.territory?.id || municipality.id;
  if (!targetId || state.connectionMode !== "online") {
    currentWikiData = fallbackWiki;
    state.cityWiki = fallbackWiki;
    applyWikiToCityHero(fallbackWiki);
    if (host) renderCityWikiMarkup(fallbackWiki, { dossier });
    return;
  }

  if (host && !sameCityLoaded) {
    host.innerHTML = `
      <article class="card city-wiki-card">
        <p class="empty-state">Sincronizando Enciclopédia Viva de ${escapeHtml(municipality.name)} (IBGE, clima, hidrografia, espécies, história e 3 superfícies)…</p>
      </article>
    `;
  }

  try {
    const signal = createSlotSignal("city-wiki");
    const wiki = await apiRequest(
      `/api/territories/${encodeURIComponent(targetId)}/wiki`,
      { signal, timeoutMs: 14000 }
    );
    if (seq !== wikiRequestSeq) return;
    currentWikiData = wiki;
    state.cityWiki = wiki;
    applyWikiToCityHero(wiki);
    if (host) renderCityWikiMarkup(wiki, { dossier });
  } catch (err) {
    if (err?.kind === "aborted" || err?.name === "AbortError" || seq !== wikiRequestSeq) {
      return;
    }
    if (!sameCityLoaded) {
      currentWikiData = fallbackWiki;
      state.cityWiki = fallbackWiki;
      applyWikiToCityHero(fallbackWiki);
      if (host) renderCityWikiMarkup(fallbackWiki, { dossier });
    }
  }
}
