/* Capiba PWA — Buscador Unificado (Acesso Rápido na Página · Web DuckDuckGo · IA DeepSeek) */

import { DOMAIN_LABELS, $, nav, showToast, state } from "./state.js";
import { escapeHtml, shortHash } from "./format.js";
import { apiRequest } from "./api.js";
import { getSignalTerm, toggleColorMode, UF_THEMES } from "./uf-theme.js";

const SESSION_KEY_STORAGE = "capiba_deepseek_session_key";
const SESSION_BASE_URL_STORAGE = "capiba_llm_base_url";
const SESSION_MODEL_STORAGE = "capiba_llm_model";

const OMNI_ICON_PATHS = {
  arrowRight: '<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>',
  globe: '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
  sparkles:
    '<path d="m12 3-1.912 5.813a2 2 0 0 1-1.275 1.275L3 12l5.813 1.912a2 2 0 0 1 1.275 1.275L12 21l1.912-5.813a2 2 0 0 1 1.275-1.275L21 12l-5.813-1.912a2 2 0 0 1-1.275-1.275L12 3Z"/>',
  close: '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>',
  copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  external:
    '<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
  flag: '<path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><line x1="4" y1="22" x2="4" y2="15"/>'
};

function omniSvg(name, size = 14) {
  const paths = OMNI_ICON_PATHS[name] || OMNI_ICON_PATHS.arrowRight;
  return `<svg class="omnibox-btn-icon" viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;
}

const OMNI_ICONS = {
  arrowRight: omniSvg("arrowRight", 15),
  globe: omniSvg("globe", 14),
  sparkles: omniSvg("sparkles", 14),
  close: omniSvg("close", 13),
  copy: omniSvg("copy", 14),
  external: omniSvg("external", 14),
  flag: omniSvg("flag", 14)
};

let currentMode = "page";
let currentItems = [];
let activeIndex = -1;
let assistantConfig = null;
let assistantConfigPromise = null;

function normalizeText(str) {
  return String(str || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim();
}

function isSafeHttpUrl(raw) {
  const s = String(raw || "").trim();
  return s.startsWith("https://") || s.startsWith("http://");
}

function formatAiAnswerHtml(raw) {
  const escaped = escapeHtml(String(raw || "").trim());
  const withInline = escaped
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, "<code>$1</code>");
  return withInline
    .split(/\n{2,}/)
    .map((p) => `<p>${p.replace(/\n/g, "<br>")}</p>`)
    .join("");
}

function getSessionStorageVal(storageKey) {
  try {
    return window.sessionStorage.getItem(storageKey) || "";
  } catch {
    return "";
  }
}

function saveSessionStorageVal(storageKey, val) {
  try {
    const trimmed = String(val || "").trim();
    if (trimmed) {
      window.sessionStorage.setItem(storageKey, trimmed);
    } else {
      window.sessionStorage.removeItem(storageKey);
    }
  } catch {
    // Storage opcional
  }
}

function getSessionApiKey() {
  return getSessionStorageVal(SESSION_KEY_STORAGE);
}

function saveSessionApiKey(val) {
  saveSessionStorageVal(SESSION_KEY_STORAGE, val);
}

function getSessionBaseUrl() {
  return getSessionStorageVal(SESSION_BASE_URL_STORAGE);
}

function saveSessionBaseUrl(val) {
  saveSessionStorageVal(SESSION_BASE_URL_STORAGE, val);
}

function getSessionModel() {
  return getSessionStorageVal(SESSION_MODEL_STORAGE);
}

function saveSessionModel(val) {
  saveSessionStorageVal(SESSION_MODEL_STORAGE, val);
}

async function ensureAssistantConfig() {
  if (assistantConfig) return assistantConfig;
  if (!assistantConfigPromise) {
    assistantConfigPromise = apiRequest("/api/assistant/config")
      .then((cfg) => {
        assistantConfig = cfg;
        return cfg;
      })
      .catch(() => null);
  }
  return assistantConfigPromise;
}

function syncAiKeyBarVisibility() {
  const bar = $("#omnibox-ai-key-bar");
  const keyInput = $("#omnibox-deepseek-key");
  const urlInput = $("#omnibox-llm-base-url");
  const modelInput = $("#omnibox-llm-model");
  if (!bar) return;

  if (currentMode !== "ai") {
    bar.hidden = true;
    return;
  }
  // BYOK é sempre o caminho principal sem custo para o projeto
  bar.hidden = false;
  if (keyInput && !keyInput.value) {
    const saved = getSessionApiKey();
    if (saved) keyInput.value = saved;
  }
  if (urlInput && !urlInput.value) {
    const savedUrl = getSessionBaseUrl();
    if (savedUrl) urlInput.value = savedUrl;
  }
  if (modelInput && !modelInput.value) {
    const savedModel = getSessionModel();
    if (savedModel) modelInput.value = savedModel;
  }
}

function buildPageCatalog() {
  const t = getSignalTerm();
  const items = [
    {
      id: "tab-territorio",
      title: "Território & Mapa",
      subtitle: "Mapa interativo, Censo IBGE 2022, rede pública e dossiê local",
      badge: "Aba",
      keywords: "mapa territorio ibge censo dossie",
      action: () => nav.switchTab("territorio")
    },
    {
      id: "tab-sinal",
      title: t.tabLabel,
      subtitle: `Registrar ${t.um} ${t.singular} coletivo com roteamento Matriz 3D`,
      badge: "Aba",
      keywords: `enviar registrar ${t.singular} ${t.plural} algedonico matriz 3d`,
      action: () => nav.switchTab("sinal")
    },
    {
      id: "tab-reputacao",
      title: "Reputação & Ranking",
      subtitle: "Vitrine Leontief anti-maquiagem e índice de resultado oficial",
      badge: "Aba",
      keywords: "reputacao ranking leontief indice transparencia resultado",
      action: () => nav.switchTab("reputacao")
    },
    {
      id: "tab-curadoria",
      title: "Curadoria & Auditoria",
      subtitle: `${t.Plural} ${t.registrados}, dossiês PQC, Fala.BR e Ledger SHA-256`,
      badge: "Aba",
      keywords: `curadoria auditoria ledger merkle sha256 pqc fala.br ${t.plural}`,
      action: () => nav.switchTab("curadoria")
    },
    {
      id: "sec-s3star",
      title: "Auditoria Proativa Sistema 3*",
      subtitle: "Contratos de alto valor em silêncio comunitário",
      badge: "Seção",
      keywords: "sistema 3* silencio alto valor auditoria proativa",
      action: () => {
        nav.switchTab("reputacao");
        document.getElementById("s3star-silent-list")?.closest("article")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    },
    {
      id: "sec-capital-contracts",
      title: "Contratos Públicos (PNCP)",
      subtitle: "Rastreabilidade financeira e divergência pago x campo",
      badge: "Capital",
      keywords: "contratos pncp dinheiro publico loa licitacao",
      action: () => {
        nav.switchTab("reputacao");
        nav.switchCapitalSubtab("contracts");
        document.getElementById("capital-traceability-card")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    },
    {
      id: "sec-capital-qsa",
      title: "Alertas Societários QSA × TSE",
      subtitle: "Cruzamento Receita Federal (sócios) e financiamento eleitoral",
      badge: "Capital",
      keywords: "qsa socios receita federal tse alertas",
      action: () => {
        nav.switchTab("reputacao");
        nav.switchCapitalSubtab("qsa");
        document.getElementById("capital-traceability-card")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    },
    {
      id: "sec-capital-amendments",
      title: "Emendas Parlamentares",
      subtitle: "Transferências TransfereGov/MGI para o município ativo",
      badge: "Capital",
      keywords: "emendas parlamentares transferegov mgi verba",
      action: () => {
        nav.switchTab("reputacao");
        nav.switchCapitalSubtab("amendments");
        document.getElementById("capital-traceability-card")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    },
    {
      id: "sec-brazil-map",
      title: "Mapa do Brasil (27 UFs)",
      subtitle: "Panorama nacional por estado e ativação de municípios",
      badge: "Seção",
      keywords: "brasil 27 ufs estados mapa nacional",
      action: () => {
        nav.switchTab("reputacao");
        document.getElementById("brazil-states-card")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    },
    {
      id: "sec-compare",
      title: "Comparador entre Municípios",
      subtitle: "Compare 2 a 4 cidades lado a lado (IDEB, SIM, PIB, LOA)",
      badge: "Seção",
      keywords: "comparador comparar cidades municipios ideb pib",
      action: () => {
        nav.switchTab("reputacao");
        document.getElementById("municipality-comparator-card")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    },
    {
      id: "sec-official-channels",
      title: "Canais Oficiais .gov.br (Eixo F)",
      subtitle: "Curadoria auditada de ouvidorias, e-SIC e MP/TCE",
      badge: "Seção",
      keywords: "canais oficiais gov.br ouvidoria e-sic fala.br",
      action: () => {
        nav.switchTab("curadoria");
        document.getElementById("official-channel-card")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    },
    {
      id: "act-city-drawer",
      title: "Trocar ou Ativar Cidade (5.571 IBGE)",
      subtitle: "Abrir seletor nacional de municípios",
      badge: "Ação",
      keywords: "trocar cidade municipio ibge 5571 ativar buscar",
      action: () => {
        const drawer = $("#city-drawer");
        if (drawer) drawer.hidden = false;
        $("#city-search-input")?.focus();
      }
    },
    {
      id: "act-auth",
      title: "Conta Cidadã · Entrar com CPF / Estadia",
      subtitle: "Login soberano por CPF único ou declaração de viagem",
      badge: "Ação",
      keywords: "conta cidada login entrar cadastrar cpf estadia viagem",
      action: () => nav.openAuthDrawer("login")
    },
    {
      id: "act-theme",
      title: "Alternar Tema Claro / Escuro",
      subtitle: "Mudar aparência visual da plataforma",
      badge: "Ação",
      keywords: "tema claro escuro dark light modo noturno",
      action: () => toggleColorMode()
    },
    {
      id: "act-gps",
      title: "Detectar Cidade pelo GPS",
      subtitle: "Consulta de posição 100% em memória (LGPD)",
      badge: "Ação",
      keywords: "gps localizacao detectar cidade perto",
      action: () => nav.openOnboardingModal()
    },
    {
      id: "act-a11y",
      title: "Acessibilidade (Fonte, Contraste, Leitura)",
      subtitle: "Tamanho do texto, alto contraste WCAG AAA, animações e voz",
      badge: "Ação",
      keywords: "acessibilidade a11y fonte texto contraste animacoes dislexia leitura voz alta",
      action: () => nav.openA11yDock()
    }
  ];

  (state.rpas || []).forEach((rpa) => {
    items.push({
      id: `rpa-${rpa.id}`,
      title: rpa.name,
      subtitle: `Região / Distrito em ${state.activeMunicipality?.name || "cidade ativa"}`,
      badge: "Região",
      keywords: `rpa regiao distrito ${rpa.name}`,
      action: () => {
        nav.switchTab("territorio");
        nav.selectRpa(rpa.id);
      }
    });
  });

  (state.neighborhoods || []).forEach((nb) => {
    items.push({
      id: `nb-${nb.id}`,
      title: nb.name,
      subtitle: `Bairro oficial IBGE · ${state.activeMunicipality?.name || ""}`,
      badge: "Bairro",
      keywords: `bairro setor ${nb.name}`,
      action: () => {
        nav.switchTab("territorio");
        nav.loadTerritoryDossier(nb.id, false);
      }
    });
  });

  (state.municipalities || []).forEach((mun) => {
    items.push({
      id: `mun-${mun.id}`,
      title: `${mun.name}/${mun.uf}`,
      subtitle: `Alternar cidade ativa · IBGE ${mun.ibge_code || "—"}`,
      badge: "Cidade",
      keywords: `cidade municipio ${mun.name} ${mun.uf} ${mun.ibge_code || ""}`,
      action: () => {
        window.sessionStorage.setItem("capiba_manual_city", "1");
        nav.switchTab("territorio");
        nav.selectActiveMunicipality(mun.id);
      }
    });
  });

  Object.entries(UF_THEMES).forEach(([uf, meta]) => {
    items.push({
      id: `uf-${uf}`,
      title: `${meta.name} (${uf})`,
      subtitle: `Explorar municípios de ${uf} · termo regional: ${meta.signalTerm.Singular}`,
      badge: "UF",
      keywords: `estado uf ${uf} ${meta.name} ${meta.signalTerm.singular}`,
      action: () => {
        const drawer = $("#city-drawer");
        const ufSel = $("#city-uf-select");
        if (ufSel) ufSel.value = uf;
        if (drawer) drawer.hidden = false;
        nav.searchNationalCities();
      }
    });
  });

  const domains = state.domains?.length
    ? state.domains.map((d) => ({ code: d.code, label: d.label }))
    : Object.entries(DOMAIN_LABELS).map(([code, label]) => ({ code, label }));

  domains.forEach((d) => {
    items.push({
      id: `dom-${d.code}`,
      title: d.label,
      subtitle: `Abrir ${t.singular} no tema ${d.label}`,
      badge: "Tema LOA",
      keywords: `tema macrocampo loa ${d.label} ${d.code}`,
      action: () => {
        nav.prefillSignalForm({ domainCode: d.code });
        nav.switchTab("sinal");
      }
    });
  });

  return items;
}

function scoreMatch(item, qNorm) {
  if (!qNorm) return 1;
  const titleNorm = normalizeText(item.title);
  const subNorm = normalizeText(item.subtitle);
  const keyNorm = normalizeText(item.keywords);
  if (titleNorm.startsWith(qNorm)) return 100;
  if (titleNorm.includes(` ${qNorm}`)) return 80;
  if (titleNorm.includes(qNorm)) return 65;
  if (keyNorm.includes(qNorm)) return 45;
  if (subNorm.includes(qNorm)) return 30;
  const tokens = qNorm.split(/\s+/).filter(Boolean);
  if (tokens.length > 1) {
    const hay = `${titleNorm} ${keyNorm} ${subNorm}`;
    if (tokens.every((tok) => hay.includes(tok))) return 25;
  }
  return 0;
}

function closeResults() {
  const box = $("#omnibox-results");
  if (box) {
    box.hidden = true;
    box.innerHTML = "";
  }
  activeIndex = -1;
  currentItems = [];
}

function renderPageResults(query) {
  const box = $("#omnibox-results");
  if (!box) return;

  const qRaw = String(query || "").trim();
  const qNorm = normalizeText(qRaw);
  const catalog = buildPageCatalog();

  const matches = qNorm
    ? catalog
        .map((item) => ({ item, score: scoreMatch(item, qNorm) }))
        .filter((entry) => entry.score > 0)
        .sort((a, b) => b.score - a.score || a.item.title.localeCompare(b.item.title, "pt-BR"))
        .slice(0, 9)
        .map((entry) => entry.item)
    : catalog.slice(0, 8);

  currentItems = matches;
  activeIndex = matches.length > 0 ? 0 : -1;

  const listHtml = matches.length
    ? `<ul class="omnibox-list" role="listbox">
        ${matches
          .map(
            (item, idx) => `
          <li>
            <button
              type="button"
              class="omnibox-item ${idx === activeIndex ? "active" : ""}"
              role="option"
              aria-selected="${idx === activeIndex ? "true" : "false"}"
              data-omni-idx="${idx}"
            >
              <div>
                <div class="omnibox-item-title">${escapeHtml(item.title)}</div>
                <div class="omnibox-item-sub">${escapeHtml(item.subtitle)}</div>
              </div>
              <span class="badge badge-muted">${escapeHtml(item.badge)}</span>
            </button>
          </li>
        `
          )
          .join("")}
      </ul>`
    : `<div class="omnibox-ddg-card"><p class="empty-state" style="padding:0.4rem 0;">Nenhum atalho direto encontrado na página para "${escapeHtml(qRaw)}".</p></div>`;

  const footerHtml = qRaw
    ? `<div class="omnibox-footer-actions">
        <button type="button" class="btn btn-secondary btn-sm" id="omnibox-jump-ddg">
          ${OMNI_ICONS.globe}<span>Buscar "${escapeHtml(qRaw)}" no DuckDuckGo</span>
        </button>
        <button type="button" class="btn btn-primary btn-sm" id="omnibox-jump-ai">
          ${OMNI_ICONS.sparkles}<span>Perguntar "${escapeHtml(qRaw)}" para IA (DeepSeek)</span>
        </button>
      </div>`
    : "";

  box.hidden = false;
  box.innerHTML = `
    <div class="omnibox-results-header">
      <span>${qRaw ? `Atalhos na página (${matches.length})` : "Acesso rápido na página"}</span>
      <button type="button" class="omnibox-clear-btn" id="omnibox-close-results">${OMNI_ICONS.close}<span>Fechar</span></button>
    </div>
    ${listHtml}
    ${footerHtml}
  `;

  box.querySelectorAll("[data-omni-idx]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.omniIdx);
      const chosen = currentItems[idx];
      if (chosen) {
        closeResults();
        chosen.action();
      }
    });
  });

  $("#omnibox-close-results")?.addEventListener("click", closeResults);
  $("#omnibox-jump-ddg")?.addEventListener("click", () => {
    setOmniboxMode("web");
    runWebSearch(qRaw);
  });
  $("#omnibox-jump-ai")?.addEventListener("click", () => {
    setOmniboxMode("ai");
    runAiAssistant(qRaw);
  });
}

async function runWebSearch(rawQuery) {
  const q = String(rawQuery || "").trim();
  const box = $("#omnibox-results");
  if (!box) return;
  if (!q) {
    showToast("Digite um termo para buscar no DuckDuckGo.");
    $("#omnibox-input")?.focus();
    return;
  }

  box.hidden = false;
  box.innerHTML = `
    <div class="omnibox-results-header">
      <span>Web · DuckDuckGo</span>
      <button type="button" class="omnibox-clear-btn" id="omnibox-close-results">${OMNI_ICONS.close}<span>Fechar</span></button>
    </div>
    <div class="omnibox-ddg-card">
      <p class="empty-state" style="padding:0.4rem 0;">Consultando DuckDuckGo para "${escapeHtml(q)}"…</p>
    </div>
  `;
  $("#omnibox-close-results")?.addEventListener("click", closeResults);

  try {
    const res = await apiRequest(`/api/search/web?q=${encodeURIComponent(q)}`);
    const bodyParts = [];

    if (res.heading) {
      bodyParts.push(`<h3>${escapeHtml(res.heading)}</h3>`);
    }
    if (res.answer) {
      bodyParts.push(`<p><strong>Resposta direta:</strong> ${escapeHtml(res.answer)}</p>`);
    }
    if (res.abstract_text) {
      const src = res.abstract_source ? ` <em>(${escapeHtml(res.abstract_source)})</em>` : "";
      const link = isSafeHttpUrl(res.abstract_url)
        ? ` <a href="${escapeHtml(res.abstract_url)}" target="_blank" rel="noopener noreferrer">Fonte ↗</a>`
        : "";
      bodyParts.push(`<p>${escapeHtml(res.abstract_text)}${src}${link}</p>`);
    }
    if (res.definition) {
      const src = res.definition_source ? ` <em>(${escapeHtml(res.definition_source)})</em>` : "";
      const link = isSafeHttpUrl(res.definition_url)
        ? ` <a href="${escapeHtml(res.definition_url)}" target="_blank" rel="noopener noreferrer">Referência ↗</a>`
        : "";
      bodyParts.push(`<p><strong>Definição:</strong> ${escapeHtml(res.definition)}${src}${link}</p>`);
    }
    if (Array.isArray(res.related_topics) && res.related_topics.length > 0) {
      const itemsHtml = res.related_topics
        .filter((t) => t && t.text && isSafeHttpUrl(t.url))
        .map(
          (t) =>
            `<li><a href="${escapeHtml(t.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(t.text)}</a></li>`
        )
        .join("");
      if (itemsHtml) {
        bodyParts.push(`<ul class="omnibox-related-list">${itemsHtml}</ul>`);
      }
    }
    if (!res.instant_available || res.note) {
      bodyParts.push(
        `<p class="item-meta">${escapeHtml(res.note || "Abra os resultados completos diretamente no DuckDuckGo.")}</p>`
      );
    }

    const safeSearchUrl = isSafeHttpUrl(res.search_url)
      ? res.search_url
      : `https://duckduckgo.com/?q=${encodeURIComponent(q)}`;

    box.innerHTML = `
      <div class="omnibox-results-header">
        <span>Web · DuckDuckGo · "${escapeHtml(res.query || q)}"</span>
        <button type="button" class="omnibox-clear-btn" id="omnibox-close-results">${OMNI_ICONS.close}<span>Fechar</span></button>
      </div>
      <div class="omnibox-ddg-card">
        ${bodyParts.join("")}
        <div class="btn-row" style="margin-top:0.75rem;">
          <a class="btn btn-primary btn-sm" href="${escapeHtml(safeSearchUrl)}" target="_blank" rel="noopener noreferrer">
            ${OMNI_ICONS.external}<span>Abrir busca completa no DuckDuckGo</span>
          </a>
          <button type="button" class="btn btn-secondary btn-sm" id="omnibox-ddg-to-ai">
            ${OMNI_ICONS.sparkles}<span>Perguntar para IA (DeepSeek)</span>
          </button>
        </div>
      </div>
    `;
    $("#omnibox-close-results")?.addEventListener("click", closeResults);
    $("#omnibox-ddg-to-ai")?.addEventListener("click", () => {
      setOmniboxMode("ai");
      runAiAssistant(q);
    });
  } catch (err) {
    const fallbackUrl = `https://duckduckgo.com/?q=${encodeURIComponent(q)}`;
    box.innerHTML = `
      <div class="omnibox-results-header">
        <span>Web · DuckDuckGo</span>
        <button type="button" class="omnibox-clear-btn" id="omnibox-close-results">${OMNI_ICONS.close}<span>Fechar</span></button>
      </div>
      <div class="omnibox-ddg-card">
        <p>${escapeHtml(err.message)}</p>
        <div class="btn-row" style="margin-top:0.6rem;">
          <a class="btn btn-primary btn-sm" href="${escapeHtml(fallbackUrl)}" target="_blank" rel="noopener noreferrer">
            ${OMNI_ICONS.external}<span>Abrir no DuckDuckGo</span>
          </a>
        </div>
      </div>
    `;
    $("#omnibox-close-results")?.addEventListener("click", closeResults);
  }
}

function verdictBadgeStyle(verdict) {
  if (verdict === "interior") return "badge-success";
  if (verdict === "boundary") return "badge-gold";
  if (verdict === "collapse" || verdict === "unparsable") return "badge-danger";
  return "badge-muted";
}

function regimeBadgeStyle(regime) {
  if (regime === "buffered_action") return "badge-primary";
  if (regime === "reversible_probe") return "badge-gold";
  if (regime === "algedonic_halt" || regime === "quarantine") return "badge-danger";
  return "badge-muted";
}

function evidentialityLabel(code) {
  switch (code) {
    case "official_record":
      return "Registro Oficial";
    case "community_signal":
      return "Sinal Comunitário";
    case "contested_both":
      return "Conflito (Both)";
    case "archive_gap":
      return "Lacuna (Neither)";
    case "web_external":
      return "Web Externa";
    case "unverified":
      return "Não Verificado";
    default:
      return "Dedução";
  }
}

function renderHarnessBlock(h) {
  if (!h) return "";

  const foldBadge =
    h.leontief_fold_pct !== null && h.leontief_fold_pct !== undefined
      ? `<span class="badge badge-muted">Dobra Leontief: ${escapeHtml(h.leontief_fold_pct)}%</span>`
      : "";
  const siteBadge = h.weakest_site
    ? `<span class="badge badge-muted">Sítio crítico: ${escapeHtml(h.weakest_site)}</span>`
    : "";
  const fdeBadge = h.fde_summary
    ? `<span class="badge badge-muted">FDE: ${escapeHtml(h.fde_summary.true_count)} oficiais · ${escapeHtml(h.fde_summary.neither_gaps)} lacunas · ${escapeHtml(h.fde_summary.both_conflicts)} conflitos</span>`
    : "";

  const redirectBox = h.requires_official_redirect
    ? `<div class="eca-banner" style="margin:0.6rem 0;">
        <h3 style="margin:0 0 0.25rem;">Preempção Vital / ECA — Atendimento Sigiloso Imediato</h3>
        <p style="margin:0 0 0.5rem;">${escapeHtml(h.official_redirect_message || "")}</p>
        <div class="emergency-actions">
          <a class="btn btn-danger btn-sm" href="tel:100">Ligar Disque 100 (Direitos Humanos)</a>
          <a class="btn btn-secondary btn-sm" href="tel:190">Ligar 190 (Polícia Militar)</a>
        </div>
      </div>`
    : "";

  const claimsHtml =
    Array.isArray(h.evidential_claims) && h.evidential_claims.length > 0
      ? `<ul class="harness-claims">
          ${h.evidential_claims
            .map((c) => {
              const refs =
                Array.isArray(c.source_refs) && c.source_refs.length > 0
                  ? ` <span class="mono" style="font-size:0.74rem;color:var(--ink-muted);">[${c.source_refs.map((r) => escapeHtml(r)).join(", ")}]</span>`
                  : "";
              return `<li class="harness-claim-row">
                <span class="badge ${c.verified ? "badge-primary" : "badge-danger"}">${escapeHtml(evidentialityLabel(c.evidentiality))}</span>
                <span>${escapeHtml(c.text)}${refs}</span>
              </li>`;
            })
            .join("")}
        </ul>`
      : "";

  const conflictsHtml =
    Array.isArray(h.fde_conflicts) && h.fde_conflicts.length > 0
      ? `<div style="margin-top:0.5rem;">
          <strong>Conflitos Paraconsistentes (Both / Omissões):</strong>
          <ul style="margin:0.25rem 0 0;padding-left:1.1rem;">
            ${h.fde_conflicts.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}
          </ul>
        </div>`
      : "";

  const sourcesHtml =
    Array.isArray(h.sources_consulted) && h.sources_consulted.length > 0
      ? `<div style="margin-top:0.5rem;">
          <strong>Fontes consultadas no SQLite (${escapeHtml(h.sources_consulted.length)}):</strong>
          <ul style="margin:0.25rem 0 0;padding-left:1.1rem;">
            ${h.sources_consulted
              .map(
                (s) =>
                  `<li><span class="mono">${escapeHtml(s.ref_id)}</span> · ${escapeHtml(s.label)} <span class="badge badge-muted">FDE: ${escapeHtml(s.fde)}</span>${s.sha256 ? ` · <span class="mono">${escapeHtml(shortHash(s.sha256))}</span>` : ""}</li>`
              )
              .join("")}
          </ul>
        </div>`
      : "";

  const optionsHtml =
    Array.isArray(h.reversible_options) && h.reversible_options.length > 0
      ? `<div style="margin-top:0.5rem;">
          <strong>Opções reversíveis:</strong>
          <ul style="margin:0.25rem 0 0;padding-left:1.1rem;">
            ${h.reversible_options.map((o) => `<li>${escapeHtml(o)}</li>`).join("")}
          </ul>
        </div>`
      : "";

  const tqf = h.three_question_filter || {};

  return `
    <div class="harness-strip">
      <span class="badge ${regimeBadgeStyle(h.regime)}">Regime: ${escapeHtml(h.regime_label)}</span>
      <span class="badge ${verdictBadgeStyle(h.verdict)}">Veredito: ${escapeHtml(h.verdict_label)}</span>
      ${foldBadge}
      ${siteBadge}
      ${fdeBadge}
    </div>
    ${redirectBox}
    ${claimsHtml}
    <details class="harness-details">
      <summary>Filtro Estocológico (3 Perguntas, Lacunas &amp; Recibo Verificável)</summary>
      <div class="harness-filter-grid">
        <div><strong>1. Refutador empírico:</strong> ${escapeHtml(tqf.falsifier || "—")}</div>
        <div><strong>2. Assimetria de risco:</strong> ${escapeHtml(tqf.downside_asymmetry || "—")}</div>
        <div><strong>3. O que o arquivo não vê:</strong> ${escapeHtml(tqf.archive_blind_spots || "—")}</div>
      </div>
      ${conflictsHtml}
      ${optionsHtml}
      ${sourcesHtml}
      <div class="harness-receipt mono">
        Recibo SHA-256: ${escapeHtml(h.receipt_sha256 || "—")}
        ${h.unverified_citations_blocked > 0 ? ` · Citações bloqueadas: ${escapeHtml(h.unverified_citations_blocked)}` : ""}
      </div>
    </details>
  `;
}

async function runAiAssistant(rawPrompt) {
  const prompt = String(rawPrompt || "").trim();
  const box = $("#omnibox-results");
  if (!box) return;
  if (!prompt) {
    showToast("Digite uma pergunta para consultar a IA (DeepSeek).");
    $("#omnibox-input")?.focus();
    return;
  }

  await ensureAssistantConfig();
  syncAiKeyBarVisibility();

  const keyInputVal = $("#omnibox-deepseek-key")?.value?.trim() || "";
  const baseUrlVal = $("#omnibox-llm-base-url")?.value?.trim() || "";
  const modelVal = $("#omnibox-llm-model")?.value?.trim() || "";
  if (keyInputVal) saveSessionApiKey(keyInputVal);
  if (baseUrlVal) saveSessionBaseUrl(baseUrlVal);
  if (modelVal) saveSessionModel(modelVal);

  const sessionKey = keyInputVal || getSessionApiKey();
  const sessionBaseUrl = baseUrlVal || getSessionBaseUrl();
  const sessionModel = modelVal || getSessionModel();

  const customHeaders = {};
  if (sessionKey) customHeaders["x-deepseek-api-key"] = sessionKey;
  if (sessionBaseUrl) customHeaders["x-llm-base-url"] = sessionBaseUrl;
  if (sessionModel) customHeaders["x-llm-model"] = sessionModel;

  box.hidden = false;
  box.innerHTML = `
    <div class="omnibox-results-header">
      <span>IA · ${sessionKey ? "BYOK (Sessão)" : "Servidor"}${sessionModel || assistantConfig?.model ? ` (${escapeHtml(sessionModel || assistantConfig.model)})` : ""}</span>
      <button type="button" class="omnibox-clear-btn" id="omnibox-close-results">${OMNI_ICONS.close}<span>Fechar</span></button>
    </div>
    <div class="omnibox-answer-card">
      <p class="empty-state" style="padding:0.4rem 0;">Consultando modelo com contexto territorial…</p>
    </div>
  `;
  $("#omnibox-close-results")?.addEventListener("click", closeResults);

  const mun = state.activeMunicipality;
  const terrId = state.selectedTerritoryId || state.selectedRpaId;
  const terrName =
    state.neighborhoods.find((n) => n.id === terrId)?.name ||
    state.rpas.find((r) => r.id === terrId)?.name ||
    null;
  const term = getSignalTerm(mun?.uf);

  try {
    const res = await apiRequest("/api/assistant/ask", {
      method: "POST",
      headers: customHeaders,
      body: {
        prompt,
        city_name: mun?.name || null,
        uf: mun?.uf || null,
        territory_name: terrName,
        signal_term: term.Singular,
        municipality_id: mun?.id || null,
        territory_id: terrId || mun?.id || null
      }
    });

    const tokenNote = res.total_tokens ? ` · ${escapeHtml(res.total_tokens)} tokens` : "";
    const harnessHtml = renderHarnessBlock(res.harness);
    box.innerHTML = `
      <div class="omnibox-results-header">
        <span>IA · ${sessionKey ? "BYOK" : "DeepSeek"} (${escapeHtml(res.model)})${tokenNote} · Harness Estocológico</span>
        <button type="button" class="omnibox-clear-btn" id="omnibox-close-results">${OMNI_ICONS.close}<span>Fechar</span></button>
      </div>
      <div class="omnibox-answer-card">
        <div class="omnibox-answer-body">${formatAiAnswerHtml(res.answer)}</div>
        ${harnessHtml}
        <div class="btn-row" style="margin-top:0.75rem;">
          <button type="button" class="btn btn-primary btn-sm" id="omnibox-ai-override">
            ${OMNI_ICONS.flag}<span>Contestar / ${escapeHtml(term.tabLabel)}</span>
          </button>
          <button type="button" class="btn btn-secondary btn-sm" id="omnibox-copy-ai">${OMNI_ICONS.copy}<span>Copiar resposta</span></button>
          <button type="button" class="btn btn-secondary btn-sm" id="omnibox-ai-to-ddg">${OMNI_ICONS.globe}<span>Buscar na Web (DuckDuckGo)</span></button>
        </div>
      </div>
    `;
    $("#omnibox-close-results")?.addEventListener("click", closeResults);
    $("#omnibox-ai-override")?.addEventListener("click", () => {
      nav.prefillSignalForm({ territoryId: terrId || mun?.id || "" });
      nav.switchTab("sinal");
    });
    $("#omnibox-copy-ai")?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(res.answer);
        showToast("Resposta copiada!");
      } catch {
        showToast("Não foi possível copiar automaticamente.");
      }
    });
    $("#omnibox-ai-to-ddg")?.addEventListener("click", () => {
      setOmniboxMode("web");
      runWebSearch(prompt);
    });
  } catch (err) {
    const extraHint =
      err.status === 401 && !sessionKey
        ? `<p style="margin:0.35rem 0 0;">Dica: informe uma chave <strong>BYOK</strong> acima (custo zero, sem login) ou entre com sua conta cidadã CPF para usar a cota do servidor.</p>`
        : "";
    box.innerHTML = `
      <div class="omnibox-results-header">
        <span>IA · BYOK / DeepSeek</span>
        <button type="button" class="omnibox-clear-btn" id="omnibox-close-results">${OMNI_ICONS.close}<span>Fechar</span></button>
      </div>
      <div class="omnibox-answer-card">
        <div class="error-box" style="margin:0;">
          <h3 style="margin:0 0 0.25rem;">Não foi possível consultar o assistente de IA</h3>
          <p style="margin:0;">${escapeHtml(err.message)}</p>
          ${extraHint}
        </div>
      </div>
    `;
    $("#omnibox-close-results")?.addEventListener("click", closeResults);
    const bar = $("#omnibox-ai-key-bar");
    if (bar) bar.hidden = false;
  }
}

function updateInputMetaForMode() {
  const input = $("#omnibox-input");
  const submitBtn = $("#omnibox-submit-btn");
  const submitIcon = $("#omnibox-submit-icon");
  const submitLabel = $("#omnibox-submit-label");
  const t = getSignalTerm();

  if (input) {
    if (currentMode === "page") {
      input.placeholder = `Ir rápido para aba, bairro, RPA, UF, ${t.singular} ou ação…`;
    } else if (currentMode === "web") {
      input.placeholder = "Buscar na web com DuckDuckGo (prévia + resultados completos)…";
    } else {
      input.placeholder = "Perguntar para a IA DeepSeek sobre a cidade, orçamento ou serviços…";
    }
  }

  const labelText =
    currentMode === "page" ? "Ir" : currentMode === "web" ? "DuckDuckGo" : "Perguntar";
  const iconKey =
    currentMode === "page" ? "arrowRight" : currentMode === "web" ? "globe" : "sparkles";

  if (submitIcon) {
    submitIcon.innerHTML = OMNI_ICON_PATHS[iconKey];
  }
  if (submitLabel) {
    submitLabel.textContent = labelText;
  } else if (submitBtn) {
    submitBtn.textContent = labelText;
  }
}

export function refreshOmniboxLabels() {
  updateInputMetaForMode();
  if (currentMode === "page") {
    const box = $("#omnibox-results");
    if (box && !box.hidden) {
      renderPageResults($("#omnibox-input")?.value || "");
    }
  }
}

export async function setOmniboxMode(mode) {
  const normalized = mode === "web" || mode === "ai" ? mode : "page";
  currentMode = normalized;

  document.querySelectorAll(".omnibox-mode-btn").forEach((btn) => {
    const active = btn.dataset.omniMode === normalized;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });

  updateInputMetaForMode();

  if (normalized === "ai") {
    await ensureAssistantConfig();
    syncAiKeyBarVisibility();
  } else {
    syncAiKeyBarVisibility();
  }

  if (normalized === "page") {
    renderPageResults($("#omnibox-input")?.value || "");
  } else {
    closeResults();
  }
}

function updateClearButton() {
  const input = $("#omnibox-input");
  const clearBtn = $("#omnibox-clear-btn");
  if (clearBtn && input) {
    clearBtn.hidden = input.value.length === 0;
  }
}

function moveActivePageOption(delta) {
  if (!currentItems.length) return;
  activeIndex = (activeIndex + delta + currentItems.length) % currentItems.length;
  const buttons = document.querySelectorAll("#omnibox-results [data-omni-idx]");
  buttons.forEach((btn) => {
    const idx = Number(btn.dataset.omniIdx);
    const active = idx === activeIndex;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
    if (active) btn.scrollIntoView({ block: "nearest" });
  });
}

export function bindOmniboxEvents() {
  const input = $("#omnibox-input");
  const form = $("#omnibox-form");
  const clearBtn = $("#omnibox-clear-btn");
  const saveKeyBtn = $("#omnibox-save-key-btn");
  const stage = $("#omnibox-stage");

  updateInputMetaForMode();

  document.querySelectorAll(".omnibox-mode-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      setOmniboxMode(btn.dataset.omniMode);
      input?.focus();
    });
  });

  input?.addEventListener("focus", () => {
    if (currentMode === "page") {
      renderPageResults(input.value);
    }
  });

  input?.addEventListener("input", () => {
    updateClearButton();
    if (currentMode === "page") {
      renderPageResults(input.value);
    }
  });

  input?.addEventListener("keydown", (ev) => {
    if (currentMode === "page") {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        moveActivePageOption(1);
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        moveActivePageOption(-1);
      } else if (ev.key === "Escape") {
        closeResults();
        input.blur();
      }
    } else if (ev.key === "Escape") {
      closeResults();
      input.blur();
    }
  });

  clearBtn?.addEventListener("click", () => {
    if (input) {
      input.value = "";
      updateClearButton();
      input.focus();
    }
    if (currentMode === "page") {
      renderPageResults("");
    } else {
      closeResults();
    }
  });

  saveKeyBtn?.addEventListener("click", () => {
    const val = $("#omnibox-deepseek-key")?.value?.trim() || "";
    const urlVal = $("#omnibox-llm-base-url")?.value?.trim() || "";
    const modelVal = $("#omnibox-llm-model")?.value?.trim() || "";
    saveSessionApiKey(val);
    saveSessionBaseUrl(urlVal);
    saveSessionModel(modelVal);
    showToast(
      val
        ? "Configuração BYOK salva apenas nesta aba (sessionStorage)."
        : "Chave BYOK da sessão removida."
    );
  });

  form?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const q = input?.value?.trim() || "";
    if (currentMode === "page") {
      const chosen = currentItems[activeIndex] || currentItems[0];
      if (chosen) {
        closeResults();
        chosen.action();
      } else if (q) {
        renderPageResults(q);
      }
    } else if (currentMode === "web") {
      runWebSearch(q);
    } else {
      runAiAssistant(q);
    }
  });

  document.addEventListener("click", (ev) => {
    if (currentMode === "page" && stage && !stage.contains(ev.target)) {
      closeResults();
    }
  });

  document.addEventListener("keydown", (ev) => {
    if (!ev.altKey || ev.ctrlKey || ev.metaKey) return;
    const key = String(ev.key || "").toLowerCase();

    if (ev.code === "KeyK" || key === "k" || ev.key === "/" || ev.code === "Slash" || ev.code === "IntlRo") {
      ev.preventDefault();
      input?.focus();
      input?.select();
    } else if (ev.code === "Digit1" || key === "1") {
      ev.preventDefault();
      setOmniboxMode("page");
      input?.focus();
    } else if (ev.code === "Digit2" || key === "2") {
      ev.preventDefault();
      setOmniboxMode("web");
      input?.focus();
    } else if (ev.code === "Digit3" || key === "3") {
      ev.preventDefault();
      setOmniboxMode("ai");
      input?.focus();
    }
  });
}
