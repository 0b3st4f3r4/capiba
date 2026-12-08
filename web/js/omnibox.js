/* Capiba PWA — Unified Omnibox (Quick Page Jump · DuckDuckGo Web · Multi-API AI) */

import { DOMAIN_LABELS, $, closeModalDialog, copyTextWithFeedback, nav, openModalDialog, showToast, state } from "./state.js";
import { escapeHtml, normalizeSearchText as normalizeText } from "./format.js";
import { getSignalTerm, toggleColorMode, UF_THEMES } from "./uf-theme.js";
import { GLOSSARY_ENTRIES, openGlossaryPopover } from "./glossary.js";
import {
  OMNI_ICON_PATHS,
  OMNI_ICONS,
  closeLocalInstallModal,
  ensureAssistantConfig,
  getAssistantConfig,
  isAiDisabledOnOnlineServer,
  openLocalInstallModal,
  runAiAssistant,
  runWebSearch,
  saveSessionApiKey,
  saveSessionBaseUrl,
  saveSessionModel,
  saveSessionProvider,
  setInstallOsTab,
  syncAiAvailabilityUi,
  syncAiKeyBarVisibility,
  updateProviderBarPlaceholders
} from "./omnibox-ai.js";

export { closeLocalInstallModal, openLocalInstallModal };

let currentMode = "page";
let currentItems = [];
let activeIndex = -1;
let cachedPageCatalog = [];
let cachedCatalogSnap = null;

function getCachedPageCatalog() {
  const snap = {
    munId: state.activeMunicipality?.id || "",
    uf: state.activeMunicipality?.uf || "",
    rpas: state.rpas,
    rpasLen: state.rpas?.length || 0,
    nbs: state.neighborhoods,
    nbsLen: state.neighborhoods?.length || 0,
    muns: state.municipalities,
    munsLen: state.municipalities?.length || 0,
    doms: state.domains,
    domsLen: state.domains?.length || 0
  };
  if (
    cachedCatalogSnap &&
    cachedCatalogSnap.munId === snap.munId &&
    cachedCatalogSnap.uf === snap.uf &&
    cachedCatalogSnap.rpas === snap.rpas &&
    cachedCatalogSnap.rpasLen === snap.rpasLen &&
    cachedCatalogSnap.nbs === snap.nbs &&
    cachedCatalogSnap.nbsLen === snap.nbsLen &&
    cachedCatalogSnap.muns === snap.muns &&
    cachedCatalogSnap.munsLen === snap.munsLen &&
    cachedCatalogSnap.doms === snap.doms &&
    cachedCatalogSnap.domsLen === snap.domsLen
  ) {
    return cachedPageCatalog;
  }
  const built = buildPageCatalog();
  for (let i = 0; i < built.length; i += 1) {
    const item = built[i];
    item.titleNorm = normalizeText(item.title);
    item.subNorm = normalizeText(item.subtitle);
    item.keyNorm = normalizeText(item.keywords);
    item.hay = `${item.titleNorm} ${item.keyNorm} ${item.subNorm}`;
  }
  cachedCatalogSnap = snap;
  cachedPageCatalog = built;
  return cachedPageCatalog;
}


function buildPageCatalog() {
  const t = getSignalTerm();
  const items = [
    {
      id: "tab-territory",
      title: "Território & Mapa",
      subtitle: "Mapa interativo, Censo IBGE 2022, rede pública e dossiê local",
      badge: "Aba",
      keywords: "mapa territorio ibge censo dossie",
      action: () => nav.switchTab("territory")
    },
    {
      id: "tab-signal",
      title: t.tabLabel,
      subtitle: `Registrar ${t.um} ${t.singular} coletivo com roteamento Matriz 3D`,
      badge: "Aba",
      keywords: `enviar registrar ${t.singular} ${t.plural} algedonico matriz 3d`,
      action: () => nav.switchTab("signal")
    },
    {
      id: "tab-reputation",
      title: "Diagnóstico Institucional (Anti-Ranking)",
      subtitle: "Vitrine Leontief anti-maquiagem e índice de resultado oficial",
      badge: "Aba",
      keywords: "diagnostico institucional reputacao anti-ranking leontief indice transparencia resultado",
      action: () => nav.switchTab("reputation")
    },
    {
      id: "tab-curation",
      title: "Curadoria & Auditoria",
      subtitle: `${t.Plural} ${t.registrados}, dossiês PQC, Fala.BR e Ledger SHA-256`,
      badge: "Aba",
      keywords: `curadoria auditoria ledger merkle sha256 pqc fala.br ${t.plural}`,
      action: () => nav.switchTab("curation")
    },
    {
      id: "sec-federation-lakehouse",
      title: "Federação & Lakehouse",
      subtitle: "Nós guardiões PQC, manifesto de fork, grafo societário e provas Merkle",
      badge: "Seção",
      keywords: "federacao lakehouse guardioes frost pqc grafo merkle fork",
      action: () => {
        nav.switchTab("curation", { subtab: "federation" });
      }
    },
    {
      id: "sec-s3star",
      title: "Auditoria Proativa Sistema 3*",
      subtitle: "Contratos de alto valor em silêncio comunitário",
      badge: "Seção",
      keywords: "sistema 3* silencio alto valor auditoria proativa",
      action: () => {
        nav.switchTab("reputation", { subtab: "audit3" });
      }
    },
    {
      id: "sec-capital-contracts",
      title: "Contratos Públicos (PNCP)",
      subtitle: "Rastreabilidade financeira e divergência pago x campo",
      badge: "Capital",
      keywords: "contratos pncp dinheiro publico loa licitacao",
      action: () => {
        nav.switchTab("reputation", { subtab: "capital" });
        nav.switchCapitalSubtab("contracts");
      }
    },
    {
      id: "sec-capital-qsa",
      title: "Alertas Societários QSA × TSE",
      subtitle: "Cruzamento Receita Federal (sócios) e financiamento eleitoral",
      badge: "Capital",
      keywords: "qsa socios receita federal tse alertas",
      action: () => {
        nav.switchTab("reputation", { subtab: "capital" });
        nav.switchCapitalSubtab("qsa");
      }
    },
    {
      id: "sec-capital-amendments",
      title: "Emendas Parlamentares",
      subtitle: "Transferências TransfereGov/MGI para o município ativo",
      badge: "Capital",
      keywords: "emendas parlamentares transferegov mgi verba",
      action: () => {
        nav.switchTab("reputation", { subtab: "capital" });
        nav.switchCapitalSubtab("amendments");
      }
    },
    {
      id: "sec-brazil-map",
      title: "Mapa do Brasil (27 UFs)",
      subtitle: "Panorama nacional por estado e ativação de municípios",
      badge: "Seção",
      keywords: "brasil 27 ufs estados mapa nacional",
      action: () => {
        nav.switchTab("reputation", { subtab: "brazil" });
      }
    },
    {
      id: "sec-compare",
      title: "Comparador entre Municípios",
      subtitle: "Compare 2 a 4 cidades lado a lado (IDEB, SIM, PIB, LOA)",
      badge: "Seção",
      keywords: "comparador comparar cidades municipios ideb pib",
      action: () => {
        nav.switchTab("reputation", { subtab: "brazil" });
      }
    },
    {
      id: "sec-vault-temporal",
      title: "Cofre Temporal Pré-Retaliação",
      subtitle: "Selar SHA-256 local sem login e sem upload (Ed25519 + PQC)",
      badge: "Proteção",
      keywords: "cofre temporal retaliação retaliacao sha256 prova anterioridade zero login pqc",
      action: () => {
        nav.switchTab("curation", { subtab: "vault" });
      }
    },
    {
      id: "sec-official-channels",
      title: "Canais Oficiais .gov.br (Eixo F)",
      subtitle: "Curadoria auditada de ouvidorias, e-SIC e MP/TCE",
      badge: "Seção",
      keywords: "canais oficiais gov.br ouvidoria e-sic fala.br",
      action: () => {
        nav.switchTab("curation", { subtab: "channels" });
      }
    },
    {
      id: "act-city-drawer",
      title: "Trocar ou Ativar Cidade (5.571 IBGE)",
      subtitle: "Abrir seletor nacional de municípios",
      badge: "Ação",
      keywords: "trocar cidade municipio ibge 5571 ativar buscar",
      action: () => {
        openModalDialog($("#city-drawer"), "#city-search-input");
        nav.searchNationalCities();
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
    },
    {
      id: "act-local-install",
      title: "Instalação Local do Capiba (macOS / Linux)",
      subtitle: "Passo a passo para rodar localmente com qualquer API de IA ou Ollama",
      badge: "Guia",
      keywords: "instalacao local macos linux rust ia offline ollama",
      action: () => openLocalInstallModal()
    }
  ];

  GLOSSARY_ENTRIES.forEach((entry) => {
    items.push({
      id: `gloss-${entry.id}`,
      title: `O que é: ${entry.term}`,
      subtitle: entry.shortTitle,
      badge: "Glossário",
      keywords: `o que e significado ajuda explicar ${entry.term} ${entry.keywords}`,
      action: () => openGlossaryPopover(entry.id, $("#topbar-omnibox-btn"))
    });
  });

  (state.rpas || []).forEach((rpa) => {
    items.push({
      id: `rpa-${rpa.id}`,
      title: rpa.name,
      subtitle: `Região / Distrito em ${state.activeMunicipality?.name || "cidade ativa"}`,
      badge: "Região",
      keywords: `rpa regiao distrito ${rpa.name}`,
      action: () => {
        nav.switchTab("territory");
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
        nav.switchTab("territory");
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
        nav.switchTab("territory");
        nav.selectActiveMunicipality(mun.id);
      }
    });
  });

  Object.entries(UF_THEMES).forEach(([uf, meta]) => {
    const ufTerm = getSignalTerm(uf);
    items.push({
      id: `uf-${uf}`,
      title: `${meta.name} (${uf})`,
      subtitle: `Explorar municípios de ${uf} · termo regional: ${ufTerm.Singular}`,
      badge: "UF",
      keywords: `estado uf ${uf} ${meta.name} ${ufTerm.singular}`,
      action: () => {
        const ufSel = $("#city-uf-select");
        if (ufSel) ufSel.value = uf;
        openModalDialog($("#city-drawer"), "#city-search-input");
        nav.searchNationalCities();
      }
    });
  });

  const domains = state.domains?.length
    ? state.domains.map((d) => ({
        code: d.code,
        label: d.popular_label || d.label || DOMAIN_LABELS[d.code] || d.code
      }))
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
        nav.switchTab("signal");
      }
    });
  });

  return items;
}

function scoreMatch(item, qNorm, qTokens) {
  if (!qNorm) return 1;
  const { titleNorm, subNorm, keyNorm, hay } = item;
  if (titleNorm.startsWith(qNorm)) return 100;
  if (titleNorm.includes(` ${qNorm}`)) return 80;
  if (titleNorm.includes(qNorm)) return 65;
  if (keyNorm.includes(qNorm)) return 45;
  if (subNorm.includes(qNorm)) return 30;
  if (qTokens.length > 1) {
    if (qTokens.every((tok) => hay.includes(tok))) return 25;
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
  const qTokens = qNorm ? qNorm.split(/\s+/).filter(Boolean) : [];
  const catalog = getCachedPageCatalog();

  let matches;
  if (qNorm) {
    const top = [];
    for (const item of catalog) {
      const score = scoreMatch(item, qNorm, qTokens);
      if (score <= 0) continue;
      if (top.length === 9) {
        const tail = top[8];
        if (score < tail.score) continue;
        if (score === tail.score && item.title.localeCompare(tail.item.title, "pt-BR") >= 0) {
          continue;
        }
      }
      let pos = top.length;
      for (let i = 0; i < top.length; i += 1) {
        if (
          score > top[i].score ||
          (score === top[i].score && item.title.localeCompare(top[i].item.title, "pt-BR") < 0)
        ) {
          pos = i;
          break;
        }
      }
      top.splice(pos, 0, { item, score });
      if (top.length > 9) top.length = 9;
    }
    matches = top.map((entry) => entry.item);
  } else {
    matches = catalog.slice(0, 8);
  }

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

  const aiDisabled = isAiDisabledOnOnlineServer(getAssistantConfig());
  const footerHtml = qRaw
    ? `<div class="omnibox-footer-actions">
        <button type="button" class="btn btn-secondary btn-sm" id="omnibox-jump-ddg">
          ${OMNI_ICONS.globe}<span>Buscar "${escapeHtml(qRaw)}" no DuckDuckGo</span>
        </button>
        ${
          aiDisabled
            ? `<button type="button" class="btn btn-secondary btn-sm" id="omnibox-jump-local-install">
                ${OMNI_ICONS.sparkles}<span>IA offline · Instalar localmente (macOS/Linux)</span>
              </button>`
            : `<button type="button" class="btn btn-primary btn-sm" id="omnibox-jump-ai">
                ${OMNI_ICONS.sparkles}<span>Perguntar "${escapeHtml(qRaw)}" para IA</span>
              </button>`
        }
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
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const idx = Number(btn.dataset.omniIdx);
      const chosen = currentItems[idx];
      if (chosen) {
        closeResults();
        closeModalDialog($("#omnibox-dialog"));
        chosen.action();
      }
    });
  });

  $("#omnibox-close-results")?.addEventListener("click", closeResults);
  $("#omnibox-jump-ddg")?.addEventListener("click", () => {
    setOmniboxMode("web");
    runWebSearch(qRaw, omniBridge);
  });
  $("#omnibox-jump-ai")?.addEventListener("click", () => {
    setOmniboxMode("ai");
    runAiAssistant(qRaw, omniBridge);
  });
  $("#omnibox-jump-local-install")?.addEventListener("click", () => {
    closeResults();
    openLocalInstallModal();
  });
}


function updateInputMetaForMode() {
  const input = $("#omnibox-input");
  const submitBtn = $("#omnibox-submit-btn");
  const submitIcon = $("#omnibox-submit-icon");
  const submitLabel = $("#omnibox-submit-label");
  const t = getSignalTerm();

  if (input) {
    if (currentMode === "page") {
      input.placeholder = `Ir rápido para aba, bairro, região, UF, ${t.singular} ou Cofre…`;
    } else if (currentMode === "web") {
      input.placeholder = "Buscar na web com DuckDuckGo (prévia + resultados completos)…";
    } else {
      input.placeholder = "Perguntar para a IA sobre a cidade, orçamento ou serviços…";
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
  let normalized = mode === "web" || mode === "ai" ? mode : "page";
  if (normalized === "ai") {
    await ensureAssistantConfig(omniBridge);
    if (isAiDisabledOnOnlineServer(getAssistantConfig())) {
      syncAiAvailabilityUi(omniBridge);
      showToast("IA desativada neste servidor online. Veja o passo a passo de instalação local (macOS/Linux).");
      return;
    }
  }
  currentMode = normalized;

  document.querySelectorAll(".omnibox-mode-btn").forEach((btn) => {
    const active = btn.dataset.omniMode === normalized;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });

  updateInputMetaForMode();
  syncAiKeyBarVisibility(currentMode);

  if (normalized === "page") {
    renderPageResults($("#omnibox-input")?.value || "");
  } else {
    closeResults();
  }
}


const omniBridge = {
  closeResults: () => closeResults(),
  getCurrentMode: () => currentMode,
  setOmniboxMode: (mode) => setOmniboxMode(mode)
};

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
  const provSel = $("#omnibox-llm-provider");
  const stage = $("#omnibox-stage");

  updateInputMetaForMode();
  syncAiAvailabilityUi(omniBridge);
  ensureAssistantConfig(omniBridge);

  document.querySelectorAll(".omnibox-mode-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (
        btn.disabled ||
        btn.getAttribute("aria-disabled") === "true" ||
        (btn.dataset.omniMode === "ai" && isAiDisabledOnOnlineServer(getAssistantConfig()))
      ) {
        openLocalInstallModal();
        return;
      }
      setOmniboxMode(btn.dataset.omniMode);
      input?.focus();
    });
  });

  $("#omnibox-local-install-link")?.addEventListener("click", () => {
    openLocalInstallModal();
  });
  $("#btn-close-local-install")?.addEventListener("click", closeLocalInstallModal);
  $("#btn-local-install-done")?.addEventListener("click", closeLocalInstallModal);
  document.querySelectorAll("[data-install-os]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setInstallOsTab(btn.dataset.installOs);
    });
  });
  document.querySelectorAll(".install-copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.dataset.copyTarget;
      const codeEl = targetId ? document.getElementById(targetId) : null;
      const text = codeEl?.textContent?.trim() || "";
      if (!text) return;
      await copyTextWithFeedback(text, "Comando copiado!", "Não foi possível copiar automaticamente.");
    });
  });

  provSel?.addEventListener("change", () => {
    saveSessionProvider(provSel.value);
    updateProviderBarPlaceholders();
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
    const provVal = $("#omnibox-llm-provider")?.value?.trim() || "deepseek";
    const val = $("#omnibox-deepseek-key")?.value?.trim() || "";
    const urlVal = $("#omnibox-llm-base-url")?.value?.trim() || "";
    const modelVal = $("#omnibox-llm-model")?.value?.trim() || "";
    saveSessionProvider(provVal);
    saveSessionApiKey(val);
    saveSessionBaseUrl(urlVal);
    saveSessionModel(modelVal);
    showToast(
      val || provVal === "ollama" || provVal === "lmstudio"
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
        closeModalDialog($("#omnibox-dialog"));
        chosen.action();
      } else if (q) {
        renderPageResults(q);
      }
    } else if (currentMode === "web") {
      runWebSearch(q, omniBridge);
    } else {
      runAiAssistant(q, omniBridge);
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
      nav.openOmniboxModal();
    } else if (ev.code === "Digit1" || key === "1") {
      ev.preventDefault();
      nav.openOmniboxModal();
      setOmniboxMode("page");
    } else if (ev.code === "Digit2" || key === "2") {
      ev.preventDefault();
      nav.openOmniboxModal();
      setOmniboxMode("web");
    } else if (ev.code === "Digit3" || key === "3") {
      ev.preventDefault();
      if (isAiDisabledOnOnlineServer(getAssistantConfig())) {
        showToast("IA desativada neste servidor online. Veja o passo a passo de instalação local (macOS/Linux).");
        openLocalInstallModal();
        return;
      }
      nav.openOmniboxModal();
      setOmniboxMode("ai");
    }
  });
}
