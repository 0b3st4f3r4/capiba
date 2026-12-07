/* Capiba PWA — Omnibox AI Assistant, DuckDuckGo Web Search, BYOK Config & Local Install Modal */

import { $, nav, openModalDialog, closeModalDialog, showToast, state } from "./state.js";
import { escapeHtml, shortHash } from "./format.js";
import { apiRequest } from "./api.js";
import { getSignalTerm } from "./uf-theme.js";

const SESSION_KEY_STORAGE = "capiba_deepseek_session_key";
const SESSION_PROVIDER_STORAGE = "capiba_llm_provider";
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


let assistantConfig = null;
let assistantConfigPromise = null;

export function getAssistantConfig() {
  return assistantConfig;
}

export { OMNI_ICON_PATHS, OMNI_ICONS };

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
    // Optional storage
  }
}

function getSessionApiKey() {
  return getSessionStorageVal(SESSION_KEY_STORAGE);
}

export function saveSessionApiKey(val) {
  saveSessionStorageVal(SESSION_KEY_STORAGE, val);
}

function getSessionBaseUrl() {
  return getSessionStorageVal(SESSION_BASE_URL_STORAGE);
}

export function saveSessionBaseUrl(val) {
  saveSessionStorageVal(SESSION_BASE_URL_STORAGE, val);
}

function getSessionModel() {
  return getSessionStorageVal(SESSION_MODEL_STORAGE);
}

export function saveSessionModel(val) {
  saveSessionStorageVal(SESSION_MODEL_STORAGE, val);
}

function getSessionProvider() {
  return getSessionStorageVal(SESSION_PROVIDER_STORAGE);
}

export function saveSessionProvider(val) {
  saveSessionStorageVal(SESSION_PROVIDER_STORAGE, val);
}

function isLoopbackHostname(hostname) {
  const h = String(hostname || "").trim().toLowerCase();
  if (!h) return true;
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]" || h.endsWith(".localhost");
}

function isOnlineServer(cfg = assistantConfig) {
  if (cfg && typeof cfg.online_server === "boolean") {
    return cfg.online_server;
  }
  if (typeof window !== "undefined" && window.location) {
    return !isLoopbackHostname(window.location.hostname);
  }
  return false;
}

export function isAiDisabledOnOnlineServer(cfg = assistantConfig) {
  if (!cfg) {
    return isOnlineServer(null);
  }
  if (cfg.ai_enabled === false) {
    return true;
  }
  return Boolean(isOnlineServer(cfg) && !cfg.server_key_configured);
}

function getProviderMeta(providerId) {
  const list = Array.isArray(assistantConfig?.supported_providers)
    ? assistantConfig.supported_providers
    : [];
  return list.find((p) => p.id === providerId) || null;
}

export function updateProviderBarPlaceholders() {
  const provSel = $("#omnibox-llm-provider");
  const keyInput = $("#omnibox-deepseek-key");
  const urlInput = $("#omnibox-llm-base-url");
  const modelInput = $("#omnibox-llm-model");
  const provId = provSel?.value || assistantConfig?.provider || "deepseek";
  const meta = getProviderMeta(provId);

  if (keyInput) {
    if (meta?.local_only) {
      keyInput.placeholder = "Chave opcional para modelo local (Ollama / LM Studio)";
    } else if (provId === "anthropic") {
      keyInput.placeholder = "sk-ant-… (chave Anthropic Claude salva nesta aba)";
    } else if (provId === "gemini") {
      keyInput.placeholder = "AIza… (chave Google Gemini salva nesta aba)";
    } else {
      keyInput.placeholder = `sk-… (chave ${meta?.label || "BYOK"} salva nesta aba)`;
    }
  }
  if (urlInput) {
    urlInput.placeholder = meta?.default_base_url
      ? `URL base (padrão: ${meta.default_base_url})`
      : "URL base (opcional, usa padrão do provedor)";
  }
  if (modelInput) {
    modelInput.placeholder = meta?.default_model
      ? `Modelo (padrão: ${meta.default_model})`
      : "Modelo opcional (ex.: deepseek-chat)";
  }
}

function populateProviderSelect(cfg) {
  const provSel = $("#omnibox-llm-provider");
  if (!provSel) return;
  const providers = Array.isArray(cfg?.supported_providers) ? cfg.supported_providers : [];
  if (providers.length > 0) {
    const allowLocal = Boolean(cfg?.allow_local_llm);
    provSel.innerHTML = providers
      .map((p) => {
        const disabledAttr = p.local_only && !allowLocal ? " disabled" : "";
        const suffix = p.local_only && !allowLocal ? " (requer CAPIBA_ALLOW_LOCAL_LLM=true)" : "";
        return `<option value="${escapeHtml(p.id)}"${disabledAttr}>${escapeHtml(p.label + suffix)}</option>`;
      })
      .join("");
  }
  const saved = getSessionProvider();
  const preferred = saved || cfg?.provider || "deepseek";
  const hasOption = Array.from(provSel.options).some(
    (opt) => opt.value === preferred && !opt.disabled
  );
  if (hasOption) {
    provSel.value = preferred;
  } else if (cfg?.provider) {
    provSel.value = cfg.provider;
  }
  updateProviderBarPlaceholders();
}

export function syncAiAvailabilityUi(bridge = {}) {
  const aiBtn = $("#omnibox-mode-ai");
  const aiLabel = $("#omnibox-mode-ai-label");
  const offlineNotice = $("#omnibox-ai-offline-notice");
  const kbdHint = $("#omnibox-kbd-hint");
  const dockOmniboxLabel = $("#service-dock-omnibox-btn span");
  const disabledOnline = isAiDisabledOnOnlineServer(assistantConfig);

  if (aiBtn) {
    aiBtn.disabled = false;
    aiBtn.classList.toggle("is-disabled", disabledOnline);
    aiBtn.setAttribute("aria-disabled", disabledOnline ? "true" : "false");
    aiBtn.title = disabledOnline
      ? "IA desativada neste servidor online (API não configurada · requer instalação local em macOS/Linux)"
      : "Atalho: Alt+3";
  }
  if (aiLabel) {
    aiLabel.textContent = disabledOnline ? "IA · Indisponível" : "IA · Multi-API / BYOK";
  }
  if (offlineNotice) {
    offlineNotice.hidden = !disabledOnline;
  }
  if (kbdHint) {
    kbdHint.innerHTML = disabledOnline
      ? "Atalhos: <kbd>Alt+K</kbd> · <kbd>Alt+1</kbd>/<kbd>2</kbd>"
      : "Atalhos: <kbd>Alt+K</kbd> · <kbd>Alt+1</kbd>/<kbd>2</kbd>/<kbd>3</kbd>";
  }
  if (dockOmniboxLabel) {
    dockOmniboxLabel.textContent = disabledOnline ? "Buscar" : "Buscar / IA";
  }
  const curMode = typeof bridge.getCurrentMode === "function" ? bridge.getCurrentMode() : "page";
  if (disabledOnline && curMode === "ai" && typeof bridge.setOmniboxMode === "function") {
    bridge.setOmniboxMode("page");
  }
  syncAiKeyBarVisibility(curMode);
}

function detectPreferredInstallOs() {
  const ua = String(navigator.userAgent || "").toLowerCase();
  const platform = String(navigator.platform || "").toLowerCase();
  if (platform.includes("mac") || ua.includes("mac os") || ua.includes("macintosh")) {
    return "macos";
  }
  return "linux";
}

export function setInstallOsTab(osName) {
  const os = osName === "macos" ? "macos" : "linux";
  const macBtn = $("#install-os-macos");
  const linuxBtn = $("#install-os-linux");
  const macPanel = $("#install-panel-macos");
  const linuxPanel = $("#install-panel-linux");
  const stepLabel = $("#install-os-step1-label");

  macBtn?.classList.toggle("active", os === "macos");
  linuxBtn?.classList.toggle("active", os === "linux");
  macBtn?.setAttribute("aria-selected", os === "macos" ? "true" : "false");
  linuxBtn?.setAttribute("aria-selected", os === "linux" ? "true" : "false");
  if (macPanel) macPanel.hidden = os !== "macos";
  if (linuxPanel) linuxPanel.hidden = os !== "linux";
  if (stepLabel) stepLabel.textContent = os === "macos" ? "macOS" : "Linux";
}

export function openLocalInstallModal() {
  const modal = $("#local-install-modal");
  if (!modal) return;
  setInstallOsTab(detectPreferredInstallOs());
  openModalDialog(modal, "#btn-close-local-install");
}

export function closeLocalInstallModal() {
  closeModalDialog($("#local-install-modal"));
}

export async function ensureAssistantConfig(bridge = {}) {
  if (state.connectionMode !== "online") {
    assistantConfig = { ai_enabled: false, server_key_configured: false };
    syncAiAvailabilityUi(bridge);
    return assistantConfig;
  }
  if (assistantConfig) return assistantConfig;
  if (!assistantConfigPromise) {
    assistantConfigPromise = apiRequest("/api/assistant/config")
      .then((cfg) => {
        assistantConfig = cfg;
        populateProviderSelect(cfg);
        syncAiAvailabilityUi(bridge);
        return cfg;
      })
      .catch(() => {
        assistantConfig = { ai_enabled: false, server_key_configured: false };
        syncAiAvailabilityUi(bridge);
        return null;
      });
  }
  return assistantConfigPromise;
}

export function syncAiKeyBarVisibility(currentMode = "page") {
  const bar = $("#omnibox-ai-key-bar");
  const provSel = $("#omnibox-llm-provider");
  const keyInput = $("#omnibox-deepseek-key");
  const urlInput = $("#omnibox-llm-base-url");
  const modelInput = $("#omnibox-llm-model");
  if (!bar) return;

  if (currentMode !== "ai" || isAiDisabledOnOnlineServer(assistantConfig)) {
    bar.hidden = true;
    return;
  }
  // BYOK is always the zero-cost primary path for the project
  bar.hidden = false;
  if (provSel) {
    const savedProv = getSessionProvider();
    if (savedProv && Array.from(provSel.options).some((o) => o.value === savedProv && !o.disabled)) {
      provSel.value = savedProv;
    }
    updateProviderBarPlaceholders();
  }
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

export async function runWebSearch(rawQuery, bridge = {}) {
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
  $("#omnibox-close-results")?.addEventListener("click", () => bridge.closeResults?.());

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
          ${
            isAiDisabledOnOnlineServer(assistantConfig)
              ? ""
              : `<button type="button" class="btn btn-secondary btn-sm" id="omnibox-ddg-to-ai">
                  ${OMNI_ICONS.sparkles}<span>Perguntar para IA</span>
                </button>`
          }
        </div>
      </div>
    `;
    $("#omnibox-close-results")?.addEventListener("click", () => bridge.closeResults?.());
    $("#omnibox-ddg-to-ai")?.addEventListener("click", () => {
      bridge.setOmniboxMode?.("ai");
      runAiAssistant(q, bridge);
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
    $("#omnibox-close-results")?.addEventListener("click", () => bridge.closeResults?.());
  }
}

function verdictBadgeStyle(verdict, unparsableReason) {
  if (verdict === "interior") return "badge-success";
  if (verdict === "boundary") return "badge-gold";
  if (verdict === "unparsable" && unparsableReason === "margin_missing") return "badge-gold";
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
      ? `<span class="badge badge-muted">Piso Leontief (eixos medidos): ${escapeHtml(h.leontief_fold_pct)}%</span>`
      : `<span class="badge badge-muted">Sítios T1–T7: parcialmente não medidos</span>`;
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

  const vitalBannerHtml = h.vital_halt_triggered
    ? `<div class="harness-vital-banner badge-danger" style="margin:0.5rem 0;padding:0.5rem 0.75rem;border-radius:6px;">
        <strong>Alerta de Parada Vital (TTR &gt; TTS):</strong>
        ${h.survival_clock ? `TTS: ${escapeHtml(h.survival_clock.tts_seconds)}s · TTR: ${escapeHtml(h.survival_clock.ttr_seconds ?? "—")}s` : ""}
        ${h.survival_clock && h.survival_clock.backlog_age_alert ? " · Backlog acima de 30 dias" : ""}
      </div>`
    : "";

  const blindSpotBannerHtml =
    h.epistemic_blind_spot && h.epistemic_blind_spot.warning
      ? `<div class="harness-blindspot-banner badge-gold" style="margin:0.5rem 0;padding:0.5rem 0.75rem;border-radius:6px;">
          <strong>Ponto Cego Epistêmico:</strong> ${escapeHtml(h.epistemic_blind_spot.label || "Sub-observação estrutural")}
          ${h.epistemic_blind_spot.detail ? ` — ${escapeHtml(h.epistemic_blind_spot.detail)}` : ""}
        </div>`
      : "";

  const cognitiveBudgetBannerHtml = h.cognitive_budget_exceeded
    ? `<div class="harness-cognitive-banner badge-gold" role="status" style="margin:0.5rem 0;padding:0.5rem 0.75rem;border-radius:6px;">
        <strong>Orçamento Cognitivo Atingido (DEC-160):</strong>
        ${h.answer_word_count ? `síntese condensada em ${escapeHtml(h.answer_word_count)} palavras. ` : ""}Consulte os cartões oficiais e o filtro de 3 perguntas abaixo para a evidência completa.
      </div>`
    : "";

  const equivocationHtml =
    Array.isArray(h.equivocation_certificates) && h.equivocation_certificates.length > 0
      ? `<div style="margin-top:0.5rem;">
          <strong>Certificados de Equivocação (${escapeHtml(h.equivocation_certificates.length)}):</strong>
          <ul style="margin:0.25rem 0 0;padding-left:1.1rem;">
            ${h.equivocation_certificates
              .map(
                (ec) =>
                  `<li><span class="mono">${escapeHtml(ec.entity_type)}:${escapeHtml(ec.entity_id)}</span> · ${escapeHtml(ec.claim_a_ref)} × ${escapeHtml(ec.claim_b_ref)}</li>`
              )
              .join("")}
          </ul>
        </div>`
      : "";

  const gapsHtml =
    Array.isArray(h.archive_gaps) && h.archive_gaps.length > 0
      ? `<div style="margin-top:0.5rem;">
          <strong>Lacunas de arquivo (${escapeHtml(h.archive_gaps.length)}):</strong>
          <ul style="margin:0.25rem 0 0;padding-left:1.1rem;">
            ${h.archive_gaps.map((g) => `<li>${escapeHtml(g)}</li>`).join("")}
          </ul>
        </div>`
      : "";

  const sourcesHtml =
    Array.isArray(h.sources_consulted) && h.sources_consulted.length > 0
      ? `<div style="margin-top:0.5rem;">
          <strong>Fontes oficiais consultadas (${escapeHtml(h.sources_consulted.length)}):</strong>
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
      <span class="badge ${verdictBadgeStyle(h.verdict, h.unparsable_reason)}">Veredito: ${escapeHtml(h.verdict_label)}</span>
      ${foldBadge}
      ${siteBadge}
      ${fdeBadge}
    </div>
    ${redirectBox}
    ${vitalBannerHtml}
    ${blindSpotBannerHtml}
    ${cognitiveBudgetBannerHtml}
    ${claimsHtml}
    <details class="harness-details">
      <summary>Filtro Estocológico (3 Perguntas, Lacunas &amp; Recibo Verificável)</summary>
      <div class="harness-filter-grid">
        <div><strong>1. Refutador empírico:</strong> ${escapeHtml(tqf.falsifier || "—")}</div>
        <div><strong>2. Assimetria de risco:</strong> ${escapeHtml(tqf.downside_asymmetry || "—")}</div>
        <div><strong>3. O que o arquivo não vê:</strong> ${escapeHtml(tqf.archive_blind_spots || "—")}</div>
      </div>
      ${conflictsHtml}
      ${equivocationHtml}
      ${gapsHtml}
      ${optionsHtml}
      ${sourcesHtml}
      <div class="harness-receipt mono">
        Recibo SHA-256: ${escapeHtml(h.receipt_sha256 || "—")}
        ${h.unverified_citations_blocked > 0 ? ` · Citações bloqueadas: ${escapeHtml(h.unverified_citations_blocked)}` : ""}
      </div>
    </details>
  `;
}

export async function runAiAssistant(rawPrompt, bridge = {}) {
  const prompt = String(rawPrompt || "").trim();
  const box = $("#omnibox-results");
  if (!box) return;

  await ensureAssistantConfig(bridge);
  syncAiAvailabilityUi(bridge);
  if (isAiDisabledOnOnlineServer(assistantConfig)) {
    showToast("IA desativada neste servidor online. Veja o passo a passo de instalação local (macOS/Linux).");
    openLocalInstallModal();
    return;
  }

  if (!prompt) {
    showToast("Digite uma pergunta para consultar a IA.");
    $("#omnibox-input")?.focus();
    return;
  }

  syncAiKeyBarVisibility(typeof bridge.getCurrentMode === "function" ? bridge.getCurrentMode() : "ai");

  const provInputVal = $("#omnibox-llm-provider")?.value?.trim() || "";
  const keyInputVal = $("#omnibox-deepseek-key")?.value?.trim() || "";
  const baseUrlVal = $("#omnibox-llm-base-url")?.value?.trim() || "";
  const modelVal = $("#omnibox-llm-model")?.value?.trim() || "";
  if (provInputVal) saveSessionProvider(provInputVal);
  if (keyInputVal) saveSessionApiKey(keyInputVal);
  if (baseUrlVal) saveSessionBaseUrl(baseUrlVal);
  if (modelVal) saveSessionModel(modelVal);

  const sessionProvider = provInputVal || getSessionProvider() || assistantConfig?.provider || "deepseek";
  const sessionKey = keyInputVal || getSessionApiKey();
  const sessionBaseUrl = baseUrlVal || getSessionBaseUrl();
  const sessionModel = modelVal || getSessionModel();
  const provMeta = getProviderMeta(sessionProvider);

  const customHeaders = {};
  if (sessionProvider) customHeaders["x-llm-provider"] = sessionProvider;
  if (sessionKey) {
    customHeaders["x-llm-api-key"] = sessionKey;
    customHeaders["x-deepseek-api-key"] = sessionKey;
  }
  if (sessionBaseUrl) customHeaders["x-llm-base-url"] = sessionBaseUrl;
  if (sessionModel) customHeaders["x-llm-model"] = sessionModel;

  const provLabel = provMeta?.label || sessionProvider || "IA";
  box.hidden = false;
  box.innerHTML = `
    <div class="omnibox-results-header">
      <span>IA · ${escapeHtml(provLabel)} (${sessionKey ? "BYOK" : provMeta?.local_only ? "Local" : "Servidor"})${sessionModel || provMeta?.default_model || assistantConfig?.model ? ` · ${escapeHtml(sessionModel || provMeta?.default_model || assistantConfig.model)}` : ""}</span>
      <button type="button" class="omnibox-clear-btn" id="omnibox-close-results">${OMNI_ICONS.close}<span>Fechar</span></button>
    </div>
    <div class="omnibox-answer-card">
      <p class="empty-state" style="padding:0.4rem 0;">Consultando modelo com contexto territorial…</p>
    </div>
  `;
  $("#omnibox-close-results")?.addEventListener("click", () => bridge.closeResults?.());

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
    const respLabel = getProviderMeta(res.provider)?.label || res.provider || provLabel;
    box.innerHTML = `
      <div class="omnibox-results-header">
        <span>IA · ${escapeHtml(respLabel)} (${escapeHtml(res.model)})${tokenNote} · Harness Estocológico</span>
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
    $("#omnibox-close-results")?.addEventListener("click", () => bridge.closeResults?.());
    $("#omnibox-ai-override")?.addEventListener("click", () => {
      nav.prefillSignalForm({ territoryId: terrId || mun?.id || "" });
      nav.switchTab("signal");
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
      bridge.setOmniboxMode?.("web");
      runWebSearch(prompt, bridge);
    });
  } catch (err) {
    const extraHint =
      err.status === 401 && !sessionKey
        ? `<p style="margin:0.35rem 0 0;">Dica: informe uma chave <strong>BYOK</strong> acima (custo zero, sem login) ou entre com sua conta cidadã CPF para usar a cota do servidor.</p>`
        : "";
    box.innerHTML = `
      <div class="omnibox-results-header">
        <span>IA · Multi-API / BYOK</span>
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
    $("#omnibox-close-results")?.addEventListener("click", () => bridge.closeResults?.());
    if (err.status === 503) {
      assistantConfig = { ...(assistantConfig || {}), ai_enabled: false, server_key_configured: false };
      syncAiAvailabilityUi(bridge);
    } else {
      const bar = $("#omnibox-ai-key-bar");
      if (bar) bar.hidden = false;
    }
  }
}
