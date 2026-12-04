/* Capiba PWA — Acessibilidade Local (WCAG AAA, Escala de Texto, Movimento, Leitura e Voz pt-BR)
 * 100% local, zero dependências externas, compatível com CSP estrita e modo offline.
 */

import { $, showToast } from "./state.js";

const STORAGE_KEY = "capiba_a11y_prefs";
const FONT_STEPS = [90, 100, 112, 125, 138];
const MAX_TTS_CHARS = 4000;

const DEFAULT_PREFS = Object.freeze({
  fontScale: 100,
  highContrast: false,
  reduceMotion: false,
  readableSpacing: false,
  highlightLinks: false
});

let currentPrefs = { ...DEFAULT_PREFS };
let isSpeaking = false;
let activeUtterance = null;
let onOpenCallback = null;

function sanitizePrefs(raw) {
  if (!raw || typeof raw !== "object") {
    return { ...DEFAULT_PREFS };
  }
  const fontScale = FONT_STEPS.includes(Number(raw.fontScale))
    ? Number(raw.fontScale)
    : DEFAULT_PREFS.fontScale;
  return {
    fontScale,
    highContrast: Boolean(raw.highContrast),
    reduceMotion: Boolean(raw.reduceMotion),
    readableSpacing: Boolean(raw.readableSpacing),
    highlightLinks: Boolean(raw.highlightLinks)
  };
}

function loadPrefs() {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULT_PREFS };
    return sanitizePrefs(JSON.parse(raw));
  } catch {
    return { ...DEFAULT_PREFS };
  }
}

function savePrefs(prefs) {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    // Storage opcional (ex.: navegação privada)
  }
}

function hasAnyActiveSetting(prefs) {
  return (
    prefs.fontScale !== DEFAULT_PREFS.fontScale ||
    prefs.highContrast ||
    prefs.reduceMotion ||
    prefs.readableSpacing ||
    prefs.highlightLinks ||
    isSpeaking
  );
}

function syncToggleButton(selector, active) {
  const btn = $(selector);
  if (!btn) return;
  btn.setAttribute("aria-pressed", active ? "true" : "false");
  const statusEl = btn.querySelector("[data-a11y-status]");
  if (statusEl) {
    statusEl.textContent = active ? "Ativo" : "Desligado";
  }
}

function syncTtsUi(message = "") {
  const btn = $("#a11y-tts-btn");
  const label = $("#a11y-tts-label");
  const statusEl = $("#a11y-tts-status");
  const supported =
    typeof window !== "undefined" &&
    "speechSynthesis" in window &&
    typeof window.SpeechSynthesisUtterance === "function";

  if (btn) {
    btn.disabled = !supported;
    btn.setAttribute("aria-pressed", isSpeaking ? "true" : "false");
  }
  if (label) {
    label.textContent = isSpeaking ? "Parar leitura em voz alta" : "Ler página ou seleção (pt-BR)";
  }
  if (statusEl) {
    const text = !supported
      ? "Leitura em voz alta indisponível neste navegador."
      : message;
    statusEl.textContent = text;
    statusEl.hidden = !text;
  }
  const toggleBtn = $("#a11y-dock-toggle");
  if (toggleBtn) {
    if (hasAnyActiveSetting(currentPrefs)) {
      toggleBtn.dataset.a11yActive = "true";
    } else {
      delete toggleBtn.dataset.a11yActive;
    }
  }
}

function applyPrefsToDom(prefs) {
  const root = document.documentElement;
  root.style.fontSize = prefs.fontScale === 100 ? "" : `${prefs.fontScale}%`;

  if (prefs.highContrast) {
    root.dataset.a11yContrast = "high";
  } else {
    delete root.dataset.a11yContrast;
  }

  if (prefs.reduceMotion) {
    root.dataset.a11yMotion = "reduce";
  } else {
    delete root.dataset.a11yMotion;
  }

  if (prefs.readableSpacing) {
    root.dataset.a11yReadable = "on";
  } else {
    delete root.dataset.a11yReadable;
  }

  if (prefs.highlightLinks) {
    root.dataset.a11yLinks = "on";
  } else {
    delete root.dataset.a11yLinks;
  }

  const fontValueEl = $("#a11y-font-value");
  if (fontValueEl) {
    fontValueEl.textContent = `${prefs.fontScale}%`;
  }
  const decBtn = $("#a11y-font-dec");
  const incBtn = $("#a11y-font-inc");
  const idx = FONT_STEPS.indexOf(prefs.fontScale);
  if (decBtn) decBtn.disabled = idx <= 0;
  if (incBtn) incBtn.disabled = idx >= FONT_STEPS.length - 1;

  syncToggleButton("#a11y-contrast-btn", prefs.highContrast);
  syncToggleButton("#a11y-motion-btn", prefs.reduceMotion);
  syncToggleButton("#a11y-readable-btn", prefs.readableSpacing);
  syncToggleButton("#a11y-links-btn", prefs.highlightLinks);

  const toggleBtn = $("#a11y-dock-toggle");
  if (toggleBtn) {
    if (hasAnyActiveSetting(prefs)) {
      toggleBtn.dataset.a11yActive = "true";
    } else {
      delete toggleBtn.dataset.a11yActive;
    }
  }
}

function updatePrefs(patch) {
  currentPrefs = sanitizePrefs({ ...currentPrefs, ...patch });
  savePrefs(currentPrefs);
  applyPrefsToDom(currentPrefs);
}

/**
 * Restaura as preferências de acessibilidade salvas localmente no navegador.
 */
export function restoreAccessibilityPrefs() {
  currentPrefs = loadPrefs();
  applyPrefsToDom(currentPrefs);
  syncTtsUi();
  return { ...currentPrefs };
}

/**
 * Retorna se a redução de movimento está ativa via preferência manual ou do sistema operacional.
 */
export function isReducedMotionActive() {
  return Boolean(
    currentPrefs.reduceMotion ||
      window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches
  );
}

/**
 * Abre ou fecha o menu flutuante de acessibilidade.
 */
export function setA11yDockOpen(open) {
  const menu = $("#a11y-dock-menu");
  const toggle = $("#a11y-dock-toggle");
  if (!menu || !toggle) return;
  const shouldOpen = Boolean(open);
  if (shouldOpen) {
    onOpenCallback?.();
  }
  menu.hidden = !shouldOpen;
  toggle.setAttribute("aria-expanded", shouldOpen ? "true" : "false");
}

/**
 * Alterna a abertura do menu de acessibilidade.
 */
export function toggleA11yDock() {
  const menu = $("#a11y-dock-menu");
  if (!menu) return false;
  const opening = menu.hidden;
  setA11yDockOpen(opening);
  return opening;
}

function collectReadableText() {
  const selected = window.getSelection?.()?.toString().trim();
  if (selected) {
    return selected.slice(0, MAX_TTS_CHARS);
  }
  const activePanel = document.querySelector(".tab-panel:not([hidden])") || $("#main-content");
  if (!activePanel) return "";
  const clone = activePanel.cloneNode(true);
  clone.querySelectorAll("[hidden], [aria-hidden='true'], svg, script, style").forEach((el) => el.remove());
  const text = (clone.textContent || "").replace(/\s+/g, " ").trim();
  return text.slice(0, MAX_TTS_CHARS);
}

function pickPortugueseVoice(synth) {
  const voices = synth.getVoices?.() || [];
  return (
    voices.find((v) => /^pt[-_]BR$/i.test(v.lang)) ||
    voices.find((v) => /^pt\b/i.test(v.lang)) ||
    null
  );
}

/**
 * Interrompe qualquer leitura em voz alta em andamento.
 */
export function stopSpeechReading() {
  activeUtterance = null;
  isSpeaking = false;
  if (typeof window !== "undefined" && "speechSynthesis" in window) {
    try {
      window.speechSynthesis.cancel();
    } catch {
      // Ignora erro ao cancelar síntese inativa
    }
  }
  syncTtsUi("");
}

function toggleSpeechReading() {
  if (isSpeaking) {
    stopSpeechReading();
    return;
  }
  if (!("speechSynthesis" in window) || typeof window.SpeechSynthesisUtterance !== "function") {
    syncTtsUi("Leitura em voz alta indisponível neste navegador.");
    showToast("Leitura em voz alta não suportada neste navegador.");
    return;
  }

  const text = collectReadableText();
  if (!text) {
    syncTtsUi("Nenhum texto visível encontrado para leitura.");
    return;
  }

  const synth = window.speechSynthesis;
  try {
    synth.cancel();
    const utterance = new window.SpeechSynthesisUtterance(text);
    utterance.lang = "pt-BR";
    const ptVoice = pickPortugueseVoice(synth);
    if (ptVoice) utterance.voice = ptVoice;

    activeUtterance = utterance;
    isSpeaking = true;
    syncTtsUi("Lendo conteúdo em voz alta…");

    const finish = (msg = "") => {
      if (activeUtterance !== utterance) return;
      activeUtterance = null;
      isSpeaking = false;
      syncTtsUi(msg);
    };

    utterance.onend = () => finish("");
    utterance.onerror = () => finish("Não foi possível concluir a leitura em voz alta.");
    synth.speak(utterance);
  } catch {
    activeUtterance = null;
    isSpeaking = false;
    syncTtsUi("Falha ao iniciar a leitura em voz alta.");
  }
}

/**
 * Restaura todas as opções de acessibilidade para o padrão inicial.
 */
export function resetAccessibilityPrefs() {
  stopSpeechReading();
  updatePrefs({ ...DEFAULT_PREFS });
  showToast("Opções de acessibilidade restauradas.");
}

function stepFontScale(delta) {
  const idx = FONT_STEPS.indexOf(currentPrefs.fontScale);
  const currentIdx = idx === -1 ? FONT_STEPS.indexOf(100) : idx;
  const nextIdx = Math.max(0, Math.min(FONT_STEPS.length - 1, currentIdx + delta));
  updatePrefs({ fontScale: FONT_STEPS[nextIdx] });
}

/**
 * Vincula os eventos do botão e painel flutuante de acessibilidade.
 */
export function bindAccessibilityEvents({ onOpen } = {}) {
  onOpenCallback = typeof onOpen === "function" ? onOpen : null;

  const dock = $("#a11y-dock");
  const toggleBtn = $("#a11y-dock-toggle");
  const menu = $("#a11y-dock-menu");

  toggleBtn?.addEventListener("click", () => {
    toggleA11yDock();
  });

  $("#btn-close-a11y-dock")?.addEventListener("click", () => {
    setA11yDockOpen(false);
    toggleBtn?.focus();
  });

  $("#a11y-font-dec")?.addEventListener("click", () => stepFontScale(-1));
  $("#a11y-font-inc")?.addEventListener("click", () => stepFontScale(1));

  $("#a11y-contrast-btn")?.addEventListener("click", () => {
    updatePrefs({ highContrast: !currentPrefs.highContrast });
  });

  $("#a11y-motion-btn")?.addEventListener("click", () => {
    updatePrefs({ reduceMotion: !currentPrefs.reduceMotion });
  });

  $("#a11y-readable-btn")?.addEventListener("click", () => {
    updatePrefs({ readableSpacing: !currentPrefs.readableSpacing });
  });

  $("#a11y-links-btn")?.addEventListener("click", () => {
    updatePrefs({ highlightLinks: !currentPrefs.highlightLinks });
  });

  $("#a11y-tts-btn")?.addEventListener("click", () => toggleSpeechReading());
  $("#a11y-reset-btn")?.addEventListener("click", () => resetAccessibilityPrefs());

  document.addEventListener("click", (ev) => {
    if (dock && menu && !menu.hidden && !dock.contains(ev.target)) {
      setA11yDockOpen(false);
    }
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && menu && !menu.hidden) {
      const insideMenu = menu.contains(document.activeElement);
      setA11yDockOpen(false);
      if (insideMenu) toggleBtn?.focus();
      return;
    }

    if (
      ev.altKey &&
      !ev.ctrlKey &&
      !ev.metaKey &&
      !ev.shiftKey &&
      ev.key.toLowerCase() === "a"
    ) {
      ev.preventDefault();
      const opened = toggleA11yDock();
      if (opened) {
        $("#a11y-font-dec")?.focus();
      } else {
        toggleBtn?.focus();
      }
    }
  });

  window.addEventListener("beforeunload", stopSpeechReading);
  syncTtsUi();
}
