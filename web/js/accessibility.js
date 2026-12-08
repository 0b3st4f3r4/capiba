/* Capiba PWA — Local Accessibility (WCAG AAA, Text Scale, Motion, Reading & pt-BR Speech)
 * 100% local, zero external dependencies, compatible with strict CSP and offline mode.
 */

import { $, showToast } from "./state.js";

const STORAGE_KEY = "capiba_a11y_prefs";
const FONT_STEPS = [90, 100, 112, 125, 138];
const MAX_TTS_CHARS = 4000;
const MAX_TTS_CHUNK_CHARS = 180;

const DEFAULT_PREFS = Object.freeze({
  fontScale: 100,
  highContrast: false,
  reduceMotion: false,
  readableSpacing: false,
  highlightLinks: false,
  plainGuide: true,
  regionalVoice: true,
  ecoMode: false
});

let currentPrefs = { ...DEFAULT_PREFS };
let isSpeaking = false;
let activeUtterance = null;
let onOpenCallback = null;
let ignoreNextOutsideClick = false;
let speechSessionId = 0;
let speechChunks = [];
let speechChunkIndex = 0;
let speechCancelTimer = null;
let cachedVoices = [];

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
    highlightLinks: Boolean(raw.highlightLinks),
    plainGuide: raw.plainGuide === undefined ? true : Boolean(raw.plainGuide),
    regionalVoice: raw.regionalVoice === undefined ? true : Boolean(raw.regionalVoice),
    ecoMode: Boolean(raw.ecoMode)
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
    // Optional storage (e.g. private browsing)
  }
}

function hasAnyActiveSetting(prefs) {
  return (
    prefs.fontScale !== DEFAULT_PREFS.fontScale ||
    prefs.highContrast ||
    prefs.reduceMotion ||
    prefs.readableSpacing ||
    prefs.highlightLinks ||
    prefs.plainGuide ||
    prefs.ecoMode ||
    !prefs.regionalVoice ||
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
    btn.setAttribute(
      "aria-label",
      isSpeaking ? "Parar leitura em voz alta" : "Ler conteúdo em voz alta em português"
    );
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

  if (prefs.plainGuide) {
    root.dataset.plainGuide = "on";
  } else {
    delete root.dataset.plainGuide;
  }

  root.dataset.regionalVoice = prefs.regionalVoice ? "on" : "off";

  if (prefs.ecoMode) {
    root.dataset.ecoMode = "on";
  } else {
    delete root.dataset.ecoMode;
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
  syncToggleButton("#a11y-plain-guide-btn", prefs.plainGuide);
  syncToggleButton("#a11y-regional-btn", prefs.regionalVoice);
  syncToggleButton("#a11y-eco-btn", prefs.ecoMode);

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
  document.dispatchEvent(new CustomEvent("capiba:prefs-changed", { detail: { ...currentPrefs } }));
}

/**
 * Restores accessibility preferences saved locally in the browser.
 */
export function restoreAccessibilityPrefs() {
  currentPrefs = loadPrefs();
  applyPrefsToDom(currentPrefs);
  syncTtsUi();
  return { ...currentPrefs };
}

/**
 * Returns whether reduced motion is active via manual preference or OS setting.
 */
export function isReducedMotionActive() {
  return Boolean(
    currentPrefs.reduceMotion ||
      window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches
  );
}

/**
 * Opens or closes the floating accessibility menu.
 */
export function setA11yDockOpen(open) {
  const menu = $("#a11y-dock-menu");
  const toggle = $("#a11y-dock-toggle");
  if (!menu || !toggle) return;
  const shouldOpen = Boolean(open);
  if (shouldOpen) {
    onOpenCallback?.();
    ignoreNextOutsideClick = true;
    window.setTimeout(() => {
      ignoreNextOutsideClick = false;
    }, 0);
  }
  menu.hidden = !shouldOpen;
  toggle.setAttribute("aria-expanded", shouldOpen ? "true" : "false");
}

/**
 * Toggles the accessibility menu open/closed.
 */
export function toggleA11yDock() {
  const menu = $("#a11y-dock-menu");
  if (!menu) return false;
  const opening = menu.hidden;
  setA11yDockOpen(opening);
  return opening;
}

const DECORATIVE_BUTTON_TEXT_RE = /^[?×✕✖•·…‹›«»+\-−–—\s]*$/;

export function isPlainGuideActive() {
  if (typeof document === "undefined") return true;
  return document.documentElement?.dataset?.plainGuide === "on";
}

export function collectReadableText(rootOverride = null) {
  const selected = typeof window !== "undefined" ? window.getSelection?.()?.toString().trim() : "";
  if (!rootOverride && selected) {
    return selected.replace(/\s+/g, " ").slice(0, MAX_TTS_CHARS);
  }
  const activePanel =
    rootOverride || document.querySelector(".tab-panel:not([hidden])") || $("#main-content");
  if (!activePanel) return "";
  const clone = activePanel.cloneNode(true);
  clone
    .querySelectorAll(
      "[hidden], [aria-hidden='true'], svg, script, style, select, option, input, textarea, .glossary-btn, [data-tts-ignore='true']"
    )
    .forEach((el) => el.remove());

  clone.querySelectorAll("button").forEach((btn) => {
    const visibleText = (btn.textContent || "").replace(/\s+/g, " ").trim();
    const ariaLabel = (btn.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim();
    const isDecorativeOnly = !visibleText || DECORATIVE_BUTTON_TEXT_RE.test(visibleText);
    if (isDecorativeOnly) {
      if (ariaLabel && !DECORATIVE_BUTTON_TEXT_RE.test(ariaLabel) && !/^explicar\b/i.test(ariaLabel)) {
        btn.textContent = `${ariaLabel}. `;
      } else {
        btn.remove();
      }
      return;
    }
    if (!/[.!?:;]$/.test(visibleText)) {
      btn.append(". ");
    }
  });

  clone
    .querySelectorAll("h1, h2, h3, h4, h5, h6, p, li, dt, dd, tr, article, section")
    .forEach((el) => {
      const txt = (el.textContent || "").trim();
      if (txt && !/[.!?:;]$/.test(txt)) {
        el.append(". ");
      }
    });
  const text = (clone.textContent || "")
    .replace(/\s+/g, " ")
    .replace(/([.!?:;])\s*\./g, "$1")
    .trim();
  return text.slice(0, MAX_TTS_CHARS);
}

function splitIntoSpeechChunks(text, maxLen = MAX_TTS_CHUNK_CHARS) {
  const normalized = String(text || "").replace(/\s+/g, " ").trim();
  if (!normalized) return [];
  if (normalized.length <= maxLen) return [normalized];

  const sentences = normalized.split(/(?<=[.!?;:])\s+|\n+/);
  const chunks = [];
  let buffer = "";

  const pushLongSegment = (segment) => {
    const words = segment.split(/\s+/);
    let line = "";
    for (const word of words) {
      if (!word) continue;
      if (word.length > maxLen) {
        if (line) {
          chunks.push(line);
          line = "";
        }
        for (let i = 0; i < word.length; i += maxLen) {
          chunks.push(word.slice(i, i + maxLen));
        }
        continue;
      }
      const next = line ? `${line} ${word}` : word;
      if (next.length <= maxLen) {
        line = next;
      } else {
        if (line) chunks.push(line);
        line = word;
      }
    }
    if (line) chunks.push(line);
  };

  for (const raw of sentences) {
    const sentence = raw.trim();
    if (!sentence) continue;
    if (sentence.length > maxLen) {
      if (buffer) {
        chunks.push(buffer);
        buffer = "";
      }
      pushLongSegment(sentence);
      continue;
    }
    const candidate = buffer ? `${buffer} ${sentence}` : sentence;
    if (candidate.length <= maxLen) {
      buffer = candidate;
    } else {
      if (buffer) chunks.push(buffer);
      buffer = sentence;
    }
  }
  if (buffer) chunks.push(buffer);
  return chunks;
}

function refreshVoices(synth) {
  if (!synth || typeof synth.getVoices !== "function") return [];
  const voices = synth.getVoices() || [];
  if (voices.length) {
    cachedVoices = voices;
  }
  return cachedVoices.length ? cachedVoices : voices;
}

function waitForVoices(synth, timeoutMs = 250) {
  const existing = refreshVoices(synth);
  if (existing.length) return Promise.resolve(existing);
  return new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      synth.removeEventListener?.("voiceschanged", onChanged);
      resolve(refreshVoices(synth));
    };
    const onChanged = () => finish();
    synth.addEventListener?.("voiceschanged", onChanged, { once: true });
    window.setTimeout(finish, timeoutMs);
  });
}

function getVoiceCandidates(synth) {
  const voices = refreshVoices(synth);
  const candidates = [];
  const addVoice = (voice) => {
    if (voice && !candidates.includes(voice)) {
      candidates.push(voice);
    }
  };
  voices.filter((v) => v.localService && /^pt[-_]BR$/i.test(v.lang)).forEach(addVoice);
  voices.filter((v) => /^pt[-_]BR$/i.test(v.lang)).forEach(addVoice);
  voices.filter((v) => v.localService && /^pt\b/i.test(v.lang)).forEach(addVoice);
  voices.filter((v) => /^pt\b/i.test(v.lang)).forEach(addVoice);
  candidates.push(null);
  return candidates;
}

function formatTtsErrorMessage(synth, code) {
  const voices = refreshVoices(synth);
  if (voices.length === 0 && (code === "synthesis-failed" || code === "synthesis-unavailable")) {
    return "Nenhuma voz de síntese ativa neste navegador. No Linux/Chromium, habilite as vozes do sistema (speech-dispatcher) ou use um navegador com voz pt-BR.";
  }
  if (code === "not-allowed") {
    return "Leitura bloqueada pelo navegador. Clique novamente para permitir o áudio.";
  }
  if (code === "network") {
    return "A voz do navegador requer conexão com a internet para sintetizar o áudio.";
  }
  return code
    ? `Não foi possível concluir a leitura em voz alta (${code}).`
    : "Não foi possível concluir a leitura em voz alta.";
}

/**
 * Stops any ongoing text-to-speech playback.
 */
export function stopSpeechReading() {
  speechSessionId += 1;
  if (speechCancelTimer) {
    window.clearTimeout(speechCancelTimer);
    speechCancelTimer = null;
  }
  speechChunks = [];
  speechChunkIndex = 0;
  activeUtterance = null;
  isSpeaking = false;
  if (typeof window !== "undefined" && "speechSynthesis" in window) {
    try {
      const synth = window.speechSynthesis;
      if (synth.speaking || synth.pending) {
        synth.cancel();
      }
    } catch {
      // Ignore error when canceling inactive speech synthesis
    }
  }
  syncTtsUi("");
}

function speakChunk(sessionId, candidates, candidateIdx = 0) {
  if (sessionId !== speechSessionId || !isSpeaking) return;
  if (speechChunkIndex >= speechChunks.length) {
    activeUtterance = null;
    isSpeaking = false;
    speechChunks = [];
    speechChunkIndex = 0;
    syncTtsUi("");
    return;
  }

  const synth = window.speechSynthesis;
  try {
    const utterance = new window.SpeechSynthesisUtterance(speechChunks[speechChunkIndex]);
    utterance.lang = "pt-BR";
    utterance.rate = 1;
    const voice = candidates[candidateIdx] ?? null;
    if (voice) {
      utterance.voice = voice;
    }

    activeUtterance = utterance;
    syncTtsUi(`Lendo trecho ${speechChunkIndex + 1} de ${speechChunks.length}…`);

    utterance.onend = () => {
      if (sessionId !== speechSessionId || activeUtterance !== utterance) return;
      speechChunkIndex += 1;
      speakChunk(sessionId, candidates, candidateIdx);
    };

    utterance.onerror = (ev) => {
      if (sessionId !== speechSessionId || activeUtterance !== utterance) return;
      const code = ev?.error || "";
      if (code === "canceled" || code === "interrupted") {
        activeUtterance = null;
        isSpeaking = false;
        syncTtsUi("");
        return;
      }
      if (candidateIdx + 1 < candidates.length) {
        speakChunk(sessionId, candidates, candidateIdx + 1);
        return;
      }
      activeUtterance = null;
      isSpeaking = false;
      speechChunks = [];
      speechChunkIndex = 0;
      syncTtsUi(formatTtsErrorMessage(synth, code));
    };

    if (synth.paused) {
      synth.resume();
    }
    synth.speak(utterance);
  } catch {
    activeUtterance = null;
    isSpeaking = false;
    speechChunks = [];
    speechChunkIndex = 0;
    syncTtsUi("Falha ao iniciar a leitura em voz alta.");
  }
}

async function toggleSpeechReading() {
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
  const chunks = splitIntoSpeechChunks(text);
  if (!chunks.length) {
    syncTtsUi("Nenhum texto visível encontrado para leitura.");
    return;
  }

  const synth = window.speechSynthesis;
  const sessionId = ++speechSessionId;
  speechChunks = chunks;
  speechChunkIndex = 0;
  isSpeaking = true;

  const startPlayback = () => {
    if (sessionId !== speechSessionId || !isSpeaking) return;
    const candidates = getVoiceCandidates(synth);
    if (synth.speaking || synth.pending) {
      try {
        synth.cancel();
      } catch {
        // Ignore error when canceling pending speech synthesis
      }
      speechCancelTimer = window.setTimeout(() => {
        speechCancelTimer = null;
        speakChunk(sessionId, candidates, 0);
      }, 80);
      return;
    }
    speakChunk(sessionId, candidates, 0);
  };

  if (refreshVoices(synth).length > 0) {
    startPlayback();
    return;
  }

  syncTtsUi("Preparando leitura em voz alta…");
  await waitForVoices(synth, 250);
  startPlayback();
}

/**
 * Resets all accessibility options to their initial defaults.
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
 * Binds events for the accessibility toggle button and floating panel.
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

  $("#a11y-plain-guide-btn")?.addEventListener("click", () => {
    updatePrefs({ plainGuide: !currentPrefs.plainGuide });
  });

  $("#a11y-regional-btn")?.addEventListener("click", () => {
    updatePrefs({ regionalVoice: !currentPrefs.regionalVoice });
  });

  $("#a11y-eco-btn")?.addEventListener("click", () => {
    updatePrefs({ ecoMode: !currentPrefs.ecoMode });
  });

  $("#a11y-tts-btn")?.addEventListener("click", () => toggleSpeechReading());
  $("#a11y-reset-btn")?.addEventListener("click", () => resetAccessibilityPrefs());

  document.addEventListener("click", (ev) => {
    if (ignoreNextOutsideClick) {
      ignoreNextOutsideClick = false;
      return;
    }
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

  if ("speechSynthesis" in window) {
    refreshVoices(window.speechSynthesis);
    window.speechSynthesis.addEventListener?.("voiceschanged", () => {
      refreshVoices(window.speechSynthesis);
    });
  }

  window.addEventListener("beforeunload", stopSpeechReading);
  syncTtsUi();
}
