/* Capiba PWA — Temas Dinâmicos pelas Cores da Bandeira dos 27 Estados (Claro/Escuro) + Ícone/Favicon Dinâmicos */

import { updateThemedBrandLogos } from "./logo-theme.js";

export const SIGNAL_TAB_ICONS = {
  signal: `<path d="M12 19v-7"/><path d="M5 12a7 7 0 0 1 14 0"/><path d="M2 12a10 10 0 0 1 20 0"/><circle cx="12" cy="12" r="2"/>`,
  hand: `<path d="M18 11V6a2 2 0 0 0-2-2 2 2 0 0 0-2 2"/><path d="M14 10V4a2 2 0 0 0-2-2 2 2 0 0 0-2 2v2"/><path d="M10 10.5V6a2 2 0 0 0-2-2 2 2 0 0 0-2 2v8"/><path d="M18 8a2 2 0 1 1 4 0v6a8 8 0 0 1-8 8h-2c-2.8 0-4.5-.86-5.99-2.34l-3.6-3.6a2 2 0 0 1 2.83-2.82L7 15"/>`,
  drum: `<path d="m2 2 8 8"/><path d="m22 2-8 8"/><ellipse cx="12" cy="9" rx="10" ry="5"/><path d="M7 13.4v7.9"/><path d="M12 14v8"/><path d="M17 13.4v7.9"/><path d="M2 9v8a10 5 0 0 0 20 0V9"/>`,
  megaphone: `<path d="m3 11 18-5v12L3 14v-3z"/><path d="M11.6 16.8a3 3 0 1 1-5.8-1.6"/>`,
  bell: `<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/><path d="M4 2C2.8 3.7 2 5.7 2 8"/><path d="M22 8c0-2.3-.8-4.3-2-6"/>`,
  brado: `<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/>`,
  horn: `<path d="M3 18c5-1 9-5 12-13l5 5c-6 6-11 9-17 8Z"/><path d="M15 5l5 5"/><path d="M19 3a5 5 0 0 1 3 3"/>`,
  eye: `<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>`,
  whistle: `<path d="M9 9h11a1 1 0 0 1 1 1v2a1 1 0 0 1-1 1h-5l-1 1A5 5 0 1 1 9 9Z"/><circle cx="9" cy="14" r="1.5"/><path d="M13 5V3"/><path d="M17 6l1.5-1.5"/>`,
  music: `<path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/>`,
  alert: `<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>`,
  call: `<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/><line x1="12" y1="7" x2="12" y2="11"/><line x1="12" y1="14" x2="12.01" y2="14"/>`,
  note: `<rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>`
};

export const UF_THEMES = {
  AC: { name: "Acre", themeColor: "#135D2C", darkThemeColor: "#0D2415", paletteDesc: "Verde, ouro e estrela vermelha", signalTerm: { singular: "chamado", plural: "chamados", gender: "m", tabLabel: "Abrir Chamado", tabIcon: "call" } },
  AL: { name: "Alagoas", themeColor: "#991B2B", darkThemeColor: "#261016", paletteDesc: "Carmesim, branco e azul", signalTerm: { singular: "pregão", plural: "pregões", gender: "m", tabLabel: "Lançar Pregão", tabIcon: "megaphone" } },
  AM: { name: "Amazonas", themeColor: "#14366B", darkThemeColor: "#0E182B", paletteDesc: "Azul noite, branco e rubro", signalTerm: { singular: "apito", plural: "apitos", gender: "m", tabLabel: "Tocar Apito", tabIcon: "whistle" } },
  AP: { name: "Amapá", themeColor: "#0F4D87", darkThemeColor: "#0C1D2E", paletteDesc: "Azul, verde, ouro e traço negro", signalTerm: { singular: "toque", plural: "toques", gender: "m", tabLabel: "Bater o Toque", tabIcon: "drum" } },
  BA: { name: "Bahia", themeColor: "#133B7A", darkThemeColor: "#0E1A30", paletteDesc: "Azul, carmim e branco", signalTerm: { singular: "toque", plural: "toques", gender: "m", tabLabel: "Bater o Toque", tabIcon: "drum" } },
  CE: { name: "Ceará", themeColor: "#0E6339", darkThemeColor: "#0C2418", paletteDesc: "Esmeralda, ouro e azul", signalTerm: { singular: "aboio", plural: "aboios", gender: "m", tabLabel: "Soltar Aboio", tabIcon: "music" } },
  DF: { name: "Distrito Federal", themeColor: "#116136", darkThemeColor: "#0D2317", paletteDesc: "Verde cerrado, branco e cruz ouro", signalTerm: { singular: "chamado", plural: "chamados", gender: "m", tabLabel: "Abrir Chamado", tabIcon: "call" } },
  ES: { name: "Espírito Santo", themeColor: "#105D8C", darkThemeColor: "#0D1E2C", paletteDesc: "Azul-celeste, rosa e branco", signalTerm: { singular: "toque", plural: "toques", gender: "m", tabLabel: "Dar 1 Toque", tabIcon: "hand" } },
  GO: { name: "Goiás", themeColor: "#165E2D", darkThemeColor: "#0E2215", paletteDesc: "Verde, ouro e cantão azul", signalTerm: { singular: "berrante", plural: "berrantes", gender: "m", tabLabel: "Tocar Berrante", tabIcon: "horn" } },
  MA: { name: "Maranhão", themeColor: "#9B1C20", darkThemeColor: "#241114", paletteDesc: "Vermelho, branco, preto e azul", signalTerm: { singular: "toque", plural: "toques", gender: "m", tabLabel: "Bater o Toque", tabIcon: "drum" } },
  MG: { name: "Minas Gerais", themeColor: "#A61C24", darkThemeColor: "#251114", paletteDesc: "Triângulo inconfidente e grafite", signalTerm: { singular: "rebate", plural: "rebates", gender: "m", tabLabel: "Tocar Rebate", tabIcon: "bell" } },
  MS: { name: "Mato Grosso do Sul", themeColor: "#0F5F7A", darkThemeColor: "#0C2129", paletteDesc: "Turquesa pantaneiro, verde e ouro", signalTerm: { singular: "berrante", plural: "berrantes", gender: "m", tabLabel: "Tocar Berrante", tabIcon: "horn" } },
  MT: { name: "Mato Grosso", themeColor: "#133C82", darkThemeColor: "#0E1A2E", paletteDesc: "Azul, branco, verde e estrela ouro", signalTerm: { singular: "berrante", plural: "berrantes", gender: "m", tabLabel: "Tocar Berrante", tabIcon: "horn" } },
  PA: { name: "Pará", themeColor: "#A31B24", darkThemeColor: "#251115", paletteDesc: "Vermelho tapajós, branco e azul", signalTerm: { singular: "vigia", plural: "vigias", gender: "f", tabLabel: "Abrir Vigia", tabIcon: "eye" } },
  PB: { name: "Paraíba", themeColor: "#1F242B", darkThemeColor: "#181B20", paletteDesc: "Preto e vermelho", signalTerm: { singular: "aboio", plural: "aboios", gender: "m", tabLabel: "Soltar Aboio", tabIcon: "music" } },
  PE: { name: "Pernambuco", themeColor: "#0F4788", darkThemeColor: "#0D1B2E", paletteDesc: "Azul recifense, arco-íris e sol ouro", signalTerm: { singular: "pregão", plural: "pregões", gender: "m", tabLabel: "Lançar Pregão", tabIcon: "megaphone" } },
  PI: { name: "Piauí", themeColor: "#145B2F", darkThemeColor: "#0D2216", paletteDesc: "Verde, amarelo e cantão azul", signalTerm: { singular: "aboio", plural: "aboios", gender: "m", tabLabel: "Soltar Aboio", tabIcon: "music" } },
  PR: { name: "Paraná", themeColor: "#0D5E37", darkThemeColor: "#0C2318", paletteDesc: "Verde pinhal, branco e azul", signalTerm: { singular: "chamado", plural: "chamados", gender: "m", tabLabel: "Abrir Chamado", tabIcon: "call" } },
  RJ: { name: "Rio de Janeiro", themeColor: "#11538A", darkThemeColor: "#0D1D2E", paletteDesc: "Azul fluminense, branco e ouro", signalTerm: { singular: "toque", plural: "toques", gender: "m", tabLabel: "Dar 1 Toque", tabIcon: "hand" } },
  RN: { name: "Rio Grande do Norte", themeColor: "#10603B", darkThemeColor: "#0C2419", paletteDesc: "Verde, branco, ouro e azul", signalTerm: { singular: "pregão", plural: "pregões", gender: "m", tabLabel: "Lançar Pregão", tabIcon: "megaphone" } },
  RO: { name: "Rondônia", themeColor: "#12468C", darkThemeColor: "#0E1C30", paletteDesc: "Azul amazônico, ouro e verde", signalTerm: { singular: "apito", plural: "apitos", gender: "m", tabLabel: "Tocar Apito", tabIcon: "whistle" } },
  RR: { name: "Roraima", themeColor: "#0D5A73", darkThemeColor: "#0B2028", paletteDesc: "Turquesa, ouro, verde e linha vermelha", signalTerm: { singular: "chamado", plural: "chamados", gender: "m", tabLabel: "Abrir Chamado", tabIcon: "call" } },
  RS: { name: "Rio Grande do Sul", themeColor: "#0F5C35", darkThemeColor: "#0D2317", paletteDesc: "Tricolor verde, vermelho e ouro", signalTerm: { singular: "brado", plural: "brados", gender: "m", tabLabel: "Dar o Brado", tabIcon: "brado" } },
  SC: { name: "Santa Catarina", themeColor: "#A31C24", darkThemeColor: "#251114", paletteDesc: "Vermelho, branco e verde", signalTerm: { singular: "alerta", plural: "alertas", gender: "m", tabLabel: "Dar Alerta", tabIcon: "alert" } },
  SE: { name: "Sergipe", themeColor: "#145D32", darkThemeColor: "#0D2217", paletteDesc: "Verde, ouro e cantão azul", signalTerm: { singular: "pregão", plural: "pregões", gender: "m", tabLabel: "Lançar Pregão", tabIcon: "megaphone" } },
  SP: { name: "São Paulo", themeColor: "#1F2329", darkThemeColor: "#171A1F", paletteDesc: "Preto, branco e cantão vermelho", signalTerm: { singular: "toque", plural: "toques", gender: "m", tabLabel: "Dar 1 Toque", tabIcon: "hand" } },
  TO: { name: "Tocantins", themeColor: "#0F4C85", darkThemeColor: "#0D1E2E", paletteDesc: "Azul, branco e sol dourado", signalTerm: { singular: "recado", plural: "recados", gender: "m", tabLabel: "Mandar Recado", tabIcon: "note" } }
};

const DEFAULT_SIGNAL_TERM = { singular: "sinal", plural: "sinais", gender: "m", tabLabel: "Enviar Sinal", tabIcon: "signal" };

function capitalize(str) {
  return str ? str.charAt(0).toUpperCase() + str.slice(1) : "";
}

export function getSignalTerm(uf) {
  const activeUf =
    uf !== undefined
      ? uf
      : typeof document !== "undefined"
        ? document.documentElement.dataset.uf
        : "";
  const code = String(activeUf || "").trim().toUpperCase();
  const raw = UF_THEMES[code]?.signalTerm || DEFAULT_SIGNAL_TERM;
  const isFem = raw.gender === "f";

  return {
    singular: raw.singular,
    plural: raw.plural,
    Singular: capitalize(raw.singular),
    Plural: capitalize(raw.plural),
    gender: raw.gender,
    tabLabel: raw.tabLabel || `Enviar ${capitalize(raw.singular)}`,
    tabIcon: raw.tabIcon || "signal",
    tabIconSvg: SIGNAL_TAB_ICONS[raw.tabIcon] || SIGNAL_TAB_ICONS.signal,
    o: isFem ? "a" : "o",
    um: isFem ? "uma" : "um",
    do: isFem ? "da" : "do",
    no: isFem ? "na" : "no",
    nenhum: isFem ? "nenhuma" : "nenhum",
    Nenhum: isFem ? "Nenhuma" : "Nenhum",
    novos: isFem ? "Novas" : "Novos",
    salvo: isFem ? "salva" : "salvo",
    salvos: isFem ? "salvas" : "salvos",
    registrado: isFem ? "registrada" : "registrado",
    registrados: isFem ? "registradas" : "registrados",
    Registrados: isFem ? "Registradas" : "Registrados",
    encontrado: isFem ? "encontrada" : "encontrado",
    escalonado: isFem ? "escalonada" : "escalonado",
    enviado: isFem ? "enviada" : "enviado",
    enviados: isFem ? "enviadas" : "enviados",
    bloqueado: isFem ? "bloqueada" : "bloqueado",
    bloqueados: isFem ? "bloqueadas" : "bloqueados",
    sincronizados: isFem ? "sincronizadas" : "sincronizados",
    coletivos: isFem ? "Coletivas" : "Coletivos",
    algedonico: isFem ? "algedônica" : "algedônico",
    Algedonico: isFem ? "Algedônica" : "Algedônico",
    comunitario: isFem ? "comunitária" : "comunitário",
    Comunitarios: isFem ? "Comunitárias" : "Comunitários"
  };
}

export function formatSignalCount(count, uf) {
  const n = Number(count) || 0;
  const t = getSignalTerm(uf);
  return `${n} ${n === 1 ? t.singular : t.plural}`;
}

export function applyUfSignalLabels(uf) {
  if (typeof document === "undefined") return;
  const t = getSignalTerm(uf);
  const labels = {
    "tab-send": t.tabLabel,
    "auth-drawer-sub": `Leitura é 100% livre. Para enviar ${t.plural} e clicar em "Eu também", validamos 1 CPF = 1 pessoa real (armazenado apenas em hash HMAC, nunca exibido publicamente).`,
    "reg-territory-hint": `Identifica imediatamente em qual região/município você pode enviar ${t.plural}.`,
    "temp-stay-sub": `Vai viajar, trabalhar, estudar ou permanecer temporariamente em outra região? Declare aqui para enviar ${t.plural} nessa região.`,
    "hero-btn-send": `+ Enviar ${t.singular} neste território`,
    "hero-kpi-label": `Proveniência & ${t.Plural}`,
    "eca-banner-title": `Proteção ECA & LGPD — Apenas ${t.Plural} ${t.coletivos} e Estruturais`,
    "form-title": `Enviar ${t.Singular} ${t.Algedonico}`,
    "form-submit": `Registrar ${t.singular} no Ledger`,
    "curation-list-title": `${t.Plural} ${t.Registrados}`,
    "curation-list-sub": `Selecione ${t.um} ${t.singular} para corroborar, gerar dossiê verificável ou auditar respostas.`,
    "curation-list-loading": `Carregando ${t.plural}…`,
    "curation-detail-title": `Painel de Curadoria ${t.do} ${t.Singular}`,
    "curation-detail-empty": `Selecione ${t.um} ${t.singular} na lista ao lado para inspecionar e agir.`
  };

  document.querySelectorAll("[data-signal-i18n]").forEach((el) => {
    const key = el.getAttribute("data-signal-i18n");
    if (key && Object.prototype.hasOwnProperty.call(labels, key)) {
      el.textContent = labels[key];
    }
  });

  const tabIconEl = document.getElementById("tab-sinal-icon");
  if (tabIconEl) {
    tabIconEl.innerHTML = t.tabIconSvg;
    tabIconEl.dataset.icon = t.tabIcon;
  }
}

const DEFAULT_THEME_COLOR = "#0B5D4B";
const DEFAULT_DARK_THEME_COLOR = "#0F1720";

function safeCssVar(styles, name, fallback) {
  const v = styles.getPropertyValue(name)?.trim();
  return v || fallback;
}

export function updateDynamicFavicon() {
  const styles = window.getComputedStyle(document.documentElement);
  const bgStart = safeCssVar(styles, "--primary-dark", "#074134");
  const bgEnd = safeCssVar(styles, "--primary", "#0B5D4B");
  const wave = safeCssVar(styles, "--icon-wave", "#F0B429");
  const dot = safeCssVar(styles, "--icon-dot", "#E07A3F");

  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">` +
    `<defs>` +
    `<radialGradient id="g" cx="0.68" cy="0.28" r="0.88">` +
    `<stop offset="0%" stop-color="${bgEnd}"/><stop offset="100%" stop-color="${bgStart}"/>` +
    `</radialGradient>` +
    `<radialGradient id="orb" cx="0.35" cy="0.3" r="0.65">` +
    `<stop offset="0%" stop-color="#FFE5D0"/><stop offset="48%" stop-color="${dot}"/><stop offset="100%" stop-color="${bgStart}"/>` +
    `</radialGradient>` +
    `</defs>` +
    `<rect width="64" height="64" rx="16" fill="url(#g)"/>` +
    `<rect x="1" y="1" width="62" height="62" rx="15" fill="none" stroke="#FFFFFF" stroke-opacity="0.2" stroke-width="1.2"/>` +
    `<path d="M 46.2 21.5 A 18 18 0 1 0 46.2 44.5" fill="none" stroke="#000000" stroke-opacity="0.38" stroke-width="7.2" stroke-linecap="round"/>` +
    `<path d="M 45.8 20.5 A 18 18 0 1 0 45.8 43.5" fill="none" stroke="#F4F7F6" stroke-width="6.4" stroke-linecap="round"/>` +
    `<path d="M 19.5 36.2 C 25.5 46.5, 34 39.2, 41 34.8 C 45.5 32, 49.5 32.5, 53 35.2" fill="none" stroke="#000000" stroke-opacity="0.36" stroke-width="6.2" stroke-linecap="round"/>` +
    `<path d="M 19 34.8 C 25 45, 33.5 37.8, 40.5 33.4 C 45 30.6, 49 31.2, 52.5 34" fill="none" stroke="${wave}" stroke-width="5.2" stroke-linecap="round"/>` +
    `<path d="M 21 37.8 C 26.8 42.8, 34 36.4, 41.2 32.2" fill="none" stroke="#FFFFFF" stroke-opacity="0.68" stroke-width="1.4" stroke-linecap="round"/>` +
    `<circle cx="32" cy="24.2" r="5.2" fill="url(#orb)"/>` +
    `<circle cx="30.2" cy="22.3" r="1.4" fill="#FFFFFF" fill-opacity="0.9"/>` +
    `</svg>`;

  const iconLink = document.querySelector('link[rel="icon"]');
  if (iconLink) {
    iconLink.setAttribute("type", "image/svg+xml");
    iconLink.setAttribute("href", `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`);
  }
  updateThemedBrandLogos();
}

function refreshThemeMeta() {
  const code = document.documentElement.dataset.uf || "";
  const isDark = document.documentElement.dataset.theme === "dark";
  const meta = UF_THEMES[code];
  const themeMeta = document.querySelector('meta[name="theme-color"]');
  if (themeMeta) {
    const color = meta
      ? isDark
        ? meta.darkThemeColor
        : meta.themeColor
      : isDark
        ? DEFAULT_DARK_THEME_COLOR
        : DEFAULT_THEME_COLOR;
    themeMeta.setAttribute("content", color);
  }
}

export function applyColorMode(mode) {
  const normalized = mode === "dark" ? "dark" : "light";
  document.documentElement.dataset.theme = normalized;
  try {
    window.localStorage.setItem("capiba_color_mode", normalized);
  } catch {
    // Storage opcional
  }

  const btn = document.getElementById("header-theme-btn");
  const lbl = document.getElementById("header-theme-label");
  const sun = document.getElementById("theme-icon-sun");
  const moon = document.getElementById("theme-icon-moon");
  if (btn) {
    const isDark = normalized === "dark";
    btn.setAttribute("aria-pressed", isDark ? "true" : "false");
    btn.setAttribute("title", isDark ? "Mudar para tema claro" : "Mudar para tema escuro");
    if (lbl) lbl.textContent = isDark ? "Claro" : "Escuro";
    if (sun) sun.hidden = !isDark;
    if (moon) moon.hidden = isDark;
  }

  refreshThemeMeta();
  updateDynamicFavicon();
  return normalized;
}

export function toggleColorMode() {
  const current = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  return applyColorMode(current === "dark" ? "light" : "dark");
}

export function restoreSavedColorMode() {
  let mode = null;
  try {
    mode = window.localStorage.getItem("capiba_color_mode");
  } catch {
    mode = null;
  }
  if (mode !== "light" && mode !== "dark") {
    mode = window.matchMedia?.("(prefers-color-scheme: dark)")?.matches ? "dark" : "light";
  }
  return applyColorMode(mode);
}

export function applyUfTheme(uf) {
  const code = String(uf || "").trim().toUpperCase();
  const meta = UF_THEMES[code];
  const root = document.documentElement;
  const swatch = document.getElementById("header-uf-swatch");

  if (!meta) {
    delete root.dataset.uf;
    if (swatch) swatch.removeAttribute("title");
    refreshThemeMeta();
    updateDynamicFavicon();
    applyUfSignalLabels(null);
    document.dispatchEvent(new CustomEvent("capiba:uf-changed", { detail: { uf: null } }));
    return null;
  }

  root.dataset.uf = code;
  if (swatch) {
    swatch.setAttribute("title", `Bandeira de ${meta.name} (${code}): ${meta.paletteDesc} · ${meta.signalTerm.singular}`);
  }
  try {
    window.localStorage.setItem("capiba_active_uf", code);
  } catch {
    // Storage opcional
  }
  refreshThemeMeta();
  updateDynamicFavicon();
  applyUfSignalLabels(code);
  document.dispatchEvent(new CustomEvent("capiba:uf-changed", { detail: { uf: code } }));
  return code;
}

export function restoreSavedUfTheme() {
  try {
    const saved = window.localStorage.getItem("capiba_active_uf");
    if (saved) return applyUfTheme(saved);
  } catch {
    // Ignora falha de leitura no storage
  }
  updateDynamicFavicon();
  applyUfSignalLabels(null);
  return null;
}
