/* Capiba PWA — Catálogo da Fauna Cívica Regional (5 papéis · 1 por macrorregião · Zero Gamificação)
 *
 * Cláusula Pétrea II: nenhuma pontuação, medalha, troféu ou ranking de cidadãos.
 * Os papéis organizam funções práticas do controle social em Linguagem Simples (Lei nº 15.263/2025),
 * com fallback neutro automático pela validação participativa Onda 2 (`regional-voice.js`).
 * Superfícies protetivas (Cofre Temporal v2 e Canal Seguro v2) permanecem neutras e sem login.
 */

import { $, closeModalDialog, nav, openModalDialog, showToast, state } from "./state.js";
import { escapeHtml } from "./format.js";
import { isRegionalVoiceEnabled, shouldFallbackToNeutralPlainLanguage } from "./regional-voice.js";

export const PLATFORM_FAUNA_ANCHOR = Object.freeze({
  id: "capivara",
  animalName: "Capivara (Capiba)",
  neutralTitle: "Plataforma Cívica Nacional",
  macroRegion: "BR",
  macroRegionLabel: "Brasil · 5.571 municípios e 27 UFs",
  summary:
    "Infraestrutura pública não-estatal de inteligência territorial, observabilidade anti-sombra e controle social antifraude em todo o Brasil.",
  safeguard:
    "Sem ranking de pessoas, sem anúncios, sem venda de dados e com Cofre Temporal v2 / Canal Seguro v2 sempre neutros e sem login."
});

export const CIVIC_FAUNA_ROLES = Object.freeze([
  {
    id: "carcara",
    animalName: "Carcará",
    neutralTitle: "Coletor Comunitário",
    macroRegion: "NE",
    macroRegionLabel: "Nordeste (NE)",
    glossaryTerm: "fauna-carcara",
    summary:
      "Pessoa cadastrada com CPF único que aceita o Termo Carcará para coletar relatos coletivos de vizinhos sem cadastro ou sem celular, entregando um protocolo CAP compartilhável.",
    safeguard:
      "Exige consentimento verbal + LGPD/ECA (zero dados pessoais ou individuais de menores). Entra na camada própria carcara_collected: 1 Carcará não fecha quórum sozinho nem dribla a Súmula 227 STJ.",
    actionLabel: "Coletar relato comunitário",
    neutralActionLabel: "Abrir coleta comunitária",
    route: { tab: "signal", mode: "carcara" }
  },
  {
    id: "boto",
    animalName: "Boto",
    neutralTitle: "Portador Offline DTN",
    macroRegion: "N",
    macroRegionLabel: "Norte (N)",
    glossaryTerm: "fauna-boto",
    summary:
      "Transporta pacotes DTN (.json) com relatos pré-assinados de comunidades sem sinal até um ponto com internet — inclusive sem precisar fazer login no aparelho portador.",
    safeguard:
      "Integridade verificada por SHA-256 e assinatura Ed25519 + passe PQC original. Pacotes não podem ser alterados em trânsito nem contêm GPS bruto ou CPF.",
    actionLabel: "Abrir fila DTN / Importar pacote",
    neutralActionLabel: "Abrir fila offline DTN",
    route: { tab: "signal", mode: "boto" }
  },
  {
    id: "tamandua",
    animalName: "Tamanduá-bandeira",
    neutralTitle: "Vistoriador Proativo S3*",
    macroRegion: "CO",
    macroRegionLabel: "Centro-Oeste (CO)",
    glossaryTerm: "fauna-tamandua",
    summary:
      "Inspeciona obras e contratos públicos de alto valor onde não chegou nenhuma reclamação (fila proativa do Sistema 3* / contratos silenciosos).",
    safeguard:
      "Comprova vistoria de campo por quórum independente com hash local de evidência, separando lacuna técnica de irregularidade verificada.",
    actionLabel: "Abrir fila proativa S3*",
    neutralActionLabel: "Abrir auditoria de contratos S3*",
    route: { tab: "reputation", subtab: "audit3" }
  },
  {
    id: "joao_de_barro",
    animalName: "João-de-barro",
    neutralTitle: "Articulador de Ofícios PQC & Verificador WASM",
    macroRegion: "SE",
    macroRegionLabel: "Sudeste (SE)",
    glossaryTerm: "fauna-joao-de-barro",
    summary:
      "Monta dossiês verificáveis, gera ofícios assinados em criptografia pós-quântica (Ed25519 + ML-DSA-65) para Fala.BR / 156 / MP / TCE e confere provas Merkle localmente em WebAssembly.",
    safeguard:
      "Verificação independente no próprio navegador sem confiar no servidor e sem expor o cofre privado de identidades.",
    actionLabel: "Abrir ofícios PQC e auditoria WASM",
    neutralActionLabel: "Abrir dossiês, ofícios e verificação WASM",
    route: { tab: "curation", subtab: "signals", mode: "joao_de_barro" }
  },
  {
    id: "quero_quero",
    animalName: "Quero-quero",
    neutralTitle: "Sentinela Anti-Maquiagem em Campo",
    macroRegion: "S",
    macroRegionLabel: "Sul (S)",
    glossaryTerm: "fauna-quero-quero",
    summary:
      "Confere na rua se uma resposta oficial do poder público realmente resolveu o problema ou se foi apenas maquiagem de papel, contestando em quórum comunitário (delta_status_zero).",
    safeguard:
      "Nenhum órgão encerra um chamado sozinho: só muda para resolvido quando testemunhas independentes confirmam em campo (ou escalona automaticamente se contestado).",
    actionLabel: "Revisar respostas em análise",
    neutralActionLabel: "Conferir respostas oficiais em análise",
    route: { tab: "curation", subtab: "signals", mode: "quero_quero" }
  }
]);

export function shouldUseNeutralFaunaCopy({ uf = "", biomeKey = "" } = {}) {
  const activeUf = uf || state.activeMunicipality?.uf || "";
  const activeBiome = biomeKey || state.activeMunicipality?.biome_key || "";
  return (
    !isRegionalVoiceEnabled() ||
    shouldFallbackToNeutralPlainLanguage({ uf: activeUf, biomeKey: activeBiome })
  );
}

export function getFaunaRoleDisplayTitle(role, options = {}) {
  if (!role) return "";
  if (shouldUseNeutralFaunaCopy(options)) {
    return `${role.neutralTitle} · ${role.macroRegionLabel}`;
  }
  return `${role.animalName} — ${role.neutralTitle}`;
}

export function getFaunaRoleById(roleId) {
  return CIVIC_FAUNA_ROLES.find((r) => r.id === roleId) || null;
}

export function renderFaunaCatalogDialog() {
  const container = $("#fauna-catalog-body");
  const titleEl = $("#fauna-catalog-title");
  const subtitleEl = $("#fauna-catalog-subtitle");
  if (!container) return;

  const neutral = shouldUseNeutralFaunaCopy();
  if (titleEl) {
    titleEl.textContent = neutral
      ? "Papéis Cívicos Regionais no Capiba"
      : "Fauna Cívica Regional do Capiba (5 Macrorregiões)";
  }
  if (subtitleEl) {
    subtitleEl.textContent = neutral
      ? "Funções práticas de participação e controle social organizadas por macrorregião, em Linguagem Simples (sem pontuação, medalhas ou ranking)."
      : "Além da Capivara-mãe da plataforma, cada macrorregião do Brasil dá nome a uma função prática do controle social — sem gamificação, placar ou competição (Cláusula Pétrea II).";
  }

  const cardsHtml = CIVIC_FAUNA_ROLES.map((role) => {
    const heading = getFaunaRoleDisplayTitle(role);
    const regionPill = neutral
      ? role.macroRegionLabel
      : `${role.macroRegionLabel} · ${role.animalName}`;
    const ctaText = neutral ? role.neutralActionLabel : role.actionLabel;
    return `
      <article class="fauna-role-card" data-fauna-role="${escapeHtml(role.id)}">
        <div class="item-head">
          <div>
            <span class="badge badge-primary">${escapeHtml(regionPill)}</span>
            <h3 class="fauna-role-title">${escapeHtml(heading)}</h3>
          </div>
          <button
            type="button"
            class="glossary-btn"
            data-glossary-term="${escapeHtml(role.glossaryTerm)}"
            aria-label="Entender o papel ${escapeHtml(role.neutralTitle)} no glossário"
          >?</button>
        </div>
        <p class="fauna-role-summary">${escapeHtml(role.summary)}</p>
        <p class="item-meta fauna-role-safeguard"><strong>Salvaguarda:</strong> ${escapeHtml(role.safeguard)}</p>
        <div class="btn-row u-mt-xs">
          <button type="button" class="btn btn-primary btn-sm js-fauna-start" data-fauna-role="${escapeHtml(role.id)}">
            ${escapeHtml(ctaText)}
          </button>
        </div>
      </article>
    `;
  }).join("");

  container.innerHTML = `
    <div class="fauna-constitution-note" role="note">
      <strong>${escapeHtml(neutral ? PLATFORM_FAUNA_ANCHOR.neutralTitle : PLATFORM_FAUNA_ANCHOR.animalName)} · Cláusula Pétrea II (Zero Gamificação):</strong>
      ${escapeHtml(PLATFORM_FAUNA_ANCHOR.safeguard)}
    </div>
    <div class="fauna-roles-grid">
      ${cardsHtml}
    </div>
  `;

  container.querySelectorAll(".js-fauna-start").forEach((btn) => {
    btn.addEventListener("click", () => {
      activateFaunaRoleJourney(btn.dataset.faunaRole || "");
    });
  });
}

export function openFaunaCatalogDialog() {
  renderFaunaCatalogDialog();
  const dlg = $("#fauna-catalog-dialog");
  if (!dlg) return;
  openModalDialog(dlg, "#btn-close-fauna-catalog");
}

export function activateFaunaRoleJourney(roleId) {
  const role = getFaunaRoleById(roleId);
  if (!role) return;
  closeModalDialog($("#fauna-catalog-dialog"));

  const neutral = shouldUseNeutralFaunaCopy();
  const roleLabel = neutral ? role.neutralTitle : `${role.animalName} (${role.neutralTitle})`;

  if (role.id === "carcara") {
    nav.switchTab("signal");
    const chk = $("#signal-carcara-mode");
    if (chk) {
      chk.checked = true;
      chk.dispatchEvent(new Event("change", { bubbles: true }));
      chk.focus();
    }
    showToast(`Jornada ${roleLabel}: marque o consentimento verbal e registre o relato coletivo.`);
    return;
  }

  if (role.id === "boto") {
    nav.switchTab("signal");
    const bar = $("#offline-queue-bar");
    if (bar) {
      bar.hidden = false;
      bar.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
    const importBtn = $("#btn-import-dtn-bundle");
    importBtn?.focus();
    showToast(
      `Jornada ${roleLabel}: importe ou sincronize pacotes DTN pré-assinados mesmo sem login.`
    );
    return;
  }

  if (role.id === "tamandua") {
    nav.switchTab("reputation", { subtab: "audit3" });
    showToast(`Jornada ${roleLabel}: confira contratos silenciosos de alto valor na fila S3*.`);
    return;
  }

  if (role.id === "joao_de_barro") {
    nav.switchTab("curation", { subtab: "signals" });
    $("#ledger-audit-card")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    showToast(
      `Jornada ${roleLabel}: verifique a cadeia Merkle em WASM ou selecione um sinal para gerar ofício PQC.`
    );
    return;
  }

  if (role.id === "quero_quero") {
    nav.switchTab("curation", { subtab: "signals" });
    const tierFilter = $("#filter-tier");
    if (tierFilter) {
      tierFilter.value = "response_under_review";
      nav.loadSignalsList();
    }
    showToast(
      `Jornada ${roleLabel}: filtrando sinais com resposta oficial em análise para conferência em campo.`
    );
  }
}

export function bindFaunaEvents() {
  if (typeof document === "undefined") return;
  $("#header-fauna-btn")?.addEventListener("click", () => {
    openFaunaCatalogDialog();
  });
  $("#btn-open-fauna-from-journey")?.addEventListener("click", () => {
    openFaunaCatalogDialog();
  });
  $("#btn-close-fauna-catalog")?.addEventListener("click", () => {
    closeModalDialog($("#fauna-catalog-dialog"));
  });
  document.addEventListener("capiba:prefs-changed", () => {
    const dlg = $("#fauna-catalog-dialog");
    if (dlg && (dlg.open || !dlg.hidden)) {
      renderFaunaCatalogDialog();
    }
  });
  document.addEventListener("capiba:uf-changed", () => {
    const dlg = $("#fauna-catalog-dialog");
    if (dlg && (dlg.open || !dlg.hidden)) {
      renderFaunaCatalogDialog();
    }
  });
}
