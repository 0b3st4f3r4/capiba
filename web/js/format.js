/* Capiba PWA — Pure HTML sanitization, formatting, and badge utilities */

import {
  BRANCH_LABELS,
  INDICATOR_LABELS,
  OFFICIAL_DOMAIN_SUFFIXES,
  RACI_LABELS,
  STAGE_TITLES
} from "./state.js";

const METRIC_ACRONYMS = {
  pib: "PIB",
  ideb: "IDEB",
  idhm: "IDHM",
  idh: "IDH",
  brl: "(R$)",
  pct: "(%)",
  ct: "Conselho Tutelar",
  oscs: "OSCs",
  osc: "OSC",
  sm: "(SM)",
  hab: "habitantes",
  rpa: "RPA",
  loa: "LOA",
  ibge: "IBGE",
  inep: "INEP",
  sus: "SUS"
};

export function formatIndicatorLabel(metricKey) {
  if (!metricKey) return "Indicador";
  const key = String(metricKey).trim();
  if (INDICATOR_LABELS[key]) return INDICATOR_LABELS[key];
  const tokens = key.split("_").filter(Boolean);
  if (!tokens.length) return key;
  const words = tokens.map((tok, idx) => {
    const low = tok.toLowerCase();
    if (METRIC_ACRONYMS[low]) return METRIC_ACRONYMS[low];
    if (idx === 0) return low.charAt(0).toUpperCase() + low.slice(1);
    return low;
  });
  return words.join(" ");
}

export function normalizeSearchText(raw) {
  return String(raw || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim();
}

export function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function formatMathHtml(value) {
  return escapeHtml(value)
    .replace(/\bS_vital\b/gi, '<span class="math-expr"><var>S</var><sub>vital</sub></span>')
    .replace(/\bS_epi\b/gi, '<span class="math-expr"><var>S</var><sub>epi</sub></span>')
    .replace(/\bS_gov\b/gi, '<span class="math-expr"><var>S</var><sub>gov</sub></span>')
    .replace(/\bv_struct\b/g, '<span class="math-expr"><var>v</var><sub>struct</sub></span>')
    .replace(/\bv_op\b/g, '<span class="math-expr"><var>v</var><sub>op</sub></span>')
    .replace(/\bSistema 3\*/g, 'Sistema 3<sup class="math-sup">*</sup>')
    .replace(/\bS3\*/g, '<span class="math-expr"><var>S</var><sub>3</sub><sup>*</sup></span>');
}

export function formatAlgedonicPriority(score) {
  const num = Number(score);
  if (!Number.isFinite(num)) return String(score ?? "—");
  if (num >= 1000) {
    return `Urgência Nível ${Math.floor(num / 1000)} (prioridade coletiva ${num})`;
  }
  return String(score);
}

export function formatNumber(val, unit = "") {
  if (typeof val !== "number" || Number.isNaN(val)) return String(val ?? "—");
  if (unit === "brl" || unit === "BRL") {
    return new Intl.NumberFormat("pt-BR", {
      style: "currency",
      currency: "BRL",
      maximumFractionDigits: 2
    }).format(val);
  }
  if (unit === "mil_BRL") {
    if (val >= 1_000_000) {
      const bi = new Intl.NumberFormat("pt-BR", {
        minimumFractionDigits: 2,
        maximumFractionDigits: 2
      }).format(val / 1_000_000);
      return `R$ ${bi} bi`;
    }
    if (val >= 1_000) {
      const mi = new Intl.NumberFormat("pt-BR", {
        minimumFractionDigits: 1,
        maximumFractionDigits: 1
      }).format(val / 1_000);
      return `R$ ${mi} mi`;
    }
    const mil = new Intl.NumberFormat("pt-BR", { maximumFractionDigits: 0 }).format(val);
    return `R$ ${mil} mil`;
  }
  if (unit === "per_1000_live_births" || unit === "obitos_por_1000_nv") {
    const formatted = new Intl.NumberFormat("pt-BR", {
      minimumFractionDigits: 1,
      maximumFractionDigits: 2
    }).format(val);
    return `${formatted} / 1.000 nv`;
  }
  if (unit === "score_0_10" || unit === "nota_0_10") {
    const formatted = new Intl.NumberFormat("pt-BR", {
      minimumFractionDigits: 1,
      maximumFractionDigits: 1
    }).format(val);
    return `${formatted} / 10`;
  }
  if (unit === "score_0_100") {
    const formatted = new Intl.NumberFormat("pt-BR", {
      minimumFractionDigits: 1,
      maximumFractionDigits: 1
    }).format(val);
    return `${formatted} / 100`;
  }
  const isPct = unit === "percent" || unit === "%";
  const formatted = new Intl.NumberFormat("pt-BR", {
    maximumFractionDigits: isPct || !Number.isInteger(val) ? 1 : 0
  }).format(val);
  return isPct ? `${formatted}%` : formatted;
}

export function formatBrl(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return "—";
  return new Intl.NumberFormat("pt-BR", {
    style: "currency",
    currency: "BRL",
    maximumFractionDigits: 2
  }).format(Number(val));
}

export function formatDateTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("pt-BR", {
    dateStyle: "short",
    timeStyle: "short"
  });
}

export function shortHash(hash) {
  if (!hash) return "—";
  return hash.length > 18 ? `${hash.slice(0, 12)}…${hash.slice(-6)}` : hash;
}

export function tierBadgeClass(tier) {
  switch (tier) {
    case "resolved_confirmed":
      return "badge-success";
    case "corroborated":
    case "alert_ready":
    case "dispatched":
      return "badge-primary";
    case "response_under_review":
    case "carcara_collected":
      return "badge-gold";
    case "escalated":
    case "flagged_anomaly":
      return "badge-danger";
    default:
      return "badge-muted";
  }
}

export function verdictBadgeClass(verdict) {
  switch (verdict) {
    case "interior":
      return "badge-success";
    case "boundary":
      return "badge-gold";
    case "collapse":
      return "badge-danger";
    default:
      return "badge-muted";
  }
}

export function loadBadgeClass(level) {
  switch (level) {
    case "severe_underfunding":
      return "badge-danger";
    case "high_load":
      return "badge-gold";
    case "normal":
      return "badge-primary";
    default:
      return "badge-muted";
  }
}

export function outcomeBadgeClass(oi) {
  if (!oi) return "badge-muted";
  if (
    oi.critical_vital_alert ||
    oi.opacity_alert ||
    oi.verdict_code === "opacity_penalized" ||
    oi.verdict_code === "critical_outcomes"
  ) {
    return "badge-danger";
  }
  if (oi.verdict_code === "strong_outcomes") return "badge-success";
  if (oi.verdict_code === "moderate_outcomes") return "badge-gold";
  return "badge-muted";
}

export function axisFillClass(pct) {
  if (pct === null || pct === undefined) return "";
  if (pct < 45) return "crit";
  if (pct < 75) return "warn";
  return "";
}

export function renderAxisBar(label, pct, isBinding, nullDisplay = "—") {
  const display = pct === null || pct === undefined ? nullDisplay : `${pct}%`;
  const width = pct === null || pct === undefined ? 0 : Math.min(100, Math.max(0, pct));
  return `
    <div class="axis-row">
      <div class="axis-head">
        <span>${formatMathHtml(label)} ${isBinding ? `<span class="badge badge-accent">Gargalo Leontief</span>` : ""}</span>
        <strong>${escapeHtml(display)}</strong>
      </div>
      <div class="axis-track">
        <div class="axis-fill ${axisFillClass(pct)}" style="width:${width}%;"></div>
      </div>
    </div>
  `;
}

export function isValidOfficialDomain(rawValue) {
  const raw = String(rawValue || "").trim().toLowerCase();
  if (!raw) return false;
  let host = raw;
  if (raw.includes("@") && !raw.includes("://")) {
    host = raw.split("@").pop() || "";
  } else {
    try {
      const normalized = raw.includes("://") ? raw : `https://${raw}`;
      host = new URL(normalized).hostname.toLowerCase();
    } catch {
      return false;
    }
  }
  return OFFICIAL_DOMAIN_SUFFIXES.some((sfx) => host.endsWith(sfx) && host.length > sfx.length);
}

export function renderTargetsByStage(targets, currentStage = 1) {
  const byStage = { 1: [], 2: [], 3: [], 4: [] };
  (targets || []).forEach((t) => {
    const s = Math.min(4, Math.max(1, Number(t.activation_stage) || 1));
    byStage[s].push(t);
  });

  return [1, 2, 3, 4]
    .map((stage) => {
      const list = byStage[stage];
      if (!list.length) return "";
      const isCurrent = stage === currentStage;
      return `
        <div class="stage-card ${isCurrent ? "active-stage" : ""}">
          <h3 class="stage-title">
            <span>${escapeHtml(STAGE_TITLES[stage])}</span>
            ${isCurrent ? `<span class="badge badge-primary">Ativo agora</span>` : `<span class="badge badge-muted">Escalonamento</span>`}
          </h3>
          <ul class="item-list">
            ${list
              .map((t) => {
                const isJudicialRef =
                  t.raci_role === "judicial_forum_ref" ||
                  t.status === "reference_only" ||
                  t.can_receive_direct_dispatch === false;
                const isTse = t.assignment_origin === "tse_territorial_rule";
                return `
                  <li class="item-row">
                    <div class="item-head">
                      <strong>${escapeHtml(t.authority_name)}</strong>
                      <div style="display:flex;flex-wrap:wrap;gap:0.3rem;">
                        <span class="badge badge-primary">${escapeHtml(RACI_LABELS[t.raci_role] || t.raci_role)}</span>
                        ${isTse ? `<span class="badge badge-gold">Top-3 TSE Território</span>` : ""}
                        ${isJudicialRef ? `<span class="badge badge-judicial">Somente referência — inércia judicial</span>` : ""}
                      </div>
                    </div>
                    <div class="item-meta">
                      Poder: ${escapeHtml(BRANCH_LABELS[t.branch] || t.branch)} · Status: ${escapeHtml(t.status)}
                    </div>
                    ${t.justification ? `<div class="item-meta">${escapeHtml(t.justification)}</div>` : ""}
                  </li>
                `;
              })
              .join("")}
          </ul>
        </div>
      `;
    })
    .join("");
}
