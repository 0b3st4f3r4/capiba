/* Capiba PWA — Interactive Brazil Map (27 UFs SVG) & Municipality Comparator */

import { $, TERRITORY_LEVEL_LABELS, nav, openModalDialog, renderErrorState, showToast, state } from "./state.js";
import { escapeHtml, formatBrl, formatMathHtml, formatNumber } from "./format.js";
import { apiRequest, fetchRegionDrilldown, fetchRegionRollup, fetchRegions } from "./api.js";
import { formatSignalCount } from "./uf-theme.js";
import { renderMethodologyBadgeHtml } from "./methodology.js";
import { isPlainGuideActive } from "./accessibility.js";

const UF_TO_MACROREGION = Object.freeze({
  AC: { id: "ter_reg_macro_n", name: "Região Norte" },
  AM: { id: "ter_reg_macro_n", name: "Região Norte" },
  AP: { id: "ter_reg_macro_n", name: "Região Norte" },
  PA: { id: "ter_reg_macro_n", name: "Região Norte" },
  RO: { id: "ter_reg_macro_n", name: "Região Norte" },
  RR: { id: "ter_reg_macro_n", name: "Região Norte" },
  TO: { id: "ter_reg_macro_n", name: "Região Norte" },
  AL: { id: "ter_reg_macro_ne", name: "Região Nordeste" },
  BA: { id: "ter_reg_macro_ne", name: "Região Nordeste" },
  CE: { id: "ter_reg_macro_ne", name: "Região Nordeste" },
  MA: { id: "ter_reg_macro_ne", name: "Região Nordeste" },
  PB: { id: "ter_reg_macro_ne", name: "Região Nordeste" },
  PE: { id: "ter_reg_macro_ne", name: "Região Nordeste" },
  PI: { id: "ter_reg_macro_ne", name: "Região Nordeste" },
  RN: { id: "ter_reg_macro_ne", name: "Região Nordeste" },
  SE: { id: "ter_reg_macro_ne", name: "Região Nordeste" },
  ES: { id: "ter_reg_macro_se", name: "Região Sudeste" },
  MG: { id: "ter_reg_macro_se", name: "Região Sudeste" },
  RJ: { id: "ter_reg_macro_se", name: "Região Sudeste" },
  SP: { id: "ter_reg_macro_se", name: "Região Sudeste" },
  PR: { id: "ter_reg_macro_s", name: "Região Sul" },
  RS: { id: "ter_reg_macro_s", name: "Região Sul" },
  SC: { id: "ter_reg_macro_s", name: "Região Sul" },
  DF: { id: "ter_reg_macro_co", name: "Região Centro-Oeste" },
  GO: { id: "ter_reg_macro_co", name: "Região Centro-Oeste" },
  MS: { id: "ter_reg_macro_co", name: "Região Centro-Oeste" },
  MT: { id: "ter_reg_macro_co", name: "Região Centro-Oeste" }
});

export function getMacroregionForUf(uf) {
  const code = String(uf || "").trim().toUpperCase();
  return UF_TO_MACROREGION[code] || null;
}

const BRAZIL_UF_TILE_GRID = [
  { uf: "RR", col: 2, row: 0 },
  { uf: "AP", col: 4, row: 0 },
  { uf: "AM", col: 1, row: 1 },
  { uf: "PA", col: 3, row: 1 },
  { uf: "MA", col: 5, row: 1 },
  { uf: "CE", col: 6, row: 1 },
  { uf: "RN", col: 7, row: 1 },
  { uf: "AC", col: 0, row: 2 },
  { uf: "RO", col: 1, row: 2 },
  { uf: "MT", col: 2, row: 2 },
  { uf: "TO", col: 3, row: 2 },
  { uf: "PI", col: 5, row: 2 },
  { uf: "PB", col: 7, row: 2 },
  { uf: "PE", col: 6, row: 2 },
  { uf: "AL", col: 7, row: 3 },
  { uf: "SE", col: 6, row: 3 },
  { uf: "BA", col: 5, row: 3 },
  { uf: "GO", col: 3, row: 3 },
  { uf: "DF", col: 4, row: 3 },
  { uf: "MS", col: 2, row: 4 },
  { uf: "MG", col: 4, row: 4 },
  { uf: "ES", col: 5, row: 4 },
  { uf: "SP", col: 3, row: 5 },
  { uf: "RJ", col: 4, row: 5 },
  { uf: "PR", col: 2, row: 5 },
  { uf: "SC", col: 2, row: 6 },
  { uf: "RS", col: 1, row: 6 }
];

export function populateCompareCitySelects() {
  const selects = document.querySelectorAll(".js-compare-select");
  if (!selects.length) return;
  const muns = state.municipalities || [];
  selects.forEach((sel, idx) => {
    const prev = sel.value;
    const placeholder = idx < 2 ? "Selecione uma cidade ativa…" : "Nenhuma (opcional)";
    sel.innerHTML =
      `<option value="">${placeholder}</option>` +
      muns
        .map((m) => `<option value="${escapeHtml(m.id)}">${escapeHtml(m.name)}/${escapeHtml(m.uf)}</option>`)
        .join("");
    if (prev && muns.some((m) => m.id === prev)) {
      sel.value = prev;
    } else if (idx === 0 && state.activeMunicipality?.id) {
      sel.value = state.activeMunicipality.id;
    } else if (idx === 1 && muns.length > 1) {
      const other = muns.find((m) => m.id !== state.activeMunicipality?.id) || muns[1];
      if (other) sel.value = other.id;
    }
  });
}

export async function loadStatesOverview() {
  const mapEl = $("#brazil-uf-map");
  if (!mapEl) return;
  try {
    const items = await apiRequest("/api/states/overview");
    state.statesOverview = Array.isArray(items) ? items : [];
    renderBrazilUfMap();
  } catch (err) {
    renderErrorState(mapEl, {
      title: "Panorama nacional indisponível",
      message: err.message || "Falha ao carregar dados das 27 UFs.",
      kind: err?.kind || "",
      onRetry: loadStatesOverview
    });
  }
}

let latestUfByCode = new Map();

function updateBrazilUfMapSelection(mapEl, selectedUf) {
  mapEl.querySelectorAll("[data-uf-group]").forEach((groupEl) => {
    const isSel = groupEl.getAttribute("data-uf-group") === selectedUf;
    const rect = groupEl.querySelector(".uf-tile");
    const lbl = groupEl.querySelector(".uf-label");
    const sub = groupEl.querySelector(".uf-sub");
    if (rect) rect.classList.toggle("selected", isSel);
    if (lbl) lbl.classList.toggle("selected", isSel);
    if (sub) sub.classList.toggle("selected", isSel);
  });
}

function selectOverviewUf(mapEl, uf) {
  if (!uf) return;
  const changed = state.selectedOverviewUf !== uf;
  state.selectedOverviewUf = uf;
  if (changed) {
    state.activeRegionRollup = null;
    state.regionalBreadcrumb = [];
  }
  updateBrazilUfMapSelection(mapEl, uf);
  renderSelectedUfDetail(uf, latestUfByCode.get(uf));
}

export function renderBrazilUfMap() {
  const mapEl = $("#brazil-uf-map");
  if (!mapEl) return;
  const byUf = new Map();
  (state.statesOverview || []).forEach((s) => {
    if (s && s.uf) byUf.set(String(s.uf).toUpperCase(), s);
  });
  latestUfByCode = byUf;

  const tileSize = 54;
  const gap = 6;
  const cols = 8;
  const rows = 7;
  const width = cols * (tileSize + gap) + gap;
  const height = rows * (tileSize + gap) + gap;

  const tilesHtml = BRAZIL_UF_TILE_GRID.map(({ uf, col, row }) => {
    const info = byUf.get(uf);
    const x = gap + col * (tileSize + gap);
    const y = gap + row * (tileSize + gap);
    const activeCount = Number(info?.active_municipalities ?? 0);
    const omissions = Number(info?.entity_omissions_verified ?? 0);
    const selected = state.selectedOverviewUf === uf;
    const cls = [
      "uf-tile",
      activeCount > 0 ? "has-active" : "",
      omissions > 0 ? "has-omission" : "",
      selected ? "selected" : ""
    ]
      .filter(Boolean)
      .join(" ");
    const labelText = info ? `${uf} — ${info.name}: ${activeCount} cidade(s) ativa(s)` : uf;

    return `
      <g data-uf-group="${escapeHtml(uf)}">
        <rect
          class="${cls}"
          x="${x}"
          y="${y}"
          width="${tileSize}"
          height="${tileSize}"
          rx="8"
          role="button"
          tabindex="0"
          aria-label="${escapeHtml(labelText)}"
          data-uf="${escapeHtml(uf)}"
        />
        <rect
          class="uf-tile-sheen"
          x="${x + 1}"
          y="${y + 1}"
          width="${tileSize - 2}"
          height="${Math.round(tileSize * 0.48)}"
          rx="7"
          fill="url(#uf-tile-sheen)"
        />
        <text class="uf-label ${selected ? "selected" : ""}" x="${x + tileSize / 2}" y="${y + 24}">${escapeHtml(uf)}</text>
        <text class="uf-sub ${selected ? "selected" : ""}" x="${x + tileSize / 2}" y="${y + 40}">${activeCount > 0 ? `${activeCount} atv` : "—"}</text>
      </g>
    `;
  }).join("");

  mapEl.innerHTML = `
    <svg class="brazil-uf-svg" viewBox="0 0 ${width} ${height}" role="img" aria-label="Mapa cartográfico em grade das 27 UFs do Brasil">
      <defs>
        <linearGradient id="uf-tile-sheen" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#ffffff" stop-opacity="0.34"/>
          <stop offset="100%" stop-color="#ffffff" stop-opacity="0"/>
        </linearGradient>
      </defs>
      ${tilesHtml}
    </svg>
  `;

  if (!mapEl.dataset.ufDelegated) {
    mapEl.dataset.ufDelegated = "1";
    mapEl.addEventListener("click", (ev) => {
      const tile = ev.target?.closest?.(".uf-tile");
      if (!tile || !mapEl.contains(tile)) return;
      selectOverviewUf(mapEl, tile.dataset.uf);
    });
    mapEl.addEventListener("keydown", (ev) => {
      if (ev.key !== "Enter" && ev.key !== " ") return;
      const tile = ev.target?.closest?.(".uf-tile");
      if (!tile || !mapEl.contains(tile)) return;
      ev.preventDefault();
      selectOverviewUf(mapEl, tile.dataset.uf);
    });
  }
}

export function renderSelectedUfDetail(uf, info) {
  const detailEl = $("#brazil-uf-detail");
  if (!detailEl) return;
  const activeInUf = (state.municipalities || []).filter(
    (m) => String(m.uf || "").toUpperCase() === uf
  );
  const chipsHtml = activeInUf.length
    ? `<div class="chip-list" style="margin-top:0.45rem;">
        ${activeInUf
          .map(
            (m) =>
              `<button type="button" class="chip js-switch-uf-city" data-mun-id="${escapeHtml(m.id)}">${escapeHtml(m.name)}/${escapeHtml(m.uf)}</button>`
          )
          .join("")}
      </div>`
    : `<p class="item-meta" style="margin:0.35rem 0 0;">Nenhuma cidade ativa nesta UF ainda.</p>`;

  const totalMunicipalities = Number.isFinite(Number(info?.total_municipalities))
    ? Number(info.total_municipalities)
    : null;

  const fmtSummaryLine = (title, summary, fallbackAvg, fmtFn, totalMun) => {
    if (summary && summary.median !== null && summary.median !== undefined) {
      const rangeStr = `${fmtFn(summary.min)}..${fmtFn(summary.max)}`;
      const quantilesStr =
        summary.p05 !== null &&
        summary.p05 !== undefined &&
        summary.p95 !== null &&
        summary.p95 !== undefined
          ? ` · P05–P95 ${fmtFn(summary.p05)}..${fmtFn(summary.p95)}`
          : "";
      const worstStr = summary.worst_municipality_name
        ? ` (pior: ${escapeHtml(summary.worst_municipality_name)})`
        : "";
      const coverageStr =
        totalMun !== null && totalMun > 0
          ? `n=${escapeHtml(summary.measured_municipalities ?? 0)}/${escapeHtml(totalMun)}`
          : `n=${escapeHtml(summary.measured_municipalities ?? 0)}`;
      let weightedStr = "Não ingerido";
      if (summary.population_weighted_mean !== null && summary.population_weighted_mean !== undefined) {
        const plainGuide = isPlainGuideActive();
        const deffParts = [];
        if (summary.kish_effective_n !== null && summary.kish_effective_n !== undefined) {
          deffParts.push(
            plainGuide
              ? `amostra efetiva=${summary.kish_effective_n}`
              : `n_eff=${summary.kish_effective_n}`
          );
        }
        if (summary.kish_deff_ppm !== null && summary.kish_deff_ppm !== undefined) {
          const deffX = (Number(summary.kish_deff_ppm) / 1_000_000).toFixed(2);
          const concNote = Number(summary.kish_deff_ppm) >= 2_000_000 ? " · concentrado" : "";
          deffParts.push(
            plainGuide
              ? `concentração=${deffX}×${concNote}`
              : `deff=${deffX}×${concNote}`
          );
        }
        const kishSuffix = deffParts.length > 0 ? `, ${deffParts.join(" · ")}` : "";
        weightedStr = `${fmtFn(summary.population_weighted_mean)} (n=${escapeHtml(summary.population_weighted_n ?? 0)}${kishSuffix})`;
      }
      return `
        <div class="item-meta">
          <strong>${escapeHtml(title)}:</strong>
          Mediana <strong>${escapeHtml(fmtFn(summary.median))}</strong> ·
          Faixa ${escapeHtml(rangeStr)}${worstStr}${escapeHtml(quantilesStr)} ·
          ${coverageStr} ·
          Média ponderada por pop.: ${escapeHtml(weightedStr)}
        </div>
      `;
    }
    if (fallbackAvg !== null && fallbackAvg !== undefined) {
      return `<div class="item-meta"><strong>${escapeHtml(title)}:</strong> ${escapeHtml(fmtFn(fallbackAvg))} (média simples)</div>`;
    }
    return `<div class="item-meta"><strong>${escapeHtml(title)}:</strong> <span class="badge badge-muted">Não ingerido</span></div>`;
  };

  const idebSummaryHtml = fmtSummaryLine(
    "IDEB AI estadual",
    info?.ideb_early_years_summary,
    info?.avg_ideb_early_years,
    (v) => formatNumber(v),
    totalMunicipalities
  );
  const idebLateYearsSummaryHtml = fmtSummaryLine(
    "IDEB AF estadual",
    info?.ideb_late_years_summary,
    info?.avg_ideb_late_years,
    (v) => formatNumber(v),
    totalMunicipalities
  );
  const incomeSummaryHtml = fmtSummaryLine(
    "Renda per capita estadual",
    info?.per_capita_income_summary,
    info?.avg_per_capita_income_brl,
    (v) => formatBrl(v),
    totalMunicipalities
  );
  const sanitationSummaryHtml = info?.sanitation_summary
    ? fmtSummaryLine("Saneamento adequado", info.sanitation_summary, null, (v) => formatNumber(v, "%"), totalMunicipalities)
    : "";
  const mortalitySummaryHtml = info?.infant_mortality_summary
    ? fmtSummaryLine("Mortalidade infantil (‰)", info.infant_mortality_summary, null, (v) => formatNumber(v), totalMunicipalities)
    : "";
  const giniSummaryHtml = info?.gini_summary
    ? fmtSummaryLine("Índice de Gini (ADH/IPEA)", info.gini_summary, null, (v) => formatNumber(v), totalMunicipalities)
    : "";

  detailEl.innerHTML = `
    <div class="item-row" style="margin-top:0.4rem;">
      <div class="item-head">
        <strong>${escapeHtml(info?.name || uf)} (${escapeHtml(uf)})</strong>
        <span class="badge badge-primary">${escapeHtml(info?.active_municipalities ?? activeInUf.length)} / ${escapeHtml(info?.total_municipalities ?? "—")} municípios ativos</span>
      </div>
      ${renderRegionalScaleBreadcrumbHtml()}
      ${idebSummaryHtml}
      ${idebLateYearsSummaryHtml}
      ${incomeSummaryHtml}
      ${sanitationSummaryHtml}
      ${mortalitySummaryHtml}
      ${giniSummaryHtml}
      <div class="item-meta">
        Equipamentos: <strong>${escapeHtml(formatNumber(info?.facilities_count ?? 0))}</strong> ·
        Ingeridas: <strong>${escapeHtml(formatNumber(info?.ingested_sources ?? 0))}</strong> ·
        Zero medido: <strong>${escapeHtml(formatNumber(info?.measured_zero_sources ?? 0))}</strong> ·
        Não aplicável: <strong>${escapeHtml(formatNumber(info?.inapplicable_sources ?? 0))}</strong> ·
        Omissões verificadas: <strong>${escapeHtml(formatNumber(info?.entity_omissions_verified ?? 0))}</strong> ·
        Não ingeridas/pendentes: <strong>${escapeHtml(formatNumber((info?.pending_connectors ?? 0) + (info?.unavailable_sources ?? 0)))}</strong>
      </div>
      ${info?.data_status_label ? `<div class="item-meta"><span class="badge badge-muted">${escapeHtml(info.data_status_label)}</span></div>` : ""}
      ${chipsHtml}
      <div class="btn-row" style="margin-top:0.5rem;">
        <button type="button" class="btn btn-secondary btn-sm" id="btn-open-uf-catalog">Buscar e ativar cidades de ${escapeHtml(uf)} no IBGE</button>
      </div>
    </div>
  `;

  detailEl.querySelectorAll(".js-regional-scale-crumb").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const regionId = btn.dataset.regionId;
      if (!regionId) return;
      btn.disabled = true;
      const res = await loadRegionalScaleOverview(regionId, {
        meshId: state.regionalMeshId || "ibge_macro_5"
      });
      if (res && res.rollup) {
        renderSelectedUfDetail(uf, info);
      } else {
        btn.disabled = false;
        showToast("Consolidado regional ainda não sincronizado para esta escala.");
      }
    });
  });

  detailEl.querySelectorAll(".js-switch-uf-city").forEach((btn) => {
    btn.addEventListener("click", async () => {
      window.sessionStorage.setItem("capiba_manual_city", "1");
      await nav.selectActiveMunicipality(btn.dataset.munId);
      showToast("Cidade ativa alterada.");
    });
  });

  $("#btn-open-uf-catalog")?.addEventListener("click", () => {
    const ufSel = $("#city-uf-select");
    if (ufSel) ufSel.value = uf;
    openModalDialog($("#city-drawer"), "#city-search-input");
    nav.searchNationalCities();
  });
}

export async function handleCompareMunicipalities() {
  const wrap = $("#compare-result-wrap");
  if (!wrap) return;
  const ids = Array.from(document.querySelectorAll(".js-compare-select"))
    .map((s) => s.value)
    .filter(Boolean);
  const uniqueIds = [...new Set(ids)];
  if (uniqueIds.length < 2 || uniqueIds.length > 4) {
    showToast("Selecione entre 2 e 4 cidades distintas para comparar.");
    return;
  }

  wrap.innerHTML = `<p class="empty-state">Comparando municípios…</p>`;
  try {
    const rows = await apiRequest(
      `/api/municipalities/compare?ids=${encodeURIComponent(uniqueIds.join(","))}`
    );
    if (!Array.isArray(rows) || !rows.length) {
      wrap.innerHTML = `<p class="empty-state">Nenhum dado comparativo retornado.</p>`;
      return;
    }

    const fmtOutcome = (item) => {
      const oi = item.official_outcome_index;
      if (!oi) return "Não auditado";
      const score = oi.final_score_pct;
      const base =
        score !== null && score !== undefined
          ? `${score}% (${oi.verdict_label})`
          : oi.verdict_label || "Não auditado";
      const flags = [];
      if (oi.critical_vital_alert) flags.push("Alerta Vital (S_vital)");
      if (oi.opacity_alert) flags.push(`-${oi.opacity_penalty_pct} p.p. opacidade`);
      if (oi.epistemic_blind_spot?.warning) flags.push("Ponto Cego Epistêmico");
      return flags.length ? `${base} · ${flags.join(" · ")}` : base;
    };

    const coddStatusLabel = (statuses, keys) => {
      const map = statuses || {};
      for (const k of keys) {
        const st = map[k];
        if (!st) continue;
        if (st === "connector_pending" || st === "source_unavailable") return "Não ingerido";
        if (st === "entity_omission_verified") return "Omissão verificada";
        if (st === "inapplicable") return "Não aplicável";
        if (st === "measured_zero") return "Zero medido";
      }
      return "Não ingerido";
    };

    const fmtMetricOrCodd = (val, fmtFn, item, sourceKeys) => {
      if (val !== null && val !== undefined) return fmtFn(val);
      return coddStatusLabel(item.source_statuses, sourceKeys);
    };

    const fmtLoa = (r) => {
      if (r.loa_authorized_brl != null || r.loa_paid_brl != null) {
        const basisNote =
          r.official_outcome_index?.indicators?.loa_budget_basis === "dca_committed"
            ? " (Base DCA — LOA indisponível)"
            : "";
        return `${formatBrl(r.loa_authorized_brl)} / ${formatBrl(r.loa_paid_brl)}${basisNote}`;
      }
      return coddStatusLabel(r.source_statuses, ["siconfi_mun", "siconfi_loa", "siconfi"]);
    };

    const fmtContractsSummary = (r) => {
      const stMap = r.source_statuses || {};
      const pncpKeys = ["pncp_contracts", "pncp_contratos", "pncp"];
      const pncpCount = Number(r.pncp_contracts_count ?? 0);
      const pncpLabel =
        pncpCount > 0 || pncpKeys.some((k) => stMap[k] === "ingested")
          ? String(pncpCount)
          : coddStatusLabel(stMap, pncpKeys);
      const amKeys = [
        "cgu_emendas_parlamentares",
        "parliamentary_amendments",
        "transferegov_emendas",
        "emendas"
      ];
      const amCount = Number(r.amendments_count ?? 0);
      const amLabel =
        amCount > 0 || amKeys.some((k) => stMap[k] === "ingested")
          ? String(amCount)
          : coddStatusLabel(stMap, amKeys);
      return `${pncpLabel} / ${amLabel} / ${r.qsa_alerts_count ?? 0}`;
    };

    const fmtStabilityAndVintages = (r) => {
      const ind = r.official_outcome_index?.indicators || {};
      const lowStab = Array.isArray(ind.low_stability_flags) ? ind.low_stability_flags : [];
      const vintages = ind.indicator_vintages || {};
      const provKeys = Object.entries(vintages)
        .filter(([, v]) => v?.is_provisional)
        .map(([k, v]) => `${k} (${v.reference_period || v.reference_year})`);
      const parts = [];
      if (lowStab.length) parts.push(`Baixa estabilidade: ${lowStab.join(", ")}`);
      if (provKeys.length) parts.push(`Provisório: ${provKeys.join(", ")}`);
      return parts.length ? parts.join(" · ") : "Consolidado";
    };

    const fmtFacilities = (r) => {
      const stMap = r.source_statuses || {};
      const axisBKeys = [
        "cnes_datasus",
        "inep_censo_escolar",
        "censo_suas_mds",
        "mapa_oscs_ipea",
        "mapas_culturais",
        "sipia_conselhos_tutelares"
      ];
      const facCount = Number(r.facilities_count ?? 0);
      if (
        facCount > 0 ||
        axisBKeys.some((k) => stMap[k] === "ingested" || stMap[k] === "measured_zero")
      ) {
        return formatNumber(facCount);
      }
      return coddStatusLabel(stMap, axisBKeys);
    };

    const fmtCivic = (item) => {
      const score = item.civic_responsiveness_score;
      const label =
        item.civic_responsiveness_verdict_label || item.civic_responsiveness_verdict || "Sem quórum";
      const sigLabel = formatSignalCount(item.signals_count ?? 0, item.uf);
      if (score === null || score === undefined) return `${label} (${sigLabel})`;
      return `${formatNumber(score)}% (${label} · ${sigLabel})`;
    };

    const fmtPeerBenchmark = (r) => {
      const pg = r.peer_group;
      if (!pg) return "Sem grupo de pares calculado";
      const parts = [`${pg.scope} · n=${pg.peer_count}`];
      if (pg.ideb_early_median != null) {
        parts.push(`Med. IDEB AI: ${formatNumber(pg.ideb_early_median)} (Q1–Q3 ${formatNumber(pg.ideb_early_p25)}..${formatNumber(pg.ideb_early_p75)})`);
      }
      if (pg.sanitation_median != null) parts.push(`Med. Saneam.: ${formatNumber(pg.sanitation_median, "%")}`);
      if (pg.mortality_median != null) parts.push(`Med. Mort.: ${formatNumber(pg.mortality_median)}‰`);
      return parts.join(" · ");
    };

    const allWarnings = [...new Set(rows.flatMap((r) => Array.isArray(r.comparability_warnings) ? r.comparability_warnings : []))];
    const warningsBannerHtml = allWarnings.length
      ? `<div class="eca-banner" role="note" style="margin-bottom:0.55rem;">
          <div class="item-head">
            <strong>Alerta metodológico de comparabilidade</strong>
            ${renderMethodologyBadgeHtml("ideb_anos_iniciais", { glossaryId: "grupos-de-pares" })}
          </div>
          ${allWarnings.map((w) => `<p class="item-meta" style="margin:0.2rem 0 0;">${escapeHtml(w)}</p>`).join("")}
        </div>`
      : `<div class="chip-list" style="margin-bottom:0.45rem;">
          ${renderMethodologyBadgeHtml("ideb_anos_iniciais", { glossaryId: "grupos-de-pares" })}
          ${renderMethodologyBadgeHtml("algedonic_signals", { inverseOnly: true })}
        </div>`;

    const metrics = [
      ["Grupo de Pares (porte IBGE)", (r) => fmtPeerBenchmark(r)],
      ["Responsividade Cívica (Leontief)", (r) => fmtCivic(r)],
      ["Índice Resultado & Transparência Oficial", (r) => fmtOutcome(r)],
      [
        "IDEB Anos Iniciais",
        (r) =>
          fmtMetricOrCodd(r.ideb_early_years, (v) => formatNumber(v), r, [
            "ideb_inep",
            "inep_ideb_snis_sim",
            "inep_ideb",
            "inep"
          ])
      ],
      [
        "IDEB Anos Finais",
        (r) =>
          fmtMetricOrCodd(r.ideb_late_years, (v) => formatNumber(v), r, [
            "ideb_inep",
            "inep_ideb_snis_sim",
            "inep_ideb",
            "inep"
          ])
      ],
      [
        "Mortalidade Infantil (‰)",
        (r) =>
          fmtMetricOrCodd(r.infant_mortality_rate, (v) => formatNumber(v), r, [
            "ibge_registro_civil_vital",
            "inep_ideb_snis_sim",
            "sim_datasus",
            "registro_civil"
          ])
      ],
      [
        "Saneamento Adequado (%)",
        (r) =>
          fmtMetricOrCodd(r.adequate_sanitation_pct, (v) => formatNumber(v, "%"), r, [
            "sinisa_saneamento_2023",
            "ibge_censo2022_extras",
            "ibge_censo2022_detalhado",
            "inep_ideb_snis_sim",
            "snis_saneamento",
            "ibge_censo"
          ])
      ],
      [
        "Alfabetização 15+ (%)",
        (r) =>
          fmtMetricOrCodd(r.literacy_rate_pct, (v) => formatNumber(v, "%"), r, [
            "ibge_censo2022_extras",
            "ibge_censo2022_detalhado",
            "ibge_censo2022_pop",
            "ibge_censo"
          ])
      ],
      [
        "Renda per capita (IBGE)",
        (r) =>
          fmtMetricOrCodd(r.household_per_capita_income_brl, (v) => formatBrl(v), r, [
            "ibge_censo2022_renda_setores",
            "ibge_censo2022_detalhado",
            "ibge_censo"
          ])
      ],
      [
        "PIB per capita (IBGE)",
        (r) =>
          fmtMetricOrCodd(r.pib_per_capita_brl, (v) => formatBrl(v), r, [
            "ibge_pib_municipal_5938",
            "inep_ideb_snis_sim",
            "ibge_pib"
          ])
      ],
      ["LOA Autorizado / Pago", (r) => fmtLoa(r)],
      ["Contratos PNCP / Emendas / Alertas QSA", (r) => fmtContractsSummary(r)],
      ["Safras Provisórias & Estabilidade", (r) => fmtStabilityAndVintages(r)],
      ["Equipamentos Públicos & OSCs", (r) => fmtFacilities(r)],
      ["Fontes Ingeridas / Omissões / Não Ingeridas", (r) => `${r.ingested_sources ?? 0} ing. · ${r.entity_omissions_verified ?? 0} omiss. · ${(r.pending_connectors ?? 0) + (r.unavailable_sources ?? 0)} pendentes`]
    ];

    wrap.innerHTML = `
      ${warningsBannerHtml}
      <div class="compare-table-wrap">
        <table class="compare-table">
          <thead>
            <tr>
              <th>Indicador</th>
              ${rows.map((r) => `<th>${escapeHtml(r.name)}/${escapeHtml(r.uf)}</th>`).join("")}
            </tr>
          </thead>
          <tbody>
            ${metrics
              .map(
                ([label, getter]) => `
              <tr>
                <th>${escapeHtml(label)}</th>
                ${rows.map((r) => `<td>${formatMathHtml(getter(r))}</td>`).join("")}
              </tr>
            `
              )
              .join("")}
          </tbody>
        </table>
      </div>
    `;
  } catch (err) {
    renderErrorState(wrap, {
      title: "Erro ao comparar municípios",
      message: err.message,
      kind: err?.kind || "",
      onRetry: handleCompareMunicipalities
    });
  }
}

export function renderRegionalScaleBreadcrumbHtml(
  rollup = state.activeRegionRollup,
  breadcrumb = state.regionalBreadcrumb
) {
  const plainGuide = isPlainGuideActive();
  const selectedUf = String(state.selectedOverviewUf || state.activeMunicipality?.uf || "").toUpperCase();
  const macro = getMacroregionForUf(selectedUf);
  const chain =
    Array.isArray(breadcrumb) && breadcrumb.length
      ? breadcrumb
      : [
          { id: "br", level: "country", name: "Brasil" },
          ...(macro ? [{ id: macro.id, level: "macroregion", name: macro.name }] : []),
          ...(selectedUf
            ? [{ id: `br-${selectedUf.toLowerCase()}`, level: "state", name: selectedUf }]
            : []),
          ...(state.activeMunicipality &&
          (!selectedUf || String(state.activeMunicipality.uf || "").toUpperCase() === selectedUf)
            ? [
                {
                  id: state.activeMunicipality.id,
                  level: "municipality",
                  name: state.activeMunicipality.name
                }
              ]
            : [])
        ];

  const activeRegionId = rollup?.territory_id || "";
  const crumbsHtml = chain
    .map((node) => {
      const lvl = TERRITORY_LEVEL_LABELS[node.level] || node.level || "Escala";
      const isClickable = node.level !== "municipality" && Boolean(node.id);
      const isActive = Boolean(activeRegionId && node.id === activeRegionId);
      if (isClickable) {
        return `<button type="button" class="chip js-regional-scale-crumb${isActive ? " active" : ""}" data-region-id="${escapeHtml(node.id)}" data-region-level="${escapeHtml(node.level)}" aria-pressed="${isActive ? "true" : "false"}" title="Carregar consolidado regional de ${escapeHtml(node.name || node.id)}">${escapeHtml(lvl)}: ${escapeHtml(node.name || node.id)}</button>`;
      }
      return `<span class="badge badge-muted">${escapeHtml(lvl)}: ${escapeHtml(node.name || node.id)}</span>`;
    })
    .join(' <span aria-hidden="true">›</span> ');

  const provBadge = rollup?.is_provisional
    ? plainGuide
      ? `<span class="badge badge-accent" title="Agregação direta dos municípios ainda sem consolidação federada">Consolidado local provisório</span>`
      : `<span class="badge badge-accent" title="Agregação direta das folhas sem quórum FROST t-de-n">Provisório · sem consenso FROST</span>`
    : rollup
      ? plainGuide
        ? `<span class="badge badge-success">Consolidado verificado</span>`
        : `<span class="badge badge-success">Consolidado FROST</span>`
      : "";

  const rollupSummaryHtml = rollup
    ? (() => {
        const covPct =
          rollup.coverage_ppm !== null && rollup.coverage_ppm !== undefined
            ? `${(Number(rollup.coverage_ppm) / 10000).toFixed(1)}%`
            : "—";
        const leavesLabel =
          rollup.measured_leaves !== undefined && rollup.eligible_leaves !== undefined
            ? `${escapeHtml(rollup.measured_leaves)}/${escapeHtml(rollup.eligible_leaves)} municípios`
            : "";
        return `
          <div class="item-meta u-mt-xs">
            <strong>${escapeHtml(rollup.territory_name || rollup.territory_id)}</strong>
            ${leavesLabel ? ` · ${leavesLabel}` : ""} ·
            Cobertura: <strong>${escapeHtml(covPct)}</strong>
          </div>
        `;
      })()
    : macro
      ? `<div class="item-meta u-mt-xs">Clique em <strong>${escapeHtml(macro.name)}</strong> ou outra escala acima para carregar o consolidado regional.</div>`
      : "";

  return `
    <div class="regional-scale-breadcrumb u-mt-xs" aria-label="Escala micro-ao-macro">
      ${crumbsHtml} ${provBadge}
      ${rollupSummaryHtml}
    </div>
  `;
}

export async function loadRegionalScaleOverview(regionId, { meshId = state.regionalMeshId || "ibge_macro_5" } = {}) {
  try {
    const regions = await fetchRegions({ meshId });
    const rollup = regionId ? await fetchRegionRollup(regionId, { meshId }) : null;
    const drill = regionId ? await fetchRegionDrilldown(regionId, { meshId }) : null;
    state.activeRegionRollup = rollup;
    const selectedUf = String(state.selectedOverviewUf || state.activeMunicipality?.uf || "").toUpperCase();
    const macro = getMacroregionForUf(selectedUf);
    const trail = [{ id: "br", level: "country", name: "Brasil" }];
    if (macro) {
      trail.push({ id: macro.id, level: "macroregion", name: macro.name });
    }
    if (selectedUf) {
      trail.push({ id: `br-${selectedUf.toLowerCase()}`, level: "state", name: selectedUf });
    }
    if (rollup && !trail.some((n) => n.id === rollup.territory_id)) {
      trail.push({
        id: rollup.territory_id,
        level: rollup.territory_level,
        name: rollup.territory_name
      });
    }
    state.regionalBreadcrumb = trail;
    return { regions, rollup, drill };
  } catch {
    return null;
  }
}

export function bindMapBrEvents() {
  $("#btn-refresh-states-overview")?.addEventListener("click", loadStatesOverview);
  $("#btn-run-compare")?.addEventListener("click", handleCompareMunicipalities);
  document.addEventListener("capiba:prefs-changed", () => {
    if (state.selectedOverviewUf && $("#brazil-uf-detail")) {
      renderSelectedUfDetail(state.selectedOverviewUf, latestUfByCode.get(state.selectedOverviewUf));
    }
  });
}
