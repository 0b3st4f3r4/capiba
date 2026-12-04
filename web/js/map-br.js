/* Capiba PWA — Mapa Interativo do Brasil (27 UFs SVG) & Comparador entre Municípios */

import { $, nav, openModalDialog, renderErrorState, showToast, state } from "./state.js";
import { escapeHtml, formatBrl, formatNumber } from "./format.js";
import { apiRequest } from "./api.js";
import { formatSignalCount } from "./uf-theme.js";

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

export function renderBrazilUfMap() {
  const mapEl = $("#brazil-uf-map");
  if (!mapEl) return;
  const byUf = new Map();
  (state.statesOverview || []).forEach((s) => {
    if (s && s.uf) byUf.set(String(s.uf).toUpperCase(), s);
  });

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
      <g>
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

  mapEl.querySelectorAll(".uf-tile").forEach((tile) => {
    const onSelectUf = () => {
      const uf = tile.dataset.uf;
      if (!uf) return;
      state.selectedOverviewUf = uf;
      renderBrazilUfMap();
      renderSelectedUfDetail(uf, byUf.get(uf));
    };
    tile.addEventListener("click", onSelectUf);
    tile.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        onSelectUf();
      }
    });
  });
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

  detailEl.innerHTML = `
    <div class="item-row" style="margin-top:0.4rem;">
      <div class="item-head">
        <strong>${escapeHtml(info?.name || uf)} (${escapeHtml(uf)})</strong>
        <span class="badge badge-primary">${escapeHtml(info?.active_municipalities ?? activeInUf.length)} / ${escapeHtml(info?.total_municipalities ?? "—")} municípios ativos</span>
      </div>
      <div class="item-meta">
        Equipamentos: <strong>${escapeHtml(formatNumber(info?.facilities_count ?? 0))}</strong> ·
        IDEB AI médio: <strong>${info?.avg_ideb_iniciais !== null && info?.avg_ideb_iniciais !== undefined ? escapeHtml(formatNumber(info.avg_ideb_iniciais)) : "—"}</strong> ·
        Renda per capita média: <strong>${info?.avg_renda_per_capita_brl !== null && info?.avg_renda_per_capita_brl !== undefined ? escapeHtml(formatBrl(info.avg_renda_per_capita_brl)) : "—"}</strong>
      </div>
      <div class="item-meta">
        Fontes ingeridas: <strong>${escapeHtml(formatNumber(info?.ingested_sources ?? 0))}</strong> ·
        Omissões verificadas: <strong>${escapeHtml(formatNumber(info?.entity_omissions_verified ?? 0))}</strong>
      </div>
      ${chipsHtml}
      <div class="btn-row" style="margin-top:0.5rem;">
        <button type="button" class="btn btn-secondary btn-sm" id="btn-open-uf-catalog">Buscar e ativar cidades de ${escapeHtml(uf)} no IBGE</button>
      </div>
    </div>
  `;

  detailEl.querySelectorAll(".js-switch-uf-city").forEach((btn) => {
    btn.addEventListener("click", () => {
      window.sessionStorage.setItem("capiba_manual_city", "1");
      nav.selectActiveMunicipality(btn.dataset.munId);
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
      if (oi.epistemic_blind_spot?.warning) flags.push("Ponto Cego Meng/Chao2");
      return flags.length ? `${base} · ${flags.join(" · ")}` : base;
    };

    const fmtCivic = (item) => {
      const score = item.civic_responsiveness_score;
      const label =
        item.civic_responsiveness_verdict_label || item.civic_responsiveness_verdict || "Sem quórum";
      const sigLabel = formatSignalCount(item.signals_count ?? 0, item.uf);
      if (score === null || score === undefined) return `${label} (${sigLabel})`;
      return `${formatNumber(score)}% (${label} · ${sigLabel})`;
    };

    const metrics = [
      ["Responsividade Cívica (Leontief)", (r) => fmtCivic(r)],
      ["Índice Resultado & Transparência Oficial", (r) => fmtOutcome(r)],
      ["IDEB Anos Iniciais", (r) => (r.ideb_anos_iniciais != null ? formatNumber(r.ideb_anos_iniciais) : "—")],
      ["IDEB Anos Finais", (r) => (r.ideb_anos_finais != null ? formatNumber(r.ideb_anos_finais) : "—")],
      ["Mortalidade Infantil (‰)", (r) => (r.taxa_mortalidade_infantil != null ? formatNumber(r.taxa_mortalidade_infantil) : "—")],
      ["Saneamento Adequado (%)", (r) => (r.saneamento_adequado_pct != null ? formatNumber(r.saneamento_adequado_pct, "%") : "—")],
      ["Alfabetização 15+ (%)", (r) => (r.taxa_alfabetizacao_pct != null ? formatNumber(r.taxa_alfabetizacao_pct, "%") : "—")],
      ["Renda per capita (IBGE)", (r) => formatBrl(r.renda_domiciliar_per_capita_brl)],
      ["PIB per capita (IBGE)", (r) => formatBrl(r.pib_per_capita_brl)],
      ["LOA Autorizado / Pago", (r) => `${formatBrl(r.loa_authorized_brl)} / ${formatBrl(r.loa_paid_brl)}`],
      ["Contratos PNCP / Emendas / Alertas QSA", (r) => `${r.pncp_contracts_count ?? 0} / ${r.amendments_count ?? 0} / ${r.qsa_alerts_count ?? 0}`],
      ["Equipamentos Públicos & OSCs", (r) => formatNumber(r.facilities_count ?? 0)],
      ["Fontes Ingeridas / Omissões Verificadas", (r) => `${r.ingested_sources ?? 0} ingeridas · ${r.entity_omissions_verified ?? 0} omissão(ões)`]
    ];

    wrap.innerHTML = `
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
                ${rows.map((r) => `<td>${escapeHtml(getter(r))}</td>`).join("")}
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

export function bindMapBrEvents() {
  $("#btn-refresh-states-overview")?.addEventListener("click", loadStatesOverview);
  $("#btn-run-compare")?.addEventListener("click", handleCompareMunicipalities);
}
