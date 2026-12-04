/* Capiba PWA — Reputação & Ranking (2 Índices Transparentes + Observabilidade 4D Anti-Sombra) */

import { TIER_LABELS, $, nav, state } from "./state.js";
import {
  escapeHtml,
  formatNumber,
  loadBadgeClass,
  outcomeBadgeClass,
  renderAxisBar,
  tierBadgeClass,
  verdictBadgeClass
} from "./format.js";
import { apiRequest } from "./api.js";
import { formatSignalCount, getSignalTerm } from "./uf-theme.js";

export async function loadReputationRankings() {
  const listEl = $("#reputation-list");
  if (!listEl) return;
  const entityType = $("#rep-entity-type")?.value || "authority";
  const q = $("#rep-search")?.value.trim() || "";
  const params = new URLSearchParams({ entity_type: entityType, limit: "40" });
  if (q) params.set("q", q);
  if (state.activeMunicipality?.id) params.set("territory_id", state.activeMunicipality.id);

  listEl.innerHTML = `<li class="empty-state">Calculando reputação Leontief…</li>`;
  try {
    const items = await apiRequest(`/api/reputation/rankings?${params.toString()}`);
    state.reputationItems = items;
    if (!items.length) {
      listEl.innerHTML = `<li class="empty-state">Nenhum perfil encontrado para o filtro atual.</li>`;
      return;
    }
    listEl.innerHTML = items
      .map((item) => {
        const rep = item.reputation;
        const load = item.structural_load;
        const oi = item.official_outcome_index;
        const key = `${item.entity_type}:${item.entity_id}`;
        const floorText = rep.leontief_floor_pct !== null ? `Piso ${rep.leontief_floor_pct}%` : "Sem quórum";
        const oiBadgeHtml = oi
          ? `<span class="badge ${outcomeBadgeClass(oi)}">Resultado Oficial: ${escapeHtml(oi.verdict_label)}${oi.final_score_pct !== null && oi.final_score_pct !== undefined ? ` · ${escapeHtml(oi.final_score_pct)}%` : ""}</span>`
          : "";
        return `
          <li class="item-row clickable ${state.selectedReputationKey === key ? "selected" : ""}" tabindex="0" data-rep-type="${escapeHtml(item.entity_type)}" data-rep-id="${escapeHtml(item.entity_id)}" ${state.selectedReputationKey === key ? 'aria-current="true"' : ""}>
            <div class="item-head">
              <strong>${escapeHtml(item.name)}</strong>
              <span class="badge ${verdictBadgeClass(rep.verdict)}">${escapeHtml(rep.verdict_label)} · ${escapeHtml(floorText)}</span>
            </div>
            <div class="item-meta">${escapeHtml(item.subtitle)}</div>
            <div class="chip-list" style="margin-top:0.35rem;">
              ${oiBadgeHtml}
              <span class="badge ${loadBadgeClass(load.level)}">${escapeHtml(load.label)}</span>
              <span class="badge badge-muted">${escapeHtml(formatSignalCount(rep.total_signals))} · ${escapeHtml(rep.confirmed_resolutions)} confirmado(s)</span>
            </div>
          </li>
        `;
      })
      .join("");

    listEl.querySelectorAll("li[data-rep-id]").forEach((li) => {
      const activate = () => loadReputationProfile(li.dataset.repType, li.dataset.repId);
      li.addEventListener("click", activate);
      li.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          activate();
        }
      });
    });

    const hasSelectedInList =
      state.selectedReputationKey &&
      items.some((item) => `${item.entity_type}:${item.entity_id}` === state.selectedReputationKey);
    if (items.length > 0 && !hasSelectedInList) {
      loadReputationProfile(items[0].entity_type, items[0].entity_id);
    } else {
      syncSelectedReputationRow();
    }
  } catch (err) {
    listEl.innerHTML = `<li class="empty-state">Erro ao carregar reputação: ${escapeHtml(err.message)}</li>`;
  }
}

function syncSelectedReputationRow() {
  const listEl = $("#reputation-list");
  if (!listEl) return;
  listEl.querySelectorAll("li[data-rep-id]").forEach((el) => {
    const isSelected = `${el.dataset.repType}:${el.dataset.repId}` === state.selectedReputationKey;
    el.classList.toggle("selected", isSelected);
    if (isSelected) {
      el.setAttribute("aria-current", "true");
    } else {
      el.removeAttribute("aria-current");
    }
  });
}

export async function loadReputationProfile(entityType, entityId) {
  const card = $("#reputation-profile-card");
  if (!card) return;
  state.selectedReputationKey = `${entityType}:${entityId}`;
  syncSelectedReputationRow();
  card.innerHTML = `<h2 class="card-title">Perfil de Reputação</h2><p class="empty-state">Carregando eixos Leontief…</p>`;

  try {
    const p = await apiRequest(
      `/api/reputation/${encodeURIComponent(entityType)}/${encodeURIComponent(entityId)}`
    );
    const rep = p.reputation;
    const load = p.structural_load;
    const oi = p.official_outcome_index;
    const signals = p.recent_signals || [];

    const dualIndicesHtml = oi
      ? `
      <div class="section-block">
        <h3>2 Índices Transparentes (Responsividade Cívica × Resultado &amp; Transparência Oficial)</h3>
        <div class="dual-index-grid">
          <div class="index-card">
            <h4 class="index-card-title">1. Nota de Responsividade Cívica</h4>
            <div class="index-card-value">${rep.leontief_floor_pct !== null && rep.leontief_floor_pct !== undefined ? `${escapeHtml(rep.leontief_floor_pct)}%` : "Sem quórum"}</div>
            <div class="item-meta">
              <span class="badge ${verdictBadgeClass(rep.verdict)}">${escapeHtml(rep.verdict_label)}</span>
            </div>
            <div class="item-meta">${escapeHtml(formatSignalCount(rep.total_signals))} · ${escapeHtml(rep.confirmed_resolutions)} confirmado(s) em campo</div>
          </div>
          <div class="index-card ${oi.opacity_alert ? "opacity-alert" : ""}">
            <h4 class="index-card-title">2. Resultado &amp; Transparência Oficial</h4>
            <div class="index-card-value">${oi.final_score_pct !== null && oi.final_score_pct !== undefined ? `${escapeHtml(oi.final_score_pct)}%` : "Não auditado"}</div>
            <div class="item-meta">
              <span class="badge ${outcomeBadgeClass(oi)}">${escapeHtml(oi.verdict_label)}</span>
              ${oi.base_outcome_pct !== null && oi.base_outcome_pct !== undefined ? ` · Base: ${escapeHtml(oi.base_outcome_pct)}%` : ""}
            </div>
            <div class="item-meta">
              ${escapeHtml(oi.audited_metrics_count)} métrica(s) oficiais · ${escapeHtml(oi.ingested_sources)} fonte(s) ingerida(s)
              ${
                oi.entity_omissions_verified > 0
                  ? ` · <strong style="color:var(--danger);">Penalidade de opacidade: -${escapeHtml(oi.opacity_penalty_pct)} p.p. (${escapeHtml(oi.entity_omissions_verified)} omissão(ões) verificada(s))</strong>`
                  : ` · <strong>Penalidade de opacidade: 0 p.p.</strong>`
              }
            </div>
            <div class="item-meta">
              Conectores pendentes/indisponíveis (${escapeHtml(oi.not_audited_sources_count)}): <strong>nunca penalizam</strong> a nota (Política Zero Dado Sintético).
            </div>
          </div>
        </div>
      </div>
      `
      : "";

    card.innerHTML = `
      <div class="item-head">
        <div>
          <h2 class="card-title" style="margin-bottom:0.15rem;">${escapeHtml(p.name)}</h2>
          <p class="card-subtitle" style="margin:0;">${escapeHtml(p.subtitle)}</p>
        </div>
        <span class="badge ${verdictBadgeClass(rep.verdict)}">${escapeHtml(rep.verdict_label)}</span>
      </div>

      ${dualIndicesHtml}

      <div class="section-block">
        <h3>Observabilidade 4D Anti-Sombra (Piso Leontief + Eixos Independentes + Δ Temporal)</h3>
        <div class="chip-list" style="margin-top:0;margin-bottom:0.5rem;">
          ${rep.shadow_masking_risk ? `<span class="badge badge-danger">Alerta de Zona de Sombra: outros eixos degradam acima do piso</span>` : `<span class="badge badge-primary">Sem mascaramento por zona de sombra</span>`}
          ${rep.rapid_degradation_alert ? `<span class="badge badge-danger">Alerta de Queda Rápida (Δ &le; -15 p.p.)</span>` : ""}
          ${rep.spread_pct !== null && rep.spread_pct !== undefined ? `<span class="badge badge-muted">Amplitude entre eixos: ${escapeHtml(rep.spread_pct)} p.p.</span>` : ""}
        </div>
        <div class="axis-list">
          ${renderAxisBar(`Resolução Confirmada (${rep.axis_verdicts?.resolution_confirmed || "—"})`, rep.resolution_confirmed_pct, rep.binding_axis === "resolution_confirmed")}
          ${renderAxisBar(`Cumprimento de SLA (${rep.axis_verdicts?.sla_compliance || "—"})`, rep.sla_compliance_pct, rep.binding_axis === "sla_compliance")}
          ${renderAxisBar(`Integridade Anti-Maquiagem (${rep.axis_verdicts?.response_integrity || "—"})`, rep.response_integrity_pct, rep.binding_axis === "response_integrity")}
        </div>
        <p class="item-meta" style="margin-top:0.5rem;">
          Total: <strong>${escapeHtml(rep.total_signals)}</strong> ${escapeHtml(Number(rep.total_signals) === 1 ? getSignalTerm().singular : getSignalTerm().plural)} · Elegíveis (corroborados): <strong>${escapeHtml(rep.eligible_signals)}</strong> ·
          Confirmados em campo: <strong>${escapeHtml(rep.confirmed_resolutions)}</strong> · Respostas contestadas: <strong>${escapeHtml(rep.contested_responses)}</strong>.
        </p>
        ${
          p.related?.subunit_dispersion
            ? `<p class="item-meta">Dispersão entre subunidades: <strong>${escapeHtml(p.related.subunit_dispersion.subunits_degraded)}</strong> degradada(s) de ${escapeHtml(p.related.subunit_dispersion.subunits_with_signals)} monitorada(s) (total: ${escapeHtml(p.related.subunit_dispersion.subunits_total)}).</p>`
            : ""
        }
      </div>

      ${
        Array.isArray(p.related?.contracts) && p.related.contracts.length
          ? `<div class="section-block">
              <h3>Contratos Públicos &amp; Divergência (Pago × Campo)</h3>
              <ul class="item-list">
                ${p.related.contracts
                  .map(
                    (c) => `
                  <li class="item-row">
                    <div class="item-head">
                      <strong>${escapeHtml(c.contract_number)}</strong>
                      <span class="badge ${c.capital_divergence_alert ? "badge-danger" : "badge-muted"}">${escapeHtml(c.observability_label)}</span>
                    </div>
                    <div class="item-meta">${escapeHtml(c.object_summary)}</div>
                    <div class="item-meta">
                      Pago: <strong>R$ ${escapeHtml(formatNumber(c.paid_value_brl))}</strong> (${escapeHtml(c.paid_pct)}%) · Aditivo: <strong>${escapeHtml(c.amendment_pct)}%</strong> ·
                      Relatos corroborados: ${escapeHtml(c.corroborated_signals)} · Vistorias 3*: ${escapeHtml(c.field_audits_count)}
                    </div>
                  </li>
                `
                  )
                  .join("")}
              </ul>
            </div>`
          : ""
      }

      <div class="section-block">
        <h3>Contexto de Carga Estrutural (Omissão vs Subfinanciamento)</h3>
        <span class="badge ${loadBadgeClass(load.level)}">${escapeHtml(load.label)}</span>
        <p class="item-meta" style="margin-top:0.35rem;">${escapeHtml(load.explanation)}</p>
      </div>

      <div class="section-block">
        <h3>Chamados Vinculados (${escapeHtml(signals.length)})</h3>
        ${
          signals.length
            ? `<ul class="item-list">
                ${signals
                  .map(
                    (s) => `
                  <li class="item-row clickable js-open-rep-signal" data-signal-id="${escapeHtml(s.id)}">
                    <div class="item-head">
                      <strong>${escapeHtml(s.protocol_code)}</strong>
                      <span class="badge ${tierBadgeClass(s.trust_tier)}">${escapeHtml(TIER_LABELS[s.trust_tier] || s.trust_tier)}</span>
                    </div>
                    <div class="item-meta">${escapeHtml(s.summary)}</div>
                    <div class="item-meta">
                      ${s.external_protocol_code ? `Protocolo externo: <strong>${escapeHtml(s.external_protocol_code)}</strong> · ` : ""}
                      Adesões: ${escapeHtml(s.adherents)} · Estágio ${escapeHtml(s.current_escalation_stage)}/4
                    </div>
                  </li>
                `
                  )
                  .join("")}
              </ul>`
            : `<p class="empty-state">Nenhum chamado registrado para este perfil ainda.</p>`
        }
      </div>
    `;

    card.querySelectorAll(".js-open-rep-signal").forEach((li) => {
      li.addEventListener("click", () => {
        state.selectedSignalId = li.dataset.signalId;
        nav.switchTab("curadoria");
        nav.loadSignalDetail(li.dataset.signalId);
      });
    });
  } catch (err) {
    card.innerHTML = `<div class="error-box"><h3>Erro ao carregar perfil</h3><p>${escapeHtml(err.message)}</p></div>`;
  }
}

export function bindReputationEvents() {
  $("#btn-rep-search")?.addEventListener("click", () => {
    state.selectedReputationKey = null;
    loadReputationRankings();
  });
  $("#rep-entity-type")?.addEventListener("change", () => {
    state.selectedReputationKey = null;
    loadReputationRankings();
  });
  $("#rep-search")?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      state.selectedReputationKey = null;
      loadReputationRankings();
    }
  });
}
