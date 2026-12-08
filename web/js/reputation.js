/* Capiba PWA — Territorial & Entity Diagnostic (Non-Comparative · Anti-Goodhart) */

import { TIER_LABELS, $, nav, renderErrorState, renderSkeletonRows, state } from "./state.js";
import {
  escapeHtml,
  formatMathHtml,
  formatNumber,
  loadBadgeClass,
  outcomeBadgeClass,
  renderAxisBar,
  tierBadgeClass,
  verdictBadgeClass
} from "./format.js";
import { apiRequest, createSlotSignal } from "./api.js";
import { formatSignalCount, getSignalTerm } from "./uf-theme.js";
import { decodeLevel1PackedByte } from "./wasm-verifier.js";
import { renderMethodologyBadgeHtml } from "./methodology.js";
import { isPlainGuideActive } from "./accessibility.js";

function structuralFramingLabel(framing, plainGuide = isPlainGuideActive()) {
  switch (framing) {
    case "structural_scarcity":
      return plainGuide
        ? "Falta de estrutura predominante (recursos e rede)"
        : "Escassez estrutural dominante (v_struct ≥ v_op)";
    case "operational_gap":
      return plainGuide
        ? "Falha de atendimento e execução predominante"
        : "Lacuna operacional / execução LOA (v_op dominante)";
    case "balanced":
      return plainGuide
        ? "Falta de estrutura e falha de atendimento equilibradas"
        : "Carga estrutural e operacional equilibradas";
    default:
      return framing ? String(framing) : plainGuide ? "Diagnóstico estrutural em apuração" : "Carga estrutural em apuração";
  }
}

function structuralLoadSealBadge(load) {
  const plainGuide = isPlainGuideActive();
  const framing = load?.framing || "unknown";
  const label = load?.label || structuralFramingLabel(framing, plainGuide);
  const framingShort = (() => {
    switch (framing) {
      case "structural_scarcity":
        return plainGuide ? "Falta de estrutura" : "Escassez estrutural (v_struct ≥ v_op)";
      case "operational_gap":
        return plainGuide ? "Falha de atendimento" : "Lacuna operacional (v_op)";
      case "balanced":
        return plainGuide ? "Equilibrado" : "Carga equilibrada";
      case "unknown":
        return plainGuide ? "Em apuração" : "Sem enquadramento estrutural";
      default:
        return String(framing);
    }
  })();
  const title = `${label}: ${structuralFramingLabel(framing)}`;
  return `<span class="badge ${loadBadgeClass(load?.level)}" data-framing="${escapeHtml(framing)}" title="${escapeHtml(title)}">${formatMathHtml(`Selo Carga: ${framingShort}`)}</span>`;
}

function buildDiagnosticAlertBadges(rep, oi) {
  const badges = [];
  if (oi?.critical_vital_alert) {
    badges.push(`<span class="badge badge-danger">Alerta Vital Crítico</span>`);
  }
  if (oi?.opacity_alert) {
    badges.push(`<span class="badge badge-danger">Opacidade Verificada</span>`);
  }
  if (oi?.epistemic_blind_spot?.warning) {
    badges.push(`<span class="badge badge-gold">Ponto Cego Epistêmico</span>`);
  }
  if (rep?.shadow_masking_risk) {
    badges.push(`<span class="badge badge-gold">Zona de Sombra</span>`);
  }
  if (rep?.rapid_degradation_alert) {
    badges.push(`<span class="badge badge-danger">Queda Rápida</span>`);
  }
  return badges;
}

function buildDiagnosticCoddBadges(rep, oi) {
  const badges = [];
  const responsesTotal = Number(rep?.responses_total || 0);
  const eligibleSignals = Number(rep?.eligible_signals || 0);
  const minQuorum = Number(rep?.min_quorum || 3);

  if (responsesTotal === 0 && eligibleSignals > 0) {
    badges.push(
      `<span class="badge badge-gold" title="Decisão 2-A: sem resposta oficial auditável (A-mark — nunca imputa 100%)">Codd A-mark · Sem resposta oficial (teto Boundary)</span>`
    );
  } else if (rep?.verdict === "insufficient_data" || eligibleSignals < minQuorum) {
    badges.push(
      `<span class="badge badge-muted">Codd A-mark · Quórum em formação (${escapeHtml(eligibleSignals)}/${escapeHtml(minQuorum)})</span>`
    );
  } else if (!oi) {
    badges.push(
      `<span class="badge badge-primary">Cobertura Codd · ${escapeHtml(responsesTotal)} resposta(s)</span>`
    );
  }

  if (oi) {
    const omissions = Number(oi.entity_omissions_verified || 0);
    const audited = Number(oi.audited_metrics_count || 0);
    const pending = Number(oi.not_audited_sources_count || 0);
    const measuredZero = Number(oi.measured_zero_sources || 0);
    if (omissions > 0) {
      badges.push(
        `<span class="badge badge-danger">Codd: ${escapeHtml(audited)} auditada(s) · ${escapeHtml(omissions)} omissão(ões)</span>`
      );
    } else if (pending > 0) {
      badges.push(
        `<span class="badge badge-muted">Codd: ${escapeHtml(audited)} auditada(s) · ${escapeHtml(pending)} pendente(s)</span>`
      );
    } else {
      badges.push(
        `<span class="badge badge-primary">Codd: ${escapeHtml(audited)} auditada(s) · ${escapeHtml(measuredZero)} zero medido</span>`
      );
    }
  }
  return badges;
}

export async function loadReputationRankings() {
  const listEl = $("#reputation-list");
  if (!listEl) return;
  const entityType = $("#rep-entity-type")?.value || "authority";
  const territoryScope = $("#rep-territory-scope")?.value || "active";
  const q = $("#rep-search")?.value.trim() || "";
  const mandateStatus = state.reputationMandateStatus || "active";
  const params = new URLSearchParams({ entity_type: entityType, limit: "40" });
  if (q) params.set("q", q);
  if (territoryScope !== "all" && state.activeMunicipality?.id) {
    params.set("territory_id", state.activeMunicipality.id);
  }
  if (entityType === "mandate") {
    params.set("mandate_status", mandateStatus);
  }

  const mandateFilterBarHtml =
    entityType === "mandate"
      ? `<li class="item-row" style="padding:0.45rem 0.65rem;">
          <div class="chip-list" style="margin:0;align-items:center;">
            <span class="item-meta" style="margin-right:0.25rem;">Situação do mandato:</span>
            ${[
              ["active", "Ativos"],
              ["ended", "Encerrados"],
              ["suspended", "Suspensos"],
              ["all", "Todos"]
            ]
              .map(
                ([val, label]) =>
                  `<button type="button" class="btn btn-sm ${mandateStatus === val ? "btn-primary" : "btn-secondary"} js-rep-mandate-status" data-status="${val}">${label}</button>`
              )
              .join("")}
          </div>
        </li>`
      : "";

  const bindMandateFilterButtons = () => {
    listEl.querySelectorAll(".js-rep-mandate-status").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.reputationMandateStatus = btn.dataset.status || "active";
        state.selectedReputationKey = null;
        loadReputationRankings();
      });
    });
  };

  renderSkeletonRows(listEl, 4, true);
  try {
    const items = await apiRequest(`/api/reputation/rankings?${params.toString()}`, {
      signal: createSlotSignal("rep-list")
    });
    state.reputationItems = items;
    if (!items.length) {
      listEl.innerHTML = `${mandateFilterBarHtml}<li class="empty-state empty-state--epistemic">Nenhum perfil encontrado para o filtro territorial atual.</li>`;
      bindMandateFilterButtons();
      return;
    }
    listEl.innerHTML =
      mandateFilterBarHtml +
      items
        .map((item) => {
          const rep = item.reputation;
          const load = item.structural_load;
          const oi = item.official_outcome_index;
          const key = `${item.entity_type}:${item.entity_id}`;
          const sealBadge = structuralLoadSealBadge(load);
          const alertBadges = buildDiagnosticAlertBadges(rep, oi);
          const coddBadges = buildDiagnosticCoddBadges(rep, oi);
          return `
            <li class="item-row item-row--interactive ${state.selectedReputationKey === key ? "selected" : ""}">
              <button
                type="button"
                class="item-row-btn"
                data-rep-type="${escapeHtml(item.entity_type)}"
                data-rep-id="${escapeHtml(item.entity_id)}"
                aria-current="${state.selectedReputationKey === key ? "true" : "false"}"
              >
                <div class="item-head">
                  <strong>${escapeHtml(item.name)}</strong>
                  <span class="badge ${verdictBadgeClass(rep.verdict)}">${escapeHtml(rep.verdict_label)}</span>
                </div>
                <div class="item-meta">${escapeHtml(item.subtitle)}${rep.binding_axis_label ? ` · Gargalo: ${escapeHtml(rep.binding_axis_label)}` : ""}</div>
                <div class="chip-list u-mt-xs">
                  ${sealBadge}
                  ${alertBadges.join("")}
                  ${coddBadges.join("")}
                  <span class="badge badge-muted">${escapeHtml(formatSignalCount(rep.total_signals))} · ${escapeHtml(rep.confirmed_resolutions)} confirmado(s)</span>
                </div>
              </button>
            </li>
          `;
        })
        .join("");

    bindMandateFilterButtons();
    listEl.querySelectorAll("button[data-rep-id]").forEach((btn) => {
      btn.addEventListener("click", () =>
        loadReputationProfile(btn.dataset.repType, btn.dataset.repId, { scrollIntoViewOnMobile: true })
      );
    });

    const hasSelectedInList =
      state.selectedReputationKey &&
      items.some((item) => `${item.entity_type}:${item.entity_id}` === state.selectedReputationKey);
    if (items.length > 0 && !hasSelectedInList) {
      loadReputationProfile(items[0].entity_type, items[0].entity_id, { scrollIntoViewOnMobile: false });
    } else {
      syncSelectedReputationRow();
    }
  } catch (err) {
    if (err?.kind === "aborted") return;
    renderErrorState(listEl, {
      title: "Erro ao carregar diagnóstico",
      message: err.message,
      kind: err?.kind || "",
      asListItem: true,
      onRetry: loadReputationRankings
    });
  }
}

function syncSelectedReputationRow() {
  const listEl = $("#reputation-list");
  if (!listEl) return;
  listEl.querySelectorAll("button[data-rep-id]").forEach((btn) => {
    const isSelected = `${btn.dataset.repType}:${btn.dataset.repId}` === state.selectedReputationKey;
    btn.setAttribute("aria-current", isSelected ? "true" : "false");
    btn.closest("li")?.classList.toggle("selected", isSelected);
  });
}

export async function loadReputationProfile(entityType, entityId, { scrollIntoViewOnMobile = false } = {}) {
  const card = $("#reputation-profile-card");
  if (!card) return;
  const backBtn = $("#btn-rep-back-to-list");
  if (backBtn && window.innerWidth < 1024) {
    backBtn.hidden = false;
  }
  state.selectedReputationKey = `${entityType}:${entityId}`;
  syncSelectedReputationRow();
  renderSkeletonRows(card, 3);

  try {
    const p = await apiRequest(
      `/api/reputation/${encodeURIComponent(entityType)}/${encodeURIComponent(entityId)}`,
      { signal: createSlotSignal("rep-profile") }
    );
    const rep = p.reputation;
    const load = p.structural_load;
    const oi = p.official_outcome_index;
    const signals = p.recent_signals || [];

    const ppmToPctText = (ppm) =>
      ppm !== null && ppm !== undefined ? `${(Number(ppm) / 10000).toFixed(1)}%` : "—";

    const plainGuide = isPlainGuideActive();
    const bindingAxisLabel = (axis) => {
      switch (axis) {
        case "vital":
          return plainGuide ? "Vida e Saúde" : "Eixo Vital (S_vital)";
        case "epistemic":
          return plainGuide ? "Educação e Memória" : "Eixo Epistêmico (S_epi)";
        case "governance":
          return plainGuide ? "Governo e Contas" : "Eixo Governança (S_gov)";
        case "resolution_confirmed":
          return "Resolução Confirmada";
        case "sla_compliance":
          return "Cumprimento de SLA";
        case "response_integrity":
          return "Integridade Anti-Maquiagem";
        case "none":
        case null:
        case undefined:
        case "":
          return "Sem gargalo ativo";
        default:
          return String(axis);
      }
    };

    const d1 = p.disclosure_level1 || null;
    let decodedCue = null;
    if (d1?.packed_byte !== undefined && d1?.packed_byte !== null) {
      try {
        decodedCue = decodeLevel1PackedByte(d1.packed_byte);
      } catch {
        decodedCue = null;
      }
    }
    const level1RegimeLabel = d1?.regime_label || rep.verdict_label || "Em apuração";
    const level1RegimeBadgeClass = (() => {
      const r = String(d1?.regime || rep.verdict || "").toLowerCase();
      if (r === "interior" || r === "buffered_action") return "badge-success";
      if (r === "boundary" || r === "reversible_fractional_probe" || r === "inward_action") {
        return "badge-gold";
      }
      if (r === "collapse" || r === "algedonic_halt" || r === "quarantine") return "badge-danger";
      return verdictBadgeClass(rep.verdict);
    })();
    const level1BindingAxis = bindingAxisLabel(
      d1?.binding_axis ?? oi?.binding_axis ?? rep.binding_axis
    );
    const level1VitalAlert = Boolean(d1?.vital_alert ?? oi?.critical_vital_alert);
    const level1OpacityAlert = Boolean(d1?.opacity_alert ?? oi?.opacity_alert);
    const level1BlindSpot = Boolean(d1?.blind_spot_warning ?? oi?.epistemic_blind_spot?.warning);
    const subDisp = p.related?.subunit_dispersion || null;
    const level1SubunitCollapse =
      subDisp?.worst_floor_pct != null && Number(subDisp.worst_floor_pct) < 45;
    const level1CoddCoverage =
      d1?.codd_coverage_label ||
      (oi
        ? `${oi.audited_metrics_count ?? 0} auditadas · ${oi.not_audited_sources_count ?? 0} pendentes`
        : "Não auditado");
    const level1FramingText = d1?.structural_framing
      ? structuralFramingLabel(d1.structural_framing, plainGuide)
      : structuralFramingLabel(load?.framing, plainGuide);

    const level1AlertsHtml = (() => {
      const pills = [];
      if (level1VitalAlert) {
        pills.push(`<span class="badge badge-danger">Alerta Vital Crítico</span>`);
      }
      if (level1OpacityAlert) {
        pills.push(
          `<span class="badge badge-danger">Opacidade Real${oi?.opacity_penalty_pct ? ` (-${escapeHtml(oi.opacity_penalty_pct)} p.p.)` : ""}</span>`
        );
      }
      if (level1SubunitCollapse) {
        pills.push(
          `<span class="badge badge-danger">Colapso em subunidade (${escapeHtml(subDisp.worst_subunit?.name || "subunidade")}: ${escapeHtml(subDisp.worst_floor_pct)}%)</span>`
        );
      }
      if (level1BlindSpot) {
        pills.push(
          `<span class="badge badge-gold">${plainGuide ? "Área com risco de subnotificação" : "Ponto Cego Epistêmico"}</span>`
        );
      }
      if (!pills.length) {
        const isOfficialIndexEntity = entityType === "territory" || entityType === "authority";
        if (isOfficialIndexEntity) {
          if (!oi || Number(oi.audited_metrics_count || 0) === 0) {
            pills.push(
              `<span class="badge badge-muted">Arquivo em formação (0 métricas oficiais auditadas — ausência ≠ aprovação)</span>`
            );
          } else {
            pills.push(`<span class="badge badge-success">Sem Alerta Vital ou Opacidade</span>`);
          }
        } else if (rep.verdict === "insufficient_data") {
          pills.push(
            `<span class="badge badge-muted">Arquivo em formação (dados insuficientes — ausência ≠ aprovação)</span>`
          );
        } else {
          pills.push(`<span class="badge badge-success">Sem Alerta Vital ou Opacidade</span>`);
        }
      }
      return pills.join(" ");
    })();

    const hasInstitutionalResponse =
      rep.response_integrity_ppm !== null && rep.response_integrity_ppm !== undefined;
    const decision2ACoddNotice =
      !hasInstitutionalResponse && Number(rep.eligible_signals || 0) > 0
        ? plainGuide
          ? `<span class="badge badge-gold" title="Sem resposta oficial verificável, a situação permanece em alerta.">Sem resposta oficial verificável: situação mantida em alerta</span>`
          : `<span class="badge badge-gold" title="Decisão 2-A: sem resposta oficial auditável, o teto permanece em Boundary.">Decisão 2-A (Codd A-mark): teto limitado a Boundary até resposta oficial auditável</span>`
        : "";
    const integrityVerdictLabel = hasInstitutionalResponse
      ? rep.axis_verdicts?.response_integrity || "—"
      : "Sem resposta institucional";

    const renderOfficialAxesHtml = (official) => {
      if (!official) return "";
      const sVitalPct =
        official.s_vital_pct !== null && official.s_vital_pct !== undefined
          ? official.s_vital_pct
          : official.s_vital_ppm !== null && official.s_vital_ppm !== undefined
            ? Number((official.s_vital_ppm / 10000).toFixed(1))
            : null;
      const sEpiPct =
        official.s_epi_pct !== null && official.s_epi_pct !== undefined
          ? official.s_epi_pct
          : official.s_epi_ppm !== null && official.s_epi_ppm !== undefined
            ? Number((official.s_epi_ppm / 10000).toFixed(1))
            : null;
      const sGovPct =
        official.s_gov_pct !== null && official.s_gov_pct !== undefined
          ? official.s_gov_pct
          : official.s_gov_ppm !== null && official.s_gov_ppm !== undefined
            ? Number((official.s_gov_ppm / 10000).toFixed(1))
            : null;
      const worstLoa = official.indicators?.worst_loa_function || null;
      const truncated = Array.isArray(official.truncated_sources) ? official.truncated_sources : [];
      const overlapped = Array.isArray(official.tied_or_overlapping_axes)
        ? official.tied_or_overlapping_axes
        : [];
      const breached = Array.isArray(official.independently_breached_axes)
        ? official.independently_breached_axes
        : [];
      return `
        <div class="axis-list" style="margin-top:0.55rem;">
          ${renderAxisBar(plainGuide ? "Vida e Saúde (Mortalidade, Saneamento & Postos)" : "Eixo Vital (S_vital · Mortalidade, Saneamento & CNES)", sVitalPct, official.binding_axis === "vital", "Não auditado")}
          ${renderAxisBar(plainGuide ? "Educação e Memória (IDEB, Alfabetização & Escolas)" : "Eixo Epistêmico (S_epi · IDEB, Alfabetização & Escolas)", sEpiPct, official.binding_axis === "epistemic", "Não auditado")}
          ${renderAxisBar(plainGuide ? "Governo e Contas (Orçamento, Contratos & Cultura)" : "Eixo Governança (S_gov · LOA, PNCP & Cultura pós-opacidade)", sGovPct, official.binding_axis === "governance", "Não auditado")}
        </div>
        <div class="chip-list" style="margin-top:0.35rem;">
          ${
            official.indicators?.official_provenance_coverage_pct != null
              ? `<span class="badge badge-muted">Proveniência Oficial: ${escapeHtml(formatNumber(official.indicators.official_provenance_coverage_pct))}%</span>`
              : ""
          }
          ${renderMethodologyBadgeHtml("algedonic_signals", { inverseOnly: true })}
        </div>
        ${
          official.fiscal_solvency &&
          (official.fiscal_solvency.capag_grade ||
            official.fiscal_solvency.rgf_personnel_expense_rcl_pct != null ||
            official.fiscal_solvency.rgf_dcl_rcl_pct != null)
            ? `<div class="chip-list" style="margin-top:0.35rem;">
                ${official.fiscal_solvency.capag_grade ? `<span class="badge badge-primary">CAPAG: ${escapeHtml(official.fiscal_solvency.capag_grade)}</span>` : ""}
                ${official.fiscal_solvency.rgf_personnel_expense_rcl_pct != null ? `<span class="badge ${Number(official.fiscal_solvency.rgf_personnel_expense_rcl_pct) >= 54 ? "badge-danger" : Number(official.fiscal_solvency.rgf_personnel_expense_rcl_pct) >= 48.6 ? "badge-gold" : "badge-muted"}">RGF Pessoal/RCL: ${escapeHtml(formatNumber(official.fiscal_solvency.rgf_personnel_expense_rcl_pct))}%</span>` : ""}
                ${official.fiscal_solvency.rgf_dcl_rcl_pct != null ? `<span class="badge ${Number(official.fiscal_solvency.rgf_dcl_rcl_pct) >= 120 ? "badge-danger" : Number(official.fiscal_solvency.rgf_dcl_rcl_pct) >= 108 ? "badge-gold" : "badge-muted"}">RGF DCL/RCL: ${escapeHtml(formatNumber(official.fiscal_solvency.rgf_dcl_rcl_pct))}%</span>` : ""}
              </div>`
            : ""
        }
        ${
          official.binding_axis_inconclusive || truncated.length || official.indicators?.loa_budget_basis === "dca_committed"
            ? `<div class="chip-list" style="margin-top:0.4rem;">
                ${official.binding_axis_inconclusive ? `<span class="badge badge-gold">Eixo limitante inconclusivo (${escapeHtml(overlapped.join(", ") || "sobreposição")})</span>` : ""}
                ${breached.length ? `<span class="badge badge-danger">Pisos violados: ${escapeHtml(breached.join(", "))}</span>` : ""}
                ${official.indicators?.loa_budget_basis === "dca_committed" ? `<span class="badge badge-gold">Pago / Empenhado (base DCA — LOA indisponível)</span>` : ""}
                ${truncated.length ? `<span class="badge badge-danger">Fonte(s) truncada(s): ${escapeHtml(truncated.join(", "))}</span>` : ""}
              </div>`
            : ""
        }
        ${
          worstLoa
            ? `<div class="item-meta" style="margin-top:0.3rem;">
                Pior função LOA (${escapeHtml(worstLoa.code)}): <strong>${escapeHtml(worstLoa.execution_pct)}%</strong> ·
                ${escapeHtml(worstLoa.budget_share_pct)}% da dotação
                (${worstLoa.is_material ? "material ≥ 5%" : "rubrica residual < 5% — não penaliza piso material"})
              </div>`
            : ""
        }
      `;
    };

    const blindSpot = oi?.epistemic_blind_spot;
    const blindSpotMengLabel = plainGuide
      ? blindSpot?.meng_abs_bias_ppm == null
        ? "Risco de subnotificação: sem relatos suficientes (0 sinais)"
        : `Risco de subnotificação: -${escapeHtml(ppmToPctText(blindSpot.meng_abs_bias_ppm))}`
      : blindSpot?.meng_abs_bias_ppm == null
        ? "Viés Meng: não estimável (0 sinais)"
        : `Viés Meng: -${escapeHtml(ppmToPctText(blindSpot.meng_abs_bias_ppm))}`;
    const blindSpotHtml =
      blindSpot && blindSpot.warning
        ? `
        <div class="eca-banner" style="margin-top:0.65rem;" role="note">
          <h4 style="margin:0 0 0.25rem;">${escapeHtml(blindSpot.label || "Alerta de Ponto Cego Epistêmico")}</h4>
          <p style="margin:0 0 0.35rem;">${escapeHtml(blindSpot.detail)}</p>
          <div class="chip-list" style="margin:0;">
            <span class="badge badge-danger">Marcadores de vulnerabilidade: ${escapeHtml(blindSpot.official_vulnerability_markers)}</span>
            <span class="badge badge-gold">Sinais cívicos: ${escapeHtml(blindSpot.signals_count)}</span>
            <span class="badge badge-muted">Piso estrutural de vulnerabilidade: ≥ ${escapeHtml(blindSpot.structural_vulnerability_lower_bound ?? blindSpot.chao2_total_lower_bound)} (${escapeHtml(blindSpot.estimator_kind || "marcadores oficiais")})</span>
            <span class="badge badge-muted">${blindSpotMengLabel} · Nível corrigido: ${escapeHtml(ppmToPctText(blindSpot.debiased_level_ppm))}</span>
          </div>
        </div>
      `
        : "";

    const dualIndicesHtml = oi
      ? `
      <div class="section-block">
        <h3>2 Índices Transparentes (Responsividade Cívica × Resultado &amp; Transparência Oficial)</h3>
        <div class="dual-index-grid">
          <div class="index-card">
            <h4 class="index-card-title">1. Nota de Responsividade Cívica</h4>
            <div class="chip-list" style="margin-top:0.25rem;">
              <span class="badge ${verdictBadgeClass(rep.verdict)}">${escapeHtml(rep.verdict_label)}</span>
              ${decision2ACoddNotice}
            </div>
            <div class="item-meta u-text-muted" style="margin-top:0.35rem;">
              Taxa descritiva (não comparativa): <strong>${rep.leontief_floor_pct !== null && rep.leontief_floor_pct !== undefined ? `${escapeHtml(rep.leontief_floor_pct)}%` : "Sem quórum"}</strong>
            </div>
            <div class="item-meta">${escapeHtml(formatSignalCount(rep.total_signals))} · ${escapeHtml(rep.confirmed_resolutions)} confirmado(s) em campo</div>
          </div>
          <div class="index-card ${oi.opacity_alert || oi.critical_vital_alert ? "opacity-alert" : ""}">
            <h4 class="index-card-title">${
              plainGuide
                ? `2. Resultado &amp; Transparência Oficial (Pior Gargalo Real) <button type="button" class="glossary-btn" data-glossary-term="piso-leontief" aria-label="Explicar Pior Gargalo Real (Dobra Leontief)">?</button>`
                : "2. Resultado &amp; Transparência Oficial (Dobra Leontief 3 Eixos)"
            }</h4>
            <div class="chip-list" style="margin-top:0.25rem;">
              <span class="badge ${outcomeBadgeClass(oi)}">${escapeHtml(oi.verdict_label)}</span>
              <span class="badge badge-muted">${escapeHtml(level1CoddCoverage)}</span>
              ${oi.critical_vital_alert ? `<span class="badge badge-danger">${formatMathHtml("Alerta Vital Crítico (S_vital)")}</span>` : ""}
              ${oi.opacity_alert ? `<span class="badge badge-danger">Alerta de Opacidade (-${escapeHtml(oi.opacity_penalty_pct)} p.p.)</span>` : ""}
            </div>
            <div class="item-meta u-text-muted" style="margin-top:0.35rem;">
              Taxa descritiva (não comparativa): <strong>${oi.final_score_pct !== null && oi.final_score_pct !== undefined ? `${escapeHtml(oi.final_score_pct)}%` : "Não auditado"}</strong>${oi.base_outcome_pct !== null && oi.base_outcome_pct !== undefined ? ` · Base pré-opacidade: ${escapeHtml(oi.base_outcome_pct)}%` : ""}
            </div>
            ${renderOfficialAxesHtml(oi)}
            <div class="item-meta" style="margin-top:0.45rem;">
              ${escapeHtml(oi.audited_metrics_count)} métrica(s) oficiais · ${escapeHtml(oi.ingested_sources)} fonte(s) ingerida(s)
              ${
                oi.entity_omissions_verified > 0
                  ? ` · <strong style="color:var(--danger);">Penalidade de opacidade: -${escapeHtml(oi.opacity_penalty_pct)} p.p. (${escapeHtml(oi.entity_omissions_verified)} omissão(ões) verificada(s))</strong>`
                  : ` · <strong>Penalidade de opacidade: 0 p.p.</strong>`
              }
            </div>
            <div class="chip-list" style="margin-top:0.35rem;">
              <span class="badge badge-primary">Zero medido (sem penalidade): ${escapeHtml(oi.measured_zero_sources ?? 0)}</span>
              <span class="badge badge-muted">Não aplicável: ${escapeHtml(oi.inapplicable_sources ?? 0)}</span>
              <span class="badge badge-muted">Não auditado / pendente (sem penalidade): ${escapeHtml(oi.not_audited_sources_count ?? 0)}</span>
            </div>
          </div>
        </div>
        ${blindSpotHtml}
      </div>
      `
      : "";

    card.innerHTML = `
      <div class="item-head">
        <div>
          <h2 class="card-title" style="margin-bottom:0.15rem;">${escapeHtml(p.name)}</h2>
          <p class="card-subtitle" style="margin:0;">${escapeHtml(p.subtitle)}</p>
        </div>
      </div>

      <section class="level1-cue-panel" aria-label="${plainGuide ? "Resumo rápido do perfil" : "Nível 1 — Leitura Rápida (<=10 bits/s)"}">
        <div class="level1-cue-header">
          <strong>${plainGuide ? "Resumo em 1 Olhar" : "Nível 1 · 1 Olhar (&le;10 bits/s)"}</strong>
          <div class="chip-list u-m-0">
            <span class="badge ${decodedCue ? "badge-primary" : "badge-muted"}">
              ${
                decodedCue
                  ? plainGuide
                    ? `Leitura verificada · ${escapeHtml(decodedCue.regime)} (${escapeHtml(decodedCue.binding_axis)})`
                    : `WASM Paridade · 8 bits/cue · ${escapeHtml(decodedCue.regime)} (${escapeHtml(decodedCue.binding_axis)})`
                  : plainGuide
                    ? "Leitura imediata"
                    : "Decisão Síncrona"
              }
            </span>
          </div>
        </div>
        <div class="level1-cue-grid">
          <div class="level1-cue-item">
            <span class="level1-cue-label">${plainGuide ? "Situação Atual" : "Regime / Veredicto"}</span>
            <strong class="level1-cue-value">
              <span class="badge ${level1RegimeBadgeClass}">${escapeHtml(level1RegimeLabel)}</span>
            </strong>
          </div>
          <div class="level1-cue-item">
            <span class="level1-cue-label">${plainGuide ? "Pior Gargalo Real" : "Eixo Limitante"}</span>
            <strong class="level1-cue-value">${plainGuide ? escapeHtml(level1BindingAxis) : formatMathHtml(level1BindingAxis)}</strong>
          </div>
          <div class="level1-cue-item">
            <span class="level1-cue-label">Alerta Vital / Opacidade Real</span>
            <div class="level1-cue-value">${level1AlertsHtml}</div>
          </div>
          <div class="level1-cue-item">
            <span class="level1-cue-label">${plainGuide ? "Cobertura de Dados Oficiais" : "Cobertura Codd"}</span>
            <strong class="level1-cue-value">${escapeHtml(level1CoddCoverage)}</strong>
          </div>
          <div class="level1-cue-item level1-cue-item--wide">
            <span class="level1-cue-label">${plainGuide ? "Falta de estrutura × falha de atendimento" : formatMathHtml("Enquadramento v_struct × v_op")}</span>
            <strong class="level1-cue-value">
              ${plainGuide ? escapeHtml(level1FramingText) : formatMathHtml(level1FramingText)}
              <span class="mono level1-cue-sub">(${
                plainGuide
                  ? `Falta de estrutura: ${escapeHtml(ppmToPctText(load?.v_struct_ppm))} · Falha de atendimento: ${escapeHtml(ppmToPctText(load?.v_op_ppm))}`
                  : `${formatMathHtml("v_struct:")} ${escapeHtml(ppmToPctText(load?.v_struct_ppm))} · ${formatMathHtml("v_op:")} ${escapeHtml(ppmToPctText(load?.v_op_ppm))}`
              })</span>
            </strong>
          </div>
        </div>
      </section>

      <details class="level2-drilldown">
        <summary class="level2-drilldown-summary">
          <span>${plainGuide ? "Detalhamento Completo &amp; Evidências" : "Nível 2 — Auditoria Forense Completa"}</span>
          <span class="badge badge-muted">${plainGuide ? "Indicadores · Dados oficiais · Contratos · Chamados" : "Eixos 4D · Proveniência Codd · Contratos · Chamados"} (${escapeHtml(signals.length)})</span>
        </summary>
        <div class="level2-drilldown-body">
          ${dualIndicesHtml}

          <div class="section-block">
            <h3>${
              plainGuide
                ? "Acompanhamento Completo (Pior Gargalo Real + Evolução no Tempo)"
                : "Observabilidade 4D Anti-Sombra (Piso Leontief + Eixos Independentes + Δ Temporal)"
            }</h3>
            <div class="chip-list" style="margin-top:0;margin-bottom:0.5rem;">
              ${rep.shadow_masking_risk ? `<span class="badge badge-danger">Alerta de Zona de Sombra: outros eixos degradam acima do piso</span>` : `<span class="badge badge-primary">Sem mascaramento por zona de sombra</span>`}
              ${rep.rapid_degradation_alert ? `<span class="badge badge-danger">Alerta de Queda Rápida (Δ &le; -15 p.p.)</span>` : ""}
              ${rep.spread_pct !== null && rep.spread_pct !== undefined ? `<span class="badge badge-muted">Amplitude entre eixos: ${escapeHtml(rep.spread_pct)} p.p.</span>` : ""}
              ${decision2ACoddNotice}
            </div>
            <div class="axis-list">
              ${renderAxisBar(`Resolução Confirmada (${rep.axis_verdicts?.resolution_confirmed || "—"})`, rep.resolution_confirmed_pct, rep.binding_axis === "resolution_confirmed")}
              ${renderAxisBar(`Cumprimento de SLA (${rep.axis_verdicts?.sla_compliance || "—"})`, rep.sla_compliance_pct, rep.binding_axis === "sla_compliance")}
              ${renderAxisBar(`Integridade Anti-Maquiagem (${integrityVerdictLabel})`, hasInstitutionalResponse ? rep.response_integrity_pct : null, rep.binding_axis === "response_integrity", "Sem resposta institucional")}
            </div>
            <p class="item-meta" style="margin-top:0.5rem;">
              Total: <strong>${escapeHtml(rep.total_signals)}</strong> ${escapeHtml(Number(rep.total_signals) === 1 ? getSignalTerm().singular : getSignalTerm().plural)} · Elegíveis (corroborados): <strong>${escapeHtml(rep.eligible_signals)}</strong> ·
              Confirmados em campo: <strong>${escapeHtml(rep.confirmed_resolutions)}</strong> · Respostas contestadas: <strong>${escapeHtml(rep.contested_responses)}</strong>.
            </p>
            ${
              subDisp
                ? `<p class="item-meta">
                    Dispersão entre subunidades (${escapeHtml(subDisp.subunits_degraded)} degradada(s) de ${escapeHtml(subDisp.subunits_with_signals)} monitorada(s) · total ${escapeHtml(subDisp.subunits_total)}):
                    ${subDisp.worst_floor_pct != null ? ` pior: <strong>${escapeHtml(subDisp.worst_subunit?.name || "—")} (${escapeHtml(subDisp.worst_floor_pct)}%)</strong>` : " sem piso apurado"}${subDisp.best_floor_pct != null ? ` · melhor: ${escapeHtml(subDisp.best_subunit?.name || "—")} (${escapeHtml(subDisp.best_floor_pct)}%)` : ""}${subDisp.dispersion_pct != null ? ` · amplitude: <strong>${escapeHtml(subDisp.dispersion_pct)} p.p.</strong>` : ""}.
                  </p>`
                : ""
            }
            ${
              p.related?.responsibility_window || p.related?.attribution_breakdown
                ? `<div class="item-meta" style="margin-top:0.35rem;">
                    <strong>Mandato &amp; Janela de Responsabilidade (DEC-023):</strong>
                    status <code>${escapeHtml(p.related?.mandate_status || "—")}</code> ·
                    janela ${escapeHtml(p.related?.responsibility_window?.start || "—")} &rarr; ${escapeHtml(p.related?.responsibility_window?.end || "—")} ·
                    no mandato: ${escapeHtml(p.related?.attribution_breakdown?.in_term_signals ?? 0)} ·
                    passivo herdado aberto: ${escapeHtml(p.related?.attribution_breakdown?.pre_term_inherited_signals ?? 0)} ·
                    excluídos pré-posse encerrados: ${escapeHtml(p.related?.attribution_breakdown?.excluded_pre_term_closed_signals ?? 0)} ·
                    pós-termo: ${escapeHtml(p.related?.attribution_breakdown?.excluded_post_term_signals ?? 0)}
                  </div>`
                : ""
            }
            ${
              p.related?.pre_election_window_90d
                ? `<div class="item-meta" style="margin-top:0.35rem;">
                    <strong>Janela Pré-Eleitoral 90d (${escapeHtml(p.related.pre_election_window_90d.election_year)}):</strong>
                    ${escapeHtml(p.related.pre_election_window_90d.window_start)} &rarr; ${escapeHtml(p.related.pre_election_window_90d.election_date)} ·
                    sinais na janela: ${escapeHtml(p.related.pre_election_window_90d.signals_in_90d_window)} ·
                    mediana histórica 90d: ${escapeHtml(p.related.pre_election_window_90d.baseline_90d_median)}
                    ${
                      p.related.pre_election_window_90d.pre_election_surge_alert
                        ? `<span class="badge badge-warn">Pico pré-eleitoral &ge;2x mediana (contextual)</span>`
                        : `<span class="badge">Dentro da linha de base</span>`
                    }
                  </div>`
                : ""
            }
            <p class="item-meta" role="note" style="margin-top:0.4rem;">
              Nota de cobertura (DEC-033): relatos digitais representam apenas quem tem acesso ao canal; ausência de relato &ne; ausência de carência.
            </p>
          </div>
          ${
            Array.isArray(p.related?.electoral_amendments_geography) &&
            p.related.electoral_amendments_geography.length
              ? `<div class="section-block">
                  <h3>Geografia Eleitoral &times; Emendas &times; IDHM/RCL (descritivo)</h3>
                  ${
                    p.related?.votes_concentration_hhi != null
                      ? `<div class="chip-list" style="margin-top:0;margin-bottom:0.45rem;">
                          <span class="badge ${Number(p.related.votes_concentration_hhi) >= 2500 ? "badge-gold" : "badge-muted"}">
                            Concentração HHI de votos (TSE): ${escapeHtml(formatNumber(p.related.votes_concentration_hhi))}/10.000
                          </span>
                        </div>`
                      : ""
                  }
                  <ul class="item-list">
                    ${p.related.electoral_amendments_geography
                      .map(
                        (row) => `
                      <li class="item-row">
                        <div class="item-head">
                          <strong>${escapeHtml(row.territory_name || row.territory_id)} (${escapeHtml(row.election_year)})</strong>
                          <span class="badge badge-primary">${escapeHtml(formatNumber(row.nominal_votes))} votos</span>
                        </div>
                        <div class="item-meta">
                          Emendas (${escapeHtml(row.amendments_count ?? 0)}): <strong>R$ ${escapeHtml(formatNumber(row.amendments_allocated_brl ?? 0))}</strong> alocados ·
                          IDHM: <strong>${row.adh_idhm != null ? escapeHtml(formatNumber(row.adh_idhm)) : "—"}</strong> ·
                          RCL: <strong>${row.rcl_brl != null ? `R$ ${escapeHtml(formatNumber(row.rcl_brl))}` : "—"}</strong>
                        </div>
                      </li>`
                      )
                      .join("")}
                  </ul>
                </div>`
              : ""
          }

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
            <h3>${
              plainGuide
                ? "Falta de estrutura × falha de atendimento (Omissão vs Subfinanciamento)"
                : formatMathHtml("Contexto de Carga Estrutural (Omissão vs Subfinanciamento · v_struct × v_op)")
            }</h3>
            <div class="chip-list" style="margin-top:0;margin-bottom:0.35rem;">
              <span class="badge ${loadBadgeClass(load.level)}">${escapeHtml(load.label)}</span>
              <span class="badge badge-muted">${plainGuide ? escapeHtml(structuralFramingLabel(load.framing, true)) : formatMathHtml(structuralFramingLabel(load.framing, false))}</span>
              <span class="badge badge-primary">${plainGuide ? "Falta de estrutura:" : formatMathHtml("v_struct:")} ${escapeHtml(ppmToPctText(load.v_struct_ppm))}</span>
              <span class="badge badge-gold">${plainGuide ? "Falha de atendimento:" : formatMathHtml("v_op:")} ${escapeHtml(ppmToPctText(load.v_op_ppm))}</span>
            </div>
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
                      <li class="item-row item-row--interactive">
                        <button type="button" class="item-row-btn js-open-rep-signal" data-signal-id="${escapeHtml(s.id)}">
                          <div class="item-head">
                            <strong>${escapeHtml(s.protocol_code)}</strong>
                            <span class="badge ${tierBadgeClass(s.trust_tier)}">${escapeHtml(TIER_LABELS[s.trust_tier] || s.trust_tier)}</span>
                          </div>
                          <div class="item-meta">${escapeHtml(s.summary)}</div>
                          <div class="item-meta">
                            ${s.external_protocol_code ? `Protocolo externo: <strong>${escapeHtml(s.external_protocol_code)}</strong> · ` : ""}
                            Adesões: ${escapeHtml(s.adherents)} · Estágio ${escapeHtml(s.current_escalation_stage)}/4
                          </div>
                        </button>
                      </li>
                    `
                      )
                      .join("")}
                  </ul>`
                : `<p class="empty-state">Nenhum chamado registrado para este perfil ainda.</p>`
            }
          </div>
        </div>
      </details>
    `;

    card.querySelectorAll(".js-open-rep-signal").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedSignalId = btn.dataset.signalId;
        nav.switchTab("curation", { subtab: "signals" });
        nav.loadSignalDetail(btn.dataset.signalId, { scrollIntoViewOnMobile: true });
      });
    });
    if (scrollIntoViewOnMobile && window.innerWidth < 1024) {
      card.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  } catch (err) {
    if (err?.kind === "aborted") return;
    renderErrorState(card, {
      title: "Erro ao carregar perfil",
      message: err.message,
      kind: err?.kind || "",
      onRetry: () => loadReputationProfile(entityType, entityId, { scrollIntoViewOnMobile })
    });
  }
}

export function bindReputationEvents() {
  $("#btn-rep-back-to-list")?.addEventListener("click", () => {
    $("#reputation-list")?.closest("article")?.scrollIntoView({ behavior: "smooth", block: "start" });
  });
  $("#btn-rep-search")?.addEventListener("click", () => {
    state.selectedReputationKey = null;
    loadReputationRankings();
  });
  $("#rep-entity-type")?.addEventListener("change", () => {
    state.selectedReputationKey = null;
    loadReputationRankings();
  });
  $("#rep-territory-scope")?.addEventListener("change", () => {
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
