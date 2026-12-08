/* Capiba PWA — Territorial Dossier, Official Outcome Index, Trajectory Diagnostics & Network Accordions */

import {
  BRANCH_LABELS,
  FACILITY_TYPE_LABELS,
  ORG_TYPE_LABELS,
  SPHERE_LABELS,
  TERRITORY_LEVEL_LABELS,
  TIER_LABELS,
  $,
  nav,
  renderErrorState,
  renderPaginatedList,
  renderSkeletonRows,
  state
} from "./state.js";
import {
  escapeHtml,
  formatAlgedonicPriority,
  formatIndicatorLabel,
  formatMathHtml,
  formatNumber,
  loadBadgeClass,
  outcomeBadgeClass,
  renderAxisBar,
  shortHash,
  tierBadgeClass,
  verdictBadgeClass
} from "./format.js";
import {
  apiRequest,
  createSlotSignal,
  fetchLakehouseHistoricalBridge,
  fetchLakehousePointLayers
} from "./api.js";
import { getSignalTerm } from "./uf-theme.js";
import { loadCityWiki } from "./city-wiki.js";
import { renderMethodologyBadgeHtml } from "./methodology.js";
import { decodeLevel1PackedByte, wasmDiagnoseTrajectory } from "./wasm-verifier.js";
import { renderCityHeroStage } from "./territory-map.js";
import { isPlainGuideActive } from "./accessibility.js";
import { renderHistoricalBridgeHtml, renderPointLayersPanelHtml } from "./map-br.js";

const PLAIN_SMALL_CELL_SUMMARY =
  "Relato protegido por sigilo local para evitar identificação de moradores — já encaminhado aos órgãos de proteção.";

let latestDossierPointLayers = null;
let latestDossierHistoricalBridge = null;
let dossierPrefsListenerBound = false;

function ensureDossierPrefsListener() {
  if (dossierPrefsListenerBound || typeof document === "undefined") return;
  dossierPrefsListenerBound = true;
  document.addEventListener("capiba:prefs-changed", () => {
    const card = $("#territory-dossier-card");
    if (!card) return;
    const plainGuide = isPlainGuideActive();
    const layersBody = card.querySelector(".js-dossier-point-layers-body");
    if (layersBody) {
      layersBody.innerHTML = renderPointLayersPanelHtml(latestDossierPointLayers, { plainGuide });
    }
    const histBody = card.querySelector(".js-dossier-historical-bridge-body");
    if (histBody) {
      histBody.innerHTML = renderHistoricalBridgeHtml(latestDossierHistoricalBridge, { plainGuide });
    }
  });
}

export async function loadTerritoryDossier(territoryId) {
  const card = $("#territory-dossier-card");
  if (!card) return;
  ensureDossierPrefsListener();
  renderSkeletonRows(card, 4);

  try {
    const slotSignal = createSlotSignal("dossier");
    const munId = state.activeMunicipality?.id || territoryId;
    const [dossierRes, provRes, amendRes, repRes, trajRes, pointLayersRes, histBridgeRes] = await Promise.allSettled([
      apiRequest(`/api/territories/${encodeURIComponent(territoryId)}/dossier`, { signal: slotSignal }),
      apiRequest(`/api/territories/${encodeURIComponent(munId)}/provenance`, { signal: slotSignal }),
      apiRequest(`/api/capital/amendments?territory_id=${encodeURIComponent(munId)}&limit=10`, { signal: slotSignal }),
      apiRequest(`/api/reputation/territory/${encodeURIComponent(territoryId)}`, { signal: slotSignal }),
      apiRequest(`/api/lakehouse/trajectories/${encodeURIComponent(territoryId)}`, { signal: slotSignal }),
      fetchLakehousePointLayers("", territoryId, { signal: slotSignal }),
      fetchLakehouseHistoricalBridge(territoryId, "", { signal: slotSignal })
    ]);
    if (dossierRes.status !== "fulfilled") {
      throw dossierRes.reason;
    }
    const dossier = dossierRes.value;
    const provFailed = provRes.status === "rejected";
    const amendFailed = amendRes.status === "rejected";
    const provenance = provRes.status === "fulfilled" ? provRes.value : null;
    const amendments =
      amendRes.status === "fulfilled" && Array.isArray(amendRes.value) ? amendRes.value : [];
    const territoryRep = repRes.status === "fulfilled" ? repRes.value : null;
    const trajReport = trajRes.status === "fulfilled" ? trajRes.value : null;
    latestDossierPointLayers = pointLayersRes.status === "fulfilled" ? pointLayersRes.value : null;
    latestDossierHistoricalBridge = histBridgeRes.status === "fulfilled" ? histBridgeRes.value : null;
    const t = dossier.territory;

    const indicatorYears = (dossier.indicators || [])
      .map((ind) => Number(ind.reference_year))
      .filter((y) => Number.isFinite(y) && y > 0);
    const indicatorsWindowLabel = indicatorYears.length
      ? (() => {
          const minY = Math.min(...indicatorYears);
          const maxY = Math.max(...indicatorYears);
          return minY === maxY ? String(minY) : `${minY}–${maxY}`;
        })()
      : null;

    const digitalShadow = (dossier.indicators || []).some(
      (i) => i.metric_key === "anatel_sombra_digital_flag" && Number(i.metric_value) > 0
    );

    const indicatorsHtml =
      dossier.indicators && dossier.indicators.length > 0
        ? `<div class="metrics-grid">
            ${dossier.indicators
              .map(
                (ind) => `
              <div class="metric-box">
                <span class="metric-label">${escapeHtml(formatIndicatorLabel(ind.metric_key))}</span>
                <span class="metric-value">${escapeHtml(formatNumber(ind.metric_value, ind.unit))}</span>
                <span class="metric-meta">
                  ${escapeHtml(ind.source_name)} (${escapeHtml(ind.reference_period || ind.reference_year)})
                  ${ind.is_provisional ? ' · <span class="badge badge-gold">Provisório</span>' : ""}
                </span>
                <div class="chip-list" style="margin-top:0.25rem;">
                  ${renderMethodologyBadgeHtml(ind.metric_key, {
                    municipalFallback: Boolean(ind.municipal_fallback),
                    hasDigitalShadow: digitalShadow
                  })}
                </div>
              </div>
            `
              )
              .join("")}
          </div>`
        : `<p class="empty-state">Nenhum indicador IBGE registrado diretamente neste recorte.</p>`;

    const sigTerm = getSignalTerm(state.activeMunicipality?.uf);
    const facBreakdownEntries = Object.entries(dossier.facilities_by_type || {});
    const facSummaryHtml =
      facBreakdownEntries.length > 0
        ? `<div class="chip-list">
            ${facBreakdownEntries
              .map(
                ([type, count]) =>
                  `<span class="badge badge-primary">${escapeHtml(FACILITY_TYPE_LABELS[type] || type)}: ${escapeHtml(count)}</span>`
              )
              .join("")}
          </div>`
        : "";

    const facilitiesList = Array.isArray(dossier.facilities) ? dossier.facilities : [];
    const facilitiesHtml =
      facilitiesList.length > 0
        ? `<div class="item-list-paginated js-dossier-facilities-list"></div>`
        : `<p class="empty-state">Nenhum equipamento público cadastrado neste recorte.</p>`;

    const authoritiesHtml =
      dossier.authorities && dossier.authorities.length > 0
        ? `<ul class="item-list">
            ${dossier.authorities
              .map((a) => {
                const isCt = a.unit_kind === "tutelary_council";
                const channels = a.official_channels || {};
                const channelText = Object.entries(channels)
                  .map(([k, v]) => `${k}: ${v}`)
                  .join(" · ");
                return `
                  <li class="item-row">
                    <div class="item-head">
                      <strong>${escapeHtml(a.name)}</strong>
                      <span class="badge ${isCt ? "badge-accent" : "badge-primary"}">
                        ${escapeHtml(BRANCH_LABELS[a.branch] || a.branch)} · SLA ${escapeHtml(a.sla_days)}d
                      </span>
                    </div>
                    <div class="item-meta">
                      Esfera: ${escapeHtml(SPHERE_LABELS[a.scope_level] || a.scope_level)}
                      ${!a.can_receive_direct_dispatch ? ' · <span class="badge badge-judicial">Somente referência — inércia judicial</span>' : ""}
                    </div>
                    ${channelText ? `<div class="item-meta">${escapeHtml(channelText)}</div>` : ""}
                  </li>
                `;
              })
              .join("")}
          </ul>`
        : `<p class="empty-state">Nenhuma autoridade vinculada diretamente.</p>`;

    const orgsHtml =
      dossier.community_orgs && dossier.community_orgs.length > 0
        ? `<ul class="item-list">
            ${dossier.community_orgs
              .map(
                (org) => `
              <li class="item-row">
                <div class="item-head">
                  <strong>${escapeHtml(org.name)}</strong>
                  <span class="badge ${org.verification_status === "verified" ? "badge-success" : "badge-muted"}">
                    ${org.verification_status === "verified" ? "Verificada" : escapeHtml(org.verification_status)}
                  </span>
                </div>
                <div class="item-meta">Tipo: ${escapeHtml(ORG_TYPE_LABELS[org.org_type] || org.org_type)}</div>
              </li>
            `
              )
              .join("")}
          </ul>`
        : `<p class="empty-state">Nenhuma organização popular cadastrada neste território.</p>`;

    const plainGuide = isPlainGuideActive();
    const signalsHtml =
      dossier.signals && dossier.signals.length > 0
        ? `<ul class="item-list">
            ${dossier.signals
              .map(
                (sig) => {
                  const displaySummary =
                    plainGuide && sig.small_cell_suppressed
                      ? PLAIN_SMALL_CELL_SUMMARY
                      : sig.summary;
                  return `
              <li class="item-row item-row--interactive">
                <button type="button" class="item-row-btn js-open-signal" data-signal-id="${escapeHtml(sig.id)}">
                  <div class="item-head">
                    <strong class="mono">${escapeHtml(sig.protocol_code)}</strong>
                    <span class="badge ${tierBadgeClass(sig.trust_tier)}">${escapeHtml(TIER_LABELS[sig.trust_tier] || sig.trust_tier)}</span>
                  </div>
                  <div class="u-mt-xs">${escapeHtml(displaySummary)}</div>
                  <div class="item-meta">
                    ${escapeHtml(formatAlgedonicPriority(sig.algedonic_score))} · Estágio ${escapeHtml(sig.current_escalation_stage)} · Corroborações: ${escapeHtml(sig.citizen_corroborations)} cidadãos / ${escapeHtml(sig.org_corroborations)} OSCs
                  </div>
                </button>
              </li>
            `;
                }
              )
              .join("")}
          </ul>`
        : `<p class="empty-state empty-state--epistemic">${escapeHtml(sigTerm.Nenhum)} ${escapeHtml(sigTerm.singular)} ${escapeHtml(sigTerm.comunitario)} ${escapeHtml(sigTerm.registrado)} neste território ainda.</p>`;

    const provenanceHtml = provFailed
      ? `<p class="error-state-msg">Falha ao consultar a proveniência oficial neste momento.</p>`
      : provenance
      ? (() => {
          const provStatusLabel = {
            ingested: "Ingerido",
            measured_zero: "Zero medido (sem penalidade)",
            inapplicable: "Não aplicável",
            entity_omission_verified: "Omissão verificada",
            connector_pending: "Não auditado",
            source_unavailable: "Fonte indisponível"
          };
          const provStatusClass = {
            ingested: "badge-success",
            measured_zero: "badge-primary",
            inapplicable: "badge-muted",
            entity_omission_verified: "badge-danger",
            connector_pending: "badge-muted",
            source_unavailable: "badge-gold"
          };
          const axesRows = (provenance.axes_summary || [])
            .map(
              (ax) => `
              <li class="item-row">
                <div class="item-head">
                  <strong>${escapeHtml(ax.axis_label)}</strong>
                  <span class="badge ${ax.entity_omissions_verified > 0 ? "badge-danger" : ax.ingested > 0 || ax.measured_zero > 0 ? "badge-success" : "badge-muted"}">
                    ${escapeHtml(ax.ingested)} ingeridas${ax.measured_zero > 0 ? ` · ${escapeHtml(ax.measured_zero)} zero medido` : ""}${ax.inapplicable > 0 ? ` · ${escapeHtml(ax.inapplicable)} não aplicável` : ""}${ax.entity_omissions_verified > 0 ? ` · ${escapeHtml(ax.entity_omissions_verified)} omissões` : ""}${ax.pending_connectors > 0 ? ` · ${escapeHtml(ax.pending_connectors)} pendentes` : ""}
                  </span>
                </div>
              </li>`
            )
            .join("");
          const sourcesList = Array.isArray(provenance.sources) ? provenance.sources : [];
          return `
            <div class="chip-list" style="margin-bottom:0.5rem;">
              <span class="badge badge-success">Ingeridas: ${escapeHtml(provenance.ingested_sources)}</span>
              <span class="badge badge-primary">Zero medido (sem penalidade): ${escapeHtml(provenance.measured_zero_sources ?? 0)}</span>
              <span class="badge badge-muted">Não aplicável: ${escapeHtml(provenance.inapplicable_sources ?? 0)}</span>
              <span class="badge ${provenance.entity_omissions_verified > 0 ? "badge-danger" : "badge-muted"}">Omissões verificadas: ${escapeHtml(provenance.entity_omissions_verified)}</span>
              <span class="badge badge-muted">Pendentes (não penalizam nota): ${escapeHtml(provenance.pending_connectors)}</span>
              ${provenance.unavailable_sources > 0 ? `<span class="badge badge-gold">Indisponíveis: ${escapeHtml(provenance.unavailable_sources)}</span>` : ""}
            </div>
            <ul class="item-list">${axesRows}</ul>
            ${sourcesList.length ? `<details style="margin-top:0.5rem;"><summary class="item-meta" style="cursor:pointer;">Ver fontes oficiais registradas (${escapeHtml(sourcesList.length)})</summary><div class="item-list-paginated js-dossier-sources-list" style="margin-top:0.4rem;"></div></details>` : ""}
          `;
        })()
      : `<p class="empty-state">Proveniência oficial ainda não carregada para este município.</p>`;

    const repOi = territoryRep?.official_outcome_index || null;
    const repLoad = territoryRep?.structural_load || null;
    const repBlind = repOi?.epistemic_blind_spot || null;
    const repD1 = territoryRep?.disclosure_level1 || null;
    const repData = territoryRep?.reputation || null;
    const ppmToPctStr = (ppm) =>
      ppm !== null && ppm !== undefined ? `${(Number(ppm) / 10000).toFixed(1)}%` : "—";

    let decodedCue = null;
    if (repD1?.packed_byte !== undefined && repD1?.packed_byte !== null) {
      try {
        decodedCue = decodeLevel1PackedByte(repD1.packed_byte);
      } catch {
        decodedCue = null;
      }
    }

    const repAlertsHtml = (() => {
      const pills = [];
      if (repD1?.vital_alert) {
        pills.push(`<span class="badge badge-danger">Alerta Vital Crítico</span>`);
      }
      if (repD1?.opacity_alert) {
        pills.push(
          `<span class="badge badge-danger">Opacidade Verificada${repOi?.opacity_penalty_pct ? ` (-${escapeHtml(repOi.opacity_penalty_pct)} p.p.)` : ""}</span>`
        );
      }
      if (repD1?.blind_spot_warning) {
        pills.push(
          `<span class="badge badge-gold">${plainGuide ? "Área com risco de subnotificação" : "Ponto Cego Epistêmico"}</span>`
        );
      }
      if (!pills.length) {
        if (!repOi || Number(repOi.audited_metrics_count || 0) === 0) {
          pills.push(
            `<span class="badge badge-muted">Arquivo em formação (0 métricas oficiais auditadas — ausência ≠ aprovação)</span>`
          );
        } else {
          pills.push(`<span class="badge badge-success">Sem Alerta Vital ou Opacidade</span>`);
        }
      }
      return pills.join(" ");
    })();

    const repMengLabel = plainGuide
      ? repBlind?.meng_abs_bias_ppm == null
        ? "Risco de subnotificação: sem relatos suficientes (0 sinais)"
        : `Risco de subnotificação: -${escapeHtml(ppmToPctStr(repBlind.meng_abs_bias_ppm))}`
      : repBlind?.meng_abs_bias_ppm == null
        ? "Viés Meng: não estimável (0 sinais)"
        : `Viés Meng: -${escapeHtml(ppmToPctStr(repBlind.meng_abs_bias_ppm))}`;

    const level1DossierHtml = repD1
      ? `
        <section class="level1-cue-panel" aria-label="${plainGuide ? "Resumo rápido do território" : "Nível 1 — Leitura Rápida do Território (<=10 bits/s)"}">
          <div class="level1-cue-header">
            <strong>${plainGuide ? "Resumo em 1 Olhar" : "Nível 1 · 1 Olhar (&le;10 bits/s)"}</strong>
            <span class="badge badge-muted">
              ${
                decodedCue
                  ? plainGuide
                    ? `Leitura rápida · ${escapeHtml(decodedCue.regime)} · Gargalo ${escapeHtml(decodedCue.binding_axis)}`
                    : `8 bits/cue · ${escapeHtml(decodedCue.regime)} · Eixo ${escapeHtml(decodedCue.binding_axis)}`
                  : plainGuide
                    ? "Leitura imediata"
                    : "Decisão Síncrona"
              }
            </span>
          </div>
          <div class="level1-cue-grid">
            <div class="level1-cue-item">
              <span class="level1-cue-label">${plainGuide ? "Situação Atual" : "Regime / Veredicto"}</span>
              <strong class="level1-cue-value">
                <span class="badge ${repData ? verdictBadgeClass(repData.verdict) : "badge-muted"}">${escapeHtml(repD1.regime_label || repData?.verdict_label || "Em apuração")}</span>
              </strong>
            </div>
            <div class="level1-cue-item">
              <span class="level1-cue-label">${plainGuide ? "Pior Gargalo Real" : "Eixo Limitante"}</span>
              <strong class="level1-cue-value">${escapeHtml(repD1.binding_axis || repOi?.binding_axis || "Sem gargalo ativo")}</strong>
            </div>
            <div class="level1-cue-item">
              <span class="level1-cue-label">Alerta Vital / Opacidade</span>
              <div class="level1-cue-value">${repAlertsHtml}</div>
            </div>
            <div class="level1-cue-item">
              <span class="level1-cue-label">${plainGuide ? "Cobertura de Dados Oficiais" : "Cobertura Codd"}</span>
              <strong class="level1-cue-value">${escapeHtml(repD1.codd_coverage_label || "Não auditado")}</strong>
            </div>
          </div>
        </section>
      `
      : "";

    const blindSpotDossierHtml =
      repBlind && repBlind.warning
        ? `
        <div class="eca-banner" style="margin-bottom:0.85rem;" role="note">
          <h3 style="margin:0 0 0.25rem;">${escapeHtml(repBlind.label || "Alerta de Ponto Cego Epistêmico")}</h3>
          <p style="margin:0 0 0.35rem;">${escapeHtml(repBlind.detail)}</p>
          <div class="chip-list" style="margin:0;">
            <span class="badge badge-danger">Vulnerabilidade oficial: ${escapeHtml(repBlind.official_vulnerability_markers)}</span>
            <span class="badge badge-gold">Sinais cívicos: ${escapeHtml(repBlind.signals_count)}</span>
            <span class="badge badge-muted">Piso estrutural ≥ ${escapeHtml(repBlind.structural_vulnerability_lower_bound ?? repBlind.chao2_total_lower_bound)} (${escapeHtml(repBlind.estimator_kind || "marcadores oficiais")}) · ${repMengLabel}</span>
          </div>
        </div>
      `
        : "";

    const fmtIdebAnchorBasis = (basis) => {
      switch (basis) {
        case "inep_municipal_target":
          return "Meta municipal INEP";
        case "pne_meta_7_national":
          return "PNE Meta 7 nacional";
        case "mixed_municipal_and_pne_meta_7":
          return "Mista municipal + PNE";
        default:
          return basis || "";
      }
    };

    const leontiefDossierHtml = repOi
      ? (() => {
          const ind = repOi.indicators || {};
          const worstLoa = ind.worst_loa_function || null;
          const solvency = repOi.fiscal_solvency || null;
          const lowStab = Array.isArray(ind.low_stability_flags) ? ind.low_stability_flags : [];
          const truncated = Array.isArray(repOi.truncated_sources) ? repOi.truncated_sources : [];
          const overlapped = Array.isArray(repOi.tied_or_overlapping_axes)
            ? repOi.tied_or_overlapping_axes
            : [];
          const breached = Array.isArray(repOi.independently_breached_axes)
            ? repOi.independently_breached_axes
            : [];
          const anchorLabel = fmtIdebAnchorBasis(ind.ideb_anchor_basis);
          return `
        <div class="section-block">
          <h3>${
            plainGuide
              ? `Pior Gargalo Real &amp; Capacidade da Rede <button type="button" class="glossary-btn" data-glossary-term="piso-leontief" aria-label="Explicar Pior Gargalo Real (Dobra Leontief)">?</button>`
              : "Superfícies Não-Compensáveis (Dobra Leontief) &amp; Carga Estrutural"
          }</h3>
          <div class="chip-list" style="margin-top:0;margin-bottom:0.35rem;">
            <span class="badge ${outcomeBadgeClass(repOi)}">${escapeHtml(repOi.verdict_label)}</span>
            <span class="badge badge-muted">${plainGuide ? "Dados oficiais:" : "Codd:"} ${escapeHtml(repOi.audited_metrics_count ?? 0)} auditada(s) · ${escapeHtml(repOi.not_audited_sources_count ?? 0)} pendente(s)</span>
            ${repOi.critical_vital_alert ? `<span class="badge badge-danger">${plainGuide ? "Alerta Crítico de Vida e Saúde" : formatMathHtml("Alerta Vital Crítico (S_vital)")}</span>` : ""}
            ${repOi.opacity_alert ? `<span class="badge badge-danger">Alerta de Opacidade (-${escapeHtml(repOi.opacity_penalty_pct)} p.p.)</span>` : ""}
            ${repOi.binding_axis_inconclusive ? `<span class="badge badge-gold">${plainGuide ? "Gargalo principal em empate" : "Eixo limitante inconclusivo"} (${escapeHtml(overlapped.join(", ") || "sobreposição")})</span>` : ""}
            ${breached.length ? `<span class="badge badge-danger">Pisos violados: ${escapeHtml(breached.join(", "))}</span>` : ""}
            ${anchorLabel ? `<span class="badge badge-muted">Âncora IDEB: ${escapeHtml(anchorLabel)}</span>` : ""}
            ${ind.loa_budget_basis === "dca_committed" ? `<span class="badge badge-gold">Pago / Empenhado (base DCA — LOA indisponível)</span>` : ""}
            ${truncated.length ? `<span class="badge badge-danger">Fonte(s) truncada(s): ${escapeHtml(truncated.join(", "))}</span>` : ""}
            ${
              repLoad
                ? `<span class="badge ${loadBadgeClass(repLoad.level)}">${escapeHtml(repLoad.label)} · ${
                    plainGuide
                      ? `Falta de estrutura ${escapeHtml(ppmToPctStr(repLoad.v_struct_ppm))} × falha de atendimento ${escapeHtml(ppmToPctStr(repLoad.v_op_ppm))}`
                      : formatMathHtml(`v_struct ${ppmToPctStr(repLoad.v_struct_ppm)} × v_op ${ppmToPctStr(repLoad.v_op_ppm)}`)
                  }</span>`
                : ""
            }
          </div>
          <div class="item-meta u-text-muted" style="margin-bottom:0.5rem;">
            Taxa descritiva (não comparativa): <strong>${repOi.final_score_pct !== null && repOi.final_score_pct !== undefined ? `${escapeHtml(repOi.final_score_pct)}%` : "Não auditado"}</strong>
            ${ind.population_total != null ? ` · Pop.: ${escapeHtml(formatNumber(ind.population_total))}` : ""}
            ${ind.live_births_n != null ? ` · Nascidos vivos: ${escapeHtml(formatNumber(ind.live_births_n))}` : ""}
            ${` · Equipamentos CNES/Escolas: ${escapeHtml(formatNumber(ind.cnes_facilities_n ?? 0))}/${escapeHtml(formatNumber(ind.school_facilities_n ?? 0))}`}
          </div>
          <div class="axis-list">
            ${renderAxisBar(plainGuide ? "Vida e Saúde (Mortalidade, Saneamento & Postos)" : "Eixo Vital (S_vital · Mortalidade, Saneamento & CNES)", repOi.s_vital_pct, repOi.binding_axis === "vital", "Não auditado")}
            ${renderAxisBar(plainGuide ? "Educação e Memória (IDEB, Alfabetização & Escolas)" : "Eixo Epistêmico (S_epi · IDEB, Alfabetização & Escolas)", repOi.s_epi_pct, repOi.binding_axis === "epistemic", "Não auditado")}
            ${renderAxisBar(plainGuide ? "Governo e Contas (Orçamento, Contratos & Cultura)" : "Eixo Governança (S_gov · LOA, PNCP & Cultura pós-opacidade)", repOi.s_gov_pct, repOi.binding_axis === "governance", "Não auditado")}
            ${
              ind.official_provenance_coverage_pct != null
                ? `<div class="item-meta" style="margin-top:0.25rem;">Proveniência Oficial (eixo epistêmico de cobertura — não altera nota escolar): <strong>${escapeHtml(formatNumber(ind.official_provenance_coverage_pct))}%</strong></div>`
                : ""
            }
          </div>
          ${
            worstLoa
              ? `<p class="item-meta" style="margin-top:0.35rem;">
                  Pior função LOA (${escapeHtml(worstLoa.code)}): <strong>${escapeHtml(worstLoa.execution_pct)}%</strong> ·
                  ${escapeHtml(worstLoa.budget_share_pct)}% da dotação (${worstLoa.is_material ? "material ≥ 5%" : "rubrica residual < 5% — não penaliza piso material"})
                </p>`
              : ""
          }
          ${
            lowStab.length
              ? `<p class="item-meta" style="margin-top:0.3rem;">
                  <span class="badge badge-gold">Baixa estabilidade estatística: ${escapeHtml(lowStab.join(", "))}</span>
                </p>`
              : ""
          }
          ${
            solvency &&
            (solvency.capag_grade ||
              solvency.constitutional_transfers_to_rcl_pct != null ||
              solvency.discretionary_amendments_to_rcl_pct != null ||
              solvency.emendas_pix_to_rcl_pct != null ||
              solvency.transfers_plus_amendments_to_rcl_pct != null ||
              solvency.rgf_personnel_expense_rcl_pct != null ||
              solvency.rgf_dcl_rcl_pct != null)
              ? `<div class="chip-list" style="margin-top:0.35rem;">
                  <span class="badge badge-primary">Nota CAPAG (${escapeHtml(solvency.capag_scale_kind || "ordinal")}): ${escapeHtml(solvency.capag_grade || "N/D")}</span>
                  ${solvency.capag_ind2_savings != null ? `<span class="badge badge-muted">Poupança Corrente: ${escapeHtml(formatNumber(solvency.capag_ind2_savings))}</span>` : ""}
                  ${solvency.capag_ind3_liquidity != null ? `<span class="badge badge-muted">Liquidez: ${escapeHtml(formatNumber(solvency.capag_ind3_liquidity))}</span>` : ""}
                  ${solvency.rgf_personnel_expense_rcl_pct != null ? `<span class="badge ${Number(solvency.rgf_personnel_expense_rcl_pct) >= 54 ? "badge-danger" : Number(solvency.rgf_personnel_expense_rcl_pct) >= 48.6 ? "badge-gold" : "badge-muted"}">RGF Pessoal/RCL: ${escapeHtml(formatNumber(solvency.rgf_personnel_expense_rcl_pct))}%</span>` : ""}
                  ${solvency.rgf_dcl_rcl_pct != null ? `<span class="badge ${Number(solvency.rgf_dcl_rcl_pct) >= 120 ? "badge-danger" : Number(solvency.rgf_dcl_rcl_pct) >= 108 ? "badge-gold" : "badge-muted"}">RGF DCL/RCL: ${escapeHtml(formatNumber(solvency.rgf_dcl_rcl_pct))}%</span>` : ""}
                  ${solvency.constitutional_transfers_to_rcl_pct != null ? `<span class="badge badge-muted">Transf. Constitucionais (FPM/FUNDEB)/RCL: ${escapeHtml(formatNumber(solvency.constitutional_transfers_to_rcl_pct))}% <button type="button" class="glossary-btn" data-glossary-term="federalismo-fiscal" aria-label="Explicar transferência constitucional vs emenda">?</button></span>` : ""}
                  ${solvency.discretionary_amendments_to_rcl_pct != null ? `<span class="badge badge-muted">Emendas Discricionárias/RCL: ${escapeHtml(formatNumber(solvency.discretionary_amendments_to_rcl_pct))}%</span>` : ""}
                  ${solvency.emendas_pix_to_rcl_pct != null ? `<span class="badge badge-muted">Emendas Pix/RCL: ${escapeHtml(formatNumber(solvency.emendas_pix_to_rcl_pct))}%</span>` : ""}
                  ${solvency.soft_budget_dependency_alert ? `<span class="badge badge-gold">Alerta: dependência orçamentária discricionária (DEC-040(b))</span>` : ""}
                </div>`
              : ""
          }
          ${repLoad?.explanation ? `<p class="item-meta" style="margin-top:0.4rem;">${escapeHtml(repLoad.explanation)}</p>` : ""}
          ${
            repOi.territorial_equity
              ? (() => {
                  const eq = repOi.territorial_equity;
                  return `<div class="chip-list" style="margin-top:0.45rem;" aria-label="Equidade territorial e representatividade (descritivo — fora de ranking)">
                    <span class="badge badge-primary">Equidade &amp; Representatividade (descritivo — fora de ranking)</span>
                    ${eq.adh_idhm != null ? `<span class="badge badge-muted">IDHM: ${escapeHtml(formatNumber(eq.adh_idhm))}</span>` : ""}
                    ${eq.adh_gini != null ? `<span class="badge ${Number(eq.adh_gini) >= 0.55 ? "badge-gold" : "badge-muted"}">Gini: ${escapeHtml(formatNumber(eq.adh_gini))}</span>` : ""}
                    ${eq.quilombola_population_n != null ? `<span class="badge badge-muted">Pop. Quilombola: ${escapeHtml(formatNumber(eq.quilombola_population_n))}</span>` : ""}
                    ${eq.indigenous_population_n != null ? `<span class="badge badge-muted">Pop. Indígena: ${escapeHtml(formatNumber(eq.indigenous_population_n))}</span>` : ""}
                    ${eq.favelas_urban_communities_n != null ? `<span class="badge badge-muted">Favelas/Comunidades: ${escapeHtml(formatNumber(eq.favelas_urban_communities_n))}</span>` : ""}
                    ${eq.mte_dirty_list_employers_n != null || eq.mte_rescued_workers_n != null ? `<span class="badge ${Number(eq.mte_dirty_list_employers_n || 0) > 0 ? "badge-danger" : "badge-muted"}">Lista Suja MTE: ${escapeHtml(formatNumber(eq.mte_dirty_list_employers_n ?? 0))} emp. / ${escapeHtml(formatNumber(eq.mte_rescued_workers_n ?? 0))} resg.</span>` : ""}
                    ${eq.elected_women_pct != null ? `<span class="badge badge-muted">Eleitas TSE: ${escapeHtml(formatNumber(eq.elected_women_pct))}%</span>` : ""}
                    ${eq.elected_black_indigenous_pct != null ? `<span class="badge badge-muted">Eleitos Negros/Indígenas: ${escapeHtml(formatNumber(eq.elected_black_indigenous_pct))}%</span>` : ""}
                    ${eq.pj_donors_hhi_10000 != null ? `<span class="badge ${Number(eq.pj_donors_hhi_10000) >= 2500 ? "badge-gold" : "badge-muted"}">HHI Doadores PJ: ${escapeHtml(formatNumber(eq.pj_donors_hhi_10000))}</span>` : ""}
                  </div>`;
                })()
              : ""
          }
        </div>
      `;
        })()
      : "";

    const trajPoints = Array.isArray(trajReport?.points) ? trajReport.points : [];
    let wasmTrajDiag = null;
    if (trajPoints.length >= 2) {
      wasmTrajDiag = await wasmDiagnoseTrajectory(
        trajPoints.map((pt) => ({
          s_epi: pt.s_epi_ppm ?? null,
          s_vital: pt.absorbed ? null : (pt.s_vital_ppm ?? null),
          s_gov: pt.s_gov_ppm ?? null,
          theta_basin: pt.theta_basin_ppm ?? null,
          absorbed: Boolean(pt.absorbed),
          reserve: pt.reserve_known ? (pt.reserve_i64 ?? 0) : 0
        }))
      );
    }
    const trajectoryDossierHtml = trajPoints.length
      ? (() => {
          const span = `${trajPoints[0].valid_year}..${trajPoints[trajPoints.length - 1].valid_year}`;
          const diagBadge =
            wasmTrajDiag && wasmTrajDiag.ok
              ? `<span class="badge ${wasmTrajDiag.verified_by === "wasm" ? "badge-success" : "badge-muted"}">WASM: ${escapeHtml(wasmTrajDiag.binding_axis || "None")}${wasmTrajDiag.absorbed ? ` · Absorvido passo ${escapeHtml(wasmTrajDiag.ruinStep ?? "?")}` : ""} (${escapeHtml(wasmTrajDiag.verified_by)})</span>`
              : trajPoints.length >= 2
                ? `<span class="badge badge-danger">Erro diagnóstico WASM (${escapeHtml(wasmTrajDiag?.error || "falha no contrato ABI")})</span>`
                : `<span class="badge badge-muted">Diagnóstico longitudinal WASM requer ≥ 2 anos reais (sem teatro de 1 passo)</span>`;
          const rows = trajPoints
            .map(
              (pt) => `
              <li class="item-row">
                <div class="item-head">
                  <strong>Ano ${escapeHtml(pt.valid_year)}</strong>
                  <span class="badge ${pt.absorbed ? "badge-danger" : "badge-primary"}">${pt.absorbed ? "Absorvido" : "Ativo"}</span>
                </div>
                <div class="item-meta">
                  ${formatMathHtml("S_epi:")} ${escapeHtml(ppmToPctStr(pt.s_epi_ppm))} ·
                  ${formatMathHtml("S_vital:")} ${escapeHtml(ppmToPctStr(pt.s_vital_ppm))} ·
                  ${formatMathHtml("S_gov:")} ${escapeHtml(ppmToPctStr(pt.s_gov_ppm))} ·
                  Θ<sub>basin</sub>: ${escapeHtml(ppmToPctStr(pt.theta_basin_ppm))}${pt.theta_basin_source ? ` (${escapeHtml(pt.theta_basin_source)})` : ""} ·
                  Reserva: ${pt.reserve_known ? escapeHtml(formatNumber(pt.reserve_i64)) : "Desconhecida (Codd)"}${pt.reserve_history_years_n ? ` (${escapeHtml(pt.reserve_history_years_n)}a)` : ""}
                </div>
                <div class="item-meta">
                  Bitemporal: ex_ante ${escapeHtml(ppmToPctStr(pt.bitemporal_ex_ante_ppm))} ·
                  kairos ${escapeHtml(ppmToPctStr(pt.bitemporal_kairos_ppm))} ·
                  ex_post ${escapeHtml(ppmToPctStr(pt.bitemporal_ex_post_ppm))} ·
                  responsabilidade ${escapeHtml(ppmToPctStr(pt.bitemporal_responsibility_ppm))}
                </div>
              </li>`
            )
            .join("");
          return `
            <details class="dossier-accordion">
              <summary class="dossier-accordion-summary">
                <span>Trajetória Bitemporal Multi-Ano (Lakehouse Ouro · ${escapeHtml(span)})</span>
                <span class="dossier-accordion-meta">${diagBadge}</span>
              </summary>
              <div class="dossier-accordion-body">
                <ul class="item-list">${rows}</ul>
              </div>
            </details>
          `;
        })()
      : "";

    const amendmentsHtml = amendFailed
      ? `<p class="error-state-msg">Falha ao consultar emendas parlamentares neste momento.</p>`
      : amendments.length > 0
        ? `<ul class="item-list">
            ${amendments
              .map(
                (am) => `
              <li class="item-row">
                <div class="item-head">
                  <strong>${escapeHtml(am.parliamentarian_name)}${am.party_acronym ? ` (${escapeHtml(am.party_acronym)})` : ""}</strong>
                  <span class="badge badge-primary">${escapeHtml(formatNumber(am.allocated_brl, "brl"))} · ${escapeHtml(am.fiscal_year)}</span>
                </div>
                <div class="item-meta">${escapeHtml(am.domain_label)} · ${escapeHtml(am.source_name)}</div>
                <div>${escapeHtml(am.purpose)}</div>
              </li>
            `
              )
              .join("")}
          </ul>`
        : `<p class="empty-state">Nenhuma emenda parlamentar federal (TransfereGov/MGI) vinculada a este município na base atual.</p>`;

    card.innerHTML = `
      <div class="item-head">
        <div>
          <h2 class="card-title" style="margin-bottom:0.15rem;">${escapeHtml(t.name)}</h2>
          <p class="card-subtitle" style="margin:0;">
            Nível: ${escapeHtml(TERRITORY_LEVEL_LABELS[t.level] || formatIndicatorLabel(t.level))} ${t.ibge_code ? `· IBGE ${escapeHtml(t.ibge_code)}` : ""}
          </p>
        </div>
        <button type="button" class="btn btn-primary btn-sm js-new-signal-territory" data-territory-id="${escapeHtml(t.id)}">
          Enviar ${escapeHtml(sigTerm.singular)} aqui
        </button>
      </div>
      ${
        dossier.data_resolution_note
          ? `<div class="chip-list" style="margin:0.35rem 0 0.5rem;">
              <span class="badge badge-gold">Resolução de dados: ${escapeHtml(dossier.data_resolution_note)} <button type="button" class="glossary-btn" data-glossary-term="falacia-ecologica" aria-label="Explicar resolução territorial e falácia ecológica">?</button></span>
            </div>`
          : ""
      }

      ${level1DossierHtml}

      <div class="section-block">
        <div class="item-head">
          <h3>Indicadores Socioeconômicos &amp; Resultados (IBGE / INEP / SIM${indicatorsWindowLabel ? ` · Janela real: ${escapeHtml(indicatorsWindowLabel)}` : ""})</h3>
          ${renderMethodologyBadgeHtml("algedonic_signals", { inverseOnly: true, hasDigitalShadow: digitalShadow })}
        </div>
        ${indicatorsHtml}
      </div>

      ${blindSpotDossierHtml}
      ${leontiefDossierHtml}
      ${trajectoryDossierHtml}

      <details class="dossier-accordion">
        <summary class="dossier-accordion-summary">
          <span>Bacias e Biomas por Equipamentos Reais</span>
          <span class="dossier-accordion-meta">
            <span class="badge ${latestDossierPointLayers ? "badge-primary" : "badge-muted"}">${plainGuide ? "Contagem exata" : "Ponto-em-Polígono"}</span>
          </span>
        </summary>
        <div class="dossier-accordion-body js-dossier-point-layers-body">
          ${renderPointLayersPanelHtml(latestDossierPointLayers, { plainGuide })}
        </div>
      </details>

      <details class="dossier-accordion">
        <summary class="dossier-accordion-summary">
          <span>Série Histórica 1989 → 2017 (IBGE)</span>
          <span class="dossier-accordion-meta">
            <span class="badge ${latestDossierHistoricalBridge ? "badge-primary" : "badge-muted"}">1989–2017</span>
          </span>
        </summary>
        <div class="dossier-accordion-body js-dossier-historical-bridge-body">
          ${renderHistoricalBridgeHtml(latestDossierHistoricalBridge, { plainGuide })}
        </div>
      </details>

      <details class="dossier-accordion">
        <summary class="dossier-accordion-summary">
          <span>Proveniência Oficial dos 6 Eixos (Zero Dado Sintético)</span>
          <span class="dossier-accordion-meta">
            ${
              provenance
                ? `<span class="badge ${provenance.entity_omissions_verified > 0 ? "badge-danger" : "badge-success"}">${escapeHtml(provenance.ingested_sources)} ingeridas</span>`
                : `<span class="badge badge-muted">Auditoria</span>`
            }
          </span>
        </summary>
        <div class="dossier-accordion-body">
          ${provenanceHtml}
        </div>
      </details>

      <details class="dossier-accordion">
        <summary class="dossier-accordion-summary">
          <span>Emendas Parlamentares Reais — TransfereGov/MGI</span>
          <span class="dossier-accordion-meta">
            <span class="badge ${amendments.length > 0 ? "badge-primary" : "badge-muted"}">${escapeHtml(amendments.length)}</span>
          </span>
        </summary>
        <div class="dossier-accordion-body">
          ${amendmentsHtml}
        </div>
      </details>

      <details class="dossier-accordion">
        <summary class="dossier-accordion-summary">
          <span>Rede Pública e Comunitária</span>
          <span class="dossier-accordion-meta">
            <span class="badge ${(dossier.facilities || []).length > 0 ? "badge-primary" : "badge-muted"}">${escapeHtml((dossier.facilities || []).length)}</span>
          </span>
        </summary>
        <div class="dossier-accordion-body">
          ${facSummaryHtml}
          ${facilitiesHtml}
        </div>
      </details>

      <details class="dossier-accordion">
        <summary class="dossier-accordion-summary">
          <span>Conselho Tutelar &amp; Autoridades Responsáveis</span>
          <span class="dossier-accordion-meta">
            <span class="badge ${(dossier.authorities || []).length > 0 ? "badge-primary" : "badge-muted"}">${escapeHtml((dossier.authorities || []).length)}</span>
          </span>
        </summary>
        <div class="dossier-accordion-body">
          ${authoritiesHtml}
        </div>
      </details>

      <details class="dossier-accordion">
        <summary class="dossier-accordion-summary">
          <span>Organizações Populares Locais</span>
          <span class="dossier-accordion-meta">
            <span class="badge ${(dossier.community_orgs || []).length > 0 ? "badge-primary" : "badge-muted"}">${escapeHtml((dossier.community_orgs || []).length)}</span>
          </span>
        </summary>
        <div class="dossier-accordion-body">
          ${orgsHtml}
        </div>
      </details>

      <details class="dossier-accordion"${(dossier.signals || []).length > 0 ? " open" : ""}>
        <summary class="dossier-accordion-summary">
          <span>${escapeHtml(sigTerm.Plural)} ${escapeHtml(sigTerm.Comunitarios)} no Território</span>
          <span class="dossier-accordion-meta">
            ${Number(dossier.flagged_anomaly_count || 0) > 0 ? `<span class="badge badge-gold">${escapeHtml(dossier.flagged_anomaly_count)} anomalia(s) em quarentena</span> ` : ""}
            <span class="badge ${(dossier.signals || []).length > 0 ? "badge-accent" : "badge-muted"}">${escapeHtml((dossier.signals || []).length)}</span>
          </span>
        </summary>
        <div class="dossier-accordion-body">
          ${signalsHtml}
          <p class="item-meta" role="note" style="margin-top:0.5rem;">
            Nota de exclusão de quadro (DEC-033): ausência de relato digital não significa ausência de demanda em áreas com menor conectividade.
          </p>
        </div>
      </details>
    `;

    const facSlot = card.querySelector(".js-dossier-facilities-list");
    if (facSlot && facilitiesList.length > 0) {
      const drawFacilitiesPage = (pageNum) => {
        renderPaginatedList(facSlot, facilitiesList, {
          pageSize: 12,
          page: pageNum,
          ariaLabel: "Paginação de equipamentos públicos",
          renderItem: (f) => `
            <article class="item-row">
              <div class="item-head">
                <strong>${escapeHtml(f.name)}</strong>
                <span class="badge badge-muted">${escapeHtml(FACILITY_TYPE_LABELS[f.facility_type] || f.facility_type)} · ${escapeHtml(SPHERE_LABELS[f.managing_sphere] || f.managing_sphere)}</span>
              </div>
              ${f.address ? `<div class="item-meta">${escapeHtml(f.address)}</div>` : ""}
              <div class="btn-row" style="margin-top:0.45rem;">
                <button
                  type="button"
                  class="btn btn-secondary btn-sm js-report-facility"
                  data-territory-id="${escapeHtml(f.territory_id)}"
                  data-facility-id="${escapeHtml(f.id)}"
                  data-domain="${escapeHtml(f.policy_domain_code || "")}"
                >
                  Relatar ${escapeHtml(sigTerm.singular)} neste equipamento
                </button>
              </div>
            </article>
          `,
          onPageChange: drawFacilitiesPage
        });
      };
      drawFacilitiesPage(1);
    }

    const srcSlot = card.querySelector(".js-dossier-sources-list");
    if (srcSlot && provenance && Array.isArray(provenance.sources) && provenance.sources.length > 0) {
      const provStatusLabel = {
        ingested: "Ingerido",
        measured_zero: "Zero medido (sem penalidade)",
        inapplicable: "Não aplicável",
        entity_omission_verified: "Omissão verificada",
        connector_pending: "Não auditado",
        source_unavailable: "Fonte indisponível"
      };
      const provStatusClass = {
        ingested: "badge-success",
        measured_zero: "badge-primary",
        inapplicable: "badge-muted",
        entity_omission_verified: "badge-danger",
        connector_pending: "badge-muted",
        source_unavailable: "badge-gold"
      };
      const drawSourcesPage = (pageNum) => {
        renderPaginatedList(srcSlot, provenance.sources, {
          pageSize: 12,
          page: pageNum,
          ariaLabel: "Paginação de fontes oficiais registradas",
          renderItem: (s) => `
            <article class="item-row">
              <div class="item-head">
                <strong>Eixo ${escapeHtml(s.axis_code)} · ${escapeHtml(s.source_label)}</strong>
                <span class="badge ${provStatusClass[s.status] || "badge-muted"}">
                  ${escapeHtml(provStatusLabel[s.status] || s.status)} (${escapeHtml(s.records_count || 0)})
                </span>
              </div>
              <div class="item-meta">
                ${escapeHtml(s.detail || "")}
                ${s.payload_sha256 ? ` · SHA-256 <span class="mono">${escapeHtml(shortHash(s.payload_sha256))}</span>` : ""}
              </div>
            </article>
          `,
          onPageChange: drawSourcesPage
        });
      };
      drawSourcesPage(1);
    }

    renderCityHeroStage(dossier, provenance);
    loadCityWiki(state.activeMunicipality, dossier, provenance, territoryRep);

    card.querySelector(".js-new-signal-territory")?.addEventListener("click", (ev) => {
      const tid = ev.currentTarget.dataset.territoryId;
      nav.prefillSignalForm({ territoryId: tid });
      nav.switchTab("signal");
    });

    if (!card.dataset.facilityDelegated) {
      card.dataset.facilityDelegated = "true";
      card.addEventListener("click", (ev) => {
        const btn = ev.target?.closest?.(".js-report-facility");
        if (!btn || !card.contains(btn)) return;
        nav.prefillSignalForm({
          territoryId: btn.dataset.territoryId,
          facilityId: btn.dataset.facilityId,
          domainCode: btn.dataset.domain
        });
        nav.switchTab("signal");
      });
    }

    card.querySelectorAll(".js-open-signal").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedSignalId = btn.dataset.signalId;
        nav.switchTab("curation", { subtab: "signals" });
        nav.loadSignalDetail(state.selectedSignalId, { scrollIntoViewOnMobile: true });
      });
    });
  } catch (err) {
    if (err?.kind === "aborted") return;
    renderErrorState(card, {
      title: "Erro ao carregar dossiê territorial",
      message: err.message,
      kind: err?.kind || "",
      onRetry: () => loadTerritoryDossier(territoryId)
    });
    if (state.activeMunicipality) {
      loadCityWiki(state.activeMunicipality, null, null, null);
    }
  }
}
