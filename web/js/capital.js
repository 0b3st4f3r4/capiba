/* Capiba PWA — Capital Traceability (PNCP, QSA × TSE, Amendments) & System 3* Audit Queue */

import { $, nav, renderErrorState, renderPaginatedList, renderSkeletonRows, showToast, state } from "./state.js";
import { escapeHtml, formatBrl, formatMathHtml, formatNumber, shortHash } from "./format.js";
import { apiRequest } from "./api.js";
import { isPlainGuideActive } from "./accessibility.js";
import {
  buildS3StarAuditMessage,
  getOrCreateEligibilityPass,
  hashFileSha256,
  sha256Hex,
  signMessageHex
} from "./device-crypto.js";

const MIN_CONTRACTS_FOR_CONCENTRATION = 5;
let latestFiscalTrailState = null;

function formatPpmPct(ppm) {
  if (ppm === null || ppm === undefined || !Number.isFinite(Number(ppm))) return "—";
  return `${(Number(ppm) / 10000).toFixed(1)}%`;
}

function normalizeEdgeKind(raw) {
  const s = String(raw || "").trim();
  if (s === "DeterministicKey" || s === "deterministic_key") return "DeterministicKey";
  if (s === "StructuralAffiliation" || s === "structural_affiliation") return "StructuralAffiliation";
  if (s === "FungiblePool" || s === "fungible_pool") return "FungiblePool";
  if (s === "OpaqueGap" || s === "opaque_gap") return "OpaqueGap";
  return s || "OpaqueGap";
}

function renderClientelismBadgeHtml(clientelism, auditMode) {
  if (clientelism === null || clientelism === undefined) return "";
  const isObj = typeof clientelism === "object";
  const triggered = isObj ? Boolean(clientelism.alert ?? clientelism.clientelism_risk_alert) : Boolean(clientelism);
  if (!triggered && !isObj) return "";

  const techParts = [];
  if (auditMode && isObj) {
    if (clientelism.electoral_hhi_10000 != null) {
      techParts.push(`HHI ${formatNumber(clientelism.electoral_hhi_10000)}/10.000`);
    }
    if (clientelism.discretionary_rcl_ratio_ppm != null) {
      techParts.push(`Emendas/RCL ${formatPpmPct(clientelism.discretionary_rcl_ratio_ppm)}`);
    }
    if (clientelism.has_opaque_gap_or_s3star) {
      techParts.push("OpaqueGap/S3*");
    }
  }
  const techSuffix = techParts.length ? ` (${techParts.join(" · ")})` : "";
  if (triggered) {
    const label = auditMode
      ? `clientelism_risk_alert ativo${techSuffix}`
      : "Alerta: verba sem detalhe concentrada em área com poucos competidores";
    return `<span class="badge badge-danger">${escapeHtml(label)}</span>`;
  }
  const okLabel = auditMode
    ? `clientelism_risk_alert: sem ocorrência${techSuffix}`
    : "Sem alerta de concentração eleitoral com verba opaca";
  return `<span class="badge badge-success">${escapeHtml(okLabel)}</span>`;
}

function renderRegulatoryInertiaBadgesHtml(inertia, auditMode) {
  if (!inertia) return "";
  const isObj = typeof inertia === "object";
  const gateTriggered = isObj
    ? Boolean(inertia.parallel_gate_triggered || inertia.regulatory_inertia_active)
    : Boolean(inertia);
  const tariffStress = isObj && Boolean(inertia.tariff_hike_under_stress_flag);
  const badges = [];

  if (gateTriggered) {
    const tech =
      auditMode && isObj
        ? ` (Gate S1→S2/S3: ${inertia.regulator_s3_divergences ?? 0} div. S3* · SLA máx. ${inertia.max_response_sla_days ?? 0}d${inertia.protelatory_response_ppm != null ? ` · protelatórias ${formatPpmPct(inertia.protelatory_response_ppm)}` : ""}${inertia.fine_collection_ppm != null ? ` · multas cobradas ${formatPpmPct(inertia.fine_collection_ppm)}` : ""})`
        : "";
    badges.push(
      `<span class="badge badge-danger">${escapeHtml(
        auditMode
          ? `Inércia regulatória ativa${tech}`
          : "Órgão regulador sem resposta no prazo — encaminhado direto aos órgãos de controle"
      )}</span>`
    );
  } else if (isObj) {
    const tech = auditMode
      ? ` (${inertia.regulator_s3_divergences ?? 0} div. S3* · SLA máx. ${inertia.max_response_sla_days ?? 0}d)`
      : "";
    badges.push(
      `<span class="badge badge-primary">${escapeHtml(
        auditMode ? `Inércia regulatória: normal${tech}` : "Reguladora respondendo dentro do prazo"
      )}</span>`
    );
  }

  if (tariffStress) {
    badges.push(
      `<span class="badge badge-danger">${escapeHtml(
        auditMode
          ? "tariff_hike_under_stress_flag: reajuste tarifário sob estresse"
          : "Aumento de tarifa durante crise no serviço"
      )}</span>`
    );
  }
  return badges.join(" ");
}

function renderFiscalFlowTrailBanner(trailState) {
  const bannerEl = $("#capital-fiscal-trail-banner");
  if (!bannerEl) return;
  if (!trailState) {
    bannerEl.hidden = true;
    bannerEl.innerHTML = "";
    return;
  }

  const auditMode = !isPlainGuideActive();
  const edges = Array.isArray(trailState.fiscalFlowEdges) ? trailState.fiscalFlowEdges : [];
  const summary = trailState.fiscalFlowSummary || null;
  const deterministicEdges = edges.filter((e) => normalizeEdgeKind(e.edge_kind) === "DeterministicKey");
  const nonCausalEdges = edges.filter((e) => normalizeEdgeKind(e.edge_kind) !== "DeterministicKey");
  const fungibleOrOpaqueEdges = nonCausalEdges.filter((e) => {
    const k = normalizeEdgeKind(e.edge_kind);
    return k === "FungiblePool" || k === "OpaqueGap";
  });
  const structuralEdges = nonCausalEdges.filter(
    (e) => normalizeEdgeKind(e.edge_kind) === "StructuralAffiliation"
  );

  const detCount = summary?.deterministic_edges ?? deterministicEdges.length;
  const nonCausalCount =
    summary != null
      ? Number(summary.fungible_pool_edges || 0) + Number(summary.opaque_gap_edges || 0)
      : fungibleOrOpaqueEdges.length;

  const detCents =
    summary?.deterministic_weight_cents != null
      ? Number(summary.deterministic_weight_cents)
      : deterministicEdges.reduce((acc, e) => acc + Math.max(0, Number(e.weight_cents || 0)), 0);

  const clientelismBadge = renderClientelismBadgeHtml(trailState.clientelismAlert, auditMode);
  const inertiaBadges = renderRegulatoryInertiaBadgesHtml(trailState.regulatoryInertia, auditMode);

  const renderEdgeRow = (e, isDeterministic) => {
    const kind = normalizeEdgeKind(e.edge_kind);
    const kindBadge = auditMode
      ? `<span class="badge ${isDeterministic ? "badge-primary" : "badge-gold"}">${escapeHtml(kind)}</span>`
      : `<span class="badge ${isDeterministic ? "badge-primary" : "badge-muted"}">${isDeterministic ? "Vínculo direto" : "Verba geral / sem vínculo direto"}</span>`;
    const amountHtml = isDeterministic
      ? ` · <strong>${escapeHtml(formatBrl(Number(e.weight_cents || 0) / 100))}</strong>`
      : "";
    const techLine = auditMode
      ? `<div class="item-meta mono">ID: ${escapeHtml(e.id || "—")}${e.contract_id ? ` · contrato: ${escapeHtml(e.contract_id)}` : ""}${e.cnpj_root_8 ? ` · raiz8: ${escapeHtml(e.cnpj_root_8)}` : ""}${e.evidence_ref ? ` · ref: ${escapeHtml(e.evidence_ref)}` : ""}</div>`
      : "";
    return `
      <li class="item-row">
        <div class="item-head">
          <strong>${escapeHtml(e.source_node_id || e.source_node_type || "Origem")} &rarr; ${escapeHtml(e.target_node_id || e.target_node_type || "Destino")}</strong>
          ${kindBadge}
        </div>
        <div class="item-meta">
          ${escapeHtml(e.source_name || "Fonte oficial")} (${escapeHtml(e.fiscal_year || "—")})${amountHtml}
        </div>
        ${techLine}
      </li>
    `;
  };

  bannerEl.hidden = false;
  bannerEl.innerHTML = `
    <div class="item-head">
      <div>
        <strong>${escapeHtml(
          auditMode
            ? "Trilha Fiscal Epistêmica (fiscal_flow_edges) & Alertas de Captura"
            : "De onde vem o dinheiro e o que tem ligação direta comprovada"
        )}</strong>
        <p class="item-meta u-m-0">
          ${escapeHtml(
            auditMode
              ? "Separação normativa entre arestas causais somáveis (DeterministicKey) e contexto orçamentário fungível/opaco (FungiblePool / OpaqueGap)."
              : "Separamos o que tem ligação direta comprovada com um contrato daquilo que é verba geral do orçamento, para evitar conclusões erradas."
          )}
        </p>
      </div>
      <div class="chip-list u-m-0">
        ${clientelismBadge}
        ${inertiaBadges}
      </div>
    </div>

    ${
      auditMode && summary
        ? `<div class="chip-list u-mt-xs">
            <span class="badge badge-primary">Total somável (DeterministicKey): ${escapeHtml(formatBrl(detCents / 100))}</span>
            <span class="badge badge-muted">hub_capture_ratio: ${escapeHtml(formatPpmPct(summary.hub_capture_ratio_ppm))}</span>
            ${summary.top_hub_node_key ? `<span class="badge badge-muted mono">top_hub: ${escapeHtml(summary.top_hub_node_key)}</span>` : ""}
          </div>`
        : ""
    }

    <div class="fiscal-trail-grid">
      <section class="fiscal-trail-card fiscal-trail-card--deterministic" aria-label="Vínculo Direto Comprovado">
        <div class="item-head">
          <strong>${escapeHtml(auditMode ? "Vínculo Direto Comprovado (DeterministicKey)" : "Vínculo Direto Comprovado")}</strong>
          <span class="badge badge-primary">${escapeHtml(detCount)} registro(s)${detCents > 0 ? ` · ${escapeHtml(formatBrl(detCents / 100))}` : ""}</span>
        </div>
        <p class="item-meta u-mt-xs">
          ${escapeHtml(
            auditMode
              ? "Arestas com chave determinística verificada (únicas autorizadas a somar valores e disparar divergência)."
              : "Recursos ligados diretamente a um contrato ou empresa específica por documento oficial."
          )}
        </p>
        ${
          deterministicEdges.length
            ? `<ul class="item-list u-mt-xs">${deterministicEdges.slice(0, 8).map((e) => renderEdgeRow(e, true)).join("")}</ul>`
            : `<p class="empty-state">Nenhum fluxo com vínculo direto comprovado ingerido para este recorte ainda.</p>`
        }
      </section>

      <section class="fiscal-trail-card fiscal-trail-card--noncausal" aria-label="Verba Geral / Sem Vínculo Causal Direto">
        <div class="item-head">
          <strong>${escapeHtml(auditMode ? "Verba Geral / Sem Vínculo Causal Direto (FungiblePool / OpaqueGap)" : "Verba Geral / Sem Vínculo Causal Direto")}</strong>
          <span class="badge badge-gold">${escapeHtml(nonCausalCount)} verba(s) geral(is)${structuralEdges.length ? ` · ${escapeHtml(structuralEdges.length)} vínculo(s) societário(s)` : ""}</span>
        </div>
        <p class="item-meta u-mt-xs">
          ${escapeHtml(
            auditMode
              ? "FPM/FUNDEB/LOA fungível ou transferências opacas sem plano de ação (nunca somadas a contratos)."
              : "Dinheiro do caixa geral (como FPM/FUNDEB) ou repasse sem plano detalhado. Não comprova ligação direta com um contrato."
          )}
        </p>
        ${
          nonCausalEdges.length
            ? `<ul class="item-list u-mt-xs">${nonCausalEdges.slice(0, 8).map((e) => renderEdgeRow(e, false)).join("")}</ul>`
            : `<p class="empty-state">Nenhuma verba geral ou repasse sem vínculo direto listado neste recorte.</p>`
        }
      </section>
    </div>
  `;
}

function isPncpDisbursementUnknown(c) {
  return (
    c?.paid_disbursement_state === "unknown_source_omitted" ||
    (c?.paid_disbursement_state !== "measured" &&
      Number(c?.paid_value_brl || 0) === 0 &&
      /pncp/i.test(String(c?.source_name || "")))
  );
}

function formatPaidDisbursementHtml(c, compact = false) {
  if (isPncpDisbursementUnknown(c)) {
    return `<strong>Desembolso não informado pela fonte</strong>`;
  }
  return compact
    ? `Pago: <strong>${escapeHtml(formatBrl(c.paid_value_brl))}</strong> (${escapeHtml(c.paid_pct)}%)`
    : `Pago: <strong>${escapeHtml(formatBrl(c.paid_value_brl))}</strong> (${escapeHtml(formatNumber(c.paid_pct, "%"))})`;
}

function parseMoneyToCentsBigInt(c) {
  if (!c || typeof c !== "object") return 0n;
  if (c.total_value_cents !== undefined && c.total_value_cents !== null) {
    if (typeof c.total_value_cents === "bigint") {
      return c.total_value_cents > 0n ? c.total_value_cents : 0n;
    }
    if (typeof c.total_value_cents === "number") {
      return Number.isSafeInteger(c.total_value_cents) && c.total_value_cents > 0
        ? BigInt(c.total_value_cents)
        : 0n;
    }
    if (typeof c.total_value_cents === "string") {
      const s = c.total_value_cents.trim();
      if (/^\d+$/.test(s)) {
        const parsed = BigInt(s);
        return parsed > 0n ? parsed : 0n;
      }
    }
    return 0n;
  }

  const rawBrl = c.total_value_brl;
  if (rawBrl === undefined || rawBrl === null) return 0n;
  if (typeof rawBrl === "number") {
    if (!Number.isFinite(rawBrl) || rawBrl <= 0) return 0n;
    const [whole, frac = ""] = rawBrl.toFixed(2).split(".");
    if (!/^\d+$/.test(whole)) return 0n;
    const cents = BigInt(whole) * 100n + BigInt(frac.padEnd(2, "0").slice(0, 2));
    return cents > 0n ? cents : 0n;
  }
  if (typeof rawBrl === "string") {
    const cleaned = rawBrl.trim().replace(/^R\$\s*/i, "");
    if (!cleaned) return 0n;
    let whole = "";
    let frac = "00";
    if (/^\d+(?:\.\d{1,2})?$/.test(cleaned)) {
      const parts = cleaned.split(".");
      whole = parts[0];
      frac = (parts[1] || "").padEnd(2, "0");
    } else if (/^\d{1,3}(?:\.\d{3})+(?:,\d{1,2})?$/.test(cleaned) || /^\d+,\d{1,2}$/.test(cleaned)) {
      const parts = cleaned.split(",");
      whole = parts[0].replace(/\./g, "");
      frac = (parts[1] || "").padEnd(2, "0");
    } else {
      return 0n;
    }
    const cents = BigInt(whole) * 100n + BigInt(frac);
    return cents > 0n ? cents : 0n;
  }
  return 0n;
}

export function computeConcentrationShares(contracts) {
  const list = Array.isArray(contracts) ? contracts : [];
  const values = list
    .map((c) => parseMoneyToCentsBigInt(c))
    .filter((v) => v > 0n)
    .sort((a, b) => (b > a ? 1 : b < a ? -1 : 0));

  const n_total = list.length;
  const omitted_count = n_total - values.length;

  if (values.length < MIN_CONTRACTS_FOR_CONCENTRATION) {
    return {
      sufficient: false,
      n_contracts: values.length,
      n_total,
      omitted_count,
      c1_ppm: null,
      c3_ppm: null
    };
  }
  const total = values.reduce((acc, v) => acc + v, 0n);
  if (total <= 0n) {
    return {
      sufficient: false,
      n_contracts: 0,
      n_total,
      omitted_count: n_total,
      c1_ppm: null,
      c3_ppm: null
    };
  }
  const c1_ppm = Number((values[0] * 1_000_000n) / total);
  const c3_sum = values.slice(0, 3).reduce((acc, v) => acc + v, 0n);
  const c3_ppm = Number((c3_sum * 1_000_000n) / total);
  return {
    sufficient: true,
    n_contracts: values.length,
    n_total,
    omitted_count,
    c1_ppm,
    c3_ppm
  };
}

function formatS3ThresholdBasis(basis) {
  switch (basis) {
    case "loa_0_5pct_clamped":
      return "0,5% LOA";
    case "ibge_population_band":
      return "Faixa populacional IBGE";
    case "national_default_500k":
      return "Padrão nacional";
    case "explicit_min_value_cents":
      return "Filtro explícito";
    default:
      return basis || "Padrão nacional";
  }
}

async function hashTextSha256(text) {
  const bytes = new TextEncoder().encode(String(text || ""));
  if (typeof globalThis !== "undefined" && globalThis.crypto?.subtle?.digest) {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return sha256Hex(bytes);
}

export function switchCapitalSubtab(tabName) {
  state.activeCapitalTab = tabName;
  document.querySelectorAll(".js-capital-subtab").forEach((btn) => {
    const active = btn.dataset.capitalTab === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  ["contracts", "qsa", "amendments", "loa", "equivocations"].forEach((key) => {
    const panel = $(`#capital-panel-${key}`);
    if (panel) panel.hidden = key !== tabName;
  });
}

function formatTailQuantileValue(val, fmtFn, suppressedText, isProvisional) {
  if (val === null || val === undefined) {
    return `<span class="badge badge-muted">${escapeHtml(suppressedText)}</span>`;
  }
  const provNote = isProvisional ? " (provisório)" : "";
  return `<strong>${escapeHtml(fmtFn(val))}</strong>${escapeHtml(provNote)}`;
}

function renderTailQuantilesHtml(tq, byYear = []) {
  if (!tq) return "";
  const isProv = Boolean(tq.is_provisional);
  const nVal = Number(tq.contracts_count ?? 0);
  const provBadge = isProv
    ? `<span class="badge badge-danger">Amostra provisória / truncada (${escapeHtml(tq.reference_year)} · n=${escapeHtml(nVal)}) — caudas sujeitas a viés MNAR</span>`
    : `<span class="badge badge-primary">Safra fechada ${escapeHtml(tq.reference_year)} · n=${escapeHtml(nVal)} contrato(s)</span>`;
  const otherYears = Array.isArray(byYear)
    ? byYear.filter((y) => y && y.reference_year !== tq.reference_year)
    : [];
  const otherYearsNote = otherYears.length
    ? `<div class="item-meta">Outros exercícios no indicador: ${otherYears
        .map(
          (y) =>
            `${escapeHtml(y.reference_year)} (${y.is_provisional ? "provisório/truncado" : "fechado"}, n=${escapeHtml(y.contracts_count ?? 0)}, mediana ${y.contracts_value_median_brl != null ? escapeHtml(formatBrl(y.contracts_value_median_brl)) : "N/A"})`
        )
        .join(" · ")}</div>`
    : "";

  return `
    <div class="item-row" style="margin-bottom:0.6rem;border-left:3px solid var(--primary);">
      <div class="item-head">
        <strong>Distribuição e Cauda de Contratos (fora do índice composto)</strong>
        ${provBadge}
      </div>
      <div class="item-meta">
        Mediana: ${formatTailQuantileValue(tq.contracts_value_median_brl, formatBrl, "Indisponível", isProv)} ·
        P90: ${formatTailQuantileValue(tq.contracts_value_p90_brl, formatBrl, "Suprimido (n < 10 ou truncado)", isProv)} ·
        P99: ${formatTailQuantileValue(tq.contracts_value_p99_brl, formatBrl, "Suprimido (n < 100 ou truncado)", isProv)} ·
        Maior fatia: ${formatTailQuantileValue(tq.contracts_max_share_pct, (v) => `${Number(v).toFixed(1)}%`, "Suprimido (n < 5 ou truncado)", isProv)}
      </div>
      ${otherYearsNote}
    </div>
  `;
}

export async function loadCapitalTraceability() {
  const contractsEl = $("#capital-panel-contracts");
  const qsaEl = $("#capital-panel-qsa");
  const amendEl = $("#capital-panel-amendments");
  const loaEl = $("#capital-panel-loa");
  const equivEl = $("#capital-panel-equivocations");
  if (!contractsEl || !qsaEl || !amendEl) return;

  const munId = state.activeMunicipality?.id || "";
  const qs = munId ? `?territory_id=${encodeURIComponent(munId)}` : "";
  const contractsQs = qs ? `${qs}&include_quantiles=true` : "?include_quantiles=true";

  renderSkeletonRows(contractsEl, 3);
  renderSkeletonRows(qsaEl, 2);
  renderSkeletonRows(amendEl, 2);
  if (loaEl) renderSkeletonRows(loaEl, 2);
  if (equivEl) renderSkeletonRows(equivEl, 2);

  const [contractsRes, qsaRes, amendRes, provRes, loaRes, equivRes, repRes] = await Promise.allSettled([
    apiRequest(`/api/capital/contracts${contractsQs}`),
    apiRequest(`/api/capital/qsa-alerts${qs}`),
    apiRequest(`/api/capital/amendments${qs}`),
    munId ? apiRequest(`/api/territories/${encodeURIComponent(munId)}/provenance`) : Promise.resolve(null),
    apiRequest(`/api/capital/loa${qs}`),
    apiRequest(`/api/capital/equivocations${qs}`),
    munId ? apiRequest(`/api/reputation/territory/${encodeURIComponent(munId)}`) : Promise.resolve(null)
  ]);

  const contractsPayload = contractsRes.status === "fulfilled" ? contractsRes.value : null;
  const contractsOk =
    contractsRes.status === "fulfilled" &&
    (Array.isArray(contractsPayload) || Array.isArray(contractsPayload?.contracts));
  const qsaOk = qsaRes.status === "fulfilled" && Array.isArray(qsaRes.value);
  const amendOk = amendRes.status === "fulfilled" && Array.isArray(amendRes.value);
  const loaOk = loaRes.status === "fulfilled" && Array.isArray(loaRes.value);
  const equivOk = equivRes.status === "fulfilled" && Array.isArray(equivRes.value);
  const prov = provRes.status === "fulfilled" ? provRes.value : null;
  const pncpProv = Array.isArray(prov?.sources)
    ? prov.sources.find(
        (s) =>
          s.source_code === "pncp_contracts" ||
          s.source_code === "pncp_contratos" ||
          s.source_code === "pncp"
      )
    : null;

  const contracts = contractsOk
    ? Array.isArray(contractsPayload)
      ? contractsPayload
      : contractsPayload.contracts
    : [];
  const tailQuantiles =
    (!Array.isArray(contractsPayload) && contractsPayload?.tail_quantiles) ||
    contracts.find((c) => c?.tail_quantiles)?.tail_quantiles ||
    null;
  const tailQuantilesByYear =
    !Array.isArray(contractsPayload) && Array.isArray(contractsPayload?.tail_quantiles_by_year)
      ? contractsPayload.tail_quantiles_by_year
      : [];
  const qsaAlerts = qsaOk ? qsaRes.value : [];
  const amendments = amendOk ? amendRes.value : [];
  const loaItems = loaOk ? loaRes.value : [];
  const equivItems = equivOk ? equivRes.value : [];
  const territoryRep = repRes.status === "fulfilled" ? repRes.value : null;

  const fiscalFlowEdges = Array.isArray(contractsPayload?.fiscal_flow_edges)
    ? contractsPayload.fiscal_flow_edges
    : Array.isArray(contractsPayload?.fiscal_flow?.edges)
      ? contractsPayload.fiscal_flow.edges
      : [];
  const fiscalFlowSummary =
    (!Array.isArray(contractsPayload) &&
      (contractsPayload?.fiscal_flow_summary || contractsPayload?.fiscal_flow?.summary)) ||
    null;
  const clientelismAlert =
    (!Array.isArray(contractsPayload) &&
      (contractsPayload?.clientelism_risk_alert ?? contractsPayload?.clientelism_risk)) ??
    territoryRep?.clientelism_risk_alert ??
    qsaAlerts.find((a) => a?.clientelism_risk_alert !== undefined)?.clientelism_risk_alert ??
    null;
  const regulatoryInertia =
    (!Array.isArray(contractsPayload) &&
      (contractsPayload?.regulatory_inertia ?? contractsPayload?.regulatory_inertia_metrics)) ??
    territoryRep?.regulatory_inertia ??
    territoryRep?.related?.regulatory_inertia ??
    null;

  latestFiscalTrailState = {
    munId,
    fiscalFlowEdges,
    fiscalFlowSummary,
    clientelismAlert,
    regulatoryInertia
  };
  renderFiscalFlowTrailBanner(latestFiscalTrailState);

  if ($("#cap-count-contracts")) $("#cap-count-contracts").textContent = contractsOk ? String(contracts.length) : "!";
  if ($("#cap-count-qsa")) $("#cap-count-qsa").textContent = qsaOk ? String(qsaAlerts.length) : "!";
  if ($("#cap-count-amendments")) $("#cap-count-amendments").textContent = amendOk ? String(amendments.length) : "!";
  if ($("#cap-count-loa")) $("#cap-count-loa").textContent = loaOk ? String(loaItems.length) : "!";
  if ($("#cap-count-equivocations")) $("#cap-count-equivocations").textContent = equivOk ? String(equivItems.length) : "!";

  if (!contractsOk) {
    renderErrorState(contractsEl, {
      title: "Falha ao carregar contratos PNCP",
      message: contractsRes.reason?.message || "Erro de rede ou servidor.",
      kind: contractsRes.reason?.kind || "",
      onRetry: loadCapitalTraceability
    });
  } else {
    const shares = computeConcentrationShares(contracts);
    const omittedBadge =
      shares.omitted_count > 0
        ? `<span class="badge badge-gold">${escapeHtml(shares.omitted_count)}/${escapeHtml(shares.n_total)} contrato(s) com valor inválido omitido(s) de C1/C3</span>`
        : "";
    const provBadges = pncpProv
      ? `<span class="badge badge-muted">PNCP proveniência: ${escapeHtml(pncpProv.status)}</span>${
          pncpProv.is_truncated
            ? `<span class="badge badge-danger">Amostra PNCP truncada (${escapeHtml(pncpProv.records_count ?? contracts.length)}${pncpProv.source_total_records ? `/${escapeHtml(pncpProv.source_total_records)}` : ""}) — C1/C3 parciais</span>`
            : ""
        }`
      : "";
    const tailQuantilesHtml = renderTailQuantilesHtml(tailQuantiles, tailQuantilesByYear);
    const concentrationHtml = contracts.length
      ? `<div class="chip-list" style="margin-bottom:0.55rem;">
          ${
            shares.sufficient
              ? `<span class="badge badge-primary">Concentração C1: ${escapeHtml((shares.c1_ppm / 10000).toFixed(1))}%</span>
                 <span class="badge badge-gold">C3 (top 3): ${escapeHtml((shares.c3_ppm / 10000).toFixed(1))}%</span>
                 <span class="badge badge-muted">Amostra: n=${escapeHtml(shares.n_contracts)} contratos PNCP</span>`
              : `<span class="badge badge-muted">Concentração C1/C3 omitida (n=${escapeHtml(shares.n_contracts)} &lt; 5 contratos PNCP — amostra insuficiente)</span>`
          }
          ${omittedBadge}
          ${provBadges}
        </div>`
      : pncpProv
        ? `<div class="chip-list" style="margin-bottom:0.55rem;">${provBadges}</div>`
        : "";
    if (!contracts.length) {
      contractsEl.innerHTML = `${tailQuantilesHtml}<p class="empty-state empty-state--epistemic">Nenhum contrato PNCP real ingerido para esta cidade ainda (política Zero Dado Sintético).</p>`;
    } else {
      contractsEl.innerHTML = `${tailQuantilesHtml}${concentrationHtml}<div class="item-list-paginated js-cap-contracts-slot"></div>`;
      const slotEl = contractsEl.querySelector(".js-cap-contracts-slot");
      const drawContractsPage = (pageNum) => {
        renderPaginatedList(slotEl, contracts, {
          pageSize: 20,
          page: pageNum,
          ariaLabel: "Paginação de contratos PNCP",
          renderItem: (c) => `
            <article class="item-row">
              <div class="item-head">
                <strong>${escapeHtml(c.contract_number)} · ${escapeHtml(c.contractor_name)}</strong>
                <span>
                  ${
                    c.s3star_reopened
                      ? `<span class="badge badge-danger">S3* reaberta</span>`
                      : ""
                  }
                  <span class="badge ${c.facility_linkage_status === "linked" ? "badge-primary" : "badge-muted"}">
                    ${c.facility_linkage_status === "linked" ? "Equipamento vinculado" : "Sem equipamento vinculado"}
                  </span>
                  <span class="badge ${c.capital_divergence_alert ? "badge-danger" : "badge-primary"}">${escapeHtml(c.observability_label || c.status)}</span>
                </span>
              </div>
              <div class="item-meta">${escapeHtml(c.object_summary)}</div>
              <div class="item-meta">
                CNPJ: <span class="mono">${escapeHtml(c.contractor_cnpj)}</span> · Órgão: ${escapeHtml(c.authority_name)} ·
                Total: <strong>${escapeHtml(formatBrl(c.total_value_brl))}</strong> · ${formatPaidDisbursementHtml(c, false)}
              </div>
              ${
                c.s3star_reopened && Array.isArray(c.s3star_reopen_reasons) && c.s3star_reopen_reasons.length
                  ? `<div class="item-meta">${escapeHtml(c.s3star_reopen_reasons.join(" "))}</div>`
                  : ""
              }
              <div class="item-meta">Fonte: ${escapeHtml(c.source_name)} · Vigência: ${escapeHtml(c.start_date)}${c.end_date ? ` até ${escapeHtml(c.end_date)}` : ""}</div>
            </article>
          `,
          onPageChange: drawContractsPage
        });
      };
      drawContractsPage(1);
    }
  }

  if (!qsaOk) {
    renderErrorState(qsaEl, {
      title: "Falha ao carregar alertas societários QSA × TSE",
      message: qsaRes.reason?.message || "Erro de rede ou servidor.",
      kind: qsaRes.reason?.kind || "",
      onRetry: loadCapitalTraceability
    });
  } else {
    qsaEl.innerHTML = qsaAlerts.length
      ? `<ul class="item-list">
        ${qsaAlerts
          .map((a) => {
            const isHomonymy = a.alert_kind === "potential_mandate_homonymy_review";
            return `
              <li class="item-row">
                <div class="item-head">
                  <strong>${escapeHtml(a.partner_name)}</strong>
                  <span class="badge ${isHomonymy ? "badge-gold" : "badge-danger"}">
                    ${isHomonymy ? "Homonímia QSA × TSE (verificar documento)" : "Sócio compartilhado em 2+ contratadas"}
                  </span>
                </div>
                <div class="item-meta">${escapeHtml(a.detail)}</div>
                <div class="item-meta">
                  Severidade: <strong>${escapeHtml(a.severity)}</strong> ·
                  Contratadas: ${escapeHtml((a.contractor_ids || []).join(", "))} ·
                  Hash sócio: <span class="mono">${escapeHtml(shortHash(a.partner_doc_hash))}</span>
                </div>
              </li>
            `;
          })
          .join("")}
      </ul>`
      : `<p class="empty-state empty-state--epistemic">Nenhum alerta QSA (sócio compartilhado ou homonímia TSE) detectado nos contratos reais desta cidade.</p>`;
  }

  if (!amendOk) {
    renderErrorState(amendEl, {
      title: "Falha ao carregar emendas parlamentares",
      message: amendRes.reason?.message || "Erro de rede ou servidor.",
      kind: amendRes.reason?.kind || "",
      onRetry: loadCapitalTraceability
    });
  } else if (!amendments.length) {
    amendEl.innerHTML = `<p class="empty-state empty-state--epistemic">Nenhuma emenda parlamentar (TransfereGov/MGI) ingerida para esta cidade ainda.</p>`;
  } else {
    amendEl.innerHTML = `<div class="item-list-paginated js-cap-amendments-slot"></div>`;
    const slotEl = amendEl.querySelector(".js-cap-amendments-slot");
    const drawAmendmentsPage = (pageNum) => {
      renderPaginatedList(slotEl, amendments, {
        pageSize: 20,
        page: pageNum,
        ariaLabel: "Paginação de emendas parlamentares",
        renderItem: (em) => `
          <article class="item-row">
            <div class="item-head">
              <strong>${escapeHtml(em.parliamentarian_name)}${em.party_acronym ? ` (${escapeHtml(em.party_acronym)})` : ""}</strong>
              <span class="badge badge-primary">${escapeHtml(em.domain_label || em.policy_domain_code)} · ${escapeHtml(em.fiscal_year)}</span>
            </div>
            <div class="item-meta">${escapeHtml(em.purpose)}</div>
            <div class="item-meta">
              Empenhado/Alocado: <strong>${escapeHtml(formatBrl(em.allocated_brl))}</strong> ·
              ${em.paid_brl === null || em.paid_brl === undefined || (Number(em.paid_brl || 0) === 0 && /transferegov/i.test(String(em.source_name || ""))) ? `<strong>Desembolso não informado pela fonte</strong>` : `Pago: <strong>${escapeHtml(formatBrl(em.paid_brl))}</strong>`} ·
              Fonte: ${escapeHtml(em.source_name)}
            </div>
          </article>
        `,
        onPageChange: drawAmendmentsPage
      });
    };
    drawAmendmentsPage(1);
  }

  if (loaEl) {
    if (!loaOk) {
      renderErrorState(loaEl, {
        title: "Falha ao carregar execução LOA",
        message: loaRes.reason?.message || "Erro de rede ou servidor.",
        kind: loaRes.reason?.kind || "",
        onRetry: loadCapitalTraceability
      });
    } else if (!loaItems.length) {
      loaEl.innerHTML = `<p class="empty-state empty-state--epistemic">Nenhuma rubrica de execução orçamentária (LOA/DCA) ingerida para este território ainda.</p>`;
    } else {
      loaEl.innerHTML = `<div class="item-list-paginated js-cap-loa-slot"></div>`;
      const slotEl = loaEl.querySelector(".js-cap-loa-slot");
      const drawLoaPage = (pageNum) => {
        renderPaginatedList(slotEl, loaItems, {
          pageSize: 20,
          page: pageNum,
          ariaLabel: "Paginação da execução LOA",
          renderItem: (row) => {
            const execPct = row.execution_pct != null ? Number(row.execution_pct).toFixed(1) : "—";
            const basisBadge =
              row.budget_basis === "dca_committed"
                ? `<span class="badge badge-gold">Base DCA (Empenhado)</span>`
                : `<span class="badge badge-primary">LOA Autorizado</span>`;
            return `
              <article class="item-row">
                <div class="item-head">
                  <strong>${escapeHtml(row.domain_label || row.policy_domain_code)} · Função ${escapeHtml(row.loa_function_code)} (${escapeHtml(row.fiscal_year)})</strong>
                  <span class="chip-list u-m-0">
                    ${basisBadge}
                    <span class="badge ${Number(row.execution_pct) < 50 ? "badge-danger" : "badge-success"}">${escapeHtml(execPct)}%</span>
                  </span>
                </div>
                <div class="item-meta">
                  Território: ${escapeHtml(row.territory_name || row.territory_id)} ·
                  Autorizado: <strong>${escapeHtml(formatBrl(row.authorized_brl))}</strong> ·
                  Pago: <strong>${escapeHtml(formatBrl(row.paid_brl))}</strong>
                </div>
                <div class="item-meta">Fonte: ${escapeHtml(row.source_name)}${row.reference_period ? ` · Período: ${escapeHtml(row.reference_period)}` : ""}</div>
              </article>
            `;
          },
          onPageChange: drawLoaPage
        });
      };
      drawLoaPage(1);
    }
  }

  if (equivEl) {
    if (!equivOk) {
      renderErrorState(equivEl, {
        title: "Falha ao carregar certificados de equivocação",
        message: equivRes.reason?.message || "Erro de rede ou servidor.",
        kind: equivRes.reason?.kind || "",
        onRetry: loadCapitalTraceability
      });
    } else if (!equivItems.length) {
      equivEl.innerHTML = `<p class="empty-state empty-state--epistemic">Nenhum certificado de equivocação emitido neste território (ausência de contradição detectada nas fontes atuais).</p>`;
    } else {
      equivEl.innerHTML = `<div class="item-list-paginated js-cap-equiv-slot"></div>`;
      const slotEl = equivEl.querySelector(".js-cap-equiv-slot");
      const drawEquivPage = (pageNum) => {
        renderPaginatedList(slotEl, equivItems, {
          pageSize: 20,
          page: pageNum,
          ariaLabel: "Paginação de certificados de equivocação",
          renderItem: (eq) => `
            <article class="item-row">
              <div class="item-head">
                <strong>${escapeHtml(eq.entity_type)} · <span class="mono">${escapeHtml(eq.entity_id)}</span></strong>
                <span class="badge badge-danger">Equivocação S3*</span>
              </div>
              <div class="item-meta">
                Alegação A: <span class="mono">${escapeHtml(eq.claim_a_ref)}</span> ×
                Alegação B: <span class="mono">${escapeHtml(eq.claim_b_ref)}</span>
              </div>
              <div class="item-meta">
                SHA-256: <span class="mono">${escapeHtml(shortHash(eq.payload_sha256))}</span> ·
                Emitido em: ${escapeHtml(eq.created_at)}
              </div>
            </article>
          `,
          onPageChange: drawEquivPage
        });
      };
      drawEquivPage(1);
    }
  }
}

export async function loadSilentHighValueAuditQueue() {
  const listEl = $("#s3star-silent-list");
  if (!listEl) return;
  listEl.innerHTML = `<li class="empty-state">${formatMathHtml("Carregando fila proativa Sistema 3*…")}</li>`;
  try {
    const activeTid = state.activeMunicipality?.id || "";
    const munQ = activeTid
      ? `&territory_id=${encodeURIComponent(activeTid)}`
      : "";
    const [silentRes, diagRes] = await Promise.allSettled([
      apiRequest(`/api/audit/silent-high-value?limit=10${munQ}`),
      apiRequest("/api/lakehouse/diagnostics")
    ]);
    if (silentRes.status !== "fulfilled") {
      throw silentRes.reason;
    }
    const items = silentRes.value;
    const diag = diagRes.status === "fulfilled" ? diagRes.value : null;

    const diagCardHtml = (() => {
      if (!diag) return "";
      const spotChecks = Array.isArray(diag.spot_checks) ? diag.spot_checks : [];
      const scopedSpots = activeTid
        ? spotChecks.filter((s) => s.territory_id === activeTid)
        : spotChecks;
      const splits = Array.isArray(diag.splitting_clusters) ? diag.splitting_clusters : [];
      const scopedSplits = activeTid
        ? splits.filter((cl) => cl.territory_id === activeTid)
        : splits;
      const bunch = diag.threshold_bunching || null;
      const localBunch =
        activeTid && Array.isArray(bunch?.territorial_bunching)
          ? bunch.territorial_bunching.find((tb) => tb.territory_id === activeTid) || null
          : null;
      const scopeBunchAlert = activeTid
        ? Boolean(localBunch?.bunching_alert)
        : Boolean(bunch?.bunching_alert);
      const brier = diag.s3star_brier || null;
      const ratePct = ((Number(diag.spot_check_rate_ppm ?? 50_000)) / 10_000).toFixed(1);
      const multWarn = bunch?.multiplicity_warning
        ? ` · multiplicidade (${escapeHtml(bunch.alerted_territories_n ?? 0)}/${escapeHtml(bunch.quorum_territories_n ?? 0)} municípios em alerta)`
        : "";
      const bunchStr = bunch
        ? bunch.just_below_share_ppm != null
          ? `${(Number(bunch.just_below_share_ppm) / 10_000).toFixed(1)}% abaixo na banda [80%..120%] (${bunch.just_below_n}/${bunch.evaluated_band_n})${bunch.single_entity_concentration_warning ? " · 1 único fornecedor" : ""}${multWarn}`
          : `Quórum Codd insuficiente na banda [80%..120%] (${bunch.evaluated_band_n}/${bunch.min_quorum})${multWarn}`
        : "Indisponível";
      const localBunchSuffix = activeTid
        ? localBunch
          ? ` · Local (${escapeHtml(activeTid)}): ${(Number(localBunch.just_below_share_ppm) / 10_000).toFixed(1)}% abaixo (${localBunch.just_below_n}/${localBunch.evaluated_band_n})`
          : ` · Local: sem quórum Codd (n < ${bunch?.min_quorum ?? 20})`
        : "";
      const fmtBrierPct = (ppm) => `${(Number(ppm ?? 0) / 10_000).toFixed(1)}%`;
      const spotsSampleHtml = scopedSpots.length
        ? `<div class="item-meta" style="margin-top:0.25rem;">${formatMathHtml("Amostra Spot-Checks S3*:")} ${scopedSpots
            .slice(0, 3)
            .map(
              (sp) =>
                `${escapeHtml(sp.contract_id)} (${escapeHtml(formatBrl(Number(sp.total_value_cents || 0) / 100))} &lt; ${escapeHtml(formatBrl(Number(sp.silence_threshold_cents || 0) / 100))})`
            )
            .join(" · ")}</div>`
        : "";
      const spotCheckNote = brier?.spot_check_brier_ppm != null
        ? ` · BS spot-check=${escapeHtml(fmtBrierPct(brier.spot_check_brier_ppm))}`
        : brier?.spot_check_zero_event_upper_ppm != null
          ? ` · BS spot-check suprimido (zero-eventos · teto 95% <= ${escapeHtml(fmtBrierPct(brier.spot_check_zero_event_upper_ppm))})`
          : brier?.spot_check_low_sample_warning
            ? " · BS spot-check suprimido (amostra < 10)"
            : "";
      const brierNat = brier
        ? `${escapeHtml(brier.positive_n ?? 0)} irregularidade(s) em ${escapeHtml(brier.sample_n ?? 0)} vistoria(s) · ${escapeHtml(brier.spot_check_n ?? 0)} spot-checks / ${escapeHtml(brier.targeted_n ?? 0)} direcionadas · ${brier.beats_climatology ? "supera climatologia" : "não supera climatologia"}${spotCheckNote}`
        : "";
      const brierStr = brier
        ? `${brierNat} · BS=${escapeHtml(fmtBrierPct(brier.brier_ppm))} · REL=${escapeHtml(fmtBrierPct(brier.reliability_ppm))} · RES=${escapeHtml(fmtBrierPct(brier.resolution_ppm))} · UNC=${escapeHtml(fmtBrierPct(brier.uncertainty_ppm))}${brier.binary_alert_regime ? " · regime binário ex-ante" : ""}${brier.low_sample_warning ? " · amostra < 10" : ""}${brier.spot_check_low_sample_warning ? " · spot-check n < 10" : ""}${brier.spot_check_reconstructed_ex_post ? " · reconstruído ex-post" : ""}${brier.verification_bias_warning ? " · viés de seleção direcionada" : ""}${brier.lookahead_excluded_n > 0 ? ` · ${escapeHtml(brier.lookahead_excluded_n)} excluída(s) pós-vistoria` : ""}`
        : "Sem vistorias S3* concluídas para Murphy Brier";
      const splitsListHtml = scopedSplits.length
        ? `<div class="item-meta" style="margin-top:0.25rem;">Fracionamento (Lei 14.133): ${scopedSplits
            .slice(0, 3)
            .map(
              (cl) =>
                `${escapeHtml(cl.contractor_cnpj)} (${escapeHtml(cl.policy_domain_code)}/${escapeHtml(cl.fiscal_year)}: ${escapeHtml(cl.below_threshold_contracts_n)} contratos = ${escapeHtml(formatBrl(Number(cl.cumulative_value_cents) / 100))})`
            )
            .join(" · ")}</div>`
        : "";
      return `
        <li class="item-row" style="border-left:3px solid var(--primary);">
          <div class="item-head">
            <strong>${formatMathHtml(`Diagnósticos Ouro S3* (Lakehouse · Época ${diag.epoch_key})`)}</strong>
            <span class="badge ${scopeBunchAlert || scopedSplits.length ? "badge-danger" : "badge-primary"}">
              Spot-checks ${escapeHtml(ratePct)}%: ${escapeHtml(scopedSpots.length)} no escopo (${escapeHtml(spotChecks.length)} total)
            </span>
          </div>
          <div class="item-meta">
            ${formatMathHtml("Bunching S3* (global):")} <strong>${escapeHtml(bunchStr)}</strong>${localBunchSuffix} ·
            Clusters de fracionamento: <strong>${escapeHtml(scopedSplits.length)}</strong> (${escapeHtml(splits.length)} total)
          </div>
          <div class="item-meta">${formatMathHtml("Murphy Brier S3* (global):")} ${formatMathHtml(brierStr)}</div>
          ${spotsSampleHtml}
          ${splitsListHtml}
        </li>
      `;
    })();

    if (!items.length) {
      const contracts = await apiRequest(`/api/capital/contracts?limit=1${munQ}`);
      const hasContracts = Array.isArray(contracts) && contracts.length > 0;
      const emptyMsg = hasContracts
        ? `<li class="empty-state">${formatMathHtml("Os contratos ingeridos acima do limiar S3* neste escopo já possuem relatos ou vistorias registradas.")}</li>`
        : `<li class="empty-state empty-state--epistemic">Nenhum contrato PNCP ingerido para este escopo ainda (ausência de arquivo ≠ conformidade).</li>`;
      listEl.innerHTML = `${diagCardHtml}${emptyMsg}`;
      return;
    }

    listEl.innerHTML = diagCardHtml + items
      .map((c, idx) => {
        const thresholdBrl =
          c.applied_silence_threshold_cents != null
            ? formatBrl(Number(c.applied_silence_threshold_cents) / 100)
            : "R$ 500.000,00";
        const basisLabel = formatS3ThresholdBasis(c.threshold_basis);
        return `
        <li class="item-row" data-s3-card="${escapeHtml(c.id)}">
          <div class="item-head">
            <strong>${escapeHtml(c.contract_number)} · ${escapeHtml(c.contractor_name)}</strong>
            <span>
              ${c.s3star_reopened ? `<span class="badge badge-danger">Reaberta S3*</span>` : ""}
              <span class="badge badge-gold">${escapeHtml(c.observability_label)}</span>
            </span>
          </div>
          <div class="item-meta">
            CNPJ ${escapeHtml(c.contractor_cnpj)} · Órgão: ${escapeHtml(c.authority_name)} ·
            ${formatPaidDisbursementHtml(c, true)} ·
            ${formatMathHtml("Limiar S3*:")} <strong>${escapeHtml(thresholdBrl)}</strong> (${escapeHtml(basisLabel)}) · ${escapeHtml(c.field_audits_count ?? 0)} vistoria(s)
          </div>
          ${
            c.s3star_reopened && Array.isArray(c.s3star_reopen_reasons) && c.s3star_reopen_reasons.length
              ? `<div class="item-meta">${escapeHtml(c.s3star_reopen_reasons.join(" "))}</div>`
              : ""
          }
          <details class="dossier-accordion" style="margin-top:0.5rem;">
            <summary class="dossier-accordion-summary">
              <span>${formatMathHtml("Assinar Vistoria Cidadã Sistema 3* (Quórum 2 testemunhas independentes (1º relato já registra em apuração) · Zero PII)")}</span>
              <span class="badge badge-primary">Ed25519 Efêmero</span>
            </summary>
            <div class="dossier-accordion-body">
              ${
                !state.citizen
                  ? `<div class="auth-inline-bar" style="margin-bottom:0.5rem;">
                      <span>Entre com seu <strong>CPF único</strong> para emitir passe territorial e assinar vistoria 3*.</span>
                      <button type="button" class="btn btn-primary btn-sm js-s3-login">Entrar com CPF</button>
                    </div>`
                  : `<p class="item-meta" style="margin:0 0 0.45rem;">Sessão cidadã ativa: <strong>${escapeHtml(state.citizen.display_name)}</strong>. A evidência é transformada em hash SHA-256 localmente (arquivo nunca enviado).</p>`
              }
              <div class="form-grid">
                <div class="field">
                  <label for="s3-finding-${idx}">Resultado da vistoria em campo *</label>
                  <select id="s3-finding-${idx}" class="js-s3-finding">
                    <option value="regular_verified">Execução regular verificada em campo</option>
                    <option value="irregularity_found">Irregularidade material / divergência em campo</option>
                    <option value="access_denied">Acesso negado à fiscalização</option>
                  </select>
                </div>
                <div class="field">
                  <label for="s3-summary-${idx}">Relato de campo (mín. 10 caracteres, zero PII) *</label>
                  <input type="text" id="s3-summary-${idx}" class="js-s3-summary" placeholder="Ex.: Equipamento visitado na data atual apresenta divergência na entrega prevista em contrato.">
                </div>
                <div class="field">
                  <label for="s3-file-${idx}">Arquivo de evidência local (foto/PDF/ata — apenas SHA-256 local)</label>
                  <input type="file" id="s3-file-${idx}" class="js-s3-file">
                  <label class="item-meta" style="display:flex;align-items:center;gap:0.4rem;margin-top:0.4rem;cursor:pointer;">
                    <input type="checkbox" id="s3-no-file-${idx}" class="js-s3-no-file">
                    <span>Sem arquivo físico (usar SHA-256 local do relato assinado)</span>
                  </label>
                  <span class="field-hint mono js-s3-hash-preview">Nenhum arquivo selecionado (arquivo permanece apenas no seu dispositivo).</span>
                </div>
              </div>
              <div class="btn-row" style="margin-top:0.55rem;">
                <button
                  type="button"
                  class="btn btn-primary btn-sm js-s3-submit"
                  data-contract-id="${escapeHtml(c.id)}"
                  data-territory-id="${escapeHtml(c.territory_id)}"
                >
                  Assinar e Enviar Vistoria 3*
                </button>
              </div>
              <div class="receipt-box js-s3-feedback" hidden style="margin-top:0.55rem;"></div>
            </div>
          </details>
        </li>
      `;
      })
      .join("");

    listEl.querySelectorAll(".js-s3-login").forEach((btn) => {
      btn.addEventListener("click", () => nav.openAuthDrawer("login"));
    });

    listEl.querySelectorAll("[data-s3-card]").forEach((cardEl) => {
      const fileInput = cardEl.querySelector(".js-s3-file");
      const noFileCheckbox = cardEl.querySelector(".js-s3-no-file");
      const summaryInput = cardEl.querySelector(".js-s3-summary");
      const findingSelect = cardEl.querySelector(".js-s3-finding");
      const hashPreview = cardEl.querySelector(".js-s3-hash-preview");
      const submitBtn = cardEl.querySelector(".js-s3-submit");
      let computedHash = "";

      const updateNoFilePreview = async () => {
        if (!noFileCheckbox?.checked || fileInput?.files?.[0]) return;
        const summary = (summaryInput?.value || "").trim();
        if (summary.length < 10) {
          computedHash = "";
          if (hashPreview) {
            hashPreview.textContent = "Digite o relato (mín. 10 caracteres) para gerar SHA-256 local do relato assinado.";
          }
          return;
        }
        const finding = findingSelect?.value || "regular_verified";
        const contractId = submitBtn?.dataset.contractId || "";
        const territoryId = submitBtn?.dataset.territoryId || "";
        computedHash = await hashTextSha256(`${territoryId}|${contractId}|${finding}|${summary}`);
        if (hashPreview) {
          hashPreview.textContent = `SHA-256 local do relato assinado: ${computedHash}`;
        }
      };

      fileInput?.addEventListener("change", async (ev) => {
        const file = ev.target.files?.[0];
        if (!file) {
          computedHash = "";
          if (noFileCheckbox?.checked) {
            await updateNoFilePreview();
          } else if (hashPreview) {
            hashPreview.textContent = "Nenhum arquivo selecionado (arquivo permanece apenas no seu dispositivo).";
          }
          return;
        }
        try {
          computedHash = await hashFileSha256(file);
          if (hashPreview) {
            hashPreview.textContent = `SHA-256 local (${file.name}): ${computedHash}`;
          }
        } catch (err) {
          computedHash = "";
          if (hashPreview) hashPreview.textContent = `Erro SHA-256: ${err.message}`;
        }
      });

      noFileCheckbox?.addEventListener("change", async () => {
        if (noFileCheckbox.checked && !fileInput?.files?.[0]) {
          await updateNoFilePreview();
        } else if (!fileInput?.files?.[0]) {
          computedHash = "";
          if (hashPreview) {
            hashPreview.textContent = "Nenhum arquivo selecionado (arquivo permanece apenas no seu dispositivo).";
          }
        }
      });
      summaryInput?.addEventListener("input", () => {
        if (noFileCheckbox?.checked && !fileInput?.files?.[0]) {
          void updateNoFilePreview();
        }
      });
      findingSelect?.addEventListener("change", () => {
        if (noFileCheckbox?.checked && !fileInput?.files?.[0]) {
          void updateNoFilePreview();
        }
      });

      submitBtn?.addEventListener("click", async () => {
        if (!state.citizen) {
          showToast("Entre com seu CPF único para assinar vistoria Sistema 3*.");
          nav.openAuthDrawer("login");
          return;
        }
        const finding = findingSelect?.value || "regular_verified";
        const summary = (summaryInput?.value || "").trim();
        if (summary.length < 10) {
          showToast("Descreva o relato da vistoria com pelo menos 10 caracteres (zero PII).");
          return;
        }
        const contractId = submitBtn.dataset.contractId;
        const territoryId = submitBtn.dataset.territoryId;
        const file = fileInput?.files?.[0];
        const noFileChecked = Boolean(noFileCheckbox?.checked);
        let evidenceHash = "";
        if (file) {
          evidenceHash = computedHash || (await hashFileSha256(file));
        } else if (noFileChecked) {
          evidenceHash = await hashTextSha256(`${territoryId}|${contractId}|${finding}|${summary}`);
          computedHash = evidenceHash;
          if (hashPreview) {
            hashPreview.textContent = `SHA-256 local do relato assinado: ${evidenceHash}`;
          }
        }
        if (!evidenceHash) {
          showToast("Selecione um arquivo local ou marque 'Sem arquivo físico' para gerar o SHA-256 do relato.");
          return;
        }
        computedHash = evidenceHash;
        submitBtn.disabled = true;
        try {
          const eligibilityPass = await getOrCreateEligibilityPass(territoryId, apiRequest);
          const msg = buildS3StarAuditMessage(
            territoryId,
            contractId,
            null,
            finding,
            summary,
            computedHash
          );
          const signed = await signMessageHex(territoryId, msg, {
            eligibilityPass,
            apiRequestFn: apiRequest
          });

          const res = await apiRequest("/api/audit/field-audits", {
            method: "POST",
            body: {
              territory_id: territoryId,
              contract_id: contractId,
              facility_id: null,
              finding_status: finding,
              summary,
              evidence_hash: computedHash,
              actor_pubkey_hex: signed.ephemeral_pubkey_hex,
              actor_signature_hex: signed.signature_hex,
              eligibility_pass: signed.eligibility_pass,
              nonce: signed.nonce
            }
          });
          const quorumCount = Number(res?.quorum_count ?? 1);
          const quorumRequired = Number(res?.quorum_required ?? 2);
          const feedbackEl = cardEl.querySelector(".js-s3-feedback");
          if (res?.sealed === false) {
            const statusMsg = `Testemunho S3* registrado (${quorumCount}/${quorumRequired} testemunhas independentes)`;
            showToast(statusMsg);
            if (feedbackEl) {
              feedbackEl.hidden = false;
              feedbackEl.className = "receipt-box js-s3-feedback";
              feedbackEl.textContent = statusMsg;
            }
          } else {
            const statusMsg = `Vistoria Sistema 3* selada por quórum (${quorumCount}/${quorumRequired}) no ledger SHA-256!`;
            showToast(statusMsg);
            await Promise.all([
              loadSilentHighValueAuditQueue(),
              nav.loadReputationRankings(),
              nav.refreshLedgerAudit()
            ]);
          }
        } catch (err) {
          const feedbackEl = cardEl.querySelector(".js-s3-feedback");
          if (feedbackEl) {
            feedbackEl.hidden = false;
            feedbackEl.className = "error-box js-s3-feedback";
            feedbackEl.textContent = `Erro na vistoria 3*: ${err.message}`;
          }
          showToast(`Erro na vistoria 3*: ${err.message}`);
        } finally {
          submitBtn.disabled = false;
        }
      });
    });
  } catch (err) {
    renderErrorState(listEl, {
      title: "Erro ao carregar fila proativa 3*",
      message: err.message,
      kind: err?.kind || "",
      asListItem: true,
      onRetry: loadSilentHighValueAuditQueue
    });
  }
}

export function bindCapitalEvents() {
  $("#btn-refresh-s3star")?.addEventListener("click", loadSilentHighValueAuditQueue);
  $("#btn-refresh-capital")?.addEventListener("click", loadCapitalTraceability);
  document.querySelectorAll(".js-capital-subtab").forEach((btn) => {
    btn.addEventListener("click", () => switchCapitalSubtab(btn.dataset.capitalTab));
  });
  document.addEventListener("capiba:prefs-changed", () => {
    if (latestFiscalTrailState) {
      renderFiscalFlowTrailBanner(latestFiscalTrailState);
    }
  });
}
