/* Capiba PWA — Rastreabilidade do Capital (PNCP, QSA × TSE, Emendas) & Fila Sistema 3* */

import { $, nav, showToast, state } from "./state.js";
import { escapeHtml, formatBrl, formatNumber, shortHash } from "./format.js";
import { apiRequest } from "./api.js";

export function switchCapitalSubtab(tabName) {
  state.activeCapitalTab = tabName;
  document.querySelectorAll(".js-capital-subtab").forEach((btn) => {
    const active = btn.dataset.capitalTab === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  ["contracts", "qsa", "amendments"].forEach((key) => {
    const panel = $(`#capital-panel-${key}`);
    if (panel) panel.hidden = key !== tabName;
  });
}

export async function loadCapitalTraceability() {
  const contractsEl = $("#capital-panel-contracts");
  const qsaEl = $("#capital-panel-qsa");
  const amendEl = $("#capital-panel-amendments");
  if (!contractsEl || !qsaEl || !amendEl) return;

  const munId = state.activeMunicipality?.id || "";
  const qs = munId ? `?territory_id=${encodeURIComponent(munId)}` : "";

  const [contractsRes, qsaRes, amendRes] = await Promise.allSettled([
    apiRequest(`/api/capital/contracts${qs}`),
    apiRequest(`/api/capital/qsa-alerts${qs}`),
    apiRequest(`/api/capital/amendments${qs}`)
  ]);

  const contracts =
    contractsRes.status === "fulfilled" && Array.isArray(contractsRes.value) ? contractsRes.value : [];
  const qsaAlerts =
    qsaRes.status === "fulfilled" && Array.isArray(qsaRes.value) ? qsaRes.value : [];
  const amendments =
    amendRes.status === "fulfilled" && Array.isArray(amendRes.value) ? amendRes.value : [];

  if ($("#cap-count-contracts")) $("#cap-count-contracts").textContent = String(contracts.length);
  if ($("#cap-count-qsa")) $("#cap-count-qsa").textContent = String(qsaAlerts.length);
  if ($("#cap-count-amendments")) $("#cap-count-amendments").textContent = String(amendments.length);

  contractsEl.innerHTML = contracts.length
    ? `<ul class="item-list">
        ${contracts
          .slice(0, 20)
          .map(
            (c) => `
          <li class="item-row">
            <div class="item-head">
              <strong>${escapeHtml(c.contract_number)} · ${escapeHtml(c.contractor_name)}</strong>
              <span class="badge ${c.capital_divergence_alert ? "badge-danger" : "badge-primary"}">${escapeHtml(c.observability_label || c.status)}</span>
            </div>
            <div class="item-meta">${escapeHtml(c.object_summary)}</div>
            <div class="item-meta">
              CNPJ: <span class="mono">${escapeHtml(c.contractor_cnpj)}</span> · Órgão: ${escapeHtml(c.authority_name)} ·
              Total: <strong>${escapeHtml(formatBrl(c.total_value_brl))}</strong> · Pago: <strong>${escapeHtml(formatBrl(c.paid_value_brl))}</strong> (${escapeHtml(formatNumber(c.paid_pct, "%"))})
            </div>
            <div class="item-meta">Fonte: ${escapeHtml(c.source_name)} · Vigência: ${escapeHtml(c.start_date)}${c.end_date ? ` até ${escapeHtml(c.end_date)}` : ""}</div>
          </li>
        `
          )
          .join("")}
      </ul>`
    : `<p class="empty-state">Nenhum contrato PNCP real ingerido para esta cidade ainda (política Zero Dado Sintético).</p>`;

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
    : `<p class="empty-state">Nenhum alerta QSA (sócio compartilhado ou homonímia TSE) detectado nos contratos reais desta cidade.</p>`;

  amendEl.innerHTML = amendments.length
    ? `<ul class="item-list">
        ${amendments
          .slice(0, 20)
          .map(
            (em) => `
          <li class="item-row">
            <div class="item-head">
              <strong>${escapeHtml(em.parliamentarian_name)}${em.party_acronym ? ` (${escapeHtml(em.party_acronym)})` : ""}</strong>
              <span class="badge badge-primary">${escapeHtml(em.domain_label || em.policy_domain_code)} · ${escapeHtml(em.fiscal_year)}</span>
            </div>
            <div class="item-meta">${escapeHtml(em.purpose)}</div>
            <div class="item-meta">
              Empenhado/Alocado: <strong>${escapeHtml(formatBrl(em.allocated_brl))}</strong> ·
              Pago: <strong>${escapeHtml(formatBrl(em.paid_brl))}</strong> ·
              Fonte: ${escapeHtml(em.source_name)}
            </div>
          </li>
        `
          )
          .join("")}
      </ul>`
    : `<p class="empty-state">Nenhuma emenda parlamentar (TransfereGov/MGI) ingerida para esta cidade ainda.</p>`;
}

export async function loadSilentHighValueAuditQueue() {
  const listEl = $("#s3star-silent-list");
  if (!listEl) return;
  listEl.innerHTML = `<li class="empty-state">Carregando fila proativa Sistema 3*…</li>`;
  try {
    const munQ = state.activeMunicipality?.id
      ? `&territory_id=${encodeURIComponent(state.activeMunicipality.id)}`
      : "";
    const items = await apiRequest(`/api/audit/silent-high-value?limit=10${munQ}`);
    if (!items.length) {
      listEl.innerHTML = `<li class="empty-state">Todos os contratos de alto valor já possuem relatos ou vistorias em campo.</li>`;
      return;
    }
    const defaultOrgId = state.verifiedOrgs[0]?.id || "";
    listEl.innerHTML = items
      .map(
        (c) => `
        <li class="item-row">
          <div class="item-head">
            <strong>${escapeHtml(c.contract_number)} · ${escapeHtml(c.contractor_name)}</strong>
            <span class="badge badge-gold">${escapeHtml(c.observability_label)}</span>
          </div>
          <div class="item-meta">
            CNPJ ${escapeHtml(c.contractor_cnpj)} · Órgão: ${escapeHtml(c.authority_name)} ·
            Pago: <strong>R$ ${escapeHtml(formatNumber(c.paid_value_brl))}</strong> (${escapeHtml(c.paid_pct)}%) · 0 relatos / 0 vistorias
          </div>
          <div class="btn-row" style="margin-top:0.45rem;">
            <button type="button" class="btn btn-primary btn-sm js-s3-audit" data-contract-id="${escapeHtml(c.id)}" data-territory-id="${escapeHtml(c.territory_id)}" data-finding="regular_verified" data-org-id="${escapeHtml(defaultOrgId)}">
              Registrar vistoria 3* (Regular)
            </button>
            <button type="button" class="btn btn-accent btn-sm js-s3-audit" data-contract-id="${escapeHtml(c.id)}" data-territory-id="${escapeHtml(c.territory_id)}" data-finding="irregularity_found" data-org-id="${escapeHtml(defaultOrgId)}">
              Apontar irregularidade 3*
            </button>
          </div>
        </li>
      `
      )
      .join("");

    listEl.querySelectorAll(".js-s3-audit").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const orgId = btn.dataset.orgId;
        if (!orgId) {
          showToast("Nenhuma organização verificada disponível.");
          return;
        }
        const finding = btn.dataset.finding;
        const summary =
          finding === "regular_verified"
            ? "Vistoria comunitária Sistema 3* confirmou execução regular do contrato no território."
            : "Vistoria comunitária Sistema 3* identificou divergência material na entrega prevista em contrato.";
        try {
          await apiRequest("/api/audit/field-audits", {
            method: "POST",
            body: {
              community_org_id: orgId,
              territory_id: btn.dataset.territoryId,
              contract_id: btn.dataset.contractId,
              finding_status: finding,
              summary
            }
          });
          showToast("Vistoria Sistema 3* registrada no ledger SHA-256!");
          await Promise.all([
            loadSilentHighValueAuditQueue(),
            nav.loadReputationRankings(),
            nav.refreshLedgerAudit()
          ]);
        } catch (err) {
          showToast(`Erro na vistoria 3*: ${err.message}`);
        }
      });
    });
  } catch (err) {
    listEl.innerHTML = `<li class="empty-state">Erro ao carregar fila 3*: ${escapeHtml(err.message)}</li>`;
  }
}

export function bindCapitalEvents() {
  $("#btn-refresh-s3star")?.addEventListener("click", loadSilentHighValueAuditQueue);
  $("#btn-refresh-capital")?.addEventListener("click", loadCapitalTraceability);
  document.querySelectorAll(".js-capital-subtab").forEach((btn) => {
    btn.addEventListener("click", () => switchCapitalSubtab(btn.dataset.capitalTab));
  });
}
