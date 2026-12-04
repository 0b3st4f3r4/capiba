/* Capiba PWA — Rastreabilidade do Capital (PNCP, QSA × TSE, Emendas) & Fila Sistema 3* */

import { $, nav, renderErrorState, renderSkeletonRows, showToast, state } from "./state.js";
import { escapeHtml, formatBrl, formatNumber, shortHash } from "./format.js";
import { apiRequest } from "./api.js";
import {
  buildS3StarAuditMessage,
  getOrCreateEligibilityPass,
  hashFileSha256,
  signMessageHex
} from "./device-crypto.js";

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

  renderSkeletonRows(contractsEl, 3);
  renderSkeletonRows(qsaEl, 2);
  renderSkeletonRows(amendEl, 2);

  const [contractsRes, qsaRes, amendRes] = await Promise.allSettled([
    apiRequest(`/api/capital/contracts${qs}`),
    apiRequest(`/api/capital/qsa-alerts${qs}`),
    apiRequest(`/api/capital/amendments${qs}`)
  ]);

  const contractsOk = contractsRes.status === "fulfilled" && Array.isArray(contractsRes.value);
  const qsaOk = qsaRes.status === "fulfilled" && Array.isArray(qsaRes.value);
  const amendOk = amendRes.status === "fulfilled" && Array.isArray(amendRes.value);

  const contracts = contractsOk ? contractsRes.value : [];
  const qsaAlerts = qsaOk ? qsaRes.value : [];
  const amendments = amendOk ? amendRes.value : [];

  if ($("#cap-count-contracts")) $("#cap-count-contracts").textContent = contractsOk ? String(contracts.length) : "!";
  if ($("#cap-count-qsa")) $("#cap-count-qsa").textContent = qsaOk ? String(qsaAlerts.length) : "!";
  if ($("#cap-count-amendments")) $("#cap-count-amendments").textContent = amendOk ? String(amendments.length) : "!";

  if (!contractsOk) {
    renderErrorState(contractsEl, {
      title: "Falha ao carregar contratos PNCP",
      message: contractsRes.reason?.message || "Erro de rede ou servidor.",
      kind: contractsRes.reason?.kind || "",
      onRetry: loadCapitalTraceability
    });
  } else {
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
      : `<p class="empty-state empty-state--epistemic">Nenhum contrato PNCP real ingerido para esta cidade ainda (política Zero Dado Sintético).</p>`;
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
  } else {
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
      : `<p class="empty-state empty-state--epistemic">Nenhuma emenda parlamentar (TransfereGov/MGI) ingerida para esta cidade ainda.</p>`;
  }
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

    listEl.innerHTML = items
      .map(
        (c, idx) => `
        <li class="item-row" data-s3-card="${escapeHtml(c.id)}">
          <div class="item-head">
            <strong>${escapeHtml(c.contract_number)} · ${escapeHtml(c.contractor_name)}</strong>
            <span class="badge badge-gold">${escapeHtml(c.observability_label)}</span>
          </div>
          <div class="item-meta">
            CNPJ ${escapeHtml(c.contractor_cnpj)} · Órgão: ${escapeHtml(c.authority_name)} ·
            Pago: <strong>R$ ${escapeHtml(formatNumber(c.paid_value_brl))}</strong> (${escapeHtml(c.paid_pct)}%) · 0 relatos / 0 vistorias
          </div>
          <details class="dossier-accordion" style="margin-top:0.5rem;">
            <summary class="dossier-accordion-summary">
              <span>Assinar Vistoria Cidadã Sistema 3* (Quórum 3 testemunhas · Zero PII)</span>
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
                  <label for="s3-file-${idx}">Arquivo de evidência local (foto/PDF/ata — apenas SHA-256 local, obrigatório p/ quórum cidadão) *</label>
                  <input type="file" id="s3-file-${idx}" class="js-s3-file">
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
      `
      )
      .join("");

    listEl.querySelectorAll(".js-s3-login").forEach((btn) => {
      btn.addEventListener("click", () => nav.openAuthDrawer("login"));
    });

    listEl.querySelectorAll("[data-s3-card]").forEach((cardEl) => {
      const fileInput = cardEl.querySelector(".js-s3-file");
      const hashPreview = cardEl.querySelector(".js-s3-hash-preview");
      let computedHash = "";

      fileInput?.addEventListener("change", async (ev) => {
        const file = ev.target.files?.[0];
        if (!file) {
          computedHash = "";
          if (hashPreview) {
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

      const submitBtn = cardEl.querySelector(".js-s3-submit");
      submitBtn?.addEventListener("click", async () => {
        if (!state.citizen) {
          showToast("Entre com seu CPF único para assinar vistoria Sistema 3*.");
          nav.openAuthDrawer("login");
          return;
        }
        const finding = cardEl.querySelector(".js-s3-finding")?.value || "regular_verified";
        const summary = (cardEl.querySelector(".js-s3-summary")?.value || "").trim();
        if (summary.length < 10) {
          showToast("Descreva o relato da vistoria com pelo menos 10 caracteres (zero PII).");
          return;
        }
        const file = fileInput?.files?.[0];
        if (!computedHash && file) {
          computedHash = await hashFileSha256(file);
        }
        if (!computedHash) {
          showToast("Selecione um arquivo de evidência local para gerar o hash SHA-256.");
          return;
        }

        const contractId = submitBtn.dataset.contractId;
        const territoryId = submitBtn.dataset.territoryId;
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
          const quorumRequired = Number(res?.quorum_required ?? 3);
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
}
