/* Capiba PWA — Rastreabilidade do Capital (PNCP, QSA × TSE, Emendas) & Fila Sistema 3* */

import { $, nav, renderErrorState, renderSkeletonRows, showToast, state } from "./state.js";
import { escapeHtml, formatBrl, formatNumber, shortHash } from "./format.js";
import { apiRequest } from "./api.js";
import {
  buildS3StarAuditMessage,
  getOrCreateEligibilityPass,
  hashFileSha256,
  sha256Hex,
  signMessageHex
} from "./device-crypto.js";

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
    const [items, contracts] = await Promise.all([
      apiRequest(`/api/audit/silent-high-value?limit=10${munQ}`),
      apiRequest(`/api/capital/contracts?limit=1${munQ}`)
    ]);
    if (!items.length) {
      const hasContracts = Array.isArray(contracts) && contracts.length > 0;
      listEl.innerHTML = hasContracts
        ? `<li class="empty-state">Os contratos ingeridos acima do limiar S3* neste escopo já possuem relatos ou vistorias registradas.</li>`
        : `<li class="empty-state empty-state--epistemic">Nenhum contrato PNCP ingerido para este escopo ainda (ausência de arquivo ≠ conformidade).</li>`;
      return;
    }

    listEl.innerHTML = items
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
            <span class="badge badge-gold">${escapeHtml(c.observability_label)}</span>
          </div>
          <div class="item-meta">
            CNPJ ${escapeHtml(c.contractor_cnpj)} · Órgão: ${escapeHtml(c.authority_name)} ·
            Pago: <strong>R$ ${escapeHtml(formatNumber(c.paid_value_brl))}</strong> (${escapeHtml(c.paid_pct)}%) ·
            Limiar S3*: <strong>${escapeHtml(thresholdBrl)}</strong> (${escapeHtml(basisLabel)}) · 0 relatos / 0 vistorias
          </div>
          <details class="dossier-accordion" style="margin-top:0.5rem;">
            <summary class="dossier-accordion-summary">
              <span>Assinar Vistoria Cidadã Sistema 3* (Quórum 2 testemunhas independentes (1º relato já registra em apuração) · Zero PII)</span>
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
}
