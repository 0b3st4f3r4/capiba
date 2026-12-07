/* Capiba PWA — Curadoria & Auditoria, Ofício PQC / Fala.BR, Canais Oficiais .gov.br e Ledger Merkle */

import {
  BRANCH_LABELS,
  RACI_LABELS,
  SPHERE_LABELS,
  TIER_LABELS,
  $,
  nav,
  renderErrorState,
  renderSkeletonRows,
  showToast,
  state
} from "./state.js";
import {
  escapeHtml,
  formatAlgedonicPriority,
  formatDateTime,
  formatMathHtml,
  isValidOfficialDomain,
  renderTargetsByStage,
  shortHash,
  tierBadgeClass
} from "./format.js";
import { apiRequest, createSlotSignal } from "./api.js";
import {
  buildCommunityAttestationMessage,
  buildCorroborateMessage,
  generateNonceHex,
  getOrCreateEligibilityPass,
  hashFileSha256,
  signMessageHex
} from "./device-crypto.js";
import { getSignalTerm } from "./uf-theme.js";
import {
  loadCapibaWasm,
  verifyWasmAbiHandshake,
  wasmSha256Hex,
  wasmVerifyCheckpointProof,
  wasmVerifyLedgerChain,
  wasmVerifyMerkleRoot
} from "./wasm-verifier.js";

const attestationProgress = new Map();
let ledgerAuditRunId = 0;
let ledgerManualInFlight = false;

function formatAuditClock(date = new Date()) {
  try {
    return date.toLocaleTimeString("pt-BR", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit"
    });
  } catch {
    return date.toISOString().slice(11, 19);
  }
}

function flashLedgerBanner(banner, ok) {
  if (!banner) return;
  window.clearTimeout(banner._pulseTimer);
  banner.classList.remove("is-verified-pulse", "is-error-pulse");
  void banner.offsetWidth;
  const cls = ok ? "is-verified-pulse" : "is-error-pulse";
  banner.classList.add(cls);
  banner._pulseTimer = window.setTimeout(() => {
    banner.classList.remove("is-verified-pulse", "is-error-pulse");
  }, 900);
}

function renderWasmVerificationBadge(meta) {
  const isWasm = meta?.verified_by === "wasm" && meta?.ok !== false && meta?.valid !== false;
  const abiVer = meta?.abi_version ?? 1;
  const vHash = meta?.vectors_hash_hex || "";
  const badge = isWasm
    ? `<span class="badge badge-success">WASM Verificado (ABI v${escapeHtml(abiVer)})</span>`
    : `<span class="badge badge-gold">JS Fallback</span>`;
  const vHashChip = vHash
    ? `<span class="badge badge-muted mono" title="vectors_hash: ${escapeHtml(vHash)}">vectors_hash: ${escapeHtml(shortHash(vHash))}</span>`
    : "";
  return `${badge} ${vHashChip}`;
}

export async function refreshLedgerAudit(options = {}) {
  const opts = options && typeof options === "object" && !(options instanceof Event) ? options : {};
  const manual = Boolean(opts.manual);
  const full = Boolean(opts.full);
  if (manual && ledgerManualInFlight) return;

  const runId = ++ledgerAuditRunId;
  const nowFn = typeof performance !== "undefined" && typeof performance.now === "function"
    ? () => performance.now()
    : () => Date.now();
  const startedAt = nowFn();

  const headerDot = $("#header-ledger-dot");
  const headerText = $("#header-ledger-text");
  const banner = $("#ledger-audit-card");
  const summaryEl = $("#ledger-audit-summary");
  const hashesEl = $("#ledger-audit-hashes");
  const wasmStatusEl = $("#ledger-wasm-status");
  const verifyBtn = $("#btn-verify-ledger");

  if (manual) {
    ledgerManualInFlight = true;
    if (verifyBtn) {
      verifyBtn.disabled = true;
      verifyBtn.setAttribute("aria-busy", "true");
      verifyBtn.textContent = "Verificando…";
    }
    if (banner) {
      banner.setAttribute("aria-busy", "true");
      banner.classList.remove("is-verified-pulse", "is-error-pulse");
    }
    if (summaryEl) {
      summaryEl.innerHTML =
        `<span class="badge badge-muted">Verificando cadeia…</span> · Recalculando integridade SHA-256 e prova Merkle…`;
    }
  }

  try {
    const signal = createSlotSignal("ledger-verify");
    await loadCapibaWasm("./wasm/capiba_wasm.wasm");
    const handshake = await verifyWasmAbiHandshake();
    const res = await apiRequest(full ? "/api/ledger/verify?full=true" : "/api/ledger/verify", {
      signal,
      timeoutMs: full ? 25000 : 12000
    });

    let localChainResult = null;
    let localMerkleResult = null;
    let localProofResult = null;
    const cp = res.latest_checkpoint;
    const proofUrl =
      res.latest_checkpoint_proof_url ||
      (cp?.id ? `/api/ledger/proof/${encodeURIComponent(cp.id)}` : null);

    if (proofUrl) {
      try {
        const proofBundle = await apiRequest(proofUrl, { signal });
        localProofResult = await wasmVerifyCheckpointProof(proofBundle);
        localChainResult = localProofResult.chain;
        localMerkleResult = localProofResult.merkle;
      } catch (proofErr) {
        if (proofErr?.kind === "aborted") {
          throw proofErr;
        }
        localProofResult = null;
      }
    }

    if (!localProofResult) {
      if (Array.isArray(res.entries) && res.entries.length > 0) {
        localChainResult = await wasmVerifyLedgerChain(res.entries, res.last_entry_hash);
      }
      if (cp && Array.isArray(cp.leaf_hashes) && cp.leaf_hashes.length > 0 && cp.merkle_root) {
        localMerkleResult = await wasmVerifyMerkleRoot(cp.leaf_hashes, cp.merkle_root);
      } else if (
        cp &&
        Number(cp.entry_count) === 1 &&
        cp.last_entry_hash &&
        cp.merkle_root
      ) {
        localMerkleResult = await wasmVerifyMerkleRoot([cp.last_entry_hash], cp.merkle_root);
      }
    }

    const digestProbe = await wasmSha256Hex(
      `${res.last_entry_hash || ""}|${cp?.merkle_root || ""}`
    );

    if (runId !== ledgerAuditRunId) return;

    const elapsedMs = Math.max(1, Math.round(nowFn() - startedAt));
    const checkedAt = formatAuditClock();
    const serverValid = Boolean(res.valid);
    const localValid = localProofResult
      ? Boolean(localProofResult.valid)
      : (localChainResult ? localChainResult.valid : true) &&
        (localMerkleResult ? localMerkleResult.valid : true);
    const valid = serverValid && localValid;
    const failureReason =
      localProofResult?.error ||
      localChainResult?.error ||
      localMerkleResult?.error ||
      res.error ||
      "Divergência detectada";

    if (headerDot) {
      headerDot.classList.toggle("ok", valid);
      headerDot.classList.toggle("err", !valid);
    }
    if (headerText) {
      headerText.textContent = valid
        ? `Ledger íntegro (${res.checked_entries} eventos)`
        : "Alerta: falha no Ledger";
    }
    if (banner) {
      banner.classList.toggle("invalid", !valid);
    }
    if (summaryEl) {
      const modeLabel =
        res.verify_mode === "incremental"
          ? `verificação incremental desde checkpoint #${cp?.id ?? "?"}`
          : "verificação completa";
      summaryEl.innerHTML = valid
        ? `<span class="badge badge-success">Cadeia SHA-256 Íntegra</span> · ${escapeHtml(res.checked_entries)} registros verificados (${escapeHtml(modeLabel)} · verificado às ${escapeHtml(checkedAt)}${manual ? ` em ${escapeHtml(elapsedMs)} ms` : ""}).`
        : `<span class="badge badge-danger">Falha de Integridade</span> · ${escapeHtml(failureReason)} (verificado às ${escapeHtml(checkedAt)}).`;
    }
    if (hashesEl) {
      hashesEl.textContent = cp
        ? `Último hash: ${shortHash(res.last_entry_hash)} | Merkle checkpoint #${cp.id} (seq ${cp.seq_start}–${cp.seq_end}): ${shortHash(cp.merkle_root)}`
        : `Último hash: ${shortHash(res.last_entry_hash)} | Nenhum checkpoint Merkle criado ainda.`;
    }
    if (wasmStatusEl) {
      const checkDetails = [];
      if (localProofResult) {
        checkDetails.push(
          `Prova #${localProofResult.checkpoint_id} (seq ${localProofResult.seq_start}–${localProofResult.seq_end}): ${localProofResult.valid ? "OK" : "Falha"}`
        );
      }
      if (localChainResult) {
        checkDetails.push(
          `Cadeia local: ${localChainResult.valid ? "OK" : "Falha"} (${localChainResult.checked_entries})`
        );
      }
      if (localMerkleResult) {
        checkDetails.push(
          `Merkle local: ${localMerkleResult.valid ? "OK" : "Falha"} (${localMerkleResult.leaf_count} folha(s))`
        );
      }
      if (!localChainResult && !localMerkleResult) {
        checkDetails.push(`SHA-256 local: ${shortHash(digestProbe.sha256_hex)}`);
      }
      wasmStatusEl.innerHTML = `
        ${renderWasmVerificationBadge(handshake)}
        <span class="badge badge-muted">${escapeHtml(checkDetails.join(" · "))}</span>
      `;
    }
    if (manual) {
      flashLedgerBanner(banner, valid);
      if (valid) {
        const modeText = res.verify_mode === "full" ? "verificação completa" : "incremental";
        const engineText = handshake?.verified_by === "wasm" ? "WASM" : "JS";
        showToast(
          `Cadeia íntegra: ${res.checked_entries} eventos verificados (${modeText} · ${engineText} · ${elapsedMs} ms).`
        );
      } else {
        showToast(`Falha de integridade no ledger: ${failureReason}`);
      }
    }
  } catch (err) {
    if (err?.kind === "aborted" || runId !== ledgerAuditRunId) return;
    const checkedAt = formatAuditClock();
    const msg =
      err?.kind === "static_no_api"
        ? "Modo estático: conecte um servidor capiba-api para auditar eventos."
        : `Erro ao verificar ledger: ${err.message}`;

    if (headerDot) {
      headerDot.classList.remove("ok");
      headerDot.classList.add("err");
    }
    if (headerText) headerText.textContent = "Ledger indisponível";
    if (banner) banner.classList.add("invalid");
    if (summaryEl) {
      summaryEl.textContent = `${msg} (${checkedAt})`;
    }
    if (wasmStatusEl) {
      const handshake = await verifyWasmAbiHandshake().catch(() => null);
      wasmStatusEl.innerHTML = `
        ${renderWasmVerificationBadge(handshake)}
        <span class="badge badge-danger">API Ledger indisponível</span>
      `;
    }
    if (manual) {
      flashLedgerBanner(banner, false);
      showToast(msg);
    }
  } finally {
    if (manual) {
      ledgerManualInFlight = false;
      if (verifyBtn) {
        verifyBtn.disabled = false;
        verifyBtn.removeAttribute("aria-busy");
        verifyBtn.textContent = "Verificar cadeia";
      }
    }
    if (runId === ledgerAuditRunId && banner) {
      banner.removeAttribute("aria-busy");
    }
  }
}

export async function handleCreateCheckpoint() {
  if (!state.citizen) {
    showToast("Entre com sua conta cidadã para solicitar checkpoint Merkle.");
    nav.openAuthDrawer("login");
    return;
  }
  try {
    const cp = await apiRequest("/api/ledger/checkpoints", {
      method: "POST",
      body: { external_anchor_ref: "pwa-auditoria-capiba" }
    });
    showToast(`Checkpoint Merkle #${cp.id} gerado (${cp.entry_count} eventos).`);
    await refreshLedgerAudit();
  } catch (err) {
    showToast(`Erro ao gerar checkpoint: ${err.message}`);
  }
}

export async function loadSignalsList() {
  const listEl = $("#signals-list");
  if (!listEl) return;

  const params = new URLSearchParams();
  const territoryId = $("#filter-territory")?.value;
  const trustTier = $("#filter-tier")?.value;
  const minStage = $("#filter-stage")?.value;

  if (territoryId) params.set("territory_id", territoryId);
  if (trustTier) params.set("trust_tier", trustTier);
  if (minStage) params.set("min_stage", minStage);

  const t = getSignalTerm();
  const qs = params.toString() ? `?${params.toString()}` : "";
  renderSkeletonRows(listEl, 4, true);

  try {
    const signals = await apiRequest(`/api/signals${qs}`, {
      signal: createSlotSignal("signals-list")
    });
    if (!signals.length) {
      listEl.innerHTML = `<li class="empty-state empty-state--epistemic">${escapeHtml(t.Nenhum)} ${escapeHtml(t.singular)} ${escapeHtml(t.encontrado)} para os filtros selecionados.</li>`;
      return;
    }

    listEl.innerHTML = signals
      .map(
        (s) => `
      <li class="item-row item-row--interactive ${s.id === state.selectedSignalId ? "selected" : ""}">
        <button
          type="button"
          class="item-row-btn"
          data-signal-id="${escapeHtml(s.id)}"
          aria-current="${s.id === state.selectedSignalId ? "true" : "false"}"
        >
          <div class="item-head">
            <strong class="mono">${escapeHtml(s.protocol_code)}</strong>
            <div class="chip-list" style="margin:0;">
              ${s.reporter_pep_declared || s.pep_corroborations > 0 || s.pep_attestations > 0 ? `<span class="badge badge-gold" title="Indicador anônimo de transparência (zero PII)">PEP / Vínculo público</span>` : ""}
              <span class="badge ${tierBadgeClass(s.trust_tier)}">${escapeHtml(TIER_LABELS[s.trust_tier] || s.trust_tier)}</span>
            </div>
          </div>
          <div class="u-mt-xs">${escapeHtml(s.summary)}</div>
          <div class="item-meta">
            ${escapeHtml(s.territory_name || s.territory_id)} · Estágio ${escapeHtml(s.current_escalation_stage)} · ${escapeHtml(formatAlgedonicPriority(s.algedonic_score))}
          </div>
        </button>
      </li>
    `
      )
      .join("");

    listEl.querySelectorAll("button[data-signal-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedSignalId = btn.dataset.signalId;
        listEl.querySelectorAll("button[data-signal-id]").forEach((el) => {
          const active = el.dataset.signalId === state.selectedSignalId;
          el.setAttribute("aria-current", active ? "true" : "false");
          el.closest("li")?.classList.toggle("selected", active);
        });
        loadSignalDetail(state.selectedSignalId, { scrollIntoViewOnMobile: true });
      });
    });

    if (!state.selectedSignalId && signals.length > 0) {
      state.selectedSignalId = signals[0].id;
      listEl.querySelectorAll("button[data-signal-id]").forEach((el) => {
        const active = el.dataset.signalId === state.selectedSignalId;
        el.setAttribute("aria-current", active ? "true" : "false");
        el.closest("li")?.classList.toggle("selected", active);
      });
      loadSignalDetail(state.selectedSignalId, { scrollIntoViewOnMobile: false });
    }
  } catch (err) {
    if (err?.kind === "aborted") return;
    renderErrorState(listEl, {
      title: `Erro ao listar ${t.plural}`,
      message: err.message,
      kind: err?.kind || "",
      asListItem: true,
      onRetry: loadSignalsList
    });
  }
}

export async function loadSignalDetail(signalId, { scrollIntoViewOnMobile = false } = {}) {
  const card = $("#signal-detail-card");
  if (!card || !signalId) return;
  const backBtn = $("#btn-cur-back-to-list");
  if (backBtn && window.innerWidth < 1024) {
    backBtn.hidden = false;
  }
  const t = getSignalTerm();
  renderSkeletonRows(card, 3);

  try {
    const detail = await apiRequest(`/api/signals/${encodeURIComponent(signalId)}`, {
      signal: createSlotSignal("signal-detail")
    });
    state.selectedSignalDetail = detail;

    const progress = attestationProgress.get(signalId) || {};
    const contestQuorum = Number(
      detail.contest_quorum_count ?? progress.contest_quorum_count ?? 0
    );
    const confirmQuorum = Number(
      detail.confirm_quorum_count ?? progress.confirm_quorum_count ?? 0
    );
    const quorumRequired = Number(detail.quorum_required ?? progress.quorum_required ?? 3);
    const canAttest = detail.trust_tier === "response_under_review";
    const contestedAuthorityLabel =
      detail.primary_authority_name || detail.primary_authority_unit_id || "Autoridade primária";

    const eventsHtml =
      detail.events && detail.events.length > 0
        ? `<ul class="item-list">
            ${detail.events
              .map(
                (ev) => `
              <li class="item-row">
                <div class="item-head">
                  <strong>${escapeHtml(ev.event_kind)}</strong>
                  <span class="badge badge-muted">Estágio ${escapeHtml(ev.stage)} · ${escapeHtml(formatDateTime(ev.created_at))}</span>
                </div>
                <div>${escapeHtml(ev.summary)}</div>
                <div class="item-meta">
                  Autoridade: ${escapeHtml(ev.authority_name || ev.authority_unit_id)}
                  ${ev.community_org_id ? ` · OSC: ${escapeHtml(ev.community_org_id)}` : ""}
                </div>
              </li>
            `
              )
              .join("")}
          </ul>`
        : `<p class="empty-state">Nenhum evento de resposta, contestação ou resolução registrado ainda.</p>`;

    card.innerHTML = `
      <div class="item-head">
        <div>
          <h2 class="card-title mono" style="margin-bottom:0.15rem;">${escapeHtml(detail.protocol_code)}</h2>
          <p class="card-subtitle" style="margin:0;">
            ${escapeHtml(detail.territory_name || detail.territory_id)} · Macrocampo: ${escapeHtml(detail.policy_domain_code)} · Esfera: ${escapeHtml(SPHERE_LABELS[detail.federative_sphere] || detail.federative_sphere)}
          </p>
          ${detail.reporter_pep_declared ? `<div class="chip-list" style="margin-top:0.35rem;"><span class="badge badge-gold" title="Indicador anônimo de transparência (zero PII)">Autor declarou vínculo público / PEP (anônimo)</span></div>` : ""}
        </div>
        <span class="badge ${tierBadgeClass(detail.trust_tier)}">${escapeHtml(TIER_LABELS[detail.trust_tier] || detail.trust_tier)}</span>
      </div>

      <p style="margin:0.75rem 0;">${escapeHtml(detail.summary)}</p>

      <div class="metrics-grid">
        <div class="metric-box">
          <span class="metric-label">Prioridade Algedônica</span>
          <span class="metric-value">${escapeHtml(formatAlgedonicPriority(detail.algedonic_score))}</span>
          <span class="metric-meta">Gravidade ${escapeHtml(detail.severity)}/5</span>
        </div>
        <div class="metric-box">
          <span class="metric-label">Estágio Atual</span>
          <span class="metric-value">Estágio ${escapeHtml(detail.current_escalation_stage)}</span>
          <span class="metric-meta">SLA: ${escapeHtml(formatDateTime(detail.sla_due_at))}</span>
        </div>
        <div class="metric-box">
          <span class="metric-label">Corroborações</span>
          <span class="metric-value">${escapeHtml(detail.corroborations.total)}</span>
          <span class="metric-meta">${escapeHtml(detail.corroborations.citizens)} cidadãos · ${escapeHtml(detail.corroborations.community_orgs)} OSCs${detail.corroborations.pep_citizens > 0 ? ` · ${escapeHtml(detail.corroborations.pep_citizens)} PEP/vínculo público` : ""}</span>
        </div>
      </div>

      <div class="section-block">
        <h3>Ações de Curadoria e Governança (Assinatura Ed25519 Efêmera)</h3>

        <div class="action-panel">
          <h4>1. Corroborar ${escapeHtml(t.Singular)} (Cidadão Autenticado · Passe Efêmero)</h4>
          <p class="item-meta" style="margin:0 0 0.5rem;">
            ${
              state.citizen
                ? `Sessão cidadã ativa (${escapeHtml(state.citizen.display_name)}). A corroboração usa chave efêmera diária não-vinculável.`
                : `Entre com seu <strong>CPF único</strong> para corroborar com assinatura Ed25519 efêmera.`
            }
          </p>
          <div class="field">
            <label for="corr-note">Nota de campo (opcional)</label>
            <input type="text" id="corr-note" placeholder="Ex.: Confirmado em visita comunitária.">
          </div>
          <div class="btn-row">
            <button type="button" id="btn-corroborate" class="btn btn-primary btn-sm">Registrar Corroboração Assinada</button>
            <button type="button" id="btn-generate-dossier" class="btn btn-secondary btn-sm">Gerar Dossiê Verificável</button>
            <button type="button" id="btn-dispatch-pack" class="btn btn-accent btn-sm">Gerar Ofício PQC &amp; Protocolar no Fala.BR</button>
          </div>
          <div id="verifiable-dossier-box" class="dossier-output" hidden></div>
          <div id="dispatch-pack-box" class="dispatch-pack-box" hidden></div>
        </div>

        <div class="action-panel">
          <h4>2. Resposta Oficial da Autoridade</h4>
          <p class="item-meta" style="margin:0;">
            Respostas institucionais (transição para <strong>Resposta em Revisão</strong>) exigem <strong>protocolo oficial verificado</strong> (<code>.gov.br</code>, <code>.mp.br</code>, <code>.tc.br</code>) ou <strong>assinatura criptográfica Ed25519</strong> da autoridade/operador credenciado. Visitantes não podem registrar respostas em nome de órgãos públicos.
          </p>
        </div>

        <details class="dossier-accordion u-mt-sm" id="citizen-witness-panel"${canAttest ? " open" : ""}>
          <summary class="dossier-accordion-summary">
            <span>Testemunho Cidadão Assinado (Quórum ${escapeHtml(quorumRequired)} · delta_status_zero)</span>
            <span class="badge ${contestQuorum >= quorumRequired ? "badge-danger" : "badge-primary"}">${escapeHtml(contestQuorum)}/${escapeHtml(quorumRequired)}</span>
          </summary>
          <div class="dossier-accordion-body">
            <p class="item-meta u-mt-0 u-mb-sm">
              Sem depender de OSCs sintéticas: quando <strong>${escapeHtml(quorumRequired)} testemunhas independentes</strong> assinarem com chaves territoriais distintas (auto-relato excluído), o sinal transiciona no ledger com <code>delta_status_zero = true</code>.
            </p>
            <div class="chip-list u-mt-0 u-mb-sm">
              <span class="badge ${contestQuorum >= quorumRequired ? "badge-danger" : "badge-gold"}" id="witness-contest-quorum-badge">
                Contestação: ${escapeHtml(contestQuorum)}/${escapeHtml(quorumRequired)} testemunhas independentes
              </span>
              <span class="badge ${confirmQuorum >= quorumRequired ? "badge-success" : "badge-muted"}" id="witness-confirm-quorum-badge">
                Confirmação: ${escapeHtml(confirmQuorum)}/${escapeHtml(quorumRequired)} testemunhas independentes
              </span>
              ${(detail.pep_contest_attestations > 0 || detail.pep_confirm_attestations > 0) ? `<span class="badge badge-gold">Testemunhos PEP/vínculo público: ${escapeHtml(Number(detail.pep_contest_attestations || 0) + Number(detail.pep_confirm_attestations || 0))}</span>` : ""}
            </div>
            <p class="item-meta u-mt-0 u-mb-sm">
              Órgão alvo de eventual contestação: <strong>${escapeHtml(contestedAuthorityLabel)}</strong>
            </p>
            ${
              !canAttest
                ? `<p class="item-meta u-mt-0 u-mb-sm">
                    Disponível quando o chamado estiver em <strong>Resposta em Revisão</strong> (<code>response_under_review</code>). Camada atual: <strong>${escapeHtml(TIER_LABELS[detail.trust_tier] || detail.trust_tier)}</strong>.
                  </p>`
                : ""
            }
            <div class="field">
              <label for="witness-summary">Relato de testemunho em campo (mín. 10 caracteres, zero PII) *</label>
              <input type="text" id="witness-summary" placeholder="Ex.: Problema persiste em campo após prazo informado ou serviço foi normalizado.">
            </div>
            <div class="field u-mt-sm">
              <label for="witness-evidence-file">Evidência local (opcional — apenas SHA-256 calculado no dispositivo, arquivo nunca enviado)</label>
              <input type="file" id="witness-evidence-file">
              <span id="witness-evidence-hash" class="field-hint mono">Nenhum arquivo selecionado (zero upload / zero PII).</span>
            </div>
            <div class="btn-row">
              <button type="button" id="btn-contest-response" class="btn btn-accent btn-sm" ${canAttest ? "" : "disabled"}>
                Contestar Resposta (escalona +1)
              </button>
              <button type="button" id="btn-confirm-resolution" class="btn btn-primary btn-sm" ${canAttest ? "" : "disabled"}>
                Confirmar Resolução em Campo
              </button>
            </div>
            <div id="witness-attestation-feedback" hidden class="u-mt-sm"></div>
          </div>
        </details>
      </div>

      <details class="dossier-accordion u-mt-md">
        <summary class="dossier-accordion-summary">
          <span>Escada RACI de Destinatários</span>
          <span class="badge badge-muted">Estágio ${escapeHtml(detail.current_escalation_stage)}/4</span>
        </summary>
        <div class="dossier-accordion-body">
          ${renderTargetsByStage(detail.targets, detail.current_escalation_stage)}
        </div>
      </details>

      <details class="dossier-accordion u-mt-sm">
        <summary class="dossier-accordion-summary">
          <span>Histórico Auditável de Eventos</span>
          <span class="badge badge-muted">${escapeHtml(detail.events?.length || 0)}</span>
        </summary>
        <div class="dossier-accordion-body">
          ${eventsHtml}
        </div>
      </details>
    `;

    let witnessEvidenceHash = null;
    $("#witness-evidence-file")?.addEventListener("change", async (ev) => {
      const file = ev.target.files?.[0];
      const hashEl = $("#witness-evidence-hash");
      if (!file) {
        witnessEvidenceHash = null;
        if (hashEl) hashEl.textContent = "Nenhum arquivo selecionado (zero upload / zero PII).";
        return;
      }
      try {
        witnessEvidenceHash = await hashFileSha256(file);
        if (hashEl) {
          hashEl.textContent = `SHA-256 local (${file.name}): ${witnessEvidenceHash}`;
        }
      } catch (err) {
        witnessEvidenceHash = null;
        if (hashEl) hashEl.textContent = `Erro ao calcular SHA-256: ${err.message}`;
      }
    });

    $("#btn-corroborate")?.addEventListener("click", () =>
      handleCorroborate(signalId, detail.territory_id)
    );
    $("#btn-generate-dossier")?.addEventListener("click", () => handleGenerateDossier(signalId));
    $("#btn-dispatch-pack")?.addEventListener("click", () => handleGenerateDispatchPack(signalId));
    $("#btn-contest-response")?.addEventListener("click", () =>
      handleCitizenWitnessAttestation(signalId, "contest", detail, () => witnessEvidenceHash)
    );
    $("#btn-confirm-resolution")?.addEventListener("click", () =>
      handleCitizenWitnessAttestation(
        signalId,
        "confirm_resolution",
        detail,
        () => witnessEvidenceHash
      )
    );
    if (scrollIntoViewOnMobile && window.innerWidth < 1024) {
      card.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  } catch (err) {
    if (err?.kind === "aborted") return;
    renderErrorState(card, {
      title: `Erro ao carregar ${t.singular}`,
      message: err.message,
      kind: err?.kind || "",
      onRetry: () => loadSignalDetail(signalId, { scrollIntoViewOnMobile })
    });
  }
}

export async function handleCorroborate(signalId, territoryId = "") {
  if (!state.citizen) {
    showToast("Entre com seu CPF único para corroborar com assinatura efêmera.");
    nav.openAuthDrawer("login");
    return;
  }
  const targetTerritoryId =
    territoryId || state.selectedSignalDetail?.territory_id || state.activeMunicipality?.id || "";
  const note = $("#corr-note")?.value.trim() || null;

  try {
    const eligibilityPass = await getOrCreateEligibilityPass(targetTerritoryId, apiRequest);
    const nonce = generateNonceHex();
    const msg = buildCorroborateMessage(signalId, nonce);
    const signed = await signMessageHex(targetTerritoryId, msg, {
      nonce,
      eligibilityPass,
      apiRequestFn: apiRequest
    });

    const res = await apiRequest(`/api/signals/${encodeURIComponent(signalId)}/corroborate`, {
      method: "POST",
      body: {
        corroborator_type: "citizen",
        note,
        eligibility_pass: signed.eligibility_pass,
        ephemeral_pubkey_hex: signed.ephemeral_pubkey_hex,
        nonce: signed.nonce,
        signature_hex: signed.signature_hex
      }
    });
    showToast(`Corroboração assinada registrada! Camada: ${TIER_LABELS[res.trust_tier] || res.trust_tier}`);
    await Promise.all([loadSignalDetail(signalId), loadSignalsList(), refreshLedgerAudit()]);
  } catch (err) {
    showToast(`Erro ao corroborar: ${err.message}`);
  }
}

export async function handleGenerateDossier(signalId) {
  const box = $("#verifiable-dossier-box");
  if (!box) return;
  box.hidden = false;
  box.innerHTML = `<p class="empty-state">Gerando dossiê verificável no ledger…</p>`;

  try {
    await loadCapibaWasm("./wasm/capiba_wasm.wasm");
    const handshake = await verifyWasmAbiHandshake();
    const d = await apiRequest(`/api/signals/${encodeURIComponent(signalId)}/dossier`, {
      method: "POST"
    });
    state.lastDossier = d;
    const domain = d.policy_domain || {};
    const recipients = d.active_recipients || [];
    const judicialRefs = d.judicial_forum_references || [];
    const ver = d.verification || {};

    const shaProbe = await wasmSha256Hex(
      ver.signed_message || `${d.protocol_code || ""}|${ver.dossier_hash || ""}|${ver.ledger_entry_hash || ""}`
    );
    let dossierChainCheck = null;
    if (Array.isArray(d.ledger_entries) && d.ledger_entries.length > 0) {
      dossierChainCheck = await wasmVerifyLedgerChain(d.ledger_entries, ver.ledger_entry_hash);
    }
    let dossierMerkleCheck = null;
    if (Array.isArray(ver.merkle_leaves) && ver.merkle_leaves.length > 0 && ver.merkle_root) {
      dossierMerkleCheck = await wasmVerifyMerkleRoot(ver.merkle_leaves, ver.merkle_root);
    }
    const hex64Re = /^[0-9a-f]{64}$/i;
    const hashesWellFormed =
      hex64Re.test(String(ver.dossier_hash || "")) &&
      hex64Re.test(String(ver.ledger_entry_hash || ""));

    box.innerHTML = `
      <div class="item-head">
        <strong>Dossiê Verificável · ${escapeHtml(d.protocol_code)}</strong>
        <div class="chip-list" style="margin:0;">
          ${renderWasmVerificationBadge(handshake)}
          <span class="badge badge-primary">LOA ${escapeHtml(domain.loa_function_code || "—")} · Estágio ${escapeHtml(d.escalation_stage)}</span>
        </div>
      </div>
      <div class="chip-list" style="margin:0.35rem 0;">
        <span class="badge ${hashesWellFormed ? "badge-success" : "badge-danger"}">SHA-256 Dossiê &amp; Ledger: ${hashesWellFormed ? "64-hex válido" : "Inválido"}</span>
        ${dossierChainCheck ? `<span class="badge ${dossierChainCheck.valid ? "badge-success" : "badge-danger"}">Cadeia local: ${dossierChainCheck.valid ? "OK" : "Falha"}</span>` : ""}
        ${dossierMerkleCheck ? `<span class="badge ${dossierMerkleCheck.valid ? "badge-success" : "badge-danger"}">Merkle local: ${dossierMerkleCheck.valid ? "OK" : "Falha"}</span>` : ""}
        <span class="badge badge-muted mono">Probe SHA-256 local: ${escapeHtml(shortHash(shaProbe.sha256_hex))}</span>
      </div>
      <p class="mono" style="margin:0.4rem 0;">
        Dossier SHA-256: ${escapeHtml(ver.dossier_hash || "—")}<br>
        Ledger seq #${escapeHtml(ver.ledger_seq ?? "—")}: ${escapeHtml(ver.ledger_entry_hash || "—")}
      </p>
      <div class="item-meta">
        <strong>Destinatários ativos (${escapeHtml(recipients.length)}):</strong>
        ${recipients.map((r) => `${escapeHtml(r.authority_name)} (${escapeHtml(RACI_LABELS[r.raci_role] || r.raci_role)})`).join("; ") || "Nenhum"}
      </div>
      ${
        judicialRefs.length
          ? `<div class="item-meta" style="margin-top:0.35rem;">
              <span class="badge badge-judicial">Somente referência — inércia judicial</span>
              ${judicialRefs.map((j) => escapeHtml(j.authority_name)).join("; ")}
            </div>`
          : ""
      }
      ${
        d.formal_letter_text
          ? `<div class="section-block" style="margin-top:0.65rem;padding-top:0.65rem;">
              <div class="item-head">
                <strong>Ofício / Representação Pronta (156 · Fala.BR · Câmara · MP · TCE)</strong>
                <button type="button" class="btn btn-primary btn-sm" id="btn-copy-formal-letter">Copiar ofício pronto</button>
              </div>
              <pre class="formal-letter-pre">${escapeHtml(d.formal_letter_text)}</pre>
            </div>`
          : ""
      }
    `;
    $("#btn-copy-formal-letter")?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(d.formal_letter_text || "");
        showToast("Ofício pronto copiado para a área de transferência!");
      } catch {
        showToast("Selecione e copie o texto do ofício acima.");
      }
    });
    await refreshLedgerAudit();
    showToast("Dossiê verificável gerado e registrado no ledger.");
  } catch (err) {
    box.innerHTML = `<p style="color:var(--danger);margin:0;">Erro ao gerar dossiê: ${escapeHtml(err.message)}</p>`;
  }
}

export async function handleGenerateDispatchPack(signalId) {
  const box = $("#dispatch-pack-box");
  if (!box) return;
  box.hidden = false;
  box.innerHTML = `<p class="empty-state">Gerando peças jurídicas sanitizadas, carga estrutural e assinatura pós-quântica (Ed25519 + ML-DSA-65)…</p>`;

  try {
    const pack = await apiRequest(`/api/signals/${encodeURIComponent(signalId)}/dispatch-pack`);
    const fallbackMd = pack.oficio_markdown || "";
    const lp = pack.legal_packs || {};
    const tabs = [
      {
        id: "falabr",
        label: "Fala.BR / LAI",
        filename: "falabr-lai",
        markdown: lp.falabr_lai_markdown || fallbackMd
      },
      {
        id: "mp_tce",
        label: "MP / TCE / Defensoria",
        filename: "mp-tce-defensoria",
        markdown: lp.mp_tce_defensoria_markdown || fallbackMd
      },
      {
        id: "acao_popular",
        label: "Ação Popular / ACP",
        filename: "acao-popular-acp",
        markdown: lp.acao_popular_minuta_markdown || fallbackMd
      },
      {
        id: "top_legislators",
        label: "Top-3 Parlamentares",
        filename: "top3-parlamentares",
        markdown: lp.top_legislators_notice_markdown || fallbackMd
      }
    ];

    let activeTabId = tabs[0].id;
    const getActiveTab = () => tabs.find((t) => t.id === activeTabId) || tabs[0];

    const sl = pack.structural_load || null;
    const ppmToPct = (ppm) =>
      ppm !== null && ppm !== undefined ? `${(Number(ppm) / 10000).toFixed(1)}%` : "—";
    const structuralLoadHtml = sl
      ? `
      <div class="dispatch-structural-box">
        <div class="item-head">
          <strong>${formatMathHtml("Enquadramento Estrutural (Anti-Bode-Expiatório · v_struct × v_op)")}</strong>
          <span class="badge ${sl.level === "severe_underfunding" ? "badge-danger" : sl.level === "high_load" ? "badge-gold" : "badge-primary"}">${escapeHtml(sl.label || sl.level || "Em apuração")}</span>
        </div>
        <div class="chip-list" style="margin:0.35rem 0;">
          <span class="badge badge-primary">${formatMathHtml("v_struct:")} ${escapeHtml(ppmToPct(sl.v_struct_ppm))}</span>
          <span class="badge badge-gold">${formatMathHtml("v_op:")} ${escapeHtml(ppmToPct(sl.v_op_ppm))}</span>
          ${sl.framing ? `<span class="badge badge-muted">${escapeHtml(sl.framing)}</span>` : ""}
        </div>
        ${sl.explanation ? `<p class="item-meta" style="margin:0;">${escapeHtml(sl.explanation)}</p>` : ""}
      </div>
    `
      : "";

    const topLegislators = Array.isArray(pack.top_legislators) ? pack.top_legislators : [];
    const topLegislatorsHtml = topLegislators.length
      ? `<div class="chip-list" style="margin-top:0.45rem;">
          <span class="badge badge-gold">Top-3 TSE Território:</span>
          ${topLegislators
            .map((leg) => {
              const name =
                leg.holder_name || leg.candidate_name || leg.name || leg.role_title || "Mandato";
              const party = leg.party_acronym || leg.party || leg.role_title || "TSE";
              const role =
                leg.role_title && leg.role_title !== name && leg.role_title !== party
                  ? ` · ${escapeHtml(leg.role_title)}`
                  : "";
              const hasVotes =
                leg.nominal_votes !== null &&
                leg.nominal_votes !== undefined &&
                leg.nominal_votes !== "" &&
                Number.isFinite(Number(leg.nominal_votes));
              const votes = hasVotes
                ? ` · ${escapeHtml(Number(leg.nominal_votes).toLocaleString("pt-BR"))} votos`
                : "";
              return `<span class="badge badge-muted">${escapeHtml(name)} (${escapeHtml(party)})${role}${votes}</span>`;
            })
            .join("")}
        </div>`
      : "";

    const directTargets = Array.isArray(pack.direct_dispatch_targets) ? pack.direct_dispatch_targets : [];
    const judicialRefs = Array.isArray(pack.reference_only_judicial_targets)
      ? pack.reference_only_judicial_targets
      : [];

    const channelsHtml = directTargets.length
      ? `<ul class="item-list" style="margin-top:0.45rem;">
          ${directTargets
            .map((t) => {
              const chEntries = Object.entries(t.official_channels || {}).filter(
                ([k]) => !["dominio_validado", "verified_by_org", "verified_at"].includes(k)
              );
              const chText = chEntries.length
                ? chEntries.map(([k, v]) => `${escapeHtml(k)}: ${escapeHtml(v)}`).join(" · ")
                : "Canal oficial ainda não cadastrado (use Curadoria de Canais .gov.br abaixo)";
              return `
                <li class="item-row">
                  <div class="item-head">
                    <strong>${escapeHtml(t.authority_name)}</strong>
                    <span class="badge badge-primary">Estágio ${escapeHtml(t.activation_stage)} · ${escapeHtml(RACI_LABELS[t.raci_role] || t.raci_role)}</span>
                  </div>
                  <div class="item-meta">${chText}</div>
                </li>
              `;
            })
            .join("")}
        </ul>`
      : `<p class="empty-state">Nenhum destinatário direto listado.</p>`;

    const judicialHtml = judicialRefs.length
      ? `<div class="item-meta" style="margin-top:0.5rem;">
          <span class="badge badge-judicial">Somente referência — inércia judicial</span>
          ${judicialRefs.map((j) => escapeHtml(j.authority_name)).join("; ")}
        </div>`
      : "";

    box.innerHTML = `
      <div class="item-head">
        <strong>Peças Jurídicas 1-Toque &amp; Ofício PQC</strong>
        <span class="badge badge-success">${escapeHtml(pack.signature_scheme || "ed25519+ml-dsa-65")}</span>
      </div>
      ${structuralLoadHtml}
      ${topLegislatorsHtml}
      <div class="subtab-bar legal-pack-tabs" role="tablist" aria-label="Peças jurídicas prontas para protocolo">
        ${tabs
          .map(
            (tab, idx) => `
          <button
            type="button"
            role="tab"
            class="chip js-legal-pack-tab ${idx === 0 ? "active" : ""}"
            data-pack-tab="${escapeHtml(tab.id)}"
            aria-selected="${idx === 0 ? "true" : "false"}"
          >${escapeHtml(tab.label)}</button>
        `
          )
          .join("")}
      </div>
      <div class="btn-row" style="margin-top:0.55rem;">
        <button type="button" class="btn btn-primary btn-sm" id="btn-copy-oficio">Copiar Peça (1 clique)</button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-download-oficio-md">Baixar .md</button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-print-oficio-pdf">Imprimir / Salvar PDF</button>
        <a
          class="btn btn-accent btn-sm"
          href="${escapeHtml(pack.falabr_url || "https://falabr.cgu.gov.br/")}"
          target="_blank"
          rel="noopener noreferrer"
        >Abrir Fala.BR (CGU) ↗</a>
      </div>
      <pre class="formal-letter-pre" id="oficio-markdown-preview">${escapeHtml(getActiveTab().markdown)}</pre>
      <div class="pqc-seal">
        <div><strong>Selo Criptográfico Pós-Quântico (${escapeHtml(pack.signature_scheme || "ed25519+ml-dsa-65")})</strong></div>
        <div class="mono">payload_sha256: ${escapeHtml(pack.payload_sha256 || "—")}</div>
        <div class="mono">public_key_fingerprint: ${escapeHtml(pack.public_key_fingerprint || "—")}</div>
        ${pack.signature_hex ? `<div class="mono">pqc_signature_hex: ${escapeHtml(shortHash(pack.signature_hex))}</div>` : ""}
      </div>
      <div style="margin-top:0.65rem;">
        <strong style="font-size:0.86rem;">Canais Oficiais dos Destinatários (${escapeHtml(directTargets.length)})</strong>
        ${channelsHtml}
        ${judicialHtml}
      </div>
    `;

    const previewEl = $("#oficio-markdown-preview");
    box.querySelectorAll(".js-legal-pack-tab").forEach((tabBtn) => {
      tabBtn.addEventListener("click", () => {
        activeTabId = tabBtn.dataset.packTab;
        box.querySelectorAll(".js-legal-pack-tab").forEach((b) => {
          const isAct = b.dataset.packTab === activeTabId;
          b.classList.toggle("active", isAct);
          b.setAttribute("aria-selected", isAct ? "true" : "false");
        });
        if (previewEl) {
          previewEl.textContent = getActiveTab().markdown;
        }
      });
    });

    $("#btn-copy-oficio")?.addEventListener("click", async () => {
      const current = getActiveTab();
      try {
        await navigator.clipboard.writeText(current.markdown);
        showToast(`${current.label} copiada para a área de transferência!`);
      } catch {
        showToast("Selecione e copie o texto da peça acima manualmente.");
      }
    });

    $("#btn-download-oficio-md")?.addEventListener("click", () => {
      const current = getActiveTab();
      const blob = new Blob([current.markdown], { type: "text/markdown;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `capiba-${current.filename}-${signalId.slice(0, 8)}.md`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast(`Arquivo Markdown (${current.filename}.md) baixado.`);
    });

    $("#btn-print-oficio-pdf")?.addEventListener("click", () => {
      const current = getActiveTab();
      const printWin = window.open("", "_blank", "width=840,height=720");
      if (!printWin) {
        window.print();
        return;
      }
      printWin.document.write(
        `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><title>${escapeHtml(current.label)} — Capiba</title><link rel="stylesheet" href="./css/01-tokens.css"><link rel="stylesheet" href="./css/02-layout.css"><link rel="stylesheet" href="./css/04-features.css"></head><body class="app-main"><pre class="formal-letter-pre">${escapeHtml(current.markdown)}</pre><footer class="section-block mono">Esquema: ${escapeHtml(pack.signature_scheme || "")}<br>SHA-256: ${escapeHtml(pack.payload_sha256 || "")}<br>Chave Pública: ${escapeHtml(pack.public_key_fingerprint || "")}</footer></body></html>`
      );
      printWin.document.close();
      printWin.focus();
      printWin.print();
    });
  } catch (err) {
    box.innerHTML = `<p style="color:var(--danger);margin:0;">Erro ao gerar Peças Jurídicas PQC: ${escapeHtml(err.message)}</p>`;
  }
}

export async function handleCitizenWitnessAttestation(
  signalId,
  actionKind,
  detail,
  getEvidenceHashFn
) {
  if (!state.citizen) {
    showToast("Entre com seu CPF único para assinar testemunho cidadão.");
    nav.openAuthDrawer("login");
    return;
  }

  const summary = ($("#witness-summary")?.value || "").trim();
  const feedback = $("#witness-attestation-feedback");
  if (summary.length < 10) {
    showToast("Descreva o relato em campo com pelo menos 10 caracteres (zero PII).");
    return;
  }

  const evidenceFile = $("#witness-evidence-file")?.files?.[0];
  let evidenceHash = typeof getEvidenceHashFn === "function" ? getEvidenceHashFn() : null;
  if (!evidenceHash && evidenceFile) {
    evidenceHash = await hashFileSha256(evidenceFile);
  }

  const territoryId = detail?.territory_id || state.activeMunicipality?.id || "";
  const contestedAuthorityId =
    actionKind === "contest" ? detail?.primary_authority_unit_id || null : null;
  const endpoint =
    actionKind === "contest"
      ? `/api/signals/${encodeURIComponent(signalId)}/contest`
      : `/api/signals/${encodeURIComponent(signalId)}/confirm-resolution`;

  try {
    const eligibilityPass = await getOrCreateEligibilityPass(territoryId, apiRequest);
    const message = buildCommunityAttestationMessage(
      signalId,
      actionKind,
      contestedAuthorityId,
      summary,
      evidenceHash
    );
    const signed = await signMessageHex(territoryId, message, {
      eligibilityPass,
      apiRequestFn: apiRequest
    });

    const res = await apiRequest(endpoint, {
      method: "POST",
      body: {
        action_kind: actionKind,
        contested_authority_id: contestedAuthorityId,
        summary,
        evidence_hash: evidenceHash,
        actor_pubkey_hex: signed.ephemeral_pubkey_hex,
        actor_signature_hex: signed.signature_hex,
        eligibility_pass: signed.eligibility_pass,
        nonce: signed.nonce
      }
    });

    const quorumCount = Number(res.quorum_count ?? 1);
    const quorumRequired = Number(res.quorum_required ?? 3);
    const prev = attestationProgress.get(signalId) || {};
    attestationProgress.set(signalId, {
      ...prev,
      quorum_required: quorumRequired,
      ...(actionKind === "contest"
        ? { contest_quorum_count: quorumCount }
        : { confirm_quorum_count: quorumCount })
    });

    const t = getSignalTerm();
    const statusText = res.transitioned
      ? `Quórum atingido (${quorumCount}/${quorumRequired} testemunhas independentes, delta_status_zero = true)! ${t.Singular} atualizado para ${TIER_LABELS[res.new_trust_tier] || res.new_trust_tier}.`
      : `Testemunho assinado registrado (${quorumCount}/${quorumRequired} testemunhas independentes). Aguardando quórum para transição.`;

    showToast(statusText);
    await Promise.all([loadSignalDetail(signalId), loadSignalsList(), refreshLedgerAudit()]);

    const postFeedback = $("#witness-attestation-feedback");
    if (postFeedback) {
      postFeedback.hidden = false;
      postFeedback.className = res.equivocation_detected ? "error-box" : "receipt-box";
      postFeedback.innerHTML = `
        <p style="margin:0;">
          <strong>${escapeHtml(statusText)}</strong>
          ${res.equivocation_detected ? `<br><strong>Aviso:</strong> equivocação detectada e registrada no ledger (EquivocationCertificate).` : ""}
        </p>
      `;
    }
  } catch (err) {
    if (feedback) {
      feedback.hidden = false;
      feedback.className = "error-box";
      feedback.innerHTML = `<p style="margin:0;">Erro ao assinar testemunho: ${escapeHtml(err.message)}</p>`;
    }
    showToast(`Erro no testemunho cidadão: ${err.message}`);
  }
}

export async function loadOfficialChannelFormOptions() {
  const orgSel = $("#ch-org");
  const authSel = $("#ch-authority");
  if (!orgSel || !authSel) return;

  orgSel.innerHTML = state.verifiedOrgs.length
    ? state.verifiedOrgs
        .map((o) => `<option value="${escapeHtml(o.id)}">${escapeHtml(o.name)}</option>`)
        .join("")
    : `<option value="">Nenhuma organização popular verificada nesta cidade</option>`;

  const munId = state.activeMunicipality?.id || "";
  const qs = munId ? `?territory_id=${encodeURIComponent(munId)}` : "";
  try {
    const auths = await apiRequest(`/api/authorities${qs}`);
    state.cityAuthorities = Array.isArray(auths) ? auths : [];
    authSel.innerHTML = state.cityAuthorities.length
      ? state.cityAuthorities
          .map(
            (a) =>
              `<option value="${escapeHtml(a.id)}">${escapeHtml(a.name)} (${escapeHtml(BRANCH_LABELS[a.branch] || a.branch)})</option>`
          )
          .join("")
      : `<option value="">Nenhuma autoridade encontrada</option>`;
  } catch {
    authSel.innerHTML = `<option value="">Erro ao carregar autoridades</option>`;
  }
}

export function validateOfficialDomainInput() {
  const input = $("#ch-value");
  const hint = $("#ch-domain-validation");
  if (!input || !hint) return false;
  const val = input.value.trim();
  if (!val) {
    hint.textContent = "Sufixos aceitos: .gov.br, .leg.br, .mp.br, .jus.br, .def.br, .tc.br";
    hint.className = "domain-validation-hint";
    return false;
  }
  const ok = isValidOfficialDomain(val);
  hint.textContent = ok
    ? "Domínio institucional oficial válido (Eixo F)."
    : "Domínio rejeitado: use apenas .gov.br, .leg.br, .mp.br, .jus.br, .def.br ou .tc.br.";
  hint.className = `domain-validation-hint ${ok ? "valid" : "invalid"}`;
  return ok;
}

export async function handleSubmitOfficialChannel(ev) {
  ev.preventDefault();
  const feedback = $("#official-channel-feedback");
  if (!feedback) return;
  feedback.hidden = true;

  if (!state.citizen) {
    feedback.hidden = false;
    feedback.className = "error-box";
    feedback.innerHTML = `<h3>Sessão cidadã obrigatória</h3><p>Entre com seu CPF único (ou credencial de operador) para auditar e registrar canais oficiais.</p>`;
    nav.openAuthDrawer("login");
    return;
  }

  const community_org_id = $("#ch-org")?.value;
  const authority_id = $("#ch-authority")?.value;
  const channel_type = $("#ch-type")?.value;
  const channel_value = $("#ch-value")?.value.trim() || "";
  const justification = $("#ch-justification")?.value.trim() || "";

  if (!community_org_id || !authority_id || !channel_value || !justification) {
    feedback.hidden = false;
    feedback.className = "error-box";
    feedback.innerHTML = `<h3>Campos obrigatórios</h3><p>Preencha organização verificada, autoridade, canal oficial e justificativa.</p>`;
    return;
  }

  if (!validateOfficialDomainInput()) {
    feedback.hidden = false;
    feedback.className = "error-box";
    feedback.innerHTML = `<h3>Domínio não oficial</h3><p>Apenas domínios terminados em .gov.br, .leg.br, .mp.br, .jus.br, .def.br ou .tc.br são aceitos.</p>`;
    return;
  }

  const btn = $("#btn-submit-official-channel");
  if (btn) btn.disabled = true;

  try {
    const res = await apiRequest(
      `/api/authorities/${encodeURIComponent(authority_id)}/official-channels`,
      {
        method: "POST",
        body: {
          community_org_id,
          channel_type,
          channel_value,
          justification
        }
      }
    );
    feedback.hidden = false;
    feedback.className = "receipt-box";
    feedback.innerHTML = `
      <h3>Canal oficial auditado e gravado no Ledger</h3>
      <p style="margin:0.25rem 0;">
        Autoridade: <strong>${escapeHtml(res.authority_unit_id)}</strong> · Canal <code>${escapeHtml(channel_type)}</code>: <strong>${escapeHtml(channel_value)}</strong>
      </p>
      <p class="mono" style="margin:0;">Ledger seq #${escapeHtml(res.ledger_seq)} · SHA-256: ${escapeHtml(res.entry_hash)}</p>
    `;
    $("#ch-value").value = "";
    $("#ch-justification").value = "";
    validateOfficialDomainInput();
    refreshLedgerAudit();
    showToast("Canal oficial registrado no audit_ledger!");
  } catch (err) {
    feedback.hidden = false;
    feedback.className = "error-box";
    feedback.innerHTML = `<h3>Falha ao registrar canal oficial</h3><p>${escapeHtml(err.message)}</p>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

export function bindCurationEvents() {
  $("#btn-cur-back-to-list")?.addEventListener("click", () => {
    $("#signals-list")?.closest("article")?.scrollIntoView({ behavior: "smooth", block: "start" });
  });
  $("#btn-verify-ledger")?.addEventListener("click", () => {
    refreshLedgerAudit({ manual: true, full: true });
  });
  $("#btn-create-checkpoint")?.addEventListener("click", handleCreateCheckpoint);
  $("#btn-refresh-signals")?.addEventListener("click", loadSignalsList);
  ["#filter-territory", "#filter-tier", "#filter-stage"].forEach((sel) => {
    $(sel)?.addEventListener("change", loadSignalsList);
  });
  $("#ch-value")?.addEventListener("input", validateOfficialDomainInput);
  $("#official-channel-form")?.addEventListener("submit", handleSubmitOfficialChannel);
}
