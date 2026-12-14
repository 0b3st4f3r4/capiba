/* Capiba PWA — Curation & Audit, Official .gov.br Channels, and Merkle Ledger */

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
import { isPlainGuideActive } from "./accessibility.js";
import {
  loadCapibaWasm,
  verifyWasmAbiHandshake,
  wasmSha256Hex,
  wasmVerifyCheckpointProof,
  wasmVerifyLedgerChain,
  wasmVerifyMerkleRoot
} from "./wasm-verifier.js";

import {
  attestationProgress,
  handleCitizenWitnessAttestation,
  handleCorroborate,
  handleGenerateDispatchPack,
  handleGenerateDossier,
  renderContextualEvidencePackHtml,
  renderWasmVerificationBadge
} from "./curation-dispatch.js";

export {
  handleCitizenWitnessAttestation,
  handleCorroborate,
  handleGenerateDispatchPack,
  handleGenerateDossier,
  renderContextualEvidencePackHtml
};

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

function renderPrecedentsAccordionHtml(detail) {
  const rawList =
    detail?.precedents ||
    detail?.memories ||
    detail?.institutional_memories ||
    detail?.similar_precedents ||
    detail?.precedent_cases ||
    [];
  const list = Array.isArray(rawList) ? rawList : [];
  const plainGuide = isPlainGuideActive();

  const bodyHtml = list.length
    ? `<ul class="item-list">
        ${list
          .map((item) => {
            const title =
              item?.protocol_code || item?.title || item?.case_id || item?.id || "Precedente";
            const summary = item?.summary || item?.outcome || item?.description || "";
            const metaParts = [];
            if (item?.territory_name || item?.territory_id) {
              metaParts.push(item.territory_name || item.territory_id);
            }
            if (item?.trust_tier || item?.verdict) {
              metaParts.push(TIER_LABELS[item.trust_tier] || item.trust_tier || item.verdict);
            }
            if (item?.created_at || item?.year) {
              metaParts.push(item.created_at ? formatDateTime(item.created_at) : String(item.year));
            }
            return `
              <li class="item-row">
                <div class="item-head">
                  <strong>${escapeHtml(title)}</strong>
                  ${item?.similarity_score != null ? `<span class="badge badge-muted">${escapeHtml(item.similarity_score)}</span>` : ""}
                </div>
                ${summary ? `<div>${escapeHtml(summary)}</div>` : ""}
                ${metaParts.length ? `<div class="item-meta">${escapeHtml(metaParts.join(" · "))}</div>` : ""}
              </li>
            `;
          })
          .join("")}
      </ul>`
    : `<p class="empty-state">Nenhum precedente ou memória institucional encontrado para este caso.</p>`;

  return `
    <details class="dossier-accordion u-mt-sm" id="signal-precedents-panel">
      <summary class="dossier-accordion-summary">
        <span>${escapeHtml(
          plainGuide
            ? "Precedentes & Memória Institucional (somente consulta)"
            : "Precedentes / Memórias Institucionais (referência independente)"
        )}</span>
        <span class="badge badge-muted">${escapeHtml(list.length)}</span>
      </summary>
      <div class="dossier-accordion-body">
        <p class="item-meta u-mt-0 u-mb-sm">
          ${escapeHtml(
            plainGuide
              ? "Estes registros passados servem apenas para leitura. Eles nunca preenchem nem decidem o veredito oficial deste chamado."
              : "Consulta estritamente informativa: precedentes históricos não pré-preenchem nem vinculam o formulário de veredito oficial."
          )}
        </p>
        ${bodyHtml}
      </div>
    </details>
  `;
}

export function classifyEventProbativeTier(ev) {
  const verifiedByAuthority = Boolean(ev?.verified_by_authority);
  const kind = String(ev?.event_kind || "");
  const responseKind = String(ev?.response_kind || "");
  const hasEvidenceHash =
    typeof ev?.evidence_hash === "string" && ev.evidence_hash.trim().length > 0;
  const isCommunityWitness =
    kind === "response_contested_by_community" || kind === "community_resolution_confirmed";

  if (verifiedByAuthority) {
    return {
      tier: "ed25519_signed",
      rowClass: "item-row item-row--ed25519",
      badgeClass: "badge-success",
      badgeLabel: "Evidência Assinada (Ed25519)",
      probativeWeightText: hasEvidenceHash
        ? "Peso probatório pleno: assinatura Ed25519 verificada da autoridade + hash de evidência."
        : "Peso probatório pleno: assinatura Ed25519 verificada da autoridade.",
      hasEvidenceHash,
      verifiedByAuthority: true
    };
  }

  if (responseKind === "protocol_only" || kind === "authority_response") {
    return {
      tier: "unconfirmed_protocol",
      rowClass: "item-row item-row--unconfirmed",
      badgeClass: "badge-gold",
      badgeLabel: "Protocolo Não Confirmado (sem Ed25519)",
      probativeWeightText:
        "Peso probatório preliminar: protocolo não confirmado sem assinatura Ed25519 (não equivale a prova nem encerra SLA).",
      hasEvidenceHash,
      verifiedByAuthority: false
    };
  }

  if (isCommunityWitness) {
    return {
      tier: "community_witness_ed25519",
      rowClass: "item-row item-row--community-witness",
      badgeClass: "badge-primary",
      badgeLabel: "Testemunho Cidadão Assinado (Ed25519 Efêmero)",
      probativeWeightText:
        "Peso probatório comunitário: testemunho em campo com chave efêmera Ed25519 (sem validação da autoridade).",
      hasEvidenceHash,
      verifiedByAuthority: false
    };
  }

  return {
    tier: "informational_unverified",
    rowClass: "item-row item-row--unconfirmed",
    badgeClass: "badge-muted",
    badgeLabel: "Registro sem Assinatura Ed25519",
    probativeWeightText:
      "Peso probatório informativo: registro de tramitação sem assinatura criptográfica Ed25519 de autoridade.",
    hasEvidenceHash,
    verifiedByAuthority: false
  };
}

export function renderEventListItemHtml(ev) {
  const probative = classifyEventProbativeTier(ev);
  return `
    <li class="${probative.rowClass}" data-probative-tier="${escapeHtml(probative.tier)}" data-verified-by-authority="${probative.verifiedByAuthority ? "true" : "false"}">
      <div class="item-head">
        <div class="chip-list" style="margin:0;">
          <strong>${escapeHtml(ev.event_kind)}</strong>
          <span class="badge ${probative.badgeClass}">${escapeHtml(probative.badgeLabel)}</span>
        </div>
        <span class="badge badge-muted">Estágio ${escapeHtml(ev.stage)} · ${escapeHtml(formatDateTime(ev.created_at))}</span>
      </div>
      <div>${escapeHtml(ev.summary)}</div>
      <div class="item-meta">
        ${escapeHtml(probative.probativeWeightText)}
        ${probative.hasEvidenceHash ? ` · <span class="mono">Evidência SHA-256: ${escapeHtml(shortHash(ev.evidence_hash))}</span>` : ""}
      </div>
      <div class="item-meta">
        Autoridade: ${escapeHtml(ev.authority_name || ev.authority_unit_id)}
        ${ev.community_org_id ? ` · OSC: ${escapeHtml(ev.community_org_id)}` : ""}
      </div>
    </li>
  `;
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
            ${detail.events.map((ev) => renderEventListItemHtml(ev)).join("")}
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
          ${
            detail.carcara_collected || detail.trust_tier === "carcara_collected"
              ? `<div class="chip-list" style="margin-top:0.35rem;"><span class="badge badge-gold" title="Coleta comunitária com consentimento verbal declarado">Coleta Comunitária (Carcará) · consentimento verbal declarado · aguarda quórum independente</span></div>`
              : ""
          }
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

      ${renderPrecedentsAccordionHtml(detail)}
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
