/* Capiba PWA — Curadoria & Auditoria, Ofício PQC / Fala.BR, Canais Oficiais .gov.br e Ledger Merkle */

import {
  BRANCH_LABELS,
  RACI_LABELS,
  SPHERE_LABELS,
  TIER_LABELS,
  $,
  showToast,
  state
} from "./state.js";
import {
  escapeHtml,
  formatDateTime,
  isValidOfficialDomain,
  renderTargetsByStage,
  shortHash,
  tierBadgeClass
} from "./format.js";
import { apiRequest, getLocalPseudonymId } from "./api.js";
import { getSignalTerm } from "./uf-theme.js";

export async function refreshLedgerAudit() {
  const headerDot = $("#header-ledger-dot");
  const headerText = $("#header-ledger-text");
  const banner = $("#ledger-audit-card");
  const summaryEl = $("#ledger-audit-summary");
  const hashesEl = $("#ledger-audit-hashes");

  try {
    const res = await apiRequest("/api/ledger/verify");
    const valid = Boolean(res.valid);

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
      summaryEl.innerHTML = valid
        ? `<span class="badge badge-success">Cadeia SHA-256 Íntegra</span> · ${escapeHtml(res.checked_entries)} registros verificados sem adulteração.`
        : `<span class="badge badge-danger">Falha de Integridade</span> · ${escapeHtml(res.error || "Divergência detectada")}`;
    }
    if (hashesEl) {
      const cp = res.latest_checkpoint;
      hashesEl.textContent = cp
        ? `Último hash: ${shortHash(res.last_entry_hash)} | Merkle checkpoint #${cp.id} (seq ${cp.seq_start}–${cp.seq_end}): ${shortHash(cp.merkle_root)}`
        : `Último hash: ${shortHash(res.last_entry_hash)} | Nenhum checkpoint Merkle criado ainda.`;
    }
  } catch (err) {
    if (headerDot) headerDot.classList.add("err");
    if (headerText) headerText.textContent = "Ledger indisponível";
    if (summaryEl) summaryEl.textContent = `Erro ao verificar ledger: ${err.message}`;
  }
}

export async function handleCreateCheckpoint() {
  try {
    const cp = await apiRequest("/api/ledger/checkpoints", {
      method: "POST",
      body: { external_anchor_ref: "pwa-auditoria-recife" }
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
  listEl.innerHTML = `<li class="empty-state">Carregando ${escapeHtml(t.plural)}…</li>`;

  try {
    const signals = await apiRequest(`/api/signals${qs}`);
    if (!signals.length) {
      listEl.innerHTML = `<li class="empty-state">${escapeHtml(t.Nenhum)} ${escapeHtml(t.singular)} ${escapeHtml(t.encontrado)} para os filtros selecionados.</li>`;
      return;
    }

    listEl.innerHTML = signals
      .map(
        (s) => `
      <li
        class="item-row clickable ${s.id === state.selectedSignalId ? "selected" : ""}"
        data-signal-id="${escapeHtml(s.id)}"
      >
        <div class="item-head">
          <strong class="mono">${escapeHtml(s.protocol_code)}</strong>
          <span class="badge ${tierBadgeClass(s.trust_tier)}">${escapeHtml(TIER_LABELS[s.trust_tier] || s.trust_tier)}</span>
        </div>
        <div style="margin-top:0.25rem;">${escapeHtml(s.summary)}</div>
        <div class="item-meta">
          ${escapeHtml(s.territory_name || s.territory_id)} · Estágio ${escapeHtml(s.current_escalation_stage)} · Score ${escapeHtml(s.algedonic_score)}
        </div>
      </li>
    `
      )
      .join("");

    listEl.querySelectorAll("[data-signal-id]").forEach((item) => {
      item.addEventListener("click", () => {
        state.selectedSignalId = item.dataset.signalId;
        listEl.querySelectorAll("[data-signal-id]").forEach((el) => {
          el.classList.toggle("selected", el.dataset.signalId === state.selectedSignalId);
        });
        loadSignalDetail(state.selectedSignalId);
      });
    });

    if (!state.selectedSignalId && signals.length > 0) {
      state.selectedSignalId = signals[0].id;
      listEl.querySelectorAll("[data-signal-id]").forEach((el) => {
        el.classList.toggle("selected", el.dataset.signalId === state.selectedSignalId);
      });
      loadSignalDetail(state.selectedSignalId);
    }
  } catch (err) {
    listEl.innerHTML = `<li class="error-box">Erro ao listar ${escapeHtml(t.plural)}: ${escapeHtml(err.message)}</li>`;
  }
}

export async function loadSignalDetail(signalId) {
  const card = $("#signal-detail-card");
  if (!card || !signalId) return;
  const t = getSignalTerm();
  card.innerHTML = `<h2 class="card-title">Painel de Curadoria</h2><p class="empty-state">Carregando ${escapeHtml(t.singular)}…</p>`;

  try {
    const detail = await apiRequest(`/api/signals/${encodeURIComponent(signalId)}`);
    state.selectedSignalDetail = detail;

    const orgOptions =
      state.verifiedOrgs.length > 0
        ? state.verifiedOrgs
            .map((o) => `<option value="${escapeHtml(o.id)}">${escapeHtml(o.name)}</option>`)
            .join("")
        : `<option value="">Nenhuma organização verificada cadastrada</option>`;

    const dispatchableTargets = (detail.targets || []).filter((t) => t.can_receive_direct_dispatch);
    const authOptions =
      dispatchableTargets.length > 0
        ? dispatchableTargets
            .map(
              (t) =>
                `<option value="${escapeHtml(t.authority_unit_id)}">${escapeHtml(t.authority_name)} (Estágio ${escapeHtml(t.activation_stage)})</option>`
            )
            .join("")
        : `<option value="${escapeHtml(detail.primary_authority_unit_id)}">${escapeHtml(detail.primary_authority_name || detail.primary_authority_unit_id)}</option>`;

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
        </div>
        <span class="badge ${tierBadgeClass(detail.trust_tier)}">${escapeHtml(TIER_LABELS[detail.trust_tier] || detail.trust_tier)}</span>
      </div>

      <p style="margin:0.75rem 0;">${escapeHtml(detail.summary)}</p>

      <div class="metrics-grid">
        <div class="metric-box">
          <span class="metric-label">Score Algedônico</span>
          <span class="metric-value">${escapeHtml(detail.algedonic_score)}</span>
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
          <span class="metric-meta">${escapeHtml(detail.corroborations.citizens)} cidadãos · ${escapeHtml(detail.corroborations.community_orgs)} OSCs</span>
        </div>
      </div>

      <div class="section-block">
        <h3>Ações de Curadoria e Governança</h3>

        <div class="action-panel">
          <h4>1. Corroborar ${escapeHtml(t.Singular)} (Cidadão ou Organização Popular Verificada)</h4>
          <div class="form-grid two-col">
            <div class="field">
              <label for="corr-type">Tipo de corroboração</label>
              <select id="corr-type">
                <option value="citizen">Morador / Cidadão (pseudônimo)</option>
                <option value="community_org">Organização Popular Verificada</option>
              </select>
            </div>
            <div class="field" id="corr-org-wrap" hidden>
              <label for="corr-org">Organização verificada</label>
              <select id="corr-org">${orgOptions}</select>
            </div>
          </div>
          <div class="field" style="margin-top:0.5rem;">
            <label for="corr-note">Nota de campo (opcional)</label>
            <input type="text" id="corr-note" placeholder="Ex.: Confirmado em visita comunitária.">
          </div>
          <div class="btn-row">
            <button type="button" id="btn-corroborate" class="btn btn-primary btn-sm">Registrar Corroboração</button>
            <button type="button" id="btn-generate-dossier" class="btn btn-secondary btn-sm">Gerar Dossiê Verificável</button>
            <button type="button" id="btn-dispatch-pack" class="btn btn-accent btn-sm">Gerar Ofício PQC &amp; Protocolar no Fala.BR</button>
          </div>
          <div id="verifiable-dossier-box" class="dossier-output" hidden></div>
          <div id="dispatch-pack-box" class="dispatch-pack-box" hidden></div>
        </div>

        <div class="action-panel">
          <h4>2. Registrar Resposta Oficial da Autoridade (→ response_under_review)</h4>
          <div class="form-grid">
            <div class="field">
              <label for="resp-authority">Autoridade respondente</label>
              <select id="resp-authority">${authOptions}</select>
            </div>
            <div class="field">
              <label for="resp-summary">Resumo da resposta oficial</label>
              <input type="text" id="resp-summary" placeholder="Ex.: Secretaria informou abertura de chamamento para nova turma.">
            </div>
          </div>
          <div class="btn-row">
            <button type="button" id="btn-record-response" class="btn btn-secondary btn-sm">Registrar Resposta Oficial</button>
          </div>
        </div>

        <div class="action-panel">
          <h4>3. Contestar Resposta (Anti-Maquiagem → escalona estágio +1)</h4>
          <div class="form-grid two-col">
            <div class="field">
              <label for="contest-org">Organização verificada</label>
              <select id="contest-org">${orgOptions}</select>
            </div>
            <div class="field">
              <label for="contest-authority">Autoridade contestada</label>
              <select id="contest-authority">${authOptions}</select>
            </div>
          </div>
          <div class="field" style="margin-top:0.5rem;">
            <label for="contest-summary">Evidência de campo da contestação</label>
            <input type="text" id="contest-summary" placeholder="Ex.: Problema persiste em campo após prazo informado.">
          </div>
          <div class="btn-row">
            <button type="button" id="btn-contest-response" class="btn btn-accent btn-sm">Contestar e Escalonar</button>
          </div>
        </div>

        <div class="action-panel">
          <h4>4. Confirmar Resolução em Campo (→ resolved_confirmed)</h4>
          <div class="form-grid two-col">
            <div class="field">
              <label for="resolve-org">Organização verificada</label>
              <select id="resolve-org">${orgOptions}</select>
            </div>
            <div class="field">
              <label for="resolve-summary">Relato de confirmação em campo</label>
              <input type="text" id="resolve-summary" placeholder="Ex.: Serviço normalizado e verificado pela comunidade.">
            </div>
          </div>
          <div class="btn-row">
            <button type="button" id="btn-confirm-resolution" class="btn btn-primary btn-sm">Confirmar Resolução em Campo</button>
          </div>
        </div>
      </div>

      <div class="section-block">
        <h3>Escada RACI de Destinatários</h3>
        ${renderTargetsByStage(detail.targets, detail.current_escalation_stage)}
      </div>

      <div class="section-block">
        <h3>Histórico Auditável de Eventos</h3>
        ${eventsHtml}
      </div>
    `;

    const corrType = $("#corr-type");
    corrType?.addEventListener("change", () => {
      $("#corr-org-wrap").hidden = corrType.value !== "community_org";
    });

    $("#btn-corroborate")?.addEventListener("click", () => handleCorroborate(signalId));
    $("#btn-generate-dossier")?.addEventListener("click", () => handleGenerateDossier(signalId));
    $("#btn-dispatch-pack")?.addEventListener("click", () => handleGenerateDispatchPack(signalId));
    $("#btn-record-response")?.addEventListener("click", () => handleRecordResponse(signalId));
    $("#btn-contest-response")?.addEventListener("click", () => handleContestResponse(signalId));
    $("#btn-confirm-resolution")?.addEventListener("click", () => handleConfirmResolution(signalId));
  } catch (err) {
    card.innerHTML = `<div class="error-box"><h3>Erro ao carregar ${escapeHtml(t.singular)}</h3><p>${escapeHtml(err.message)}</p></div>`;
  }
}

export async function handleCorroborate(signalId) {
  const type = $("#corr-type").value;
  const note = $("#corr-note").value.trim() || null;
  const body =
    type === "community_org"
      ? {
          corroborator_type: "community_org",
          community_org_id: $("#corr-org").value,
          note
        }
      : {
          corroborator_type: "citizen",
          corroborator_id: `${getLocalPseudonymId()}-${Math.random().toString(36).slice(2, 6)}`,
          note
        };

  try {
    const res = await apiRequest(`/api/signals/${encodeURIComponent(signalId)}/corroborate`, {
      method: "POST",
      body
    });
    showToast(`Corroboração registrada! Camada: ${TIER_LABELS[res.trust_tier] || res.trust_tier}`);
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
    const d = await apiRequest(`/api/signals/${encodeURIComponent(signalId)}/dossier`, {
      method: "POST"
    });
    state.lastDossier = d;
    const domain = d.policy_domain || {};
    const recipients = d.active_recipients || [];
    const judicialRefs = d.judicial_forum_references || [];
    const ver = d.verification || {};

    box.innerHTML = `
      <div class="item-head">
        <strong>Dossiê Verificável · ${escapeHtml(d.protocol_code)}</strong>
        <span class="badge badge-primary">LOA ${escapeHtml(domain.loa_function_code || "—")} · Estágio ${escapeHtml(d.escalation_stage)}</span>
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
  box.innerHTML = `<p class="empty-state">Gerando ofício sanitizado e assinatura pós-quântica (Ed25519 + ML-DSA-65)…</p>`;

  try {
    const pack = await apiRequest(`/api/signals/${encodeURIComponent(signalId)}/dispatch-pack`);
    const markdown = pack.oficio_markdown || "";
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
        <strong>Ofício PQC Pronto para Protocolo Oficial</strong>
        <span class="badge badge-success">${escapeHtml(pack.signature_scheme || "ed25519+ml-dsa-65")}</span>
      </div>
      <div class="btn-row" style="margin-top:0.55rem;">
        <button type="button" class="btn btn-primary btn-sm" id="btn-copy-oficio">Copiar Ofício (1 clique)</button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-download-oficio-md">Baixar Markdown (.md)</button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-print-oficio-pdf">Imprimir / Salvar PDF</button>
        <a
          class="btn btn-accent btn-sm"
          href="${escapeHtml(pack.falabr_url || "https://falabr.cgu.gov.br/")}"
          target="_blank"
          rel="noopener noreferrer"
        >Abrir Fala.BR (CGU) ↗</a>
      </div>
      <pre class="formal-letter-pre" id="oficio-markdown-preview">${escapeHtml(markdown)}</pre>
      <div class="pqc-seal">
        <div><strong>Selo Criptográfico Pós-Quântico (${escapeHtml(pack.signature_scheme || "ed25519+ml-dsa-65")})</strong></div>
        <div class="mono">payload_sha256: ${escapeHtml(pack.payload_sha256 || "—")}</div>
        <div class="mono">public_key_fingerprint: ${escapeHtml(pack.public_key_fingerprint || "—")}</div>
      </div>
      <div style="margin-top:0.65rem;">
        <strong style="font-size:0.86rem;">Canais Oficiais dos Destinatários (${escapeHtml(directTargets.length)})</strong>
        ${channelsHtml}
        ${judicialHtml}
      </div>
    `;

    $("#btn-copy-oficio")?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(markdown);
        showToast("Ofício PQC copiado para a área de transferência!");
      } catch {
        showToast("Selecione e copie o texto do ofício manualmente.");
      }
    });

    $("#btn-download-oficio-md")?.addEventListener("click", () => {
      const blob = new Blob([markdown], { type: "text/markdown;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `oficio-capiba-${signalId.slice(0, 8)}.md`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast("Arquivo Markdown (.md) baixado.");
    });

    $("#btn-print-oficio-pdf")?.addEventListener("click", () => {
      const printWin = window.open("", "_blank", "width=840,height=720");
      if (!printWin) {
        window.print();
        return;
      }
      printWin.document.write(
        `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><title>Ofício Capiba</title><style>body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;color:#111;line-height:1.5}pre{white-space:pre-wrap;font-family:inherit;font-size:14px}footer{margin-top:1.5rem;padding-top:0.75rem;border-top:1px solid #ccc;font-family:monospace;font-size:11px;word-break:break-all}</style></head><body><pre>${escapeHtml(markdown)}</pre><footer>Esquema: ${escapeHtml(pack.signature_scheme || "")}<br>SHA-256: ${escapeHtml(pack.payload_sha256 || "")}<br>Chave Pública: ${escapeHtml(pack.public_key_fingerprint || "")}</footer></body></html>`
      );
      printWin.document.close();
      printWin.focus();
      printWin.print();
    });
  } catch (err) {
    box.innerHTML = `<p style="color:var(--danger);margin:0;">Erro ao gerar Ofício PQC: ${escapeHtml(err.message)}</p>`;
  }
}

export async function handleRecordResponse(signalId) {
  const authority_unit_id = $("#resp-authority").value;
  const summary = $("#resp-summary").value.trim();
  if (!summary) {
    showToast("Informe o resumo da resposta oficial.");
    return;
  }
  try {
    await apiRequest(`/api/signals/${encodeURIComponent(signalId)}/respond`, {
      method: "POST",
      body: {
        authority_unit_id,
        summary,
        verified_by_authority: true
      }
    });
    showToast("Resposta oficial registrada (estado: Resposta em Revisão).");
    await Promise.all([loadSignalDetail(signalId), loadSignalsList(), refreshLedgerAudit()]);
  } catch (err) {
    showToast(`Erro ao registrar resposta: ${err.message}`);
  }
}

export async function handleContestResponse(signalId) {
  const community_org_id = $("#contest-org").value;
  const contested_authority_id = $("#contest-authority").value;
  const summary = $("#contest-summary").value.trim();
  if (!community_org_id || !summary) {
    showToast("Selecione a organização verificada e descreva a evidência de campo.");
    return;
  }
  try {
    await apiRequest(`/api/signals/${encodeURIComponent(signalId)}/contest`, {
      method: "POST",
      body: {
        community_org_id,
        contested_authority_id,
        summary
      }
    });
    const t = getSignalTerm();
    showToast(`Resposta contestada! ${t.Singular} ${t.escalonado} para o próximo estágio.`);
    await Promise.all([loadSignalDetail(signalId), loadSignalsList(), refreshLedgerAudit()]);
  } catch (err) {
    showToast(`Erro ao contestar: ${err.message}`);
  }
}

export async function handleConfirmResolution(signalId) {
  const community_org_id = $("#resolve-org").value;
  const summary = $("#resolve-summary").value.trim();
  if (!community_org_id || !summary) {
    showToast("Selecione a organização verificada e descreva a confirmação em campo.");
    return;
  }
  try {
    await apiRequest(`/api/signals/${encodeURIComponent(signalId)}/confirm-resolution`, {
      method: "POST",
      body: {
        community_org_id,
        summary
      }
    });
    showToast("Resolução confirmada em campo no ledger!");
    await Promise.all([loadSignalDetail(signalId), loadSignalsList(), refreshLedgerAudit()]);
  } catch (err) {
    showToast(`Erro ao confirmar resolução: ${err.message}`);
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
  $("#btn-verify-ledger")?.addEventListener("click", refreshLedgerAudit);
  $("#btn-create-checkpoint")?.addEventListener("click", handleCreateCheckpoint);
  $("#btn-refresh-signals")?.addEventListener("click", loadSignalsList);
  ["#filter-territory", "#filter-tier", "#filter-stage"].forEach((sel) => {
    $(sel)?.addEventListener("change", loadSignalsList);
  });
  $("#ch-value")?.addEventListener("input", validateOfficialDomainInput);
  $("#official-channel-form")?.addEventListener("submit", handleSubmitOfficialChannel);
}
