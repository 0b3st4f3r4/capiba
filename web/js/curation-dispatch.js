/* Capiba PWA — Curation Dispatch, Corroboration, Verifiable Dossier, PQC Legal Packs & Witness Attestation */

import {
  RACI_LABELS,
  TIER_LABELS,
  $,
  copyTextWithFeedback,
  nav,
  showToast,
  state
} from "./state.js";
import {
  escapeHtml,
  formatMathHtml,
  shortHash
} from "./format.js";
import { apiRequest } from "./api.js";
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
  wasmVerifyLedgerChain,
  wasmVerifyMerkleRoot
} from "./wasm-verifier.js";

export const attestationProgress = new Map();

export function renderContextualEvidencePackHtml(cep) {
  if (!cep || typeof cep !== "object") return "";
  const plainGuide = isPlainGuideActive();
  const detLinks = Array.isArray(cep.deterministic_edges)
    ? cep.deterministic_edges
    : Array.isArray(cep.deterministic_links)
      ? cep.deterministic_links
      : Array.isArray(cep.deterministic_flows)
        ? cep.deterministic_flows
        : Array.isArray(cep.deterministic_key_edges)
          ? cep.deterministic_key_edges
          : [];
  const disasters = Array.isArray(cep.s2id_disasters) ? cep.s2id_disasters : [];
  const diaries = Array.isArray(cep.official_diaries)
    ? cep.official_diaries
    : Array.isArray(cep.diaries)
      ? cep.diaries
      : [];
  const excluded = Array.isArray(cep.excluded_attribution)
    ? cep.excluded_attribution
    : Array.isArray(cep.excluded_edge_kinds)
      ? cep.excluded_edge_kinds
      : [];

  const contextChips = [];
  if (cep.territory_id) {
    contextChips.push(`<span class="badge badge-muted">Território: ${escapeHtml(cep.territory_id)}</span>`);
  }
  if (cep.population_estimate != null) {
    contextChips.push(`<span class="badge badge-muted">População est.: ${escapeHtml(cep.population_estimate)}</span>`);
  }
  if (cep.small_cell_protection_active) {
    contextChips.push(`<span class="badge badge-gold">Proteção de célula pequena ativa</span>`);
  }
  if (cep.digital_coercion_shadow_flag || cep.anatel_sombra_digital_flag) {
    contextChips.push(`<span class="badge badge-gold">Risco de sombra digital no território</span>`);
  }
  if (cep.mte_lista_suja_empregadores_total != null && Number(cep.mte_lista_suja_empregadores_total) > 0) {
    contextChips.push(`<span class="badge badge-danger">MTE Lista Suja no território: ${escapeHtml(cep.mte_lista_suja_empregadores_total)}</span>`);
  }
  if (detLinks.length) {
    contextChips.push(`<span class="badge badge-primary">${escapeHtml(detLinks.length)} vínculo(s) direto(s) comprovado(s)</span>`);
  }
  if (disasters.length) {
    contextChips.push(`<span class="badge badge-gold">${escapeHtml(disasters.length)} registro(s) S2iD / Defesa Civil</span>`);
  }
  if (diaries.length) {
    contextChips.push(`<span class="badge badge-muted">${escapeHtml(diaries.length)} registro(s) de diário oficial</span>`);
  }

  const detListHtml = detLinks.length
    ? `<ul class="item-list u-mt-xs">
        ${detLinks
          .slice(0, 6)
          .map((edge) => {
            const label =
              typeof edge === "string"
                ? edge
                : `${edge.source_node_id || edge.from_id || "Origem"} → ${edge.target_node_id || edge.to_id || "Destino"}${edge.contract_id ? ` (${edge.contract_id})` : ""}`;
            return `<li class="item-row"><strong>Vínculo Direto:</strong> ${escapeHtml(label)}</li>`;
          })
          .join("")}
      </ul>`
    : "";

  const ctxItems = [
    ...disasters.map((d) =>
      typeof d === "string" ? `S2iD: ${d}` : `S2iD (${d.year || d.date || "—"}): ${d.title || d.disaster_type || d.summary || JSON.stringify(d)}`
    ),
    ...diaries.map((d) =>
      typeof d === "string" ? `Diário: ${d}` : `Diário (${d.date || "—"}): ${d.title || d.summary || JSON.stringify(d)}`
    )
  ];
  const ctxListHtml = ctxItems.length
    ? `<ul class="item-list u-mt-xs">
        ${ctxItems
          .slice(0, 6)
          .map((line) => `<li class="item-row">${escapeHtml(line)}</li>`)
          .join("")}
      </ul>`
    : "";

  const noteText =
    cep.note ||
    (plainGuide
      ? "Contexto territorial de apoio (não atribui culpa automática nem inclui verbas gerais sem vínculo direto)."
      : "Pacote contextual não-causal: contém apenas vínculos diretos comprovados (DeterministicKey) e contexto territorial (S2iD/diários); Emenda Pix/OpaqueGap e FungiblePool são excluídos.");

  return `
    <section class="contextual-evidence-pack-box" aria-label="Pacote de Evidências Contextuais (Não-Causal)">
      <div class="item-head">
        <strong>${escapeHtml(
          plainGuide
            ? "Contexto Territorial de Apoio (Não-Causal)"
            : "contextual_evidence_pack · DeterministicKey + Contexto Territorial (Não-Causal)"
        )}</strong>
        <span class="badge badge-gold">${escapeHtml(plainGuide ? "Apenas apoio · não-causal" : "Não-causal · zero OpaqueGap/FungiblePool")}</span>
      </div>
      <p class="item-meta u-mt-xs u-mb-0">${escapeHtml(noteText)}</p>
      ${contextChips.length ? `<div class="chip-list u-mt-xs">${contextChips.join("")}</div>` : ""}
      ${
        excluded.length
          ? `<p class="item-meta u-mt-xs u-mb-0">Excluídos da atribuição causal: ${excluded.map((x) => `<code>${escapeHtml(x)}</code>`).join(", ")}</p>`
          : ""
      }
      ${detListHtml}
      ${ctxListHtml}
    </section>
  `;
}

export function renderWasmVerificationBadge(meta) {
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
    await Promise.all([nav.loadSignalDetail(signalId), nav.loadSignalsList(), nav.refreshLedgerAudit()]);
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
    $("#btn-copy-formal-letter")?.addEventListener("click", () =>
      copyTextWithFeedback(
        d.formal_letter_text || "",
        "Ofício pronto copiado para a área de transferência!",
        "Selecione e copie o texto do ofício acima."
      )
    );
    await nav.refreshLedgerAudit();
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

    const contextualEvidenceHtml = renderContextualEvidencePackHtml(pack.contextual_evidence_pack);

    box.innerHTML = `
      <div class="item-head">
        <strong>Peças Jurídicas 1-Toque &amp; Ofício PQC</strong>
        <span class="badge badge-success">${escapeHtml(pack.signature_scheme || "ed25519+ml-dsa-65")}</span>
      </div>
      ${structuralLoadHtml}
      ${topLegislatorsHtml}
      ${contextualEvidenceHtml}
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
        <button type="button" class="btn btn-primary btn-sm" id="btn-copy-dispatch-letter">Copiar Peça (1 clique)</button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-download-dispatch-md">Baixar .md</button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-print-dispatch-pdf">Imprimir / Salvar PDF</button>
        <a
          class="btn btn-accent btn-sm"
          href="${escapeHtml(pack.falabr_url || "https://falabr.cgu.gov.br/")}"
          target="_blank"
          rel="noopener noreferrer"
        >Abrir Fala.BR (CGU) ↗</a>
      </div>
      <pre class="formal-letter-pre" id="dispatch-markdown-preview">${escapeHtml(getActiveTab().markdown)}</pre>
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

    const previewEl = $("#dispatch-markdown-preview");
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

    $("#btn-copy-dispatch-letter")?.addEventListener("click", async () => {
      const current = getActiveTab();
      await copyTextWithFeedback(
        current.markdown,
        `${current.label} copiada para a área de transferência!`,
        "Selecione e copie o texto da peça acima manualmente."
      );
    });

    $("#btn-download-dispatch-md")?.addEventListener("click", () => {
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

    $("#btn-print-dispatch-pdf")?.addEventListener("click", () => {
      const current = getActiveTab();
      const printWin = window.open("", "_blank", "width=840,height=720");
      if (!printWin) {
        window.print();
        return;
      }
      const pdoc = printWin.document;
      pdoc.documentElement.lang = "pt-BR";
      pdoc.head.replaceChildren();
      pdoc.body.replaceChildren();
      pdoc.body.className = "app-main";

      const meta = pdoc.createElement("meta");
      meta.setAttribute("charset", "UTF-8");
      const title = pdoc.createElement("title");
      title.textContent = `${current.label} — Capiba`;
      pdoc.head.append(meta, title);

      for (const href of [
        "./css/01-tokens.css",
        "./css/02-layout.css",
        "./css/03-components.css",
        "./css/04d-civic-panels.css"
      ]) {
        const link = pdoc.createElement("link");
        link.rel = "stylesheet";
        link.href = new URL(href, window.location.href).href;
        pdoc.head.appendChild(link);
      }

      const pre = pdoc.createElement("pre");
      pre.className = "formal-letter-pre";
      pre.textContent = current.markdown || "";

      const footer = pdoc.createElement("footer");
      footer.className = "section-block mono";
      footer.append(
        pdoc.createTextNode(`Esquema: ${pack.signature_scheme || ""}`),
        pdoc.createElement("br"),
        pdoc.createTextNode(`SHA-256: ${pack.payload_sha256 || ""}`),
        pdoc.createElement("br"),
        pdoc.createTextNode(`Chave Pública: ${pack.public_key_fingerprint || ""}`)
      );

      pdoc.body.append(pre, footer);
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
    await Promise.all([nav.loadSignalDetail(signalId), nav.loadSignalsList(), nav.refreshLedgerAudit()]);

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
