/* Capiba PWA — Pre-Retaliation Temporal Vault (Zero PII · Local SHA-256 Hash + Ephemeral Ed25519 + PQC Receipt)
 *
 * Public servants, contractors, and citizens can seal the SHA-256 hash of local evidence
 * without uploading the file or logging in, generating a bitemporal receipt anchored in `audit_ledger`.
 */

import { $, copyTextWithFeedback, nav, renderErrorState, showToast } from "./state.js";
import { escapeHtml, formatDateTime, shortHash } from "./format.js";
import { apiRequest } from "./api.js";
import {
  buildTemporalVaultSealingMessage,
  buildTemporalVaultSealingMessageV2,
  ed25519SignWithSeed,
  generateNonceHex,
  hashFileSha256
} from "./device-crypto.js";

export { buildTemporalVaultSealingMessage, buildTemporalVaultSealingMessageV2 };

export const VAULT_CATEGORIES = [
  { value: "saude", label: "Saúde (UBS, UPA, Hospital, Insumos)" },
  { value: "educacao", label: "Educação (Escola, Creche, Merenda, Transporte)" },
  { value: "obras_contratos", label: "Obras, Contratos e Licitações" },
  { value: "assistencia_social", label: "Assistência Social (CRAS, CREAS, Benefícios)" },
  { value: "integridade_assedio", label: "Integridade, Retaliação ou Assédio Institucional" }
];

let selectedEvidenceHash = "";
let selectedFileMeta = null;

export function wipeVaultMemory() {
  selectedEvidenceHash = "";
  selectedFileMeta = null;
  const input = $("#vault-file-input");
  if (input) input.value = "";
  const statusEl = $("#vault-file-hash-status");
  if (statusEl) {
    statusEl.textContent =
      "Nenhum arquivo selecionado. O arquivo é processado 100% no seu dispositivo e nunca é enviado.";
  }
  const sealRes = $("#vault-seal-result");
  if (sealRes) {
    sealRes.hidden = true;
    sealRes.innerHTML = "";
  }
  const verRes = $("#vault-verify-result");
  if (verRes) {
    verRes.hidden = true;
    verRes.innerHTML = "";
  }
}

function generateEphemeralSeed32() {
  const seed = new Uint8Array(32);
  if (typeof globalThis !== "undefined" && globalThis.crypto?.getRandomValues) {
    globalThis.crypto.getRandomValues(seed);
    return seed;
  }
  throw new Error("crypto.getRandomValues indisponível para chave efêmera.");
}

function formatByteSize(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

async function handleVaultFileSelected(file) {
  const statusEl = $("#vault-file-hash-status");
  const submitBtn = $("#btn-vault-seal");
  const copyHashBtn = $("#btn-vault-copy-hash");
  if (!file) {
    selectedEvidenceHash = "";
    selectedFileMeta = null;
    if (statusEl) {
      statusEl.textContent =
        "Nenhum arquivo selecionado. O arquivo é processado 100% no seu dispositivo e nunca é enviado.";
    }
    if (submitBtn) submitBtn.disabled = true;
    if (copyHashBtn) copyHashBtn.hidden = true;
    return;
  }

  if (statusEl) {
    statusEl.textContent = `Calculando SHA-256 local de "${file.name}" (${formatByteSize(file.size)})…`;
  }
  if (submitBtn) submitBtn.disabled = true;
  if (copyHashBtn) copyHashBtn.hidden = true;

  try {
    const shaHex = await hashFileSha256(file);
    selectedEvidenceHash = shaHex;
    selectedFileMeta = { name: file.name, size: file.size };
    if (statusEl) {
      statusEl.innerHTML = `<strong>SHA-256 local pronto (zero upload):</strong> <span class="mono">${escapeHtml(shaHex)}</span> · arquivo <em>${escapeHtml(file.name)}</em> (${escapeHtml(formatByteSize(file.size))})`;
    }
    if (submitBtn) submitBtn.disabled = false;
    if (copyHashBtn) copyHashBtn.hidden = false;
  } catch (err) {
    selectedEvidenceHash = "";
    selectedFileMeta = null;
    if (statusEl) {
      statusEl.textContent = `Erro ao calcular SHA-256 local: ${err.message}`;
    }
    if (copyHashBtn) copyHashBtn.hidden = true;
  }
}

export async function sealTemporalVaultEvidence({
  evidenceSha256,
  territoryId = "",
  category = "integridade_assedio",
  protectiveMode = false
}) {
  const normSha = String(evidenceSha256 || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normSha)) {
    throw new Error("Hash SHA-256 da evidência inválido (esperado 64 hex).");
  }
  const cleanTerritory = String(territoryId || "").trim() || null;
  const cleanCategory = String(category || "").trim();
  if (!cleanCategory) {
    throw new Error("Selecione uma categoria para selagem.");
  }

  const seed = generateEphemeralSeed32();
  const nonce = generateNonceHex();
  const prot = Boolean(protectiveMode);
  const canonicalMsg = buildTemporalVaultSealingMessageV2(
    normSha,
    cleanTerritory || "",
    cleanCategory,
    nonce,
    prot
  );
  const signed = ed25519SignWithSeed(seed, canonicalMsg);

  return apiRequest("/api/vault/seal", {
    method: "POST",
    body: {
      evidence_sha256: normSha,
      territory_id: cleanTerritory,
      category: cleanCategory,
      sealing_pubkey_hex: signed.publicKeyHex,
      sealing_signature_hex: signed.signatureHex,
      nonce,
      protective_mode: prot
    }
  });
}

export async function verifyTemporalVaultSeal(sealId) {
  const cleanId = String(sealId || "").trim();
  if (!cleanId) {
    throw new Error("Informe o ID do selo (seal_id) para verificar.");
  }
  return apiRequest(`/api/vault/verify/${encodeURIComponent(cleanId)}`);
}

function downloadVaultReceiptJson(receipt) {
  let exportPayload = receipt;
  if (receipt?.receipt_json && typeof receipt.receipt_json === "string") {
    try {
      exportPayload = {
        ...JSON.parse(receipt.receipt_json),
        seal_salt_hex: receipt.seal_salt_hex || null,
        server_public_key: receipt.server_public_key || null,
        ledger_entry_hash: receipt.ledger_entry_hash || null
      };
    } catch {
      exportPayload = receipt;
    }
  }
  const blob = new Blob([JSON.stringify(exportPayload, null, 2)], {
    type: "application/json;charset=utf-8"
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `cofre-temporal-capiba-${String(receipt.seal_id || "recibo").slice(0, 8)}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

async function handleVaultSealSubmit(ev) {
  ev.preventDefault();
  const outBox = $("#vault-seal-result");
  const btn = $("#btn-vault-seal");
  if (!outBox) return;

  if (!selectedEvidenceHash) {
    outBox.hidden = false;
    outBox.className = "error-box";
    outBox.innerHTML = `<h3>Arquivo local obrigatório</h3><p>Selecione ou solte um arquivo local para calcular o SHA-256 no navegador antes de selar.</p>`;
    return;
  }

  const category = $("#vault-category")?.value || "integridade_assedio";
  const territoryId = $("#vault-territory")?.value || "";
  const protectiveMode = Boolean($("#vault-protective-mode")?.checked);

  if (btn) btn.disabled = true;
  outBox.hidden = false;
  outBox.className = "dossier-output";
  outBox.innerHTML = `<p class="empty-state">Assinando com chave Ed25519 efêmera e selando recibo PQC no ledger…</p>`;

  try {
    const receipt = await sealTemporalVaultEvidence({
      evidenceSha256: selectedEvidenceHash,
      territoryId,
      category,
      protectiveMode
    });

    outBox.className = "receipt-box";
    outBox.innerHTML = `
      <div class="item-head">
        <strong>Selo Temporal Gerado (Zero PII · PQC Híbrido)</strong>
        <div class="chip-list" style="margin:0;">
          <span class="badge badge-success">${escapeHtml(receipt.pqc_signature?.signature_scheme || "ed25519+ml-dsa-65")}</span>
          ${receipt.protective_mode || receipt.blinded ? `<span class="badge badge-gold">Modo Protetivo · Território Cegado</span>` : ""}
        </div>
      </div>
      <p style="margin:0.35rem 0;">
        ID do Selo: <strong class="mono">${escapeHtml(receipt.seal_id)}</strong> ·
        Categoria: <span class="badge badge-primary">${escapeHtml(receipt.category)}</span>
        ${receipt.territory_id ? ` · Território: <code>${escapeHtml(receipt.territory_id)}</code>` : ""}
        ${receipt.blinded && !receipt.territory_id ? ` · Território cegado por compromisso criptográfico` : ""}
      </p>
      ${
        receipt.seal_salt_hex
          ? `<div class="error-box" style="margin:0.4rem 0;">
               <strong>Guarde o sal de descegamento offline (o servidor NÃO armazena):</strong>
               <div class="mono u-break-anywhere" style="margin-top:0.25rem;">seal_salt_hex: ${escapeHtml(receipt.seal_salt_hex)}</div>
               ${receipt.territory_commitment ? `<div class="mono u-break-anywhere">territory_commitment: ${escapeHtml(receipt.territory_commitment)}</div>` : ""}
               <button type="button" id="btn-copy-vault-salt" class="btn btn-secondary btn-sm u-mt-xs">Copiar seal_salt_hex</button>
             </div>`
          : ""
      }
      <div class="pqc-seal" style="margin-top:0.4rem;">
        <div class="mono">evidence_sha256: ${escapeHtml(receipt.evidence_sha256)}</div>
        <div class="mono">receipt_sha256: ${escapeHtml(receipt.receipt_sha256)}</div>
        ${receipt.territory_commitment ? `<div class="mono">territory_commitment: ${escapeHtml(receipt.territory_commitment)}</div>` : ""}
        <div class="mono">protective_mode: ${escapeHtml(String(Boolean(receipt.protective_mode)))} | blinded: ${escapeHtml(String(Boolean(receipt.blinded)))}</div>
        <div class="mono">ledger_seq #${escapeHtml(receipt.ledger_seq)}: ${escapeHtml(receipt.ledger_entry_hash)}</div>
        <div class="mono">sealing_pubkey_hex: ${escapeHtml(shortHash(receipt.sealing_pubkey_hex))}</div>
        <div class="mono">server_key_fingerprint: ${escapeHtml(receipt.server_public_key?.key_fingerprint_sha256 || "—")}</div>
        <div class="mono">created_at: ${escapeHtml(formatDateTime(receipt.created_at))}</div>
      </div>
      <div class="btn-row">
        <button type="button" id="btn-download-vault-receipt" class="btn btn-primary btn-sm">
          Baixar Recibo PQC (.json)
        </button>
        <button type="button" id="btn-copy-vault-seal-id" class="btn btn-secondary btn-sm">
          Copiar ID do Selo
        </button>
      </div>
    `;

    $("#btn-copy-vault-salt")?.addEventListener("click", () =>
      copyTextWithFeedback(
        receipt.seal_salt_hex || "",
        "seal_salt_hex copiado! Guarde em local seguro fora do servidor.",
        "Copie manualmente o seal_salt_hex exibido."
      )
    );
    $("#btn-download-vault-receipt")?.addEventListener("click", () => {
      downloadVaultReceiptJson(receipt);
      showToast("Recibo PQC (.json) baixado. Guarde-o junto com o arquivo original.");
    });
    $("#btn-copy-vault-seal-id")?.addEventListener("click", () =>
      copyTextWithFeedback(receipt.seal_id, "ID do selo copiado!", "Copie manualmente o seal_id exibido.")
    );

    const verifyInput = $("#vault-verify-id");
    if (verifyInput) verifyInput.value = receipt.seal_id;

    nav.refreshLedgerAudit?.();
    showToast("Hash selado no Cofre Temporal Pré-Retaliação!");
  } catch (err) {
    outBox.className = "";
    renderErrorState(outBox, {
      title: "Erro ao selar no Cofre Temporal",
      message: `${err.message} Seu SHA-256 local continua pronto para cópia acima.`,
      kind: err?.kind || "",
      onRetry: () => $("#vault-seal-form")?.requestSubmit()
    });
  } finally {
    if (btn) btn.disabled = !selectedEvidenceHash;
  }
}

async function handleVaultVerifySubmit(ev) {
  ev.preventDefault();
  const outBox = $("#vault-verify-result");
  const sealId = $("#vault-verify-id")?.value.trim() || "";
  if (!outBox) return;

  if (!sealId) {
    outBox.hidden = false;
    outBox.className = "error-box";
    outBox.innerHTML = `<p style="margin:0;">Informe um ID de selo (UUID) para verificar.</p>`;
    return;
  }

  outBox.hidden = false;
  outBox.className = "dossier-output";
  outBox.innerHTML = `<p class="empty-state">Verificando hash do recibo, assinatura PQC e âncora no audit_ledger…</p>`;

  try {
    const v = await verifyTemporalVaultSeal(sealId);
    outBox.className = v.valid ? "receipt-box" : "error-box";
    outBox.innerHTML = `
      <div class="item-head">
        <strong>Verificação do Selo · <span class="mono">${escapeHtml(shortHash(v.seal_id))}</span></strong>
        <span class="badge ${v.valid ? "badge-success" : "badge-danger"}">
          ${v.valid ? "Selo Íntegro Verificado" : "Falha de Verificação"}
        </span>
      </div>
      <p style="margin:0.35rem 0;">${escapeHtml(v.reason)}</p>
      <div class="chip-list" style="margin:0.35rem 0;">
        <span class="badge ${v.receipt_hash_valid ? "badge-success" : "badge-danger"}">Hash Recibo: ${v.receipt_hash_valid ? "OK" : "Falha"}</span>
        <span class="badge ${v.pqc_signature_valid ? "badge-success" : "badge-danger"}">Assinatura PQC: ${v.pqc_signature_valid ? "OK" : "Falha"}</span>
        <span class="badge ${v.ledger_present ? "badge-success" : "badge-danger"}">Âncora Ledger: ${v.ledger_present ? "OK" : "Ausente"}</span>
        <span class="badge ${v.fields_consistent ? "badge-success" : "badge-danger"}">Consistência: ${v.fields_consistent ? "OK" : "Divergente"}</span>
      </div>
      <div class="pqc-seal" style="margin-top:0.4rem;">
        <div class="mono">evidence_sha256: ${escapeHtml(v.evidence_sha256)}</div>
        <div class="mono">receipt_sha256: ${escapeHtml(v.receipt_sha256)}</div>
        <div class="mono">categoria: ${escapeHtml(v.category)}${v.territory_id ? ` | território: ${escapeHtml(v.territory_id)}` : ""} | ledger_seq #${escapeHtml(v.ledger_seq)}</div>
        <div class="mono">created_at: ${escapeHtml(formatDateTime(v.created_at))}</div>
      </div>
    `;
  } catch (err) {
    outBox.className = "error-box";
    outBox.innerHTML = `<p style="margin:0;">Erro ao verificar selo: ${escapeHtml(err.message)}</p>`;
  }
}

export function bindVaultEvents() {
  const dropzone = $("#vault-dropzone");
  const fileInput = $("#vault-file-input");

  if (dropzone && fileInput) {
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        fileInput.click();
      }
    });
    dropzone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      dropzone.classList.add("is-dragover");
    });
    dropzone.addEventListener("dragleave", () => {
      dropzone.classList.remove("is-dragover");
    });
    dropzone.addEventListener("drop", async (ev) => {
      ev.preventDefault();
      dropzone.classList.remove("is-dragover");
      const file = ev.dataTransfer?.files?.[0];
      if (file) {
        await handleVaultFileSelected(file);
      }
    });
    fileInput.addEventListener("change", async (ev) => {
      const file = ev.target.files?.[0];
      await handleVaultFileSelected(file || null);
    });
  }

  $("#vault-category")?.addEventListener("change", (ev) => {
    const protChk = $("#vault-protective-mode");
    if (protChk && ev.target.value === "integridade_assedio") {
      protChk.checked = true;
    }
  });

  $("#btn-vault-copy-hash")?.addEventListener("click", async () => {
    if (!selectedEvidenceHash) return;
    await copyTextWithFeedback(
      selectedEvidenceHash,
      "SHA-256 local copiado para a área de transferência!",
      "Selecione e copie o SHA-256 exibido acima."
    );
  });

  $("#vault-seal-form")?.addEventListener("submit", handleVaultSealSubmit);
  $("#vault-verify-form")?.addEventListener("submit", handleVaultVerifySubmit);
}
