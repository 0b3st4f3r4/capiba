/* Capiba PWA — Algedonic Signal Submission, 3D Matrix Preview, Similar/Me-Too & IndexedDB Offline Queue */

import {
  MAX_QUEUE_ITEMS,
  countPendingSignals,
  enqueueSignal,
  exportDtnBundleJson,
  getQueueStats,
  hasValidSignedEnvelope,
  importDtnBundleJson,
  previewDtnBundleJson,
  purgeSafeChannelDrafts,
  syncPendingSignals
} from "../offline-queue.js";
import {
  FACILITY_TYPE_LABELS,
  SPHERE_LABELS,
  TIER_LABELS,
  $,
  copyTextWithFeedback,
  nav,
  showToast,
  state
} from "./state.js";
import { escapeHtml, formatAlgedonicPriority, renderTargetsByStage, tierBadgeClass } from "./format.js";
import {
  apiRequest,
  createSlotSignal,
  fetchTerritoryContractedSubjects,
  getApiBaseUrl,
  submitSignal
} from "./api.js";
import {
  computeSafeChannelSuperBucket,
  encryptSafeChannelEnvelope,
  sendSafeChannelMessage,
  wipeSafeChannelMemory
} from "./solar-ephemeris.js";
import {
  buildCorroborateMessage,
  buildSignalMessage,
  generateNonceHex,
  getCachedEligibilityPass,
  getOrCreateEligibilityPass,
  signMessageHex
} from "./device-crypto.js";
import { formatSignalCount, getSignalTerm } from "./uf-theme.js";
import { getCorroborationLabel } from "./regional-voice.js";
import { renderMethodologyBadgeHtml } from "./methodology.js";
import { isPlainGuideActive } from "./accessibility.js";

const UNHOUSED_PUBLIC_ANCHOR_VALUE = "__unhoused_public_anchor__";
const UNHOUSED_PUBLIC_ANCHOR_OPTION = `<option value="${UNHOUSED_PUBLIC_ANCHOR_VALUE}" data-domain="assistencia_social" data-anchor-kind="unhoused_public">Rede de Acolhimento / Espaço Público Central (Centro POP / CRAS / Abrigo)</option>`;

const CONTRACTED_SUBJECT_GROUPS = [
  { key: "municipal_contracts", label: "Contratos Municipais" },
  { key: "state_or_consortium_contracts", label: "Estaduais Multi-Municipais & Consórcios" },
  { key: "federal_local_contracts", label: "Federais Locais" },
  { key: "concession_operators", label: "Concessionárias" }
];

let contractedSubjectsByOption = new Map();

function renderContractedSubjectNotices(item) {
  const lockHint = $("#signal-subject-lock-hint");
  const quorumNotice = $("#signal-subject-quorum-notice");
  if (!item) {
    if (lockHint) {
      lockHint.hidden = true;
      lockHint.textContent = "";
    }
    if (quorumNotice) {
      quorumNotice.hidden = true;
      quorumNotice.innerHTML = "";
    }
    return;
  }

  const plainGuide = isPlainGuideActive();
  const isConcessionOrContinuous =
    item.subject_kind === "concession_operator" || item.group === "concession_operators";

  if (lockHint) {
    lockHint.hidden = false;
    lockHint.textContent = plainGuide
      ? "Tema e esfera foram preenchidos e travados automaticamente com base no contrato ou concessionária selecionada."
      : `policy_domain_code (${item.policy_domain_code || "—"}) e federative_sphere (${item.federative_sphere || "—"}) travados pelo registro oficial.`;
  }

  if (quorumNotice) {
    quorumNotice.hidden = false;
    quorumNotice.innerHTML = plainGuide
      ? `<strong>Aviso de proteção antes da vitrine pública:</strong> relatos sobre contratos e concessionárias são encaminhados aos órgãos responsáveis, mas ficam protegidos antes da vitrine pública até reunir <strong>pelo menos 5 relatos independentes</strong> ao longo de <strong>48 horas</strong>${isConcessionOrContinuous ? " em pelo menos <strong>2 locais distintos</strong>" : ""} (ou quando já houver divergência verificada em vistoria).`
      : `<strong>Quórum protetivo dual (Súmula 227 STJ):</strong> exposição pública suprimida para <code>${escapeHtml(item.subject_kind || "public_contract")}</code> até <strong>K ≥ 5</strong> nulificadores distintos e janela <strong>≥ 48h</strong>${isConcessionOrContinuous ? " + <strong>≥ 2 localidades</strong>" : ""} (ou divergência S3* verificada).`;
  }
}

export function applySelectedContractedSubject(item) {
  const domainSel = $("#signal-domain");
  const sphereSel = $("#signal-sphere");

  if (!item) {
    state.selectedContractedSubject = null;
    if (domainSel) {
      domainSel.disabled = false;
      domainSel.removeAttribute("aria-disabled");
    }
    if (sphereSel) {
      sphereSel.disabled = false;
      sphereSel.removeAttribute("aria-disabled");
    }
    renderContractedSubjectNotices(null);
    return;
  }

  state.selectedContractedSubject = item;
  if (domainSel && item.policy_domain_code) {
    const hasOpt = Array.from(domainSel.options).some((o) => o.value === item.policy_domain_code);
    if (!hasOpt) {
      const opt = document.createElement("option");
      opt.value = item.policy_domain_code;
      opt.textContent = item.policy_domain_code;
      domainSel.appendChild(opt);
    }
    domainSel.value = item.policy_domain_code;
    if (item.policy_domain_locked !== false) {
      domainSel.disabled = true;
      domainSel.setAttribute("aria-disabled", "true");
    }
  }
  if (sphereSel && item.federative_sphere) {
    const hasSphereOpt = Array.from(sphereSel.options).some((o) => o.value === item.federative_sphere);
    if (!hasSphereOpt) {
      const opt = document.createElement("option");
      opt.value = item.federative_sphere;
      opt.textContent = SPHERE_LABELS[item.federative_sphere] || item.federative_sphere;
      sphereSel.appendChild(opt);
    }
    sphereSel.value = item.federative_sphere;
    if (item.federative_sphere_locked !== false) {
      sphereSel.disabled = true;
      sphereSel.setAttribute("aria-disabled", "true");
    }
  }
  renderContractedSubjectNotices(item);
}

export async function populateContractedSubjects(territoryId, policyDomainCode = "") {
  const select = $("#signal-contracted-subject");
  if (!select) return;
  const prevValue = select.value;
  contractedSubjectsByOption = new Map();

  if (!territoryId || navigator.onLine === false) {
    state.contractedSubjects = null;
    select.innerHTML = `<option value="">Nenhuma empresa ou concessionária específica</option>`;
    applySelectedContractedSubject(null);
    return;
  }

  try {
    const data = await fetchTerritoryContractedSubjects(territoryId, policyDomainCode, {
      signal: createSlotSignal("contracted-subjects")
    });
    state.contractedSubjects = data;

    const groupsHtml = CONTRACTED_SUBJECT_GROUPS.map(({ key, label }) => {
      const items = Array.isArray(data?.[key]) ? data[key] : [];
      if (!items.length) return "";
      const optionsHtml = items
        .map((item, idx) => {
          const optVal = `${key}:${item.subject_id || item.contract_id || item.concession_id || idx}`;
          contractedSubjectsByOption.set(optVal, item);
          const display = item.label || item.contractor_name || item.subject_id;
          const domainMeta = item.policy_domain_code ? ` · ${item.policy_domain_code}` : "";
          const sphereMeta = item.federative_sphere
            ? ` · ${SPHERE_LABELS[item.federative_sphere] || item.federative_sphere}`
            : "";
          return `<option value="${escapeHtml(optVal)}">${escapeHtml(display)}${escapeHtml(domainMeta)}${escapeHtml(sphereMeta)}</option>`;
        })
        .join("");
      return `<optgroup label="${escapeHtml(label)}">${optionsHtml}</optgroup>`;
    })
      .filter(Boolean)
      .join("");

    select.innerHTML =
      `<option value="">Nenhuma empresa ou concessionária específica</option>` + groupsHtml;

    if (prevValue && contractedSubjectsByOption.has(prevValue)) {
      select.value = prevValue;
      applySelectedContractedSubject(contractedSubjectsByOption.get(prevValue));
    } else {
      select.value = "";
      applySelectedContractedSubject(null);
    }
  } catch (err) {
    if (err?.kind === "aborted") return;
    state.contractedSubjects = null;
    select.innerHTML = `<option value="">Nenhuma empresa ou concessionária específica</option>`;
    applySelectedContractedSubject(null);
  }
}

export async function populateSignalFacilities(territoryId, preselectFacilityId = "") {
  const select = $("#signal-facility");
  const contractedPromise = populateContractedSubjects(territoryId);
  if (!select) {
    await contractedPromise;
    return;
  }
  const isUnhoused = state.citizen?.housing_status === "unhoused_vulnerability";
  if (!territoryId) {
    select.innerHTML =
      `<option value="">Nenhum equipamento específico</option>` +
      UNHOUSED_PUBLIC_ANCHOR_OPTION;
    if (isUnhoused && !preselectFacilityId) {
      select.value = UNHOUSED_PUBLIC_ANCHOR_VALUE;
    }
    await contractedPromise;
    return;
  }
  try {
    const facilities = await apiRequest(`/api/facilities?territory_id=${encodeURIComponent(territoryId)}`, {
      signal: createSlotSignal("facilities")
    });
    const list = Array.isArray(facilities) ? facilities : [];
    const includeUnhousedAnchor = isUnhoused || list.length === 0;
    select.innerHTML =
      `<option value="">Nenhum equipamento específico</option>` +
      (includeUnhousedAnchor ? UNHOUSED_PUBLIC_ANCHOR_OPTION : "") +
      list
        .map(
          (f) =>
            `<option value="${escapeHtml(f.id)}" data-domain="${escapeHtml(f.policy_domain_code || "")}">${escapeHtml(f.name)} (${escapeHtml(FACILITY_TYPE_LABELS[f.facility_type] || f.facility_type)} · ${escapeHtml(SPHERE_LABELS[f.managing_sphere] || f.managing_sphere)})</option>`
        )
        .join("");
    if (preselectFacilityId) {
      select.value = preselectFacilityId;
    } else if (isUnhoused) {
      const refFac = state.citizen?.reference_facility_id;
      if (refFac && list.some((f) => f.id === refFac)) {
        select.value = refFac;
      } else {
        select.value = UNHOUSED_PUBLIC_ANCHOR_VALUE;
      }
    }
  } catch (err) {
    if (err?.kind === "aborted") return;
    select.innerHTML =
      `<option value="">Nenhum equipamento específico</option>` +
      UNHOUSED_PUBLIC_ANCHOR_OPTION;
    if (isUnhoused && !preselectFacilityId) {
      select.value = UNHOUSED_PUBLIC_ANCHOR_VALUE;
    }
  }
  await contractedPromise;
}

export async function prefillSignalForm({ territoryId, facilityId = "", domainCode = "" }) {
  const terrSelect = $("#signal-territory");
  if (terrSelect && territoryId) {
    terrSelect.value = territoryId;
    await populateSignalFacilities(territoryId, facilityId);
  }
  if (domainCode && $("#signal-domain")) {
    $("#signal-domain").value = domainCode;
  }
}

export function collectSignalFormPayload() {
  const subj = state.selectedContractedSubject;
  const territory_id = $("#signal-territory").value;
  const rawFacilityValue = $("#signal-facility").value || "";
  const isUnhousedAnchor = rawFacilityValue === UNHOUSED_PUBLIC_ANCHOR_VALUE;
  const facility_id = !rawFacilityValue || isUnhousedAnchor ? null : rawFacilityValue;
  const policy_domain_code =
    subj?.policy_domain_code ||
    $("#signal-domain").value ||
    (isUnhousedAnchor ? "assistencia_social" : null);
  const demand_nature = $("#signal-nature").value;
  const federative_sphere = subj?.federative_sphere || $("#signal-sphere").value || null;
  const severityInput = document.querySelector('input[name="severity"]:checked');
  const severity = severityInput ? Number(severityInput.value) : 3;
  const summary = $("#signal-summary").value.trim();
  const external_protocol_channel = $("#signal-ext-channel")?.value || null;
  const external_protocol_code = $("#signal-ext-code")?.value.trim() || null;
  const protective_mode = Boolean($("#signal-protective-mode")?.checked);
  const safe_channel_mode = Boolean($("#signal-safe-channel-mode")?.checked);
  const carcara_collected = !safe_channel_mode && Boolean($("#signal-carcara-mode")?.checked);
  const carcara_verbal_consent =
    carcara_collected && Boolean($("#signal-carcara-verbal-consent")?.checked);

  return {
    territory_id,
    facility_id,
    policy_domain_code,
    demand_nature,
    federative_sphere,
    severity,
    summary,
    external_protocol_channel,
    external_protocol_code,
    protective_mode: protective_mode || safe_channel_mode,
    safe_channel_mode,
    carcara_collected,
    carcara_verbal_consent,
    ...(subj
      ? {
          target_subject_kind: subj.subject_kind || null,
          contract_id: subj.contract_id || null,
          contractor_id: subj.contractor_id || null,
          contractor_cnpj: subj.contractor_cnpj || null,
          cnpj_root_8: subj.cnpj_root_8 || null,
          concession_id: subj.concession_id || null
        }
      : {})
  };
}

export async function handlePreviewRouting() {
  const previewEl = $("#routing-preview-content");
  const payload = collectSignalFormPayload();
  if (!payload.territory_id) {
    showToast("Selecione um território primeiro.");
    return;
  }
  if (!payload.policy_domain_code && !payload.facility_id) {
    showToast("Selecione um macrocampo LOA ou um equipamento público.");
    return;
  }

  const plainGuide = isPlainGuideActive();
  previewEl.innerHTML = `<p class="empty-state">${
    plainGuide ? "Identificando órgãos responsáveis…" : "Calculando Matriz 3D RACI e Top-3 TSE…"
  }</p>`;

  try {
    const res = await apiRequest("/api/signals/preview-routing", {
      method: "POST",
      body: {
        territory_id: payload.territory_id,
        facility_id: payload.facility_id,
        policy_domain_code: payload.policy_domain_code,
        demand_nature: payload.demand_nature,
        federative_sphere: payload.federative_sphere
      }
    });

    const domainObj = state.domains.find((d) => d.code === res.policy_domain_code);
    previewEl.innerHTML = `
      <div class="chip-list" style="margin-top:0;">
        <span class="badge badge-primary">Macrocampo: ${escapeHtml(domainObj ? domainObj.popular_label : res.policy_domain_code)}</span>
        ${domainObj ? `<span class="badge badge-muted">LOA ${escapeHtml(domainObj.loa_function_code)}</span>` : ""}
        <span class="badge badge-accent">Esfera inferida: ${escapeHtml(SPHERE_LABELS[res.federative_sphere] || res.federative_sphere)}</span>
      </div>
      ${renderTargetsByStage(res.targets, 1)}
    `;
  } catch (err) {
    previewEl.innerHTML = `<div class="error-box"><h3>Não foi possível calcular a prévia</h3><p>${escapeHtml(err.message)}</p></div>`;
  }
}

export async function handleSubmitSignal(event) {
  event.preventDefault();
  const errorBox = $("#signal-privacy-error");
  const receiptBox = $("#signal-receipt");
  errorBox.hidden = true;
  receiptBox.hidden = true;

  const t = getSignalTerm();
  const payload = collectSignalFormPayload();
  if (!payload.territory_id || !payload.summary) {
    errorBox.hidden = false;
    errorBox.innerHTML = `<h3>Campos obrigatórios</h3><p>Selecione o território e escreva o resumo coletivo ${escapeHtml(t.do)} ${escapeHtml(t.singular)}.</p>`;
    return;
  }

  const submitBtn = $("#btn-submit-signal");
  submitBtn.disabled = true;

  const baseBody = {
    territory_id: payload.territory_id,
    facility_id: payload.facility_id,
    policy_domain_code: payload.policy_domain_code,
    demand_nature: payload.demand_nature,
    federative_sphere: payload.federative_sphere,
    severity: payload.severity,
    summary: payload.summary,
    external_protocol_channel: payload.external_protocol_channel,
    external_protocol_code: payload.external_protocol_code,
    ...(payload.protective_mode ? { protective_mode: true } : {}),
    ...(payload.carcara_collected
      ? {
          carcara_collected: true,
          carcara_verbal_consent: Boolean(payload.carcara_verbal_consent)
        }
      : {}),
    ...(payload.target_subject_kind ? { target_subject_kind: payload.target_subject_kind } : {}),
    ...(payload.contract_id ? { contract_id: payload.contract_id } : {}),
    ...(payload.contractor_id ? { contractor_id: payload.contractor_id } : {}),
    ...(payload.contractor_cnpj ? { contractor_cnpj: payload.contractor_cnpj } : {}),
    ...(payload.cnpj_root_8 ? { cnpj_root_8: payload.cnpj_root_8 } : {}),
    ...(payload.concession_id ? { concession_id: payload.concession_id } : {})
  };

  if (payload.safe_channel_mode) {
    try {
      const rawPubKey = ($("#signal-safe-channel-pubkey")?.value || "").trim();
      if (!rawPubKey) {
        throw new Error(
          "Informe a chave pública ECDH P-256 do destinatário para cifrar no Canal Seguro v2."
        );
      }
      let recipientKey = rawPubKey;
      if (rawPubKey.startsWith("{")) {
        recipientKey = JSON.parse(rawPubKey);
      }
      const seedVal = ($("#signal-safe-channel-seed")?.value || "").trim();
      const dayEpoch = Math.floor(Date.now() / 86_400_000);
      const superBucket = seedVal
        ? await computeSafeChannelSuperBucket(seedVal, dayEpoch)
        : Number($("#signal-safe-channel-bucket")?.value || 0);
      const plaintext = JSON.stringify({
        ...baseBody,
        protective_mode: true,
        channel: "safe_channel_v2",
        created_at: new Date().toISOString()
      });
      const packet = await encryptSafeChannelEnvelope(plaintext, recipientKey, {
        superBucket,
        dayEpoch
      });
      const resp = await sendSafeChannelMessage(packet, {
        borrowedDevice: true,
        baseUrl: getApiBaseUrl(),
        wipeImmediately: true
      });
      await purgeSafeChannelDrafts();
      wipeSafeChannelMemory();
      try {
        window.sessionStorage.removeItem(SIGNAL_DRAFT_STORAGE_KEY);
      } catch {
        // Optional storage
      }
      state.deviceLocation = null;
      $("#signal-summary").value = "";
      if ($("#signal-ext-code")) $("#signal-ext-code").value = "";
      receiptBox.hidden = false;
      receiptBox.innerHTML = `
        <h3>Envelope cifrado enviado pelo Canal Seguro Nativo v2</h3>
        <p style="margin:0.25rem 0;">
          Super-bucket: <strong>${escapeHtml(resp.super_bucket ?? superBucket)}</strong> ·
          Sequência: <strong class="mono">#${escapeHtml(resp.bucket_seq ?? resp.seq ?? "—")}</strong> ·
          Padding: <strong>${escapeHtml(packet.padded_len)} B</strong> ·
          Rascunhos locais e memória volátil apagados automaticamente.
        </p>
      `;
      await refreshOfflineQueueBar();
      showToast("Envelope enviado pelo Canal Seguro v2 e rascunhos locais limpos.");
    } catch (scErr) {
      errorBox.hidden = false;
      errorBox.innerHTML = `<h3>Erro no Canal Seguro Nativo v2</h3><p>${escapeHtml(scErr.message)}</p>`;
    } finally {
      submitBtn.disabled = false;
    }
    return;
  }

  if (payload.carcara_collected && !payload.carcara_verbal_consent) {
    errorBox.hidden = false;
    errorBox.innerHTML = `<h3>Consentimento verbal obrigatório (Carcará · LGPD/ECA)</h3><p>Confirme que obteve o consentimento verbal da pessoa relatante, que não incluiu dados pessoais ou casos individuais de menores e que entregará o protocolo CAP.</p>`;
    $("#signal-carcara-verbal-consent")?.focus();
    submitBtn.disabled = false;
    return;
  }

  if (navigator.onLine === false) {
    if (payload.protective_mode) {
      await purgeSafeChannelDrafts();
      errorBox.hidden = false;
      errorBox.innerHTML = `<h3>Modo protetivo offline bloqueado por segurança</h3><p>Relatos em modo protetivo não são gravados em texto claro na fila offline local (<code>capiba_offline_db</code>) para proteger você em caso de apreensão do aparelho.</p>`;
      submitBtn.disabled = false;
      return;
    }
    try {
      let offlineEnvelope = null;
      const cachedPass = await getCachedEligibilityPass(baseBody.territory_id).catch(() => null);
      if (cachedPass && (!baseBody.carcara_collected || cachedPass.actor_carcara_enabled)) {
        const offNonce = generateNonceHex();
        const offMsg = buildSignalMessage(baseBody.territory_id, offNonce, baseBody.summary, {
          carcaraCollected: Boolean(baseBody.carcara_collected),
          carcaraVerbalConsent: Boolean(baseBody.carcara_verbal_consent)
        });
        offlineEnvelope = await signMessageHex(baseBody.territory_id, offMsg, {
          nonce: offNonce,
          eligibilityPass: cachedPass
        });
      }
      const qRes = await enqueueSignal(baseBody, {
        ...(offlineEnvelope ? { signed_envelope: offlineEnvelope } : {})
      });
      receiptBox.hidden = false;
      receiptBox.innerHTML = qRes.enqueued
        ? `
        <h3>Sem conexão — ${escapeHtml(t.Singular)} ${escapeHtml(t.salvo)} na fila offline DTN (IndexedDB)</h3>
        <p style="margin:0.25rem 0;">
          ${baseBody.carcara_collected ? "<strong>Coleta Carcará (consentimento verbal declarado):</strong> " : ""}Seu relato coletivo foi guardado localmente (sem GPS bruto nem CPF · limite ${MAX_QUEUE_ITEMS} itens com prioridade vital)${offlineEnvelope ? " <strong>já pré-assinado</strong> para envio direto ou transporte por Portador DTN (Boto) mesmo sem login" : ""} e será enviado ao ledger assim que a conexão voltar.
          ${qRes.shed_count > 0 ? `<br><strong>Proteção vital da fila DTN:</strong> ${qRes.shed_count} item(ns) não-vital(is) de menor prioridade foi(ram) descartado(s) para preservar espaço.` : ""}
        </p>
      `
        : `
        <h3>Fila offline DTN cheia (capacidade máxima com proteção vital)</h3>
        <p style="margin:0.25rem 0;">
          A fila local atingiu o limite de ${MAX_QUEUE_ITEMS} itens com prioridade maior ou vital protegida. Exporte um pacote DTN (.json) ou aguarde sincronização.
        </p>
      `;
      if (qRes.enqueued) {
        $("#signal-summary").value = "";
        if ($("#signal-ext-code")) $("#signal-ext-code").value = "";
        if ($("#signal-carcara-verbal-consent")) $("#signal-carcara-verbal-consent").checked = false;
      }
      await refreshOfflineQueueBar();
      showToast(
        qRes.enqueued
          ? offlineEnvelope
            ? `Modo offline: ${t.singular} pré-assinado na fila DTN local.`
            : `Modo offline: ${t.singular} ${t.salvo} na fila DTN local.`
          : "Fila DTN cheia: itens vitais/prioritários protegidos."
      );
    } catch (qErr) {
      errorBox.hidden = false;
      errorBox.innerHTML = `<h3>Erro ao salvar offline</h3><p>${escapeHtml(qErr.message)}</p>`;
    } finally {
      submitBtn.disabled = false;
    }
    return;
  }

  if (!state.citizen) {
    errorBox.hidden = false;
    errorBox.innerHTML = `
      <h3>Login com CPF único obrigatório</h3>
      <p>Entre com seu CPF único para emitir o passe territorial efêmero e assinar ${escapeHtml(t.um)} ${escapeHtml(t.singular)}.</p>
      <div class="btn-row">
        <button type="button" class="btn btn-primary btn-sm" id="btn-open-auth-from-err">Entrar ou criar conta com CPF</button>
      </div>
    `;
    $("#btn-open-auth-from-err")?.addEventListener("click", () => nav.openAuthDrawer("login"));
    submitBtn.disabled = false;
    return;
  }

  if (payload.carcara_collected && !state.citizen.carcara_enabled) {
    errorBox.hidden = false;
    errorBox.innerHTML = `
      <h3>Ative o Termo Carcará no seu cadastro</h3>
      <p>Para coletar relatos em nome de pessoas não cadastradas, ative o modo Carcará (Coletor Comunitário) no seu perfil aceitando o Termo Carcará (consentimento verbal + LGPD/ECA).</p>
      <div class="btn-row">
        <button type="button" class="btn btn-primary btn-sm" id="btn-open-carcara-optin-err">Ativar Termo Carcará no meu cadastro</button>
      </div>
    `;
    $("#btn-open-carcara-optin-err")?.addEventListener("click", () => nav.openAuthDrawer("carcara"));
    submitBtn.disabled = false;
    return;
  }

  try {
    const eligibilityPass = await getOrCreateEligibilityPass(
      baseBody.territory_id,
      apiRequest,
      undefined,
      { requireCarcara: Boolean(baseBody.carcara_collected) }
    );
    const nonce = generateNonceHex();
    const canonicalMsg = buildSignalMessage(baseBody.territory_id, nonce, baseBody.summary, {
      carcaraCollected: Boolean(baseBody.carcara_collected),
      carcaraVerbalConsent: Boolean(baseBody.carcara_verbal_consent)
    });
    const signed = await signMessageHex(baseBody.territory_id, canonicalMsg, {
      nonce,
      eligibilityPass,
      apiRequestFn: apiRequest
    });

    const devLoc = state.deviceLocation
      ? {
          device_lat: state.deviceLocation.lat,
          device_lon: state.deviceLocation.lon,
          device_accuracy_m: state.deviceLocation.accuracy_m
        }
      : {};
    state.deviceLocation = null;

    const receipt = await submitSignal({
      ...baseBody,
      eligibility_pass: signed.eligibility_pass,
      ephemeral_pubkey_hex: signed.ephemeral_pubkey_hex,
      nonce: signed.nonce,
      signature_hex: signed.signature_hex,
      ...devLoc
    });

    if (payload.protective_mode) {
      await purgeSafeChannelDrafts();
      try {
        window.sessionStorage.removeItem(SIGNAL_DRAFT_STORAGE_KEY);
      } catch {
        // Optional storage
      }
    }

    const isContractTarget =
      baseBody.target_subject_kind === "public_contract" ||
      baseBody.target_subject_kind === "concession_operator";
    const isCarcaraReceipt = Boolean(
      receipt.carcara_collected || receipt.trust_tier === "carcara_collected"
    );

    receiptBox.hidden = false;
    receiptBox.innerHTML = `
      <h3>${escapeHtml(t.Singular)} ${escapeHtml(t.registrado)} no Ledger Criptográfico</h3>
      <p style="margin:0.25rem 0 0.5rem;">
        Protocolo: <strong class="mono">${escapeHtml(receipt.protocol_code)}</strong> ·
        Camada: <span class="badge ${tierBadgeClass(receipt.trust_tier)}">${escapeHtml(TIER_LABELS[receipt.trust_tier] || receipt.trust_tier)}</span> ·
        Prioridade: <strong>${escapeHtml(formatAlgedonicPriority(receipt.algedonic_score))}</strong>
        ${receipt.reporter_pep_declared ? ` · <span class="badge badge-gold">Indicador anônimo: vínculo público / PEP</span>` : ""}
      </p>
      ${
        isCarcaraReceipt
          ? `<div class="carcara-receipt-callout" role="note">
              <strong>Comprovante Carcará (entregue à pessoa relatante):</strong>
              Protocolo <strong class="mono">${escapeHtml(receipt.protocol_code)}</strong> registrado em <code>carcara_collected</code> com consentimento verbal declarado (sem CPF nem nome de terceiros).
              Ele sobe para <strong>Confirmado por vizinhos</strong> assim que outros moradores cadastrados, OSC verificada ou outros coletores distintos confirmarem.
            </div>`
          : ""
      }
      ${
        isContractTarget
          ? `<p class="protective-quorum-notice">Registro protegido: antes da vitrine pública, relatos contra contratadas e concessionárias aguardam o quórum protetivo (pelo menos 5 relatos independentes ao longo de 48h).</p>`
          : ""
      }
      <p class="mono" style="margin:0 0 0.6rem;">
        SHA-256 (seq #${escapeHtml(receipt.ledger_seq)}): ${escapeHtml(receipt.entry_hash)}
      </p>
      <div class="btn-row" style="margin-top:0.5rem;">
        <button type="button" class="btn btn-primary btn-sm" id="btn-open-receipt-signal">
          Acompanhar na Curadoria &amp; Auditoria
        </button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-copy-receipt-hash">
          Copiar protocolo e hash
        </button>
        ${
          isCarcaraReceipt
            ? `<button type="button" class="btn btn-accent btn-sm" id="btn-copy-carcara-protocol">
                Copiar comprovante CAP para a pessoa relatante
              </button>`
            : ""
        }
      </div>
    `;

    $("#btn-open-receipt-signal")?.addEventListener("click", () => {
      state.selectedSignalId = receipt.signal_id;
      nav.switchTab("curation");
      nav.loadSignalDetail(receipt.signal_id);
    });
    $("#btn-copy-receipt-hash")?.addEventListener("click", () =>
      copyTextWithFeedback(
        `${receipt.protocol_code} | SHA-256: ${receipt.entry_hash}`,
        "Protocolo e hash copiados!",
        "Copie manualmente o protocolo exibido."
      )
    );
    $("#btn-copy-carcara-protocol")?.addEventListener("click", () =>
      copyTextWithFeedback(
        `Capiba · Protocolo ${receipt.protocol_code} (Coleta Comunitária Carcará · camada carcara_collected) · Acompanhe gratuitamente no Capiba informando este código.`,
        "Comprovante CAP pronto para entregar ou compartilhar!",
        "Anote e entregue o código CAP exibido à pessoa relatante."
      )
    );

    if (receipt.resolved_targets) {
      $("#routing-preview-content").innerHTML = renderTargetsByStage(
        receipt.resolved_targets,
        receipt.current_escalation_stage
      );
    }

    $("#signal-summary").value = "";
    if ($("#signal-ext-code")) $("#signal-ext-code").value = "";
    if ($("#signal-carcara-verbal-consent")) $("#signal-carcara-verbal-consent").checked = false;
    if ($("#signal-contracted-subject")) {
      $("#signal-contracted-subject").value = "";
      applySelectedContractedSubject(null);
    }
    nav.refreshLedgerAudit();
    loadSimilarSignals();
    showToast(`${t.Singular} ${receipt.protocol_code} ${t.registrado} com sucesso.`);
  } catch (err) {
    errorBox.hidden = false;
    if (err.status === 401) {
      errorBox.innerHTML = `
        <h3>Login com CPF único obrigatório</h3>
        <p>${escapeHtml(err.message)}</p>
        <div class="btn-row">
          <button type="button" class="btn btn-primary btn-sm" id="btn-open-auth-from-err">Entrar ou criar conta com CPF</button>
        </div>
      `;
      $("#btn-open-auth-from-err")?.addEventListener("click", () => nav.openAuthDrawer("login"));
    } else if (err.status === 403 && err.payload && err.payload.code === "territory_not_eligible") {
      errorBox.innerHTML = `
        <h3>Fora da sua região residencial</h3>
        <p>${escapeHtml(err.payload.detail || err.message)}</p>
        <div class="btn-row">
          <button type="button" class="btn btn-primary btn-sm" id="btn-declare-stay-from-err">Declarar viagem / estadia temporária nesta região</button>
        </div>
      `;
      $("#btn-declare-stay-from-err")?.addEventListener("click", () => {
        nav.openAuthDrawer("stay", payload.territory_id);
      });
    } else if (err.status === 422 && err.payload && typeof err.payload === "object") {
      const p = err.payload;
      const reasons = Array.isArray(p.reasons) ? p.reasons : [];
      errorBox.innerHTML = `
        <h3>Bloqueio de Privacidade (ECA / LGPD)</h3>
        <p>${escapeHtml(p.detail || "O texto contém dados pessoais identificáveis ou relato individual.")}</p>
        ${
          reasons.length
            ? `<ul>${reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>`
            : ""
        }
        ${p.guidance ? `<p><strong>Orientação oficial:</strong> ${escapeHtml(p.guidance)}</p>` : ""}
        <p class="item-meta"><strong>Dica de reescrita estrutural:</strong> para relatar carência coletiva da rede pública, descreva falta de equipe, estrutura ou insumos no equipamento (UBS, Escola, CRAS, CREAS, Centro POP, Conselho Tutelar ou Defensoria) sem nomes, documentos ou relatos de casos individuais.</p>
        <div class="emergency-actions">
          <a class="btn btn-danger btn-sm" href="tel:100">Ligar Disque 100 (Direitos Humanos)</a>
          <a class="btn btn-secondary btn-sm" href="tel:190">Em risco físico imediato, ligue 190 — se envolver abuso de agente armado local, acione Disque 100 ou Defensoria</a>
        </div>
      `;
    } else if (!err.status || err.status === 503) {
      try {
        let fallbackEnvelope = null;
        const cachedPass = await getCachedEligibilityPass(baseBody.territory_id).catch(() => null);
        if (cachedPass && (!baseBody.carcara_collected || cachedPass.actor_carcara_enabled)) {
          const offNonce = generateNonceHex();
          const offMsg = buildSignalMessage(baseBody.territory_id, offNonce, baseBody.summary, {
            carcaraCollected: Boolean(baseBody.carcara_collected),
            carcaraVerbalConsent: Boolean(baseBody.carcara_verbal_consent)
          });
          fallbackEnvelope = await signMessageHex(baseBody.territory_id, offMsg, {
            nonce: offNonce,
            eligibilityPass: cachedPass
          });
        }
        const qRes = await enqueueSignal(baseBody, {
          ...(fallbackEnvelope ? { signed_envelope: fallbackEnvelope } : {})
        });
        errorBox.hidden = true;
        receiptBox.hidden = false;
        receiptBox.innerHTML = qRes.enqueued
          ? `
          <h3>Conexão instável — ${escapeHtml(t.Singular)} ${escapeHtml(t.salvo)} na fila offline DTN (IndexedDB)</h3>
          <p style="margin:0.25rem 0;">
            Não foi possível alcançar o servidor agora. O relato sanitizado foi salvo localmente (sem GPS bruto nem CPF · fila DTN até ${MAX_QUEUE_ITEMS} itens com prioridade vital) para sincronização automática.
          </p>
        `
          : `
          <h3>Fila offline DTN cheia (capacidade máxima com proteção vital)</h3>
          <p style="margin:0.25rem 0;">
            A fila local atingiu o limite de ${MAX_QUEUE_ITEMS} itens com prioridade maior ou vital protegida.
          </p>
        `;
        if (qRes.enqueued) {
          $("#signal-summary").value = "";
          if ($("#signal-ext-code")) $("#signal-ext-code").value = "";
          if ("serviceWorker" in navigator) {
            navigator.serviceWorker.ready
              .then((reg) => reg.sync?.register("capiba-dtn-sync"))
              .catch(() => {});
          }
        }
        await refreshOfflineQueueBar();
        showToast(
          qRes.enqueued
            ? `Falha de rede: ${t.singular} ${t.salvo} na fila offline.`
            : "Fila DTN cheia: itens vitais protegidos."
        );
      } catch (qErr) {
        errorBox.innerHTML = `<h3>Erro de rede ao registrar ${escapeHtml(t.singular)}</h3><p>${escapeHtml(err.message)} (${escapeHtml(qErr.message)})</p>`;
      }
    } else {
      errorBox.innerHTML = `<h3>Erro ao registrar ${escapeHtml(t.singular)}</h3><p>${escapeHtml(err.message)}</p>`;
    }
  } finally {
    submitBtn.disabled = false;
  }
}

export async function loadSimilarSignals() {
  const box = $("#similar-signals-box");
  if (!box) return;
  if (navigator.onLine === false) {
    box.hidden = true;
    return;
  }
  const territory_id = $("#signal-territory")?.value;
  if (!territory_id) {
    box.hidden = true;
    return;
  }
  const params = new URLSearchParams({ territory_id, limit: "4" });
  const domain = $("#signal-domain")?.value;
  const rawFacility = $("#signal-facility")?.value;
  const facility = rawFacility && rawFacility !== UNHOUSED_PUBLIC_ANCHOR_VALUE ? rawFacility : "";
  if (domain) params.set("policy_domain_code", domain);
  if (facility) params.set("facility_id", facility);

  try {
    const list = await apiRequest(`/api/signals/similar?${params.toString()}`);
    if (!list.length) {
      box.hidden = true;
      return;
    }
    const confirmLabel = getCorroborationLabel(state.activeMunicipality?.uf);
    box.hidden = false;
    box.innerHTML = `
      <div class="item-head">
        <h3>Já existem chamados abertos parecidos aqui — some força coletiva!</h3>
        ${renderMethodologyBadgeHtml("algedonic_signals", { inverseOnly: true })}
      </div>
      <p class="item-meta" style="margin:0 0 0.5rem;">
        Antes de abrir um relato duplicado, clique em <strong>"${escapeHtml(confirmLabel)}"</strong> para somar força e acelerar o atendimento dos órgãos responsáveis:
      </p>
      <ul class="item-list" style="margin-top:0;">
        ${list
          .map(
            (s) => `
          <li class="item-row">
            <div class="item-head">
              <strong>${escapeHtml(s.protocol_code)} · ${escapeHtml(s.facility_name || s.territory_name || "")}</strong>
              <span class="badge badge-primary">${escapeHtml(s.adherents_count)} pessoa(s) afetada(s)</span>
            </div>
            <div class="item-meta">${escapeHtml(s.summary)}</div>
            <div class="btn-row" style="margin-top:0.45rem;">
              <button type="button" class="btn btn-primary btn-sm js-me-too" data-signal-id="${escapeHtml(s.id)}" data-territory-id="${escapeHtml(s.territory_id)}">
                <span data-corroborate-label>${escapeHtml(confirmLabel)}</span> (+1)
              </button>
              <button type="button" class="btn btn-secondary btn-sm js-inspect-similar" data-signal-id="${escapeHtml(s.id)}">
                Ver detalhes
              </button>
            </div>
          </li>
        `
          )
          .join("")}
      </ul>
    `;

    box.querySelectorAll(".js-me-too").forEach((btn) => {
      btn.addEventListener("click", () => handleMeToo(btn.dataset.signalId, btn.dataset.territoryId));
    });
    box.querySelectorAll(".js-inspect-similar").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedSignalId = btn.dataset.signalId;
        nav.switchTab("curation");
        nav.loadSignalDetail(btn.dataset.signalId);
      });
    });
  } catch {
    box.hidden = true;
  }
}

export async function handleMeToo(signalId, territoryId = "") {
  if (!state.citizen) {
    const confirmLabel = getCorroborationLabel(state.activeMunicipality?.uf);
    showToast(`Entre com seu CPF único para clicar em "${confirmLabel}".`);
    nav.openAuthDrawer("login");
    return;
  }
  const targetTerritoryId =
    territoryId || $("#signal-territory")?.value || state.activeMunicipality?.id || "";
  try {
    const eligibilityPass = await getOrCreateEligibilityPass(targetTerritoryId, apiRequest);
    const nonce = generateNonceHex();
    const canonicalMsg = buildCorroborateMessage(signalId, nonce);
    const signed = await signMessageHex(targetTerritoryId, canonicalMsg, {
      nonce,
      eligibilityPass,
      apiRequestFn: apiRequest
    });

    const devLoc = state.deviceLocation
      ? {
          device_lat: state.deviceLocation.lat,
          device_lon: state.deviceLocation.lon,
          device_accuracy_m: state.deviceLocation.accuracy_m
        }
      : {};
    state.deviceLocation = null;

    const res = await apiRequest(`/api/signals/${encodeURIComponent(signalId)}/me-too`, {
      method: "POST",
      body: {
        eligibility_pass: signed.eligibility_pass,
        ephemeral_pubkey_hex: signed.ephemeral_pubkey_hex,
        nonce: signed.nonce,
        signature_hex: signed.signature_hex,
        ...devLoc
      }
    });
    showToast(
      `Adesão registrada! ${formatAlgedonicPriority(res.algedonic_score)} (${TIER_LABELS[res.trust_tier] || res.trust_tier}).`
    );
    await Promise.all([loadSimilarSignals(), nav.refreshLedgerAudit()]);
  } catch (err) {
    if (err.status === 403 && err.payload?.code === "territory_not_eligible") {
      showToast("Fora da sua região base: declare uma estadia temporária para aderir.");
      nav.openAuthDrawer("stay", err.payload.target_territory_id);
    } else {
      showToast(err.message);
    }
  }
}

const SIGNAL_DRAFT_STORAGE_KEY = "capiba_signal_draft";

function updateSignalSummaryFeedback() {
  const input = $("#signal-summary");
  const counterEl = $("#signal-summary-counter");
  const piiEl = $("#signal-pii-hint");
  if (!input) return;
  const val = input.value || "";
  if (counterEl) {
    counterEl.textContent = `${val.length}/500`;
    counterEl.parentElement?.classList.toggle("is-warn", val.length >= 460);
  }
  if (piiEl) {
    const hasCpf = /\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b/.test(val);
    const hasEmail = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i.test(val);
    const hasPhone = /(?:\+55\s?)?(?:\(?\d{2}\)?\s?)?(?:9?\d{4}-?\d{4})\b/.test(val);
    if (hasCpf || hasEmail || hasPhone) {
      piiEl.hidden = false;
      piiEl.textContent =
        "Atenção (LGPD/ECA): detectamos possível CPF, telefone ou e-mail no texto. Remova dados pessoais antes de enviar.";
    } else {
      piiEl.hidden = true;
      piiEl.textContent = "";
    }
  }
}

function saveSignalDraft() {
  try {
    if ($("#signal-protective-mode")?.checked || $("#signal-safe-channel-mode")?.checked) {
      window.sessionStorage.removeItem(SIGNAL_DRAFT_STORAGE_KEY);
      return;
    }
    const payload = collectSignalFormPayload();
    if (payload.summary || payload.external_protocol_code) {
      window.sessionStorage.setItem(SIGNAL_DRAFT_STORAGE_KEY, JSON.stringify(payload));
    } else {
      window.sessionStorage.removeItem(SIGNAL_DRAFT_STORAGE_KEY);
    }
  } catch {
    // Optional storage
  }
}

function restoreSignalDraft() {
  try {
    const raw = window.sessionStorage.getItem(SIGNAL_DRAFT_STORAGE_KEY);
    if (!raw) return;
    const draft = JSON.parse(raw);
    if (draft.summary && $("#signal-summary") && !$("#signal-summary").value) {
      $("#signal-summary").value = draft.summary;
    }
    if (draft.policy_domain_code && $("#signal-domain")) {
      $("#signal-domain").value = draft.policy_domain_code;
    }
    if (draft.demand_nature && $("#signal-nature")) {
      $("#signal-nature").value = draft.demand_nature;
    }
    if (draft.external_protocol_channel && $("#signal-ext-channel")) {
      $("#signal-ext-channel").value = draft.external_protocol_channel;
    }
    if (draft.external_protocol_code && $("#signal-ext-code")) {
      $("#signal-ext-code").value = draft.external_protocol_code;
    }
    updateSignalSummaryFeedback();
  } catch {
    // Ignore invalid draft
  }
}

export async function refreshOfflineQueueBar() {
  const bar = $("#offline-queue-bar");
  const titleEl = $("#offline-queue-title");
  const summaryEl = $("#offline-queue-summary");
  const syncBtn = $("#btn-sync-offline-queue");
  const loginCtaBtn = $("#btn-dtn-login-cta");
  const exportBtn = $("#btn-export-dtn-bundle");
  if (!bar || !titleEl || !summaryEl) return;

  const stats = await getQueueStats();
  const count = stats.total;
  const offline = navigator.onLine === false;

  if (!offline && count === 0) {
    bar.hidden = true;
    return;
  }

  bar.hidden = false;
  bar.classList.toggle("is-offline", offline);
  const t = getSignalTerm();
  const pressureLabels = {
    nominal: "nominal",
    elevated: "elevado",
    critical: "crítico"
  };
  const pressureLevel = stats.queue_pressure_level || stats.kingman_pressure_level || "nominal";
  const pressureLabel = pressureLabels[pressureLevel] || "nominal";
  const occupancyLabel = stats.occupancy_label || `${count}/${stats.max_items}`;
  const queueNote =
    count > 0 ? ` · Pressão DTN: ${pressureLabel} (${stats.utilization_pct}% — proteção vital ativa)` : "";
  const capacityText = ` (${occupancyLabel}${stats.vital > 0 ? ` · ${stats.vital} vital(is) protegido(s)` : ""}${queueNote})`;

  if (offline) {
    titleEl.textContent = "Modo Offline DTN Ativo";
    summaryEl.textContent =
      count > 0
        ? `${formatSignalCount(count)} pendente(s)${capacityText}${stats.signed_ready > 0 ? ` · ${stats.signed_ready} pré-assinado(s)` : ""} no IndexedDB (sem GPS/CPF) aguardando reconexão ou pacote DTN.`
        : `${t.novos} ${t.plural} serão ${t.salvos} localmente no IndexedDB (até ${stats.max_items} com proteção vital) e ${t.sincronizados} quando a rede voltar.`;
    if (syncBtn) syncBtn.hidden = true;
    if (loginCtaBtn) loginCtaBtn.hidden = true;
  } else {
    const signedReady = Number(stats.signed_ready || 0);
    const unsignedCount = Number(stats.unsigned_count || 0);
    const canSyncNow = Boolean(state.citizen) || signedReady > 0;
    titleEl.textContent =
      !state.citizen && signedReady > 0
        ? "Portador DTN (Boto) — Pacotes Pré-Assinados Prontos"
        : "Fila Offline DTN Local (IndexedDB)";
    if (state.citizen) {
      summaryEl.textContent = `${formatSignalCount(count)}${capacityText}${signedReady > 0 ? ` · ${signedReady} pré-assinado(s)` : ""} aguardando envio prioritário ao ledger.`;
    } else if (signedReady > 0) {
      summaryEl.textContent = `${signedReady} pacote(s) pré-assinado(s) pronto(s) para envio sem login${unsignedCount > 0 ? ` (${unsignedCount} rascunho(s) sem assinatura ainda requerem CPF)` : ""}${capacityText}.`;
    } else {
      summaryEl.textContent = `${formatSignalCount(count)}${capacityText} pronto(s) na fila. Entre com CPF para assinar e sincronizar.`;
    }
    if (syncBtn) {
      syncBtn.hidden = !canSyncNow;
      syncBtn.textContent =
        !state.citizen && signedReady > 0
          ? "Sincronizar pacotes pré-assinados (sem login)"
          : "Sincronizar fila offline";
    }
    if (loginCtaBtn) {
      loginCtaBtn.hidden = Boolean(state.citizen) || unsignedCount === 0;
    }
  }
  if (exportBtn) {
    exportBtn.disabled = count === 0;
  }
}

export async function handleExportDtnBundle() {
  try {
    const json = await exportDtnBundleJson();
    const blob = new Blob([json], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `capiba-dtn-bundle-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast("Pacote DTN (.json) exportado com sucesso (zero GPS / zero PII).");
  } catch (err) {
    showToast(`Erro ao exportar pacote DTN: ${err.message}`);
  }
}

export async function handleImportDtnBundleFile(file) {
  if (!file) return;
  try {
    const rawText = await file.text();
    const preview = await previewDtnBundleJson(rawText);
    if (preview.valid === 0) {
      showToast(
        `Prévia DTN: 0 novos itens válidos (${preview.duplicates} duplicado(s), ${preview.invalid} inválido(s)). Nada foi importado.`
      );
      return;
    }
    const sampleLines = preview.previewItems
      .slice(0, 3)
      .map(
        (it) =>
          `• [${it.territory_id}] sev ${it.severity}: ${it.summary}`
      )
      .join("\n");
    const confirmMsg = [
      `Prévia do pacote DTN (SHA-256 ${preview.bundle_sha256_verified ? "verificado" : "não informado"}):`,
      `• Total no arquivo: ${preview.total}`,
      `• Novos válidos para importar: ${preview.valid}`,
      `• Pré-assinados (envio sem login pelo Portador DTN / Boto): ${preview.signed_count || 0}`,
      `• Duplicados ignorados: ${preview.duplicates}`,
      `• Inválidos ignorados: ${preview.invalid}`,
      sampleLines ? `\nAmostra:\n${sampleLines}` : "",
      "\nConfirmar importação para a fila local DTN?"
    ]
      .filter(Boolean)
      .join("\n");
    if (typeof window !== "undefined" && typeof window.confirm === "function") {
      if (!window.confirm(confirmMsg)) {
        showToast("Importação do pacote DTN cancelada após prévia.");
        return;
      }
    }
    const res = await importDtnBundleJson(rawText);
    await refreshOfflineQueueBar();
    showToast(
      `Pacote DTN importado: ${res.imported} adicionado(s), ${res.skipped_duplicates} duplicado(s), ${res.shed} descartado(s) por contrapressão.`
    );
  } catch (err) {
    showToast(`Erro ao importar pacote DTN: ${err.message}`);
  }
}

export async function handleSyncOfflineQueue({ manual = false } = {}) {
  if (navigator.onLine === false) {
    if (manual) {
      showToast("Sem conexão no momento. A sincronização ocorrerá automaticamente ao reconectar.");
    }
    return;
  }
  const pendingCount = await countPendingSignals();
  if (pendingCount === 0) {
    await refreshOfflineQueueBar();
    return;
  }

  const btn = $("#btn-sync-offline-queue");
  if (btn) btn.disabled = true;
  try {
    const res = await syncPendingSignals(async (payload, item) => {
      if (hasValidSignedEnvelope(item)) {
        return submitSignal({
          ...payload,
          eligibility_pass: item.signed_envelope.eligibility_pass,
          ephemeral_pubkey_hex: item.signed_envelope.ephemeral_pubkey_hex,
          nonce: item.signed_envelope.nonce,
          signature_hex: item.signed_envelope.signature_hex
        });
      }
      if (!state.citizen) {
        const err = new Error("Entre com seu CPF único para assinar e sincronizar rascunhos sem envelope pré-assinado.");
        err.status = 401;
        throw err;
      }
      const eligibilityPass = await getOrCreateEligibilityPass(
        payload.territory_id,
        apiRequest,
        undefined,
        { requireCarcara: Boolean(payload.carcara_collected) }
      );
      const nonce = generateNonceHex();
      const canonicalMsg = buildSignalMessage(payload.territory_id, nonce, payload.summary, {
        carcaraCollected: Boolean(payload.carcara_collected),
        carcaraVerbalConsent: Boolean(payload.carcara_verbal_consent)
      });
      const signed = await signMessageHex(payload.territory_id, canonicalMsg, {
        nonce,
        eligibilityPass,
        apiRequestFn: apiRequest
      });
      return submitSignal({
        ...payload,
        eligibility_pass: signed.eligibility_pass,
        ephemeral_pubkey_hex: signed.ephemeral_pubkey_hex,
        nonce: signed.nonce,
        signature_hex: signed.signature_hex
      });
    });
    await refreshOfflineQueueBar();
    const t = getSignalTerm();
    if (res.synced > 0) {
      nav.refreshLedgerAudit();
      nav.loadSignalsList();
      showToast(
        !state.citizen
          ? `Portador DTN: ${formatSignalCount(res.synced)} pacote(s) pré-assinado(s) ${res.synced === 1 ? t.enviado : t.enviados} ao ledger sem login.`
          : `Fila offline sincronizada: ${formatSignalCount(res.synced)} ${res.synced === 1 ? t.enviado : t.enviados} ao ledger.`
      );
    } else if (res.blocked > 0) {
      showToast(
        res.errors[0] ||
          `${formatSignalCount(res.blocked)} ${res.blocked === 1 ? t.bloqueado : t.bloqueados} na fila DTN.`
      );
    } else if (manual && res.failed > 0) {
      showToast(
        `Não foi possível sincronizar ${formatSignalCount(res.failed)}: ${res.errors[0] || "verifique login/rede"}`
      );
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

export function refreshCarcaraUi() {
  const modeChk = $("#signal-carcara-mode");
  const consentWrap = $("#signal-carcara-consent-wrap");
  const consentChk = $("#signal-carcara-verbal-consent");
  const optinNotice = $("#signal-carcara-optin-notice");
  const safeModeOn = Boolean($("#signal-safe-channel-mode")?.checked);
  const fieldset = $("#signal-carcara-fieldset");
  if (!modeChk) return;

  if (safeModeOn) {
    modeChk.checked = false;
    modeChk.disabled = true;
    if (fieldset) fieldset.hidden = true;
  } else {
    modeChk.disabled = false;
    if (fieldset) fieldset.hidden = false;
  }

  const active = !safeModeOn && Boolean(modeChk.checked);
  if (consentWrap) consentWrap.hidden = !active;
  if (!active && consentChk) consentChk.checked = false;

  if (optinNotice) {
    if (!active) {
      optinNotice.hidden = true;
      optinNotice.innerHTML = "";
    } else if (!state.citizen) {
      optinNotice.hidden = false;
      optinNotice.innerHTML = `
        <span>Para registrar ou pré-assinar coleta Carcará, entre com sua conta CPF e ative o Termo Carcará no perfil.</span>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-open-carcara-optin">Entrar com CPF</button>
      `;
      $("#btn-open-carcara-optin")?.addEventListener("click", () => nav.openAuthDrawer("login"));
    } else if (!state.citizen.carcara_enabled) {
      optinNotice.hidden = false;
      optinNotice.innerHTML = `
        <span>Sua conta ainda não aceitou o <strong>Termo Carcará</strong> (consentimento verbal + LGPD/ECA). Ative no perfil antes de enviar.</span>
        <button type="button" class="btn btn-primary btn-sm" id="btn-open-carcara-optin">Ativar Termo Carcará</button>
      `;
      $("#btn-open-carcara-optin")?.addEventListener("click", () => nav.openAuthDrawer("carcara"));
    } else {
      optinNotice.hidden = false;
      optinNotice.innerHTML = `
        <span><strong>Termo Carcará ativo</strong> na sua conta · alcance mantido na sua região base ou estadia temporária.</span>
      `;
    }
  }
}

export function bindSignalEvents() {
  restoreSignalDraft();
  refreshCarcaraUi();
  $("#signal-carcara-mode")?.addEventListener("change", () => {
    refreshCarcaraUi();
  });
  $("#signal-summary")?.addEventListener("input", () => {
    updateSignalSummaryFeedback();
    saveSignalDraft();
  });
  $("#btn-dtn-login-cta")?.addEventListener("click", () => nav.openAuthDrawer("login"));
  $("#btn-gps-signal")?.addEventListener("click", () =>
    nav.detectDeviceLocation("#signal-territory", "#signal-gps-status")
  );
  $("#signal-territory")?.addEventListener("change", async (ev) => {
    await populateSignalFacilities(ev.target.value);
    loadSimilarSignals();
  });
  $("#signal-contracted-subject")?.addEventListener("change", (ev) => {
    const val = ev.target.value || "";
    const item = val ? contractedSubjectsByOption.get(val) || null : null;
    applySelectedContractedSubject(item);
    loadSimilarSignals();
  });
  $("#signal-facility")?.addEventListener("change", (ev) => {
    const opt = ev.target.selectedOptions?.[0];
    const inferredDomain = opt?.dataset?.domain;
    if (!state.selectedContractedSubject && inferredDomain && $("#signal-domain")) {
      $("#signal-domain").value = inferredDomain;
    }
    loadSimilarSignals();
  });
  document.addEventListener("capiba:prefs-changed", () => {
    if (state.selectedContractedSubject) {
      renderContractedSubjectNotices(state.selectedContractedSubject);
    }
  });
  $("#signal-domain")?.addEventListener("change", loadSimilarSignals);
  const syncProtectiveDraftPolicy = async () => {
    const prot = Boolean($("#signal-protective-mode")?.checked || $("#signal-safe-channel-mode")?.checked);
    if (prot) {
      try {
        window.sessionStorage.removeItem(SIGNAL_DRAFT_STORAGE_KEY);
      } catch {
        // Optional storage
      }
      await purgeSafeChannelDrafts();
      try {
        navigator.serviceWorker?.controller?.postMessage({
          type: "CAPIBA_SET_EPHEMERAL_MODE",
          enabled: true
        });
      } catch {
        // Optional SW
      }
    }
    const btn = $("#btn-submit-signal");
    if (btn) {
      btn.textContent = $("#signal-safe-channel-mode")?.checked
        ? "Enviar pelo Canal Seguro v2 (Dead-Drop)"
        : "Registrar sinal no Ledger";
    }
    refreshCarcaraUi();
  };
  $("#signal-protective-mode")?.addEventListener("change", syncProtectiveDraftPolicy);
  $("#signal-safe-channel-mode")?.addEventListener("change", syncProtectiveDraftPolicy);
  $("#signal-safe-channel-seed")?.addEventListener("input", async (ev) => {
    const seed = (ev.target.value || "").trim();
    const bucketSel = $("#signal-safe-channel-bucket");
    if (!seed || !bucketSel) return;
    try {
      const b = await computeSafeChannelSuperBucket(seed);
      bucketSel.value = String(b);
    } catch {
      // Ignore WebCrypto unavailable
    }
  });
  $("#btn-purge-safe-drafts")?.addEventListener("click", async () => {
    const res = await purgeSafeChannelDrafts();
    wipeSafeChannelMemory();
    try {
      window.sessionStorage.removeItem(SIGNAL_DRAFT_STORAGE_KEY);
    } catch {
      // Optional storage
    }
    try {
      navigator.serviceWorker?.controller?.postMessage({
        type: "CAPIBA_PURGE_SAFE_CHANNEL_DRAFTS"
      });
    } catch {
      // Optional SW
    }
    if ($("#signal-summary")) $("#signal-summary").value = "";
    if ($("#signal-ext-code")) $("#signal-ext-code").value = "";
    updateSignalSummaryFeedback();
    await refreshOfflineQueueBar();
    showToast(
      `Limpeza protetiva concluída (${res?.purged || 0} rascunho(s) removidos e memória zerada).`
    );
  });
  $("#btn-preview-routing")?.addEventListener("click", handlePreviewRouting);
  $("#signal-form")?.addEventListener("submit", handleSubmitSignal);
  $("#btn-sync-offline-queue")?.addEventListener("click", () =>
    handleSyncOfflineQueue({ manual: true })
  );
  $("#btn-export-dtn-bundle")?.addEventListener("click", handleExportDtnBundle);
  $("#btn-import-dtn-bundle")?.addEventListener("click", () => {
    $("#input-import-dtn-bundle")?.click();
  });
  $("#input-import-dtn-bundle")?.addEventListener("change", async (ev) => {
    const file = ev.target.files?.[0];
    if (file) {
      await handleImportDtnBundleFile(file);
      ev.target.value = "";
    }
  });
  window.addEventListener("online", () => {
    refreshOfflineQueueBar();
    handleSyncOfflineQueue({ manual: false });
  });
  window.addEventListener("offline", () => {
    refreshOfflineQueueBar();
  });
}
