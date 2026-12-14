/* Capiba PWA — Citizen Account (Unique CPF + Housing Inclusion + Temporary Stay) */

import { $, closeModalDialog, nav, openModalDialog, showToast, state } from "./state.js";
import { escapeHtml, formatDateTime } from "./format.js";
import {
  apiRequest,
  clearLocalPseudonymId,
  deleteCitizenAccount,
  exportCitizenData,
  resolveApiUrl
} from "./api.js";
import { clearCachedEligibilityPasses } from "./device-crypto.js";
import { clearPendingSignals, purgeSafeChannelDrafts } from "../offline-queue.js";
import { wipeSafeChannelMemory } from "./solar-ephemeris.js";
import { wipeVaultMemory } from "./vault.js";
import {
  buildPassBrokerAuthorizeUrl,
  getCachedBrokeredPass,
  receivePassBrokerMessage
} from "./pass-broker.js";
import { getSignalTerm } from "./uf-theme.js";

let pendingTwoFactor = null;
let pendingTwoFactorReturnMode = "login";
let pendingProfileVerifyChallengeId = "";
let pendingGovBrToken = "";
let govBrConfigCache = null;

export function setAuthSession(citizen) {
  state.citizen = citizen || null;
  renderAuthHeader();
  renderAuthDrawerState();
  renderSignalAuthBar();
  nav.refreshCarcaraUi?.();
  nav.refreshOfflineQueueBar?.();
}

export function renderAuthHeader() {
  const txt = $("#header-auth-text");
  if (!txt) return;
  if (state.citizen) {
    const rpaLabel =
      state.citizen.home_rpa?.name ||
      state.citizen.home_territory?.name ||
      state.activeMunicipality?.name ||
      "Brasil";
    txt.textContent = `${state.citizen.display_name} · ${rpaLabel}`;
  } else {
    txt.textContent = "Entrar / Cadastrar (CPF)";
  }
}

export function renderSignalAuthBar() {
  const bar = $("#signal-auth-status");
  if (!bar) return;
  if (!state.citizen) {
    const t = getSignalTerm();
    bar.innerHTML = `
      <span>Para registrar ${escapeHtml(t.um)} ${escapeHtml(t.singular)} ou clicar em <strong>"Eu também"</strong>, entre com seu <strong>CPF único</strong> (leitura permanece 100% aberta).</span>
      <button type="button" class="btn btn-primary btn-sm" id="btn-inline-open-auth">Entrar / Cadastrar com CPF</button>
    `;
    $("#btn-inline-open-auth")?.addEventListener("click", () => openAuthDrawer("register"));
    return;
  }

  const regions = (state.citizen.eligible_regions || [])
    .map(
      (r) =>
        `<span class="badge ${r.relation === "resident" ? "badge-primary" : "badge-gold"}">${escapeHtml(r.name)} (${r.relation === "resident" ? "Base" : "Estadia"})</span>`
    )
    .join(" ");
  bar.innerHTML = `
    <div>
      <strong>${escapeHtml(state.citizen.display_name)}</strong> (${escapeHtml(state.citizen.cpf_masked)}) ·
      <span class="badge badge-muted">${escapeHtml(state.citizen.housing_status_label || state.citizen.housing_status)}</span>
      <div class="chip-list" style="margin-top:0.35rem;">${regions}</div>
    </div>
    <button type="button" class="btn btn-secondary btn-sm" id="btn-inline-manage-stays">Viagem / Estadia temporária</button>
  `;
  $("#btn-inline-manage-stays")?.addEventListener("click", () => openAuthDrawer("stay"));
}

export function renderAuthDrawerState() {
  const outView = $("#auth-logged-out-view");
  const inView = $("#auth-logged-in-view");
  if (!outView || !inView) return;

  if (!state.citizen) {
    outView.hidden = false;
    inView.hidden = true;
    return;
  }

  outView.hidden = true;
  inView.hidden = false;

  const c = state.citizen;
  const quota = c.profile_update_quota || null;
  const quotaPill = quota
    ? quota.max_updates === 0
      ? `Atualizações cadastrais sem limite`
      : `${quota.used_in_window}/${quota.max_updates} atualizações usadas (${quota.window_days}d)`
    : "";
  const emailBadge = c.email_masked
    ? `<span class="badge ${c.email_verified ? "badge-primary" : "badge-gold"}">${escapeHtml(c.email_masked)}${c.email_verified ? " ✓" : " (pendente)"}</span>`
    : `<span class="badge badge-muted">Sem e-mail</span>`;
  const twoFaBadge = c.two_factor_email_enabled
    ? `<span class="badge badge-primary">2FA E-mail ativo</span>`
    : "";
  const govBrBadge = c.govbr_linked
    ? `<span class="badge badge-primary">gov.br${c.govbr_level ? ` (${escapeHtml(c.govbr_level)})` : ""}</span>`
    : "";
  const pepBadge = c.is_pep_or_public_agent
    ? `<span class="badge badge-gold">${escapeHtml(c.public_exposure_status_label || c.public_exposure_status)}</span>`
    : `<span class="badge badge-muted">Sem vínculo PEP declarado</span>`;
  const carcaraBadge = c.carcara_enabled
    ? `<span class="badge badge-primary">Coleta Comunitária (Carcará) ativa</span>`
    : "";
  const pepSummaryParts = [
    c.public_exposure_relationship_label,
    c.public_exposure_role,
    c.public_exposure_org
  ].filter(Boolean);
  const summaryEl = $("#auth-profile-summary");
  if (summaryEl) {
    summaryEl.innerHTML = `
      <div class="item-row">
        <div class="item-head">
          <strong>${escapeHtml(c.display_name)}</strong>
          <div class="chip-list" style="margin:0;">
            <span class="badge badge-primary">CPF ${escapeHtml(c.cpf_masked)}</span>
            ${emailBadge}
            ${twoFaBadge}
            ${govBrBadge}
            ${pepBadge}
            ${carcaraBadge}
            ${quotaPill ? `<span class="badge ${quota && !quota.allowed_now ? "badge-gold" : "badge-muted"}">${escapeHtml(quotaPill)}</span>` : ""}
          </div>
        </div>
        <div class="item-meta">
          Situação de moradia: <strong>${escapeHtml(c.housing_status_label || c.housing_status)}</strong> ·
          Território base: <strong>${escapeHtml(c.home_territory?.name || c.address_neighborhood)}</strong>
          ${c.home_rpa ? ` (${escapeHtml(c.home_rpa.name)})` : ""}
          ${c.cep ? ` · CEP ${escapeHtml(c.cep)}` : ""}
          ${c.is_pep_or_public_agent && pepSummaryParts.length ? `<br>Vínculo público / PEP (privado): <strong>${escapeHtml(pepSummaryParts.join(" · "))}</strong>` : ""}
        </div>
      </div>
    `;
  }

  syncEditProfileForm();

  const staysList = $("#active-stays-list");
  if (staysList) {
    const stays = c.active_temporary_stays || [];
    if (!stays.length) {
      staysList.innerHTML = `<li class="empty-state">Nenhuma viagem ou estadia temporária ativa no momento.</li>`;
    } else {
      staysList.innerHTML = stays
        .map(
          (st) => `
          <li class="item-row">
            <div class="item-head">
              <strong>${escapeHtml(st.territory_name || st.territory_id)}</strong>
              <button type="button" class="btn btn-secondary btn-sm js-cancel-stay" data-stay-id="${escapeHtml(st.id)}">Encerrar</button>
            </div>
            <div class="item-meta">
              Motivo: ${escapeHtml(st.stay_reason_label || st.stay_reason)} · Válida até ${escapeHtml(formatDateTime(st.expires_at))}
            </div>
          </li>
        `
        )
        .join("");
      staysList.querySelectorAll(".js-cancel-stay").forEach((btn) => {
        btn.addEventListener("click", () => handleCancelStay(btn.dataset.stayId));
      });
    }
  }
}

export function toggleAuthFormMode(mode) {
  const loginForm = $("#login-form");
  const regForm = $("#register-form");
  const twoFaView = $("#auth-2fa-view");
  const govBrCompleteForm = $("#govbr-complete-form");
  const modeChips = $("#auth-mode-chips");
  const govBrBox = $("#govbr-auth-box");
  const divider = $("#auth-mode-divider");
  const btnLogin = $("#btn-mode-login");
  const btnReg = $("#btn-mode-register");

  const isTwoFa = mode === "2fa";
  const isGovBrComplete = mode === "govbr_complete";
  const isReg = mode === "register";

  if (modeChips) modeChips.hidden = isTwoFa || isGovBrComplete;
  if (govBrBox) govBrBox.hidden = isTwoFa || isGovBrComplete;
  if (divider) divider.hidden = isTwoFa || isGovBrComplete;
  if (loginForm) loginForm.hidden = isReg || isTwoFa || isGovBrComplete;
  if (regForm) regForm.hidden = !isReg || isTwoFa || isGovBrComplete;
  if (twoFaView) twoFaView.hidden = !isTwoFa;
  if (govBrCompleteForm) govBrCompleteForm.hidden = !isGovBrComplete;

  btnLogin?.classList.toggle("active", !isReg);
  btnReg?.classList.toggle("active", isReg);
  if ($("#auth-error-box")) $("#auth-error-box").hidden = true;
}

export function updateHousingFieldsVisibility() {
  const statusVal = $("#reg-housing")?.value || "fixed_residence";
  const isFixed = statusVal === "fixed_residence";
  if ($("#reg-cep-wrap")) $("#reg-cep-wrap").hidden = !isFixed;
  if ($("#reg-street-wrap")) $("#reg-street-wrap").hidden = !isFixed;
  if ($("#reg-ref-facility-wrap")) $("#reg-ref-facility-wrap").hidden = isFixed;
}

export function updateEditHousingFieldsVisibility() {
  const statusVal = $("#edit-housing")?.value || "fixed_residence";
  const isFixed = statusVal === "fixed_residence";
  if ($("#edit-cep-wrap")) $("#edit-cep-wrap").hidden = !isFixed;
  if ($("#edit-street-wrap")) $("#edit-street-wrap").hidden = !isFixed;
  if ($("#edit-ref-facility-wrap")) $("#edit-ref-facility-wrap").hidden = isFixed;
}

export function updateGovBrCompleteHousingFieldsVisibility() {
  const statusVal = $("#govbr-complete-housing")?.value || "fixed_residence";
  const isFixed = statusVal === "fixed_residence";
  if ($("#govbr-complete-cep-wrap")) $("#govbr-complete-cep-wrap").hidden = !isFixed;
  if ($("#govbr-complete-street-wrap")) $("#govbr-complete-street-wrap").hidden = !isFixed;
  if ($("#govbr-complete-ref-facility-wrap")) {
    $("#govbr-complete-ref-facility-wrap").hidden = isFixed;
  }
}

export function updatePepFieldsVisibility(prefix) {
  const statusVal = $(`#${prefix}-pep-status`)?.value || "none";
  const isExposed = statusVal && statusVal !== "none";
  const isRelated = statusVal === "related_to_pep";
  const detailsWrap = $(`#${prefix}-pep-details-wrap`);
  const relWrap = $(`#${prefix}-pep-rel-wrap`);
  const roleLabel = $(`#${prefix}-pep-role-label`);
  if (detailsWrap) detailsWrap.hidden = !isExposed;
  if (relWrap) relWrap.hidden = !isRelated;
  if (roleLabel) {
    roleLabel.textContent = isRelated
      ? "Cargo ou função do vínculo (opcional)"
      : "Cargo ou função pública *";
  }
}

function collectAndValidatePepFields(prefix, { requireExplicitStatus = false } = {}) {
  const status = ($(`#${prefix}-pep-status`)?.value || "").trim();
  if (!status) {
    if (requireExplicitStatus) {
      throw new Error(
        "Selecione se você é servidor público, pessoa politicamente exposta (PEP) ou possui vínculo."
      );
    }
    return {
      public_exposure_status: "none",
      public_exposure_role: null,
      public_exposure_org: null,
      public_exposure_relationship: null
    };
  }
  if (status === "none") {
    return {
      public_exposure_status: "none",
      public_exposure_role: null,
      public_exposure_org: null,
      public_exposure_relationship: null
    };
  }
  const role = ($(`#${prefix}-pep-role`)?.value || "").trim();
  const org = ($(`#${prefix}-pep-org`)?.value || "").trim();
  const relationship = ($(`#${prefix}-pep-relationship`)?.value || "").trim();

  if ((status === "public_servant" || status === "politician_or_pep") && role.length < 3) {
    throw new Error("Informe o cargo ou função pública (mínimo 3 caracteres).");
  }
  if (status === "related_to_pep" && !relationship) {
    throw new Error("Selecione o tipo de vínculo com a pessoa politicamente exposta ou servidor.");
  }
  if (status === "related_to_pep" && role && role.length < 3) {
    throw new Error("Quando informado, o cargo/função do vínculo deve ter pelo menos 3 caracteres.");
  }
  if (org.length < 2) {
    throw new Error("Informe o órgão, entidade pública ou casa legislativa (mínimo 2 caracteres).");
  }
  return {
    public_exposure_status: status,
    public_exposure_role: role || null,
    public_exposure_org: org,
    public_exposure_relationship: status === "related_to_pep" ? relationship : null
  };
}

export function toggleLoggedInAuthTab(tab = "profile") {
  const isStays = tab === "stay" || tab === "stays";
  const profTab = $("#auth-tab-profile");
  const staysTab = $("#auth-tab-stays");
  const btnProf = $("#btn-auth-tab-profile");
  const btnStays = $("#btn-auth-tab-stays");
  if (profTab) profTab.hidden = isStays;
  if (staysTab) staysTab.hidden = !isStays;
  btnProf?.classList.toggle("active", !isStays);
  btnStays?.classList.toggle("active", isStays);
}

export function syncEditProfileForm() {
  const c = state.citizen;
  if (!c) return;

  if ($("#edit-name")) $("#edit-name").value = c.display_name || "";
  if ($("#edit-email")) $("#edit-email").value = c.email || "";
  if ($("#edit-two-factor-email")) {
    const chk = $("#edit-two-factor-email");
    chk.checked = Boolean(c.two_factor_email_enabled);
    chk.disabled = !c.email;
  }
  const verifyBox = $("#edit-email-verify-box");
  if (verifyBox) {
    verifyBox.hidden = !c.email || Boolean(c.email_verified);
  }
  if ($("#profile-email-otp-wrap")) $("#profile-email-otp-wrap").hidden = true;
  if ($("#profile-email-otp-code")) $("#profile-email-otp-code").value = "";
  if ($("#profile-email-otp-dev-hint")) $("#profile-email-otp-dev-hint").hidden = true;
  pendingProfileVerifyChallengeId = "";

  if ($("#edit-housing")) $("#edit-housing").value = c.housing_status || "fixed_residence";
  if ($("#edit-cep")) $("#edit-cep").value = c.cep || "";
  if ($("#edit-street")) $("#edit-street").value = "";
  if ($("#edit-current-password")) $("#edit-current-password").value = "";
  if ($("#edit-new-password")) $("#edit-new-password").value = "";
  if ($("#auth-profile-error-box")) $("#auth-profile-error-box").hidden = true;

  updateEditHousingFieldsVisibility();

  const editTerr = $("#edit-territory");
  if (editTerr && c.home_territory?.id) {
    const exists = Array.from(editTerr.options).some((opt) => opt.value === c.home_territory.id);
    if (!exists) {
      const extra = document.createElement("option");
      extra.value = c.home_territory.id;
      const locSuffix = [c.address_city, c.address_state].filter(Boolean).join("/");
      extra.textContent = `${c.home_territory.name}${locSuffix ? ` (${locSuffix})` : ""} — território atual`;
      editTerr.prepend(extra);
    }
    editTerr.value = c.home_territory.id;
  }

  const editRefFac = $("#edit-ref-facility");
  if (editRefFac) {
    editRefFac.value = c.reference_facility_id || "";
  }

  if ($("#edit-pep-status")) {
    $("#edit-pep-status").value = c.public_exposure_status || "none";
  }
  if ($("#edit-pep-relationship")) {
    $("#edit-pep-relationship").value = c.public_exposure_relationship || "";
  }
  if ($("#edit-pep-role")) {
    $("#edit-pep-role").value = c.public_exposure_role || "";
  }
  if ($("#edit-pep-org")) {
    $("#edit-pep-org").value = c.public_exposure_org || "";
  }
  updatePepFieldsVisibility("edit");

  const carcaraChk = $("#edit-carcara-enabled");
  const carcaraTermChk = $("#edit-carcara-term-accepted");
  const carcaraTermWrap = $("#edit-carcara-term-wrap");
  if (carcaraChk) {
    carcaraChk.checked = Boolean(c.carcara_enabled);
  }
  if (carcaraTermChk) {
    carcaraTermChk.checked = Boolean(c.carcara_enabled);
  }
  if (carcaraTermWrap) {
    carcaraTermWrap.hidden = !Boolean(c.carcara_enabled);
  }

  const quota = c.profile_update_quota;
  const banner = $("#profile-update-quota-banner");
  const saveBtn = $("#btn-save-profile");
  if (banner) {
    if (!quota) {
      banner.innerHTML = `<span class="item-meta">Controle de cota mensal ativo no servidor.</span>`;
    } else if (quota.max_updates === 0) {
      banner.innerHTML = `
        <strong>Atualizações cadastrais sem limite restritivo</strong>
        <div class="item-meta">Política configurada no servidor: ilimitada.${quota.last_updated_at ? ` Última atualização em ${escapeHtml(formatDateTime(quota.last_updated_at))}.` : ""}</div>
      `;
    } else if (quota.allowed_now) {
      banner.innerHTML = `
        <strong>Cota disponível: ${escapeHtml(String(quota.remaining ?? 0))} de ${escapeHtml(String(quota.max_updates))} atualizações</strong>
        <div class="item-meta">
          Você utilizou ${escapeHtml(String(quota.used_in_window))} de ${escapeHtml(String(quota.max_updates))} alterações nos últimos ${escapeHtml(String(quota.window_days))} dias.
          ${quota.last_updated_at ? ` Última edição em ${escapeHtml(formatDateTime(quota.last_updated_at))}.` : ""}
        </div>
      `;
    } else {
      banner.innerHTML = `
        <strong>Limite de atualizações atingido (${escapeHtml(String(quota.max_updates))} em ${escapeHtml(String(quota.window_days))} dias)</strong>
        <div class="item-meta">
          Todas as ${escapeHtml(String(quota.max_updates))} atualizações da janela atual já foram usadas.
          ${quota.next_available_at ? ` Nova atualização liberada a partir de <strong>${escapeHtml(formatDateTime(quota.next_available_at))}</strong>.` : ""}
        </div>
      `;
    }
  }
  if (saveBtn) {
    saveBtn.disabled = Boolean(quota && quota.max_updates > 0 && !quota.allowed_now);
  }
}

export function openAuthDrawer(mode = "login", preselectStayTerritoryId = "") {
  closeModalDialog($("#city-drawer"));
  const drawer = $("#auth-drawer");
  if (!drawer) return;
  openModalDialog(drawer);
  if (!state.citizen) {
    const resolvedMode =
      mode === "register" || mode === "2fa" || mode === "govbr_complete" ? mode : "login";
    toggleAuthFormMode(resolvedMode);
  } else {
    renderAuthDrawerState();
    toggleLoggedInAuthTab(mode === "stay" || mode === "stays" ? "stays" : "profile");
    if (mode === "carcara") {
      const carcaraChk = $("#edit-carcara-enabled");
      carcaraChk?.scrollIntoView({ behavior: "smooth", block: "center" });
      carcaraChk?.focus();
    }
    if (preselectStayTerritoryId && $("#stay-territory")) {
      $("#stay-territory").value = preselectStayTerritoryId;
    }
  }
}

export async function loadGovBrConfig() {
  try {
    const cfg = await apiRequest("/api/auth/govbr/config");
    govBrConfigCache = cfg;
    const btn = $("#btn-govbr-login");
    const note = $("#govbr-status-note");
    if (btn) {
      btn.disabled = !cfg.enabled;
      btn.title = cfg.enabled
        ? "Autenticar com Login Único gov.br (OIDC + PKCE)"
        : "Configure CAPIBA_GOVBR_CLIENT_ID e CAPIBA_GOVBR_REDIRECT_URI no servidor";
    }
    if (note) {
      note.textContent = cfg.enabled
        ? "Integração gov.br ativa: entre com sua conta gov.br (OAuth2/OIDC + PKCE)."
        : "Login gov.br aguardando credenciais institucionais no servidor; acesso via CPF/e-mail + 2FA sempre ativo.";
    }
    return cfg;
  } catch (err) {
    const note = $("#govbr-status-note");
    if (note) {
      note.textContent =
        err?.kind === "static_no_api"
          ? "Login gov.br indisponível no modo estático sem servidor capiba-api."
          : "Não foi possível consultar a disponibilidade do login gov.br.";
    }
    return null;
  }
}

async function finishCitizenSignIn(citizen, toastMessage) {
  setAuthSession(citizen);
  closeModalDialog($("#auth-drawer"));
  showToast(toastMessage);
  const homeTerrId = citizen.home_territory?.id || citizen.home_rpa?.id;
  if (homeTerrId && $("#signal-territory")) {
    $("#signal-territory").value = homeTerrId;
    await nav.populateSignalFacilities(homeTerrId);
    nav.loadSimilarSignals();
  }
}

function enterTwoFactorChallengeView(res, returnMode = "login") {
  pendingTwoFactor = res;
  pendingTwoFactorReturnMode = returnMode;
  const sub = $("#auth-2fa-subtitle");
  const devHint = $("#auth-2fa-dev-hint");
  const codeInput = $("#auth-2fa-code");
  if (sub) {
    sub.textContent =
      res.message ||
      `Enviamos um código de 6 dígitos para ${res.email_masked || "seu e-mail"}.`;
  }
  if (devHint) {
    if (res.dev_otp_code) {
      devHint.hidden = false;
      devHint.textContent = `Modo desenvolvimento local (sem SMTP): código 2FA ${res.dev_otp_code}`;
    } else {
      devHint.hidden = true;
      devHint.textContent = "";
    }
  }
  if (codeInput) codeInput.value = "";
  toggleAuthFormMode("2fa");
  codeInput?.focus();
}

export async function handleGovBrCallbackParams() {
  const params = new URLSearchParams(window.location.search);
  const hashRaw = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : "";
  const hashParams = new URLSearchParams(hashRaw);
  const govbrPending = hashParams.get("govbr_pending") || params.get("govbr_pending");
  const govbrError = params.get("govbr_error");
  const govbrLogin = params.get("govbr_login");
  if (!govbrPending && !govbrError && !govbrLogin) return;

  params.delete("govbr_pending");
  params.delete("govbr_error");
  params.delete("govbr_login");
  hashParams.delete("govbr_pending");
  const cleanSearch = params.toString();
  const cleanHash = hashParams.toString();
  const cleanUrl = `${window.location.pathname}${cleanSearch ? `?${cleanSearch}` : ""}${cleanHash ? `#${cleanHash}` : ""}`;
  window.history.replaceState({}, "", cleanUrl);

  if (govbrError) {
    openAuthDrawer("login");
    const errBox = $("#auth-error-box");
    if (errBox) {
      errBox.hidden = false;
      errBox.innerHTML = `<p style="margin:0;">gov.br: ${escapeHtml(govbrError)}</p>`;
    }
    return;
  }

  if (govbrLogin === "ok") {
    await restoreAuthSession();
    if (state.citizen) {
      showToast(`Bem-vindo(a) via gov.br, ${state.citizen.display_name}!`);
    }
    return;
  }

  if (govbrPending) {
    try {
      const preview = await apiRequest("/api/auth/govbr/pending", {
        headers: { "X-Capiba-GovBr-Pending": govbrPending }
      });
      pendingGovBrToken = govbrPending;
      const summary = $("#govbr-complete-summary");
      if (summary) {
        summary.innerHTML = `
          <strong>Conta gov.br validada (${escapeHtml(preview.cpf_masked || "")})</strong>
          <div class="item-meta">
            ${preview.govbr_level ? `Nível: <strong>${escapeHtml(preview.govbr_level)}</strong> · ` : ""}
            Complete seu vínculo territorial para ativar sua conta cidadã.
          </div>
        `;
      }
      if ($("#govbr-complete-name")) {
        $("#govbr-complete-name").value = preview.display_name || "";
      }
      if ($("#govbr-complete-email")) {
        $("#govbr-complete-email").value = preview.email || "";
      }
      updateGovBrCompleteHousingFieldsVisibility();
      updatePepFieldsVisibility("govbr-complete");
      openAuthDrawer("govbr_complete");
    } catch (err) {
      openAuthDrawer("login");
      const errBox = $("#auth-error-box");
      if (errBox) {
        errBox.hidden = false;
        errBox.innerHTML = `<p style="margin:0;">${escapeHtml(err.message)}</p>`;
      }
    }
  }
}

export async function restoreAuthSession() {
  try {
    const citizen = await apiRequest("/api/auth/me");
    setAuthSession(citizen);
  } catch {
    setAuthSession(null);
  }
}

export async function handleLoginSubmit(ev) {
  ev.preventDefault();
  const errBox = $("#auth-error-box");
  if (errBox) errBox.hidden = true;
  try {
    const res = await apiRequest("/api/auth/login", {
      method: "POST",
      body: {
        cpf: $("#login-cpf").value.trim(),
        password: $("#login-password").value
      }
    });
    if (res.requires_two_factor) {
      enterTwoFactorChallengeView(res, "login");
      return;
    }
    const citizen = res.citizen || res;
    await finishCitizenSignIn(citizen, `Bem-vindo(a), ${citizen.display_name}!`);
  } catch (err) {
    if (errBox) {
      errBox.hidden = false;
      errBox.innerHTML = `<p style="margin:0;">${escapeHtml(err.message)}</p>`;
    }
  }
}

export async function handleRegisterSubmit(ev) {
  ev.preventDefault();
  const errBox = $("#auth-error-box");
  if (errBox) errBox.hidden = true;
  const housing_status = $("#reg-housing").value;
  const territory_id = $("#reg-territory").value || null;
  const terrOpt = $("#reg-territory")?.selectedOptions?.[0];
  const email = ($("#reg-email")?.value || "").trim() || null;
  try {
    const pepFields = collectAndValidatePepFields("reg", { requireExplicitStatus: true });
    const res = await apiRequest("/api/auth/register", {
      method: "POST",
      body: {
        cpf: $("#reg-cpf").value.trim(),
        password: $("#reg-password").value,
        display_name: $("#reg-name").value.trim(),
        email,
        housing_status,
        cep: housing_status === "fixed_residence" ? $("#reg-cep").value.trim() : null,
        address_street: housing_status === "fixed_residence" ? $("#reg-street").value.trim() : null,
        address_neighborhood: terrOpt ? terrOpt.textContent.trim() : "",
        territory_id,
        reference_facility_id:
          housing_status !== "fixed_residence" ? $("#reg-ref-facility")?.value || null : null,
        lgpd_consent_version: "lgpd-v1-2026",
        lgpd_consent_accepted: $("#reg-lgpd-consent")?.checked !== false,
        ...pepFields
      }
    });
    if (res.requires_two_factor) {
      enterTwoFactorChallengeView(res, "register");
      return;
    }
    const citizen = res.citizen || res;
    await finishCitizenSignIn(
      citizen,
      `Conta criada! Região habilitada: ${citizen.home_rpa?.name || citizen.home_territory?.name}`
    );
  } catch (err) {
    if (errBox) {
      errBox.hidden = false;
      errBox.innerHTML = `<p style="margin:0;">${escapeHtml(err.message)}</p>`;
    }
  }
}

export async function handleVerifyTwoFactorSubmit(ev) {
  ev.preventDefault();
  const errBox = $("#auth-error-box");
  if (errBox) errBox.hidden = true;
  if (!pendingTwoFactor?.challenge_id) return;

  try {
    const res = await apiRequest("/api/auth/2fa/verify", {
      method: "POST",
      body: {
        challenge_id: pendingTwoFactor.challenge_id,
        code: ($("#auth-2fa-code")?.value || "").trim()
      }
    });
    pendingTwoFactor = null;
    const citizen = res.citizen || res;
    await finishCitizenSignIn(
      citizen,
      `Verificação em 2 fatores concluída! Bem-vindo(a), ${citizen.display_name}.`
    );
  } catch (err) {
    if (errBox) {
      errBox.hidden = false;
      errBox.innerHTML = `<p style="margin:0;">${escapeHtml(err.message)}</p>`;
    }
  }
}

export async function handleResendTwoFactor() {
  const errBox = $("#auth-error-box");
  if (errBox) errBox.hidden = true;
  if (!pendingTwoFactor?.challenge_id) return;

  try {
    const res = await apiRequest("/api/auth/2fa/resend", {
      method: "POST",
      body: { challenge_id: pendingTwoFactor.challenge_id }
    });
    enterTwoFactorChallengeView(res, pendingTwoFactorReturnMode);
    showToast(`Novo código enviado para ${res.email_masked || "seu e-mail"}.`);
  } catch (err) {
    if (errBox) {
      errBox.hidden = false;
      errBox.innerHTML = `<p style="margin:0;">${escapeHtml(err.message)}</p>`;
    }
  }
}

export function handleStartGovBrLogin() {
  if (!govBrConfigCache?.enabled) {
    showToast("Login Único gov.br ainda não configurado no servidor.");
    return;
  }
  const returnTo = `${window.location.pathname}${window.location.search}`;
  const startUrl = resolveApiUrl(
    `/api/auth/govbr/start?return_to=${encodeURIComponent(returnTo)}`
  );
  window.location.assign(startUrl);
}

export async function handleCompleteGovBrRegistrationSubmit(ev) {
  ev.preventDefault();
  const errBox = $("#auth-error-box");
  if (errBox) errBox.hidden = true;
  if (!pendingGovBrToken) return;

  const housing_status = $("#govbr-complete-housing")?.value || "fixed_residence";
  const territory_id = $("#govbr-complete-territory")?.value || null;
  const terrOpt = $("#govbr-complete-territory")?.selectedOptions?.[0];

  try {
    const pepFields = collectAndValidatePepFields("govbr-complete", { requireExplicitStatus: true });
    const res = await apiRequest("/api/auth/govbr/complete-registration", {
      method: "POST",
      body: {
        pending_token: pendingGovBrToken,
        display_name: ($("#govbr-complete-name")?.value || "").trim() || null,
        email: ($("#govbr-complete-email")?.value || "").trim() || null,
        housing_status,
        cep: housing_status === "fixed_residence" ? $("#govbr-complete-cep").value.trim() : null,
        address_street:
          housing_status === "fixed_residence" ? $("#govbr-complete-street").value.trim() : null,
        address_neighborhood: terrOpt ? terrOpt.textContent.trim() : "",
        territory_id,
        reference_facility_id:
          housing_status !== "fixed_residence"
            ? $("#govbr-complete-ref-facility")?.value || null
            : null,
        lgpd_consent_version: "lgpd-v1-2026",
        lgpd_consent_accepted: $("#govbr-complete-lgpd-consent")?.checked !== false,
        ...pepFields
      }
    });
    pendingGovBrToken = "";
    const citizen = res.citizen || res;
    await finishCitizenSignIn(
      citizen,
      `Conta gov.br vinculada! Região habilitada: ${citizen.home_rpa?.name || citizen.home_territory?.name}`
    );
  } catch (err) {
    if (errBox) {
      errBox.hidden = false;
      errBox.innerHTML = `<p style="margin:0;">${escapeHtml(err.message)}</p>`;
    }
  }
}

export async function handleSendEmailVerification() {
  const errBox = $("#auth-profile-error-box");
  if (errBox) errBox.hidden = true;
  try {
    const res = await apiRequest("/api/auth/email/send-verification", { method: "POST" });
    pendingProfileVerifyChallengeId = res.challenge_id || "";
    const wrap = $("#profile-email-otp-wrap");
    const devHint = $("#profile-email-otp-dev-hint");
    if (wrap) wrap.hidden = false;
    if (devHint) {
      if (res.dev_otp_code) {
        devHint.hidden = false;
        devHint.textContent = `Modo dev local: código ${res.dev_otp_code}`;
      } else {
        devHint.hidden = true;
        devHint.textContent = "";
      }
    }
    showToast(`Código enviado para ${res.email_masked || "seu e-mail"}.`);
  } catch (err) {
    if (errBox) {
      errBox.hidden = false;
      errBox.innerHTML = `<p style="margin:0;">${escapeHtml(err.message)}</p>`;
    }
  }
}

export async function handleConfirmProfileEmailOtp() {
  const errBox = $("#auth-profile-error-box");
  if (errBox) errBox.hidden = true;
  if (!pendingProfileVerifyChallengeId) return;
  try {
    const res = await apiRequest("/api/auth/2fa/verify", {
      method: "POST",
      body: {
        challenge_id: pendingProfileVerifyChallengeId,
        code: ($("#profile-email-otp-code")?.value || "").trim()
      }
    });
    pendingProfileVerifyChallengeId = "";
    if (res.citizen) setAuthSession(res.citizen);
    showToast("E-mail confirmado com sucesso!");
  } catch (err) {
    if (errBox) {
      errBox.hidden = false;
      errBox.innerHTML = `<p style="margin:0;">${escapeHtml(err.message)}</p>`;
    }
  }
}

export async function handleUpdateProfileSubmit(ev) {
  ev.preventDefault();
  const errBox = $("#auth-profile-error-box");
  if (errBox) errBox.hidden = true;
  if (!state.citizen) return;

  const housing_status = $("#edit-housing")?.value || "fixed_residence";
  const editTerrEl = $("#edit-territory");
  const territory_id = editTerrEl?.value || null;
  const terrOpt = editTerrEl?.selectedOptions?.[0];
  const refFacVal = $("#edit-ref-facility")?.value || "";
  const newPassword = $("#edit-new-password")?.value || "";
  const currentPassword = $("#edit-current-password")?.value || "";
  const streetVal = ($("#edit-street")?.value || "").trim();
  const cepVal = ($("#edit-cep")?.value || "").trim();

  const emailVal = ($("#edit-email")?.value || "").trim();
  const twoFactorChk = $("#edit-two-factor-email");

  try {
    const pepFields = collectAndValidatePepFields("edit", { requireExplicitStatus: false });
    const body = {
      display_name: ($("#edit-name")?.value || "").trim(),
      ...(emailVal ? { email: emailVal } : {}),
      ...(twoFactorChk && !twoFactorChk.disabled
        ? { two_factor_email_enabled: Boolean(twoFactorChk.checked) }
        : {}),
      housing_status,
      cep: housing_status === "fixed_residence" ? cepVal || null : cepVal,
      address_street: housing_status === "fixed_residence" && streetVal ? streetVal : null,
      address_neighborhood: terrOpt ? terrOpt.textContent.replace(/ — território atual$/, "").trim() : null,
      territory_id,
      reference_facility_id: housing_status !== "fixed_residence" && refFacVal ? refFacVal : null,
      clear_reference_facility: housing_status !== "fixed_residence" && !refFacVal,
      public_exposure_status: pepFields.public_exposure_status,
      public_exposure_role: pepFields.public_exposure_role ?? "",
      public_exposure_org: pepFields.public_exposure_org ?? "",
      public_exposure_relationship: pepFields.public_exposure_relationship ?? ""
    };
    const carcaraChk = $("#edit-carcara-enabled");
    const carcaraTermChk = $("#edit-carcara-term-accepted");
    if (carcaraChk) {
      const wantCarcara = Boolean(carcaraChk.checked);
      if (wantCarcara !== Boolean(state.citizen.carcara_enabled)) {
        if (wantCarcara && !carcaraTermChk?.checked) {
          throw new Error(
            "Para ativar o modo Carcará (Coletor Comunitário), marque a caixa de aceite do Termo Carcará (consentimento verbal + LGPD/ECA)."
          );
        }
        body.carcara_enabled = wantCarcara;
        if (wantCarcara) {
          body.carcara_term_version = "carcara-v1-2026";
          body.carcara_term_accepted = true;
        }
      }
    }
    if (newPassword) {
      body.current_password = currentPassword;
      body.new_password = newPassword;
    }

    const prevTerrId = state.citizen.home_territory?.id || state.citizen.home_rpa?.id;
    const updated = await apiRequest("/api/auth/me", {
      method: "PATCH",
      body
    });
    await clearCachedEligibilityPasses();
    setAuthSession(updated);
    const quota = updated.profile_update_quota;
    const quotaNote =
      quota && quota.max_updates > 0
        ? ` (${quota.remaining ?? 0} de ${quota.max_updates} restantes em ${quota.window_days} dias)`
        : "";
    showToast(`Cadastro atualizado com sucesso!${quotaNote}`);

    const nextTerrId = updated.home_territory?.id || updated.home_rpa?.id;
    if (nextTerrId && nextTerrId !== prevTerrId && $("#signal-territory")) {
      $("#signal-territory").value = nextTerrId;
      await nav.populateSignalFacilities(nextTerrId);
      nav.loadSimilarSignals();
    }
  } catch (err) {
    if (errBox) {
      errBox.hidden = false;
      errBox.innerHTML = `<p style="margin:0;">${escapeHtml(err.message)}</p>`;
    }
  }
}

export async function handleCreateStaySubmit(ev) {
  ev.preventDefault();
  const territory_id = $("#stay-territory").value;
  if (!territory_id) {
    showToast("Selecione a região da estadia temporária.");
    return;
  }
  try {
    await apiRequest("/api/auth/temporary-stays", {
      method: "POST",
      body: {
        territory_id,
        stay_reason: $("#stay-reason").value,
        duration_days: Number($("#stay-days").value) || 15,
        cep: $("#stay-cep").value.trim() || null
      }
    });
    const refreshed = await apiRequest("/api/auth/me");
    setAuthSession(refreshed);
    const t = getSignalTerm();
    showToast(`Estadia temporária registrada! Região liberada para enviar ${t.plural}.`);
  } catch (err) {
    showToast(`Erro ao declarar estadia: ${err.message}`);
  }
}

export async function handleCancelStay(stayId) {
  try {
    await apiRequest(`/api/auth/temporary-stays/${encodeURIComponent(stayId)}`, {
      method: "DELETE"
    });
    const refreshed = await apiRequest("/api/auth/me");
    setAuthSession(refreshed);
    showToast("Estadia temporária encerrada.");
  } catch (err) {
    showToast(`Erro ao encerrar estadia: ${err.message}`);
  }
}

function deleteIndexedDbSafe(dbName) {
  return new Promise((resolve) => {
    if (typeof indexedDB === "undefined" || typeof indexedDB.deleteDatabase !== "function") {
      resolve(false);
      return;
    }
    try {
      const req = indexedDB.deleteDatabase(dbName);
      req.onsuccess = () => resolve(true);
      req.onerror = () => resolve(false);
      req.onblocked = () => resolve(false);
    } catch {
      resolve(false);
    }
  });
}

function clearDomSensitiveInputs() {
  for (const sel of [
    "#login-cpf",
    "#login-password",
    "#reg-cpf",
    "#reg-password",
    "#reg-name",
    "#reg-email",
    "#reg-street",
    "#reg-cep",
    "#edit-current-password",
    "#edit-new-password",
    "#signal-summary",
    "#signal-ext-code",
    "#signal-safe-channel-pubkey",
    "#signal-safe-channel-seed",
    "#omnibox-deepseek-key"
  ]) {
    const el = $(sel);
    if (el) el.value = "";
  }
}

export async function wipeAllLocalSurfaces({ unregisterSw = false } = {}) {
  // 1. Memória volátil e chaves em RAM
  try {
    await clearCachedEligibilityPasses();
  } catch {
    // Best-effort
  }
  wipeSafeChannelMemory();
  wipeVaultMemory();
  state.deviceLocation = null;
  state.lastDossier = null;
  state.selectedSignalId = null;
  pendingTwoFactor = null;
  pendingProfileVerifyChallengeId = "";
  pendingGovBrToken = "";

  // 2 & 3. IndexedDB: chaves/seed_hex Ed25519 (capiba_device_crypto_db) + fila/rascunhos (capiba_offline_db)
  try {
    await purgeSafeChannelDrafts();
    await clearPendingSignals();
  } catch {
    // Best-effort
  }
  await Promise.allSettled([
    deleteIndexedDbSafe("capiba_device_crypto_db"),
    deleteIndexedDbSafe("capiba_offline_db")
  ]);

  // 4. localStorage (pseudônimo, município ativo, preferências, override API)
  clearLocalPseudonymId();
  try {
    for (const k of [
      "capiba_citizen_token",
      "capiba_api_base_url",
      "capiba_active_municipality",
      "capiba_my_places_v1"
    ]) {
      window.localStorage.removeItem(k);
    }
    window.localStorage.clear();
  } catch {
    // Best-effort
  }

  // 5. sessionStorage (rascunhos em claro e chaves BYOK)
  try {
    window.sessionStorage.removeItem("capiba_signal_draft");
    window.sessionStorage.clear();
  } catch {
    // Best-effort
  }

  // 6 & 7. Caches Shell/API/Hero e unregister opcional do Service Worker
  try {
    navigator.serviceWorker?.controller?.postMessage({
      type: "CAPIBA_WIPE_ALL",
      unregister: Boolean(unregisterSw)
    });
    navigator.serviceWorker?.controller?.postMessage({ type: "CAPIBA_CLEAR_AUTH_CACHE" });
  } catch {
    // Optional SW cleanup
  }
  if (typeof caches !== "undefined" && typeof caches.keys === "function") {
    try {
      const keys = await caches.keys();
      await Promise.allSettled(keys.map((k) => caches.delete(k)));
    } catch {
      // Best-effort
    }
  }
  if (
    unregisterSw &&
    typeof navigator !== "undefined" &&
    navigator.serviceWorker &&
    typeof navigator.serviceWorker.getRegistrations === "function"
  ) {
    try {
      const regs = await navigator.serviceWorker.getRegistrations();
      await Promise.allSettled(regs.map((r) => r.unregister()));
    } catch {
      // Best-effort
    }
  }

  clearDomSensitiveInputs();
  setAuthSession(null);
}

export async function handleLogout() {
  try {
    await apiRequest("/api/auth/logout", { method: "POST" });
  } catch {
    // ignore network errors on logout
  }
  await wipeAllLocalSurfaces({ unregisterSw: false });
  showToast("Você saiu da conta e todos os rastros locais foram apagados.");
}

export async function handlePanicWipe() {
  if (state.citizen) {
    try {
      await apiRequest("/api/auth/logout", { method: "POST", timeoutMs: 2500 });
    } catch {
      // Never block panic wipe on network
    }
  }
  await wipeAllLocalSurfaces({ unregisterSw: true });
  closeModalDialog($("#auth-drawer"));
  closeModalDialog($("#city-drawer"));
  closeModalDialog($("#omnibox-dialog"));
  showToast("Limpeza de pânico concluída: chaves, rascunhos, caches e Service Worker removidos.");
}

export async function handleExportCitizenData() {
  try {
    const data = await exportCitizenData();
    const blob = new Blob([JSON.stringify(data, null, 2)], {
      type: "application/json;charset=utf-8"
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `capiba-dados-titular-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast("Portabilidade LGPD exportada com sucesso (.json).");
  } catch (err) {
    showToast(`Erro ao exportar dados: ${err.message}`);
  }
}

export async function handleDeleteCitizenAccount() {
  if (typeof window !== "undefined" && typeof window.confirm === "function") {
    const ok = window.confirm(
      "Confirmar exclusão e anonimização definitiva da sua conta cidadã (LGPD Art. 18, VI)? Todos os dados pessoais e sessões serão eliminados."
    );
    if (!ok) return;
  }
  try {
    await deleteCitizenAccount();
    await wipeAllLocalSurfaces({ unregisterSw: false });
    closeModalDialog($("#auth-drawer"));
    showToast("Conta eliminada e dados anonimizados conforme a LGPD.");
  } catch (err) {
    showToast(`Erro ao excluir conta: ${err.message}`);
  }
}

export function requestCrossOriginEligibilityPass({
  idpOrigin,
  territoryId,
  ephemeralPubkeyHex,
  trustedIdpOrigins = [],
  timeoutMs = 120_000
}) {
  const cached = getCachedBrokeredPass(territoryId);
  if (cached) {
    return Promise.resolve({ pass: cached, cached: true });
  }

  const authorizeUrl = buildPassBrokerAuthorizeUrl({
    idpOrigin,
    territoryId,
    ephemeralPubkeyHex
  });
  const allowedOrigins = trustedIdpOrigins.length ? trustedIdpOrigins : [idpOrigin];

  return new Promise((resolve, reject) => {
    if (typeof window === "undefined" || typeof window.open !== "function") {
      reject(new Error("Janela de navegador indisponível para fluxo pass-broker."));
      return;
    }

    const popup = window.open(authorizeUrl, "capiba_pass_broker", "noopener=false,width=520,height=640");
    if (!popup) {
      reject(new Error("Popup bloqueado ao abrir autorização de passe territorial."));
      return;
    }

    let settled = false;
    const cleanup = () => {
      window.removeEventListener("message", onMessage);
      window.clearTimeout(timer);
      window.clearInterval(closedPoll);
    };

    const onMessage = (event) => {
      const data = receivePassBrokerMessage(event, allowedOrigins);
      if (!data) return;
      settled = true;
      cleanup();
      resolve(data);
    };

    const timer = window.setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error("Tempo esgotado aguardando autorização do passe territorial."));
    }, timeoutMs);

    const closedPoll = window.setInterval(() => {
      if (!settled && popup.closed) {
        settled = true;
        cleanup();
        reject(new Error("Janela de autorização fechada antes da emissão do passe."));
      }
    }, 400);

    window.addEventListener("message", onMessage);
  });
}

export function bindAuthEvents() {
  $("#btn-gps-register")?.addEventListener("click", () => nav.detectDeviceLocation("#reg-territory"));
  $("#btn-gps-edit-profile")?.addEventListener("click", () =>
    nav.detectDeviceLocation("#edit-territory")
  );
  $("#btn-gps-govbr-complete")?.addEventListener("click", () =>
    nav.detectDeviceLocation("#govbr-complete-territory")
  );
  $("#header-auth-btn")?.addEventListener("click", () => {
    const drawer = $("#auth-drawer");
    if (!drawer) return;
    openAuthDrawer(state.citizen ? "profile" : "login");
  });
  $("#btn-close-auth")?.addEventListener("click", () => {
    closeModalDialog($("#auth-drawer"));
  });
  $("#btn-mode-login")?.addEventListener("click", () => toggleAuthFormMode("login"));
  $("#btn-mode-register")?.addEventListener("click", () => toggleAuthFormMode("register"));
  $("#btn-auth-tab-profile")?.addEventListener("click", () => toggleLoggedInAuthTab("profile"));
  $("#btn-auth-tab-stays")?.addEventListener("click", () => toggleLoggedInAuthTab("stays"));
  $("#reg-housing")?.addEventListener("change", updateHousingFieldsVisibility);
  $("#edit-housing")?.addEventListener("change", updateEditHousingFieldsVisibility);
  $("#govbr-complete-housing")?.addEventListener(
    "change",
    updateGovBrCompleteHousingFieldsVisibility
  );
  $("#reg-pep-status")?.addEventListener("change", () => updatePepFieldsVisibility("reg"));
  $("#govbr-complete-pep-status")?.addEventListener("change", () =>
    updatePepFieldsVisibility("govbr-complete")
  );
  $("#edit-pep-status")?.addEventListener("change", () => updatePepFieldsVisibility("edit"));
  $("#edit-carcara-enabled")?.addEventListener("change", (ev) => {
    const enabled = Boolean(ev.target?.checked);
    const wrap = $("#edit-carcara-term-wrap");
    const termChk = $("#edit-carcara-term-accepted");
    if (wrap) wrap.hidden = !enabled;
    if (!enabled && termChk) termChk.checked = false;
  });
  $("#edit-email")?.addEventListener("input", () => {
    const chk = $("#edit-two-factor-email");
    if (chk) {
      const hasVal = Boolean(($("#edit-email")?.value || "").trim());
      chk.disabled = !hasVal;
      if (!hasVal) chk.checked = false;
    }
  });
  $("#login-form")?.addEventListener("submit", handleLoginSubmit);
  $("#register-form")?.addEventListener("submit", handleRegisterSubmit);
  $("#auth-2fa-form")?.addEventListener("submit", handleVerifyTwoFactorSubmit);
  $("#btn-auth-2fa-resend")?.addEventListener("click", handleResendTwoFactor);
  $("#btn-auth-2fa-back")?.addEventListener("click", () => {
    pendingTwoFactor = null;
    toggleAuthFormMode(pendingTwoFactorReturnMode === "register" ? "register" : "login");
  });
  $("#btn-govbr-login")?.addEventListener("click", handleStartGovBrLogin);
  $("#govbr-complete-form")?.addEventListener("submit", handleCompleteGovBrRegistrationSubmit);
  $("#btn-govbr-complete-cancel")?.addEventListener("click", () => {
    pendingGovBrToken = "";
    toggleAuthFormMode("login");
  });
  $("#btn-send-email-verify")?.addEventListener("click", handleSendEmailVerification);
  $("#btn-confirm-email-verify")?.addEventListener("click", handleConfirmProfileEmailOtp);
  $("#update-profile-form")?.addEventListener("submit", handleUpdateProfileSubmit);
  $("#temp-stay-form")?.addEventListener("submit", handleCreateStaySubmit);
  $("#btn-logout")?.addEventListener("click", handleLogout);
  $("#btn-auth-export-data")?.addEventListener("click", handleExportCitizenData);
  $("#btn-auth-delete-account")?.addEventListener("click", handleDeleteCitizenAccount);
  $("#btn-auth-panic-wipe")?.addEventListener("click", handlePanicWipe);
  $("#btn-panic-wipe-topbar")?.addEventListener("click", handlePanicWipe);
  $("#service-dock-panic-btn")?.addEventListener("click", handlePanicWipe);
  document.addEventListener("keydown", (ev) => {
    if (ev.altKey && ev.shiftKey && String(ev.key || "").toLowerCase() === "x") {
      ev.preventDefault();
      handlePanicWipe();
    }
  });
}
