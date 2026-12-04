/* Capiba PWA — Conta Cidadã (CPF Único + Inclusão Habitacional + Estadia Temporária) */

import { $, nav, showToast, state } from "./state.js";
import { escapeHtml, formatDateTime } from "./format.js";
import { apiRequest } from "./api.js";
import { getSignalTerm } from "./uf-theme.js";

export function setAuthSession(token, citizen) {
  state.authToken = token || null;
  state.citizen = citizen || null;
  if (token) {
    window.localStorage.setItem("capiba_auth_token", token);
  } else {
    window.localStorage.removeItem("capiba_auth_token");
  }
  renderAuthHeader();
  renderAuthDrawerState();
  renderSignalAuthBar();
}

export function renderAuthHeader() {
  const txt = $("#header-auth-text");
  if (!txt) return;
  if (state.citizen) {
    const rpaLabel = state.citizen.home_rpa?.name || state.citizen.home_territory?.name || "Recife";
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
  const summaryEl = $("#auth-profile-summary");
  if (summaryEl) {
    summaryEl.innerHTML = `
      <div class="item-row">
        <div class="item-head">
          <strong>${escapeHtml(c.display_name)}</strong>
          <div class="chip-list" style="margin:0;">
            <span class="badge badge-primary">CPF ${escapeHtml(c.cpf_masked)}</span>
            ${quotaPill ? `<span class="badge ${quota && !quota.allowed_now ? "badge-gold" : "badge-muted"}">${escapeHtml(quotaPill)}</span>` : ""}
          </div>
        </div>
        <div class="item-meta">
          Situação de moradia: <strong>${escapeHtml(c.housing_status_label || c.housing_status)}</strong> ·
          Território base: <strong>${escapeHtml(c.home_territory?.name || c.address_neighborhood)}</strong>
          ${c.home_rpa ? ` (${escapeHtml(c.home_rpa.name)})` : ""}
          ${c.cep ? ` · CEP ${escapeHtml(c.cep)}` : ""}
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
  const btnLogin = $("#btn-mode-login");
  const btnReg = $("#btn-mode-register");
  const isReg = mode === "register";
  if (loginForm) loginForm.hidden = isReg;
  if (regForm) regForm.hidden = !isReg;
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
  const cityDrawer = $("#city-drawer");
  if (cityDrawer) cityDrawer.hidden = true;
  const drawer = $("#auth-drawer");
  if (!drawer) return;
  drawer.hidden = false;
  if (!state.citizen) {
    toggleAuthFormMode(mode === "register" ? "register" : "login");
  } else {
    renderAuthDrawerState();
    toggleLoggedInAuthTab(mode === "stay" || mode === "stays" ? "stays" : "profile");
    if (preselectStayTerritoryId && $("#stay-territory")) {
      $("#stay-territory").value = preselectStayTerritoryId;
    }
  }
}

export async function restoreAuthSession() {
  if (!state.authToken) {
    renderAuthHeader();
    renderSignalAuthBar();
    return;
  }
  try {
    const citizen = await apiRequest("/api/auth/me");
    setAuthSession(state.authToken, citizen);
  } catch {
    setAuthSession(null, null);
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
    setAuthSession(res.access_token, res.citizen);
    if ($("#auth-drawer")) $("#auth-drawer").hidden = true;
    showToast(`Bem-vindo(a), ${res.citizen.display_name}!`);
    const homeTerrId = res.citizen.home_territory?.id || res.citizen.home_rpa?.id;
    if (homeTerrId && $("#signal-territory")) {
      $("#signal-territory").value = homeTerrId;
      await nav.populateSignalFacilities(homeTerrId);
      nav.loadSimilarSignals();
    }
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
  try {
    const res = await apiRequest("/api/auth/register", {
      method: "POST",
      body: {
        cpf: $("#reg-cpf").value.trim(),
        password: $("#reg-password").value,
        display_name: $("#reg-name").value.trim(),
        housing_status,
        cep: housing_status === "fixed_residence" ? $("#reg-cep").value.trim() : null,
        address_street: housing_status === "fixed_residence" ? $("#reg-street").value.trim() : null,
        address_neighborhood: terrOpt ? terrOpt.textContent.trim() : "",
        territory_id,
        reference_facility_id:
          housing_status !== "fixed_residence" ? $("#reg-ref-facility")?.value || null : null
      }
    });
    setAuthSession(res.access_token, res.citizen);
    if ($("#auth-drawer")) $("#auth-drawer").hidden = true;
    showToast(`Conta criada! Região habilitada: ${res.citizen.home_rpa?.name || res.citizen.home_territory?.name}`);
    const homeTerrId = res.citizen.home_territory?.id || res.citizen.home_rpa?.id;
    if (homeTerrId && $("#signal-territory")) {
      $("#signal-territory").value = homeTerrId;
      await nav.populateSignalFacilities(homeTerrId);
      nav.loadSimilarSignals();
    }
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

  const body = {
    display_name: ($("#edit-name")?.value || "").trim(),
    housing_status,
    cep: housing_status === "fixed_residence" ? cepVal || null : cepVal,
    address_street: housing_status === "fixed_residence" && streetVal ? streetVal : null,
    address_neighborhood: terrOpt ? terrOpt.textContent.replace(/ — território atual$/, "").trim() : null,
    territory_id,
    reference_facility_id: housing_status !== "fixed_residence" && refFacVal ? refFacVal : null,
    clear_reference_facility: housing_status !== "fixed_residence" && !refFacVal
  };
  if (newPassword) {
    body.current_password = currentPassword;
    body.new_password = newPassword;
  }

  try {
    const prevTerrId = state.citizen.home_territory?.id || state.citizen.home_rpa?.id;
    const updated = await apiRequest("/api/auth/me", {
      method: "PATCH",
      body
    });
    setAuthSession(state.authToken, updated);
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
    setAuthSession(state.authToken, refreshed);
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
    setAuthSession(state.authToken, refreshed);
    showToast("Estadia temporária encerrada.");
  } catch (err) {
    showToast(`Erro ao encerrar estadia: ${err.message}`);
  }
}

export async function handleLogout() {
  try {
    await apiRequest("/api/auth/logout", { method: "POST" });
  } catch {
    // ignore network errors on logout
  }
  setAuthSession(null, null);
  showToast("Você saiu da conta.");
}

export function bindAuthEvents() {
  $("#btn-gps-register")?.addEventListener("click", () => nav.detectDeviceLocation("#reg-territory"));
  $("#btn-gps-edit-profile")?.addEventListener("click", () =>
    nav.detectDeviceLocation("#edit-territory")
  );
  $("#header-auth-btn")?.addEventListener("click", () => {
    const drawer = $("#auth-drawer");
    if (!drawer) return;
    if (drawer.hidden) {
      openAuthDrawer(state.citizen ? "profile" : "login");
    } else {
      drawer.hidden = true;
    }
  });
  $("#btn-close-auth")?.addEventListener("click", () => {
    if ($("#auth-drawer")) $("#auth-drawer").hidden = true;
  });
  $("#btn-mode-login")?.addEventListener("click", () => toggleAuthFormMode("login"));
  $("#btn-mode-register")?.addEventListener("click", () => toggleAuthFormMode("register"));
  $("#btn-auth-tab-profile")?.addEventListener("click", () => toggleLoggedInAuthTab("profile"));
  $("#btn-auth-tab-stays")?.addEventListener("click", () => toggleLoggedInAuthTab("stays"));
  $("#reg-housing")?.addEventListener("change", updateHousingFieldsVisibility);
  $("#edit-housing")?.addEventListener("change", updateEditHousingFieldsVisibility);
  $("#login-form")?.addEventListener("submit", handleLoginSubmit);
  $("#register-form")?.addEventListener("submit", handleRegisterSubmit);
  $("#update-profile-form")?.addEventListener("submit", handleUpdateProfileSubmit);
  $("#temp-stay-form")?.addEventListener("submit", handleCreateStaySubmit);
  $("#btn-logout")?.addEventListener("click", handleLogout);
}
