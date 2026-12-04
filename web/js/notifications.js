/* Capiba PWA — Notificações Algedônicas Permanentes (Topo Direito)
 * Alimentadas por atualizações reais dos dados oficiais e auditoria; histórico imutável.
 */

import { $, nav, renderErrorState, showToast, state } from "./state.js";
import { apiRequest } from "./api.js";
import { escapeHtml, shortHash } from "./format.js";

const LAST_SEEN_STORAGE_KEY = "capiba_algedonic_last_seen_id";
const POLL_INTERVAL_MS = 300_000;

const POLARITY_LABELS = {
  pain: "Alerta",
  pleasure: "Avanço",
  info: "Dados"
};

const CATEGORY_LABELS = {
  data_update: "Atualização de Dados",
  omission: "Omissão Verificada",
  capital_divergence: "Divergência Financeira",
  qsa_alert: "Alerta Societário QSA",
  s3star_silence: "Silêncio Alto Valor (3*)",
  equivocation: "Equivocação",
  signal_lifecycle: "Marco de Sinal"
};

let currentScope = "city";
let currentPolarity = "";
let loadedItems = [];
let totalCount = 0;
let latestId = 0;
let onOpenCallback = null;
let pollTimer = null;

function getLastSeenId() {
  try {
    const raw = Number(window.localStorage.getItem(LAST_SEEN_STORAGE_KEY) || "0");
    return Number.isFinite(raw) && raw > 0 ? raw : 0;
  } catch {
    return 0;
  }
}

function saveLastSeenId(id) {
  const num = Number(id || 0);
  if (!Number.isFinite(num) || num <= 0) return;
  try {
    const prev = getLastSeenId();
    if (num > prev) {
      window.localStorage.setItem(LAST_SEEN_STORAGE_KEY, String(num));
    }
  } catch {
    // Storage opcional
  }
}

function formatNotifTimestamp(iso) {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString("pt-BR", {
      day: "2-digit",
      month: "2-digit",
      hour: "2-digit",
      minute: "2-digit"
    });
  } catch {
    return String(iso);
  }
}

function updateBadge(items, feedLatestId) {
  const badge = $("#algedonic-dock-badge");
  const toggle = $("#algedonic-dock-toggle");
  const menu = $("#algedonic-dock-menu");
  const lastSeen = getLastSeenId();
  const isOpen = menu && !menu.hidden;

  let unreadCount = 0;
  if (feedLatestId > lastSeen) {
    unreadCount = items.filter((item) => Number(item.id) > lastSeen).length;
    if (unreadCount === 0 && feedLatestId > lastSeen) {
      unreadCount = 1;
    }
  }

  if (isOpen && feedLatestId > lastSeen) {
    saveLastSeenId(feedLatestId);
    unreadCount = 0;
  }

  if (badge) {
    if (unreadCount > 0) {
      badge.textContent = unreadCount > 99 ? "99+" : String(unreadCount);
      badge.hidden = false;
    } else {
      badge.hidden = true;
    }
  }

  if (toggle) {
    toggle.dataset.hasUnread = unreadCount > 0 ? "true" : "false";
    toggle.setAttribute(
      "aria-label",
      unreadCount > 0
        ? `Notificações algedônicas permanentes (${unreadCount} nova(s))`
        : "Abrir notificações algedônicas permanentes"
    );
  }
}

function navigateToNotificationContext(item) {
  if (!item) return;
  setAlgedonicDockOpen(false);
  if (item.category === "signal_lifecycle") {
    nav.switchTab("curadoria");
    if (item.entity_id) {
      nav.loadSignalDetail(item.entity_id);
    }
    return;
  }
  if (
    item.category === "capital_divergence" ||
    item.category === "qsa_alert" ||
    item.category === "s3star_silence" ||
    item.category === "equivocation"
  ) {
    nav.switchTab("reputacao");
    const targetId =
      item.category === "s3star_silence"
        ? "s3star-silent-list"
        : item.category === "qsa_alert"
          ? "capital-traceability-card"
          : "capital-traceability-card";
    if (item.category === "qsa_alert") {
      nav.switchCapitalSubtab("qsa");
    } else if (item.category === "capital_divergence") {
      nav.switchCapitalSubtab("contracts");
    }
    document.getElementById(targetId)?.scrollIntoView({ behavior: "smooth", block: "start" });
    return;
  }
  nav.switchTab("territorio");
  if (item.territory_id && item.territory_id !== state.activeMunicipality?.id) {
    nav.loadTerritoryDossier(item.territory_id, false);
  } else {
    document
      .getElementById("territory-dossier-card")
      ?.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

function renderNotificationsFeed(feed, append = false) {
  const listEl = $("#algedonic-notif-list");
  const statsEl = $("#algedonic-notif-stats");
  const moreBtn = $("#btn-load-more-algedonic-notif");
  if (!listEl) return;

  totalCount = Number(feed?.total_count || 0);
  latestId = Number(feed?.latest_id || 0);
  const incoming = Array.isArray(feed?.items) ? feed.items : [];
  loadedItems = append ? [...loadedItems, ...incoming] : incoming;

  if (statsEl) {
    const scopeLabel =
      currentScope === "city" && state.activeMunicipality
        ? `${state.activeMunicipality.name}/${state.activeMunicipality.uf}`
        : "Brasil";
    statsEl.textContent = `${scopeLabel} · ${totalCount} registro(s) permanente(s) (${feed?.pain_count || 0} alertas · ${feed?.pleasure_count || 0} avanços · ${feed?.info_count || 0} dados)`;
  }

  const lastSeen = getLastSeenId();
  if (!loadedItems.length) {
    listEl.innerHTML = `<li class="empty-state">Nenhuma notificação algedônica registrada para este filtro ainda.</li>`;
  } else {
    listEl.innerHTML = loadedItems
      .map((item) => {
        const pol = item.polarity || "info";
        const polLabel = POLARITY_LABELS[pol] || "Dados";
        const catLabel = CATEGORY_LABELS[item.category] || item.category;
        const isNew = Number(item.id) > lastSeen;
        const hashBadge = item.payload_sha256
          ? `<span class="mono">${escapeHtml(shortHash(item.payload_sha256))}</span>`
          : "";
        const place = item.territory_name || item.territory_id || "Nacional";
        return `
          <li>
            <button
              type="button"
              class="algedonic-notif-item is-${escapeHtml(pol)}${isNew ? " is-unread" : ""}"
              data-notif-id="${escapeHtml(item.id)}"
            >
              <div class="algedonic-notif-meta">
                <span class="badge ${pol === "pain" ? "badge-danger" : pol === "pleasure" ? "badge-success" : "badge-muted"}">${escapeHtml(polLabel)} · S${escapeHtml(item.severity)}</span>
                <span class="algedonic-notif-cat">${escapeHtml(catLabel)}</span>
                ${isNew ? '<span class="badge badge-gold">Nova</span>' : ""}
              </div>
              <div class="algedonic-notif-title">${escapeHtml(item.title)}</div>
              <div class="algedonic-notif-summary">${escapeHtml(item.summary)}</div>
              <div class="algedonic-notif-foot">
                <span>${escapeHtml(place)}</span>
                <span>${escapeHtml(formatNotifTimestamp(item.created_at))}${hashBadge ? ` · ${hashBadge}` : ""}</span>
              </div>
            </button>
          </li>
        `;
      })
      .join("");

    listEl.querySelectorAll("[data-notif-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = Number(btn.dataset.notifId);
        const chosen = loadedItems.find((x) => Number(x.id) === id);
        navigateToNotificationContext(chosen);
      });
    });
  }

  if (moreBtn) {
    moreBtn.hidden = loadedItems.length >= totalCount || incoming.length === 0;
  }

  updateBadge(loadedItems, latestId);
}

export async function refreshAlgedonicNotifications({ append = false, silent = true } = {}) {
  const params = new URLSearchParams();
  params.set("limit", "25");
  if (currentScope === "city" && state.activeMunicipality?.id) {
    params.set("territory_id", state.activeMunicipality.id);
  }
  if (currentPolarity) {
    params.set("polarity", currentPolarity);
  }
  if (append && loadedItems.length > 0) {
    const oldest = loadedItems[loadedItems.length - 1];
    if (oldest?.id) {
      params.set("before_id", String(oldest.id));
    }
  }

  try {
    const feed = await apiRequest(`/api/notifications/algedonic?${params.toString()}`);
    renderNotificationsFeed(feed, append);
    return true;
  } catch (err) {
    if (!silent) {
      showToast(err.message || "Falha ao atualizar notificações algedônicas.");
    }
    const statsEl = $("#algedonic-notif-stats");
    if (statsEl) {
      statsEl.textContent =
        err?.kind === "static_no_api"
          ? "Indisponível no modo estático."
          : "Notificações temporariamente indisponíveis.";
    }
    const listEl = $("#algedonic-notif-list");
    if (listEl && !append && !loadedItems.length) {
      renderErrorState(listEl, {
        title: "Falha ao carregar notificações",
        message: err.message || "Sem resposta do servidor.",
        kind: err?.kind || "",
        asListItem: true,
        onRetry: () => refreshAlgedonicNotifications({ append: false, silent: false })
      });
    }
    return false;
  }
}

export function setAlgedonicDockOpen(open) {
  const menu = $("#algedonic-dock-menu");
  const toggle = $("#algedonic-dock-toggle");
  if (!menu || !toggle) return;
  if (open && typeof onOpenCallback === "function") {
    onOpenCallback();
  }
  menu.hidden = !open;
  toggle.setAttribute("aria-expanded", open ? "true" : "false");
  if (open) {
    if (latestId > 0) {
      saveLastSeenId(latestId);
      updateBadge(loadedItems, latestId);
    }
    refreshAlgedonicNotifications({ append: false, silent: true });
  }
}

function syncFilterButtons() {
  document.querySelectorAll("[data-algedonic-scope]").forEach((btn) => {
    const active = btn.dataset.algedonicScope === currentScope;
    btn.classList.toggle("active", active);
  });
  document.querySelectorAll("[data-algedonic-pol]").forEach((btn) => {
    const active = (btn.dataset.algedonicPol || "") === currentPolarity;
    btn.classList.toggle("active", active);
  });
}

export function bindAlgedonicNotificationsEvents({ onOpen = null } = {}) {
  onOpenCallback = onOpen;

  const toggle = $("#algedonic-dock-toggle");
  const menu = $("#algedonic-dock-menu");
  const closeBtn = $("#btn-close-algedonic-dock");
  const refreshBtn = $("#btn-refresh-algedonic-notif");
  const moreBtn = $("#btn-load-more-algedonic-notif");
  const dock = $("#algedonic-dock");

  toggle?.addEventListener("click", () => {
    if (!menu) return;
    setAlgedonicDockOpen(menu.hidden);
  });

  closeBtn?.addEventListener("click", () => {
    setAlgedonicDockOpen(false);
    toggle?.focus();
  });

  refreshBtn?.addEventListener("click", async () => {
    const ok = await refreshAlgedonicNotifications({ append: false, silent: false });
    if (ok) {
      showToast("Notificações algedônicas atualizadas.");
    }
  });

  moreBtn?.addEventListener("click", () => {
    refreshAlgedonicNotifications({ append: true, silent: false });
  });

  document.querySelectorAll("[data-algedonic-scope]").forEach((btn) => {
    btn.addEventListener("click", () => {
      currentScope = btn.dataset.algedonicScope === "all" ? "all" : "city";
      syncFilterButtons();
      refreshAlgedonicNotifications({ append: false, silent: false });
    });
  });

  document.querySelectorAll("[data-algedonic-pol]").forEach((btn) => {
    btn.addEventListener("click", () => {
      currentPolarity = btn.dataset.algedonicPol || "";
      syncFilterButtons();
      refreshAlgedonicNotifications({ append: false, silent: false });
    });
  });

  document.addEventListener("click", (ev) => {
    if (dock && menu && !menu.hidden && !dock.contains(ev.target)) {
      setAlgedonicDockOpen(false);
    }
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && menu && !menu.hidden) {
      const inside = menu.contains(document.activeElement);
      setAlgedonicDockOpen(false);
      if (inside) toggle?.focus();
      return;
    }
    if (ev.altKey && !ev.ctrlKey && !ev.metaKey && !ev.shiftKey) {
      const key = String(ev.key || "").toLowerCase();
      if (ev.code === "KeyN" || key === "n") {
        ev.preventDefault();
        if (menu) {
          setAlgedonicDockOpen(menu.hidden);
        }
      }
    }
  });

  if (pollTimer) {
    window.clearInterval(pollTimer);
  }
  pollTimer = window.setInterval(() => {
    if (document.visibilityState === "visible") {
      refreshAlgedonicNotifications({ append: false, silent: true });
    }
  }, POLL_INTERVAL_MS);
}
