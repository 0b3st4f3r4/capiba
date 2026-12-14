const CACHE_NAME = "capiba-shell-v73";
const API_READ_CACHE = "capiba-api-readonly-v1";
const HERO_IMAGE_CACHE = "capiba-hero-images-v1";
const MAX_HERO_CACHE_ENTRIES = 40;
const DTN_DB_NAME = "capiba_offline_db";
const DEVICE_CRYPTO_DB_NAME = "capiba_device_crypto_db";
const DTN_DB_VERSION = 1;
const DTN_STORE_NAME = "pending_signals";
const DTN_SYNC_TAG = "capiba-dtn-sync";

let configuredApiOrigin = "";
let ephemeralMode = false;

const APP_SHELL_ASSETS = [
  "./",
  "./index.html",
  "./pass-broker.html",
  "./css/01-tokens.css",
  "./uf-themes.css",
  "./css/02-layout.css",
  "./css/03-components.css",
  "./css/04a-hero-map.css",
  "./css/04b-wiki-solar.css",
  "./css/04c-omnibox-docks.css",
  "./css/04d-civic-panels.css",
  "./css/05-a11y-utilities.css",
  "./app.js",
  "./offline-queue.js",
  "./runtime-config.json",
  "./js/runtime-config.js",
  "./js/state.js",
  "./js/format.js",
  "./js/api.js",
  "./js/device-crypto.js",
  "./js/pass-broker.js",
  "./js/pass-broker-page.js",
  "./js/uf-theme.js",
  "./js/regional-voice.js",
  "./js/glossary.js",
  "./js/fauna.js",
  "./js/methodology.js",
  "./js/logo-theme.js",
  "./js/accessibility.js",
  "./js/auth.js",
  "./js/territory.js",
  "./js/territory-map.js",
  "./js/territory-dossier.js",
  "./js/city-hero-bank.js",
  "./js/solar-ephemeris.js",
  "./js/city-wiki.js",
  "./assets/hero/manifest.json",
  "./js/signals.js",
  "./js/reputation.js",
  "./js/capital.js",
  "./js/curation.js",
  "./js/curation-dispatch.js",
  "./js/vault.js",
  "./js/federation.js",
  "./js/wasm-verifier.js",
  "./js/wasm-fallback.js",
  "./js/map-br.js",
  "./js/notifications.js",
  "./js/omnibox.js",
  "./js/omnibox-ai.js",
  "./wasm/capiba_wasm.wasm",
  "./manifest.webmanifest",
  "./icon.svg",
  "./logo-192.png",
  "./logo.png",
  "./logo.webp"
];

function normalizeOrigin(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "";
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    return parsed.origin;
  } catch {
    return "";
  }
}

function isCacheableResponse(response) {
  if (!response || !response.ok) return false;
  const cacheControl = String(response.headers.get("cache-control") || "").toLowerCase();
  if (cacheControl.includes("no-store") || cacheControl.includes("private")) {
    return false;
  }
  return true;
}

function isHeroImagePath(pathname) {
  return (
    (pathname.startsWith("/api/territories/") && pathname.endsWith("/hero-image")) ||
    pathname.startsWith("/assets/hero/cities/")
  );
}

function isConfidentialApiPath(pathname) {
  return (
    pathname.startsWith("/api/safe-channel/") ||
    pathname.startsWith("/api/auth/") ||
    pathname.startsWith("/api/vault/") ||
    pathname.startsWith("/api/signals")
  );
}

function isDtnCatalogReadPath(pathname) {
  if (isConfidentialApiPath(pathname) || pathname.endsWith("/dossier")) {
    return false;
  }
  return (
    pathname === "/api/domains" ||
    pathname === "/api/states" ||
    pathname === "/api/municipalities" ||
    pathname.startsWith("/api/territories") ||
    pathname.startsWith("/api/facilities")
  );
}

function jsonOfflineResponse(detail = "Sem conexão com o servidor Capiba. Tente novamente quando a rede voltar.") {
  return new Response(JSON.stringify({ detail }), {
    status: 503,
    headers: { "Content-Type": "application/json; charset=utf-8" }
  });
}

async function fetchWithTimeout(request, timeoutMs = 6500, extraInit = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(request, { ...extraInit, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) =>
      Promise.allSettled(
        APP_SHELL_ASSETS.map(async (url) => {
          const resp = await fetch(new Request(url, { cache: "reload" }));
          if (resp && resp.ok) {
            await cache.put(url, resp);
          }
        })
      )
    )
  );
});

self.addEventListener("message", (event) => {
  if (!event.data || typeof event.data !== "object") return;
  if (event.data.type === "CAPIBA_SKIP_WAITING") {
    self.skipWaiting();
  } else if (event.data.type === "CAPIBA_SET_API_ORIGIN") {
    configuredApiOrigin = normalizeOrigin(event.data.apiBaseUrl);
  } else if (event.data.type === "CAPIBA_SET_EPHEMERAL_MODE") {
    ephemeralMode = Boolean(event.data.enabled);
    if (ephemeralMode) {
      event.waitUntil(
        Promise.allSettled([
          caches.delete(API_READ_CACHE),
          purgeProtectiveDtnDraftsInSw()
        ])
      );
    }
  } else if (event.data.type === "CAPIBA_CLEAR_AUTH_CACHE") {
    event.waitUntil(caches.delete(API_READ_CACHE));
  } else if (event.data.type === "CAPIBA_PURGE_SAFE_CHANNEL_DRAFTS") {
    event.waitUntil(purgeProtectiveDtnDraftsInSw());
  } else if (event.data.type === "CAPIBA_WIPE_ALL") {
    ephemeralMode = true;
    event.waitUntil(wipeAllSwSurfaces({ unregister: Boolean(event.data.unregister) }));
  }
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter(
            (key) => key !== CACHE_NAME && key !== API_READ_CACHE && key !== HERO_IMAGE_CACHE
          )
          .map((key) => caches.delete(key))
      )
    ).then(() => self.clients.claim())
  );
});

async function staleWhileRevalidateShell(request, { isNavigate = false } = {}) {
  const cache = await caches.open(CACHE_NAME);
  const cached = await cache.match(request);

  const networkPromise = fetchWithTimeout(request, 6500, { cache: "no-cache" })
    .then((response) => {
      if (isCacheableResponse(response) && request.method === "GET") {
        cache.put(request, response.clone()).catch(() => {});
      }
      return response;
    })
    .catch(() => null);

  if (cached) {
    return cached;
  }

  const netResp = await networkPromise;
  if (netResp) {
    return netResp;
  }

  if (isNavigate) {
    const indexFallback =
      (await cache.match("./index.html")) || (await cache.match("/index.html"));
    if (indexFallback) return indexFallback;
  }

  return jsonOfflineResponse("Recurso offline indisponível no cache local.");
}

async function networkFirstApiCatalog(request) {
  const cache = await caches.open(API_READ_CACHE);
  const pathname = new URL(request.url).pathname;
  const timeoutMs =
    pathname.endsWith("/wiki") || pathname.endsWith("/geojson") ? 15000 : 6000;
  try {
    const response = await fetchWithTimeout(request, timeoutMs);
    const ct = response.headers.get("content-type") || "";
    if (isCacheableResponse(response) && ct.includes("application/json")) {
      cache.put(request, response.clone()).catch(() => {});
    }
    return response;
  } catch {
    const cached = await cache.match(request);
    if (cached) {
      return cached;
    }
    return jsonOfflineResponse();
  }
}

async function cacheFirstHeroImage(request) {
  const cache = await caches.open(HERO_IMAGE_CACHE);
  const cached = await cache.match(request);
  if (cached) {
    return cached;
  }
  try {
    const response = await fetchWithTimeout(request, 8500);
    const ct = response.headers.get("content-type") || "";
    if (response && response.ok && ct.startsWith("image/")) {
      await cache.put(request, response.clone());
      const keys = await cache.keys();
      if (keys.length > MAX_HERO_CACHE_ENTRIES) {
        const overflow = keys.length - MAX_HERO_CACHE_ENTRIES;
        await Promise.all(keys.slice(0, overflow).map((k) => cache.delete(k)));
      }
    }
    return response;
  } catch {
    return new Response("", { status: 404 });
  }
}

self.addEventListener("fetch", (event) => {
  const { request } = event;
  const url = new URL(request.url);
  const isSameOrigin = url.origin === self.location.origin;
  const isConfiguredApiOrigin = Boolean(configuredApiOrigin && url.origin === configuredApiOrigin);

  if (!isSameOrigin && !isConfiguredApiOrigin) {
    return;
  }

  if (isConfidentialApiPath(url.pathname)) {
    event.respondWith(
      fetch(request, { cache: "no-store" }).catch(() => jsonOfflineResponse())
    );
    return;
  }

  if (ephemeralMode) {
    event.respondWith(
      fetch(request, { cache: "no-store" }).catch(() => jsonOfflineResponse())
    );
    return;
  }

  if (isConfiguredApiOrigin && !isSameOrigin) {
    if (request.method !== "GET") {
      return;
    }
    if (isHeroImagePath(url.pathname)) {
      event.respondWith(cacheFirstHeroImage(request));
      return;
    }
    if (isDtnCatalogReadPath(url.pathname)) {
      event.respondWith(networkFirstApiCatalog(request));
    }
    return;
  }

  if (url.pathname.startsWith("/api/")) {
    if (request.method !== "GET") {
      return;
    }
    if (isHeroImagePath(url.pathname)) {
      event.respondWith(cacheFirstHeroImage(request));
      return;
    }
    if (isDtnCatalogReadPath(url.pathname)) {
      event.respondWith(networkFirstApiCatalog(request));
      return;
    }
    event.respondWith(
      fetch(request).catch(() => jsonOfflineResponse())
    );
    return;
  }

  if (request.method !== "GET") {
    return;
  }

  if (isHeroImagePath(url.pathname)) {
    event.respondWith(cacheFirstHeroImage(request));
    return;
  }

  if (url.pathname.startsWith("/static-data/")) {
    event.respondWith(
      caches.match(request).then(async (cached) => {
        const networkPromise = fetch(request)
          .then((response) => {
            if (response && response.ok) {
              const copy = response.clone();
              caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
            }
            return response;
          })
          .catch(() => null);

        if (cached) {
          return cached;
        }
        const netResp = await networkPromise;
        return netResp || jsonOfflineResponse("Malha geográfica indisponível offline.");
      })
    );
    return;
  }

  event.respondWith(
    staleWhileRevalidateShell(request, { isNavigate: request.mode === "navigate" })
  );
});

function openDtnQueueDb() {
  return new Promise((resolve, reject) => {
    if (typeof self.indexedDB === "undefined") {
      reject(new Error("IndexedDB indisponível no Service Worker."));
      return;
    }
    const req = self.indexedDB.open(DTN_DB_NAME, DTN_DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(DTN_STORE_NAME)) {
        db.createObjectStore(DTN_STORE_NAME, { keyPath: "id", autoIncrement: true });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("Falha ao abrir IndexedDB DTN."));
  });
}

async function readPendingDtnItems() {
  const db = await openDtnQueueDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(DTN_STORE_NAME, "readonly");
    const req = tx.objectStore(DTN_STORE_NAME).getAll();
    req.onsuccess = () => resolve(Array.isArray(req.result) ? req.result : []);
    req.onerror = () => reject(req.error || new Error("Falha ao ler fila DTN."));
    tx.oncomplete = () => db.close();
  });
}

async function deletePendingDtnItem(id) {
  const db = await openDtnQueueDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(DTN_STORE_NAME, "readwrite");
    const req = tx.objectStore(DTN_STORE_NAME).delete(id);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error || new Error("Falha ao remover item DTN."));
    tx.oncomplete = () => db.close();
  });
}

async function updatePendingDtnItem(record) {
  const db = await openDtnQueueDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(DTN_STORE_NAME, "readwrite");
    const req = tx.objectStore(DTN_STORE_NAME).put(record);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error || new Error("Falha ao atualizar item DTN."));
    tx.oncomplete = () => db.close();
  });
}

async function purgeProtectiveDtnDraftsInSw() {
  let items;
  try {
    items = await readPendingDtnItems();
  } catch {
    return 0;
  }
  let purged = 0;
  for (const item of items) {
    if (
      item?.protective_mode ||
      item?.payload?.protective_mode ||
      item?.channel === "safe_channel"
    ) {
      await deletePendingDtnItem(item.id).catch(() => {});
      purged += 1;
    }
  }
  return purged;
}

function deleteIndexedDbByName(dbName) {
  return new Promise((resolve) => {
    if (typeof self.indexedDB === "undefined" || typeof self.indexedDB.deleteDatabase !== "function") {
      resolve();
      return;
    }
    try {
      const req = self.indexedDB.deleteDatabase(dbName);
      req.onsuccess = () => resolve();
      req.onerror = () => resolve();
      req.onblocked = () => resolve();
    } catch {
      resolve();
    }
  });
}

async function wipeAllSwSurfaces({ unregister = false } = {}) {
  const keys = await caches.keys().catch(() => []);
  await Promise.allSettled(keys.map((k) => caches.delete(k)));
  await Promise.allSettled([
    deleteIndexedDbByName(DTN_DB_NAME),
    deleteIndexedDbByName(DEVICE_CRYPTO_DB_NAME)
  ]);
  if (unregister && self.registration && typeof self.registration.unregister === "function") {
    await self.registration.unregister().catch(() => false);
  }
}

async function flushSignedDtnQueueInBackground() {
  let items;
  try {
    items = await readPendingDtnItems();
  } catch {
    return;
  }

  const targetOrigin = configuredApiOrigin || self.location.origin;
  const isSameTargetOrigin = targetOrigin === self.location.origin;
  const endpoint = `${targetOrigin}/api/signals`;
  let synced = 0;

  for (const item of items) {
    // Nunca sincronizar em background rascunhos protetivos ou de Canal Seguro
    if (
      item?.protective_mode ||
      item?.payload?.protective_mode ||
      item?.channel === "safe_channel"
    ) {
      continue;
    }
    const env = item?.signed_envelope;
    if (
      item?.envelope_expired ||
      !env?.ephemeral_pubkey_hex ||
      !env?.nonce ||
      !env?.signature_hex ||
      !env?.eligibility_pass
    ) {
      continue;
    }

    const body = {
      ...(item.payload || {}),
      eligibility_pass: env.eligibility_pass,
      ephemeral_pubkey_hex: env.ephemeral_pubkey_hex,
      nonce: env.nonce,
      signature_hex: env.signature_hex
    };

    const resp = await fetchWithTimeout(
      endpoint,
      10_000,
      {
        method: "POST",
        credentials: isSameTargetOrigin ? "include" : "omit",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json"
        },
        body: JSON.stringify(body)
      }
    );

    if (resp.ok) {
      await deletePendingDtnItem(item.id);
      synced += 1;
    } else if (resp.status === 401 || resp.status === 403 || resp.status === 409 || resp.status === 422) {
      await updatePendingDtnItem({
        ...item,
        last_error: `HTTP ${resp.status}`,
        ...(resp.status === 401 || resp.status === 403 ? { envelope_expired: true } : {})
      }).catch(() => {});
    } else {
      throw new Error(`Falha temporária ao sincronizar sinal DTN (HTTP ${resp.status}).`);
    }
  }

  if (synced > 0) {
    const clients = await self.clients.matchAll({ includeUncontrolled: true, type: "window" });
    for (const client of clients) {
      client.postMessage({ type: "CAPIBA_DTN_SYNC_COMPLETE", synced });
    }
  }
}

self.addEventListener("sync", (event) => {
  if (event.tag === DTN_SYNC_TAG) {
    event.waitUntil(flushSignedDtnQueueInBackground());
  }
});
