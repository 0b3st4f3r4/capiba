const CACHE_NAME = "capiba-shell-v66";
const API_READ_CACHE = "capiba-api-readonly-v1";
const HERO_IMAGE_CACHE = "capiba-hero-images-v1";
const MAX_HERO_CACHE_ENTRIES = 40;

const APP_SHELL_ASSETS = [
  "./",
  "./index.html",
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
  "./js/runtime-config.js",
  "./js/state.js",
  "./js/format.js",
  "./js/api.js",
  "./js/device-crypto.js",
  "./js/uf-theme.js",
  "./js/regional-voice.js",
  "./js/glossary.js",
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
  "./logo.webp"
];

function isHeroImagePath(pathname) {
  return (
    (pathname.startsWith("/api/territories/") && pathname.endsWith("/hero-image")) ||
    pathname.startsWith("/assets/hero/cities/")
  );
}

function isDtnCatalogReadPath(pathname) {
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
  if (event.data && event.data.type === "CAPIBA_SKIP_WAITING") {
    self.skipWaiting();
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
      if (response && response.ok && request.method === "GET") {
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
    if (response && response.ok && ct.includes("application/json")) {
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

  if (url.origin !== self.location.origin) {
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
