const CACHE_NAME = "capiba-shell-v48";
const APP_SHELL_ASSETS = [
  "./",
  "./index.html",
  "./styles.css",
  "./uf-themes.css",
  "./app.js",
  "./offline-queue.js",
  "./js/runtime-config.js",
  "./js/state.js",
  "./js/format.js",
  "./js/api.js",
  "./js/device-crypto.js",
  "./js/uf-theme.js",
  "./js/logo-theme.js",
  "./js/accessibility.js",
  "./js/auth.js",
  "./js/territory.js",
  "./js/signals.js",
  "./js/reputation.js",
  "./js/capital.js",
  "./js/curation.js",
  "./js/vault.js",
  "./js/wasm-verifier.js",
  "./js/map-br.js",
  "./js/notifications.js",
  "./js/omnibox.js",
  "./wasm/capiba_wasm.wasm",
  "./manifest.webmanifest",
  "./icon.svg",
  "./logo.webp",
  "./logo-192.png",
  "./logo.png"
];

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
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((key) => key !== CACHE_NAME)
          .map((key) => caches.delete(key))
      )
    )
  );
  self.clients.claim();
});

async function networkFirst(request, { isNavigate = false } = {}) {
  const cache = await caches.open(CACHE_NAME);
  try {
    const response = await fetch(request, { cache: "no-cache" });
    if (response && response.ok && request.method === "GET") {
      cache.put(request, response.clone()).catch(() => {});
    }
    return response;
  } catch {
    const cached = await cache.match(request);
    if (cached) return cached;
    if (isNavigate) {
      const indexFallback =
        (await cache.match("./index.html")) || (await cache.match("/index.html"));
      if (indexFallback) return indexFallback;
    }
    throw new Error("offline");
  }
}

self.addEventListener("fetch", (event) => {
  const { request } = event;
  const url = new URL(request.url);

  if (url.origin !== self.location.origin) {
    return;
  }

  // Never cache API mutations; for API GETs try network first with clean offline fallback
  if (url.pathname.startsWith("/api/")) {
    if (request.method !== "GET") {
      return;
    }
    event.respondWith(
      fetch(request).catch(
        () =>
          new Response(
            JSON.stringify({
              detail: "Sem conexão com o servidor Capiba. Tente novamente quando a rede voltar."
            }),
            {
              status: 503,
              headers: { "Content-Type": "application/json; charset=utf-8" }
            }
          )
      )
    );
    return;
  }

  if (request.method !== "GET") {
    return;
  }

  // Heavy static GeoJSONs keep stale-while-revalidate for fast map startup
  if (url.pathname.startsWith("/static-data/")) {
    event.respondWith(
      caches.match(request).then((cached) => {
        const networkFetch = fetch(request)
          .then((response) => {
            if (response && response.ok) {
              const copy = response.clone();
              caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
            }
            return response;
          })
          .catch(() => cached);

        return cached || networkFetch;
      })
    );
    return;
  }

  // App shell & navigation always prefer fresh network so UI updates apply immediately
  event.respondWith(networkFirst(request, { isNavigate: request.mode === "navigate" }));
});
