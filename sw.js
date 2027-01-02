const VERSION = "20270102185856-ff262456";
const CACHE = `gbp-vault-${VERSION}`;
const DATA_CACHE = "gbp-vault-data";
const CORE_SHELL = ["./", "./vault.css", "./vault.js", "./manifest.webmanifest"];
const OPTIONAL_SHELL = ["./assets/icon.svg", "./assets/icon-192.png", "./assets/icon-512.png", "./assets/icon-maskable-512.png"];
const NET_TIMEOUT_MS = 4000;

if (VERSION === "__VER" + "SION__") {
  console.warn("SW deployed without build version replacement.");
}

function isVaultBin(pathname) {
  return pathname.endsWith("/vault-core.bin")
    || pathname.endsWith("/vault-details.bin")
    || pathname.endsWith("/vault-guides.bin");
}

function isStaticShell(pathname) {
  return pathname.endsWith("/vault.css")
    || pathname.endsWith("/manifest.webmanifest")
    || pathname.includes("/assets/");
}

function normalizeCacheKey(req) {
  const u = new URL(typeof req === "string" ? req : req.url, self.location.href);
  if (isVaultBin(u.pathname) || u.pathname.endsWith("/index.html")) {
    if (u.pathname.endsWith("/index.html")) {
      u.pathname = u.pathname.slice(0, -("index.html".length));
    }
    u.search = "";
    return new Request(u.toString(), { method: "GET" });
  }
  return typeof req === "string" ? new Request(u.toString(), { method: "GET" }) : req;
}

function fetchWithTimeout(req, ms) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  const url = new URL(req.url);
  const bypassHttpCache = req.mode === "navigate"
    || isVaultBin(url.pathname)
    || url.pathname.endsWith("/vault.js");
  const opts = bypassHttpCache
    ? { cache: "no-cache", redirect: "follow", signal: ctrl.signal }
    : { signal: ctrl.signal };
  const target = req.mode === "navigate" ? req.url : req;
  return fetch(target, opts).finally(() => clearTimeout(timer));
}

function offlineNavResponse() {
  return new Response(
    "<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Offline</title></head><body style='font-family:system-ui,sans-serif;padding:2rem;text-align:center'><h1>Sedang Offline</h1><p>Data belum tersimpan di perangkat ini. Sambungkan internet lalu muat ulang.</p></body></html>",
    { status: 503, statusText: "Offline", headers: { "Content-Type": "text/html; charset=utf-8" } },
  );
}

self.addEventListener("message", (e) => {
  if (e.data && e.data.type === "SKIP_WAITING") {
    self.skipWaiting();
  }
});

self.addEventListener("install", (e) => {
  e.waitUntil(
    caches.open(CACHE).then(async (c) => {
      await Promise.all(
        CORE_SHELL.map(async (u) => {
          const res = await fetchWithTimeout(new Request(u, { cache: "reload" }), 8000);
          if (!res.ok || res.status !== 200 || res.redirected) {
            throw new Error(`Core shell precache failed: ${u} (${res.status})`);
          }
          await c.put(normalizeCacheKey(u), res);
        }),
      );
      await Promise.all(
        OPTIONAL_SHELL.map((u) =>
          fetchWithTimeout(new Request(u, { cache: "reload" }), 6000)
            .then((res) => (res.ok && res.status === 200 ? c.put(normalizeCacheKey(u), res) : null))
            .catch(() => null),
        ),
      );
    }),
  );
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith("gbp-vault-") && k !== CACHE && k !== DATA_CACHE).map((k) => caches.delete(k))))
      .then(() =>
        caches.open(DATA_CACHE).then((dc) =>
          dc.keys().then((reqs) =>
            Promise.all(
              reqs
                .filter((r) => {
                  const p = new URL(r.url).pathname;
                  return p.endsWith("/vault-core.bin") || p.endsWith("/vault-details.bin");
                })
                .map((r) => dc.delete(r)),
            ),
          ),
        ),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== location.origin) return;

  const cacheKey = normalizeCacheKey(req);
  const targetCacheName = isVaultBin(url.pathname) ? DATA_CACHE : CACHE;

  // Stale-while-revalidate for static non-critical shell assets (fast instant paint on mobile)
  if (isStaticShell(url.pathname)) {
    e.respondWith(
      caches.open(CACHE).then(async (c) => {
        const cached = await c.match(cacheKey);
        const netPromise = fetchWithTimeout(req, NET_TIMEOUT_MS)
          .then((res) => {
            if (res.ok && res.status === 200 && !req.headers.has("range")) {
              c.put(cacheKey, res.clone());
            }
            return res;
          })
          .catch(() => null);
        if (cached) {
          e.waitUntil(netPromise);
          return cached;
        }
        const fresh = await netPromise;
        return fresh || new Response("Offline", { status: 503, statusText: "Offline" });
      }),
    );
    return;
  }

  // Network-first with generous 12s timeout for encrypted vault-*.bin so slow connections never silently serve stale UI
  e.respondWith(
    fetchWithTimeout(req, isVaultBin(url.pathname) ? 12000 : NET_TIMEOUT_MS)
      .then(async (res) => {
        if (res.status >= 500) {
          const fallback = await caches.match(cacheKey, { cacheName: targetCacheName })
            || (req.mode === "navigate" ? await caches.match(normalizeCacheKey("./"), { cacheName: CACHE }) : null);
          if (fallback) return fallback;
        }
        if (res.ok && res.status === 200 && !req.headers.has("range")) {
          const copy = res.clone();
          e.waitUntil(caches.open(targetCacheName).then((c) => c.put(cacheKey, copy)));
        }
        return res;
      })
      .catch(async () => {
        const cached = await caches.match(cacheKey, { cacheName: targetCacheName }) || await caches.match(cacheKey);
        if (cached) return cached;
        if (req.mode === "navigate") {
          const fallback = await caches.match(normalizeCacheKey("./"), { cacheName: CACHE }) || await caches.match("./");
          if (fallback) return fallback;
          return offlineNavResponse();
        }
        return new Response("Offline", { status: 503, statusText: "Offline" });
      }),
  );
});
