/* Offline shell service worker for the static OSM Companion app.
 *
 * All shell URLs are relative to the service worker's registration scope so
 * GitHub Pages project subpaths keep working. Only the static shell assets
 * below are cached, in a versioned cache. Everything else — the firmware
 * catalog and packages, simulator bridge API calls, cross-origin or non-GET
 * requests — is left to the network and never cached. No app data, pairing
 * material or ciphertext enters Cache Storage; localStorage stays as-is.
 *
 * Bump SHELL_VERSION when the shell asset list changes so old caches are
 * purged when the new worker activates.
 */
const SHELL_VERSION = "v2";
const CACHE_PREFIX = "osm-companion-shell-";
const CACHE_NAME = `${CACHE_PREFIX}${SHELL_VERSION}`;
const SHELL_ASSETS = [
  "./index.html",
  "./styles.css",
  "./app.js",
  "./protocol.js",
  "./transports.js",
  "./firmware.js",
  "./totp.js",
  "./vendor/jsQR.js",
  "./manifest.webmanifest",
  "./icons/icon-192.png",
  "./icons/icon-512.png",
];

const APP_SCOPE = new URL(self.registration.scope);
const INDEX_URL = new URL("./index.html", APP_SCOPE);
const SHELL_URLS = new Map(
  SHELL_ASSETS.map((asset) => {
    const url = new URL(asset, APP_SCOPE);
    return [url.pathname, url.href];
  }),
);

function isInScope(url) {
  return url.origin === APP_SCOPE.origin &&
    url.pathname.startsWith(APP_SCOPE.pathname);
}

async function preloadShell() {
  const cache = await caches.open(CACHE_NAME);
  await cache.addAll(SHELL_ASSETS.map((asset) =>
    new Request(new URL(asset, APP_SCOPE).href, { cache: "reload" })));
}

self.addEventListener("install", (event) => {
  event.waitUntil(preloadShell().then(() => self.skipWaiting()));
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys
      .filter((key) => key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME)
      .map((key) => caches.delete(key)));
    await self.clients.claim();
  })());
});

const NETWORK_TIMEOUT_MS = 3000;

async function fetchShell(request) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), NETWORK_TIMEOUT_MS);
  try {
    const response = await fetch(request, {
      signal: controller.signal,
      cache: "no-store",
    });
    if (response) {
      /* Headers alone are not a complete response: consume a clone inside
       * the same abort window so a stalled body also falls back to cache. */
      await response.clone().arrayBuffer();
    }
    return response;
  } finally {
    clearTimeout(timer);
  }
}

async function networkFirstShell(request, cacheKey) {
  try {
    const response = await fetchShell(request);
    if (response && response.ok) {
      try {
        const cache = await caches.open(CACHE_NAME);
        await cache.put(cacheKey, response.clone());
      } catch {
        /* Cache writes can fail in private mode/quota; still serve network. */
      }
      return response;
    }
    /* An HTTP error from the server is still a failed shell fetch; prefer
     * the cached working shell over serving an error page. */
    const cache = await caches.open(CACHE_NAME);
    const cached = await cache.match(cacheKey);
    return cached || response;
  } catch (error) {
    const cache = await caches.open(CACHE_NAME);
    const cached = await cache.match(cacheKey);
    if (cached) return cached;
    throw error;
  }
}

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (!isInScope(url)) return;

  if (request.mode === "navigate") {
    if (url.pathname === APP_SCOPE.pathname || url.pathname === INDEX_URL.pathname) {
      event.respondWith(networkFirstShell(request, INDEX_URL.href));
    }
    return;
  }

  const shellUrl = SHELL_URLS.get(url.pathname);
  if (!shellUrl) return;
  event.respondWith(networkFirstShell(request, shellUrl));
});
