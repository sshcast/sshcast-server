// Sshcast Browser Workstation Service Worker (Network-first UI shell + focus notifications)
"use strict";

const SHELL_CACHE = "sshcast-shell-v1";
const SHELL_REL_PATHS = [
  "./",
  "./index.html",
  "./styles.css",
  "./storage.js",
  "./app.js",
  "./scrypt_worker.js",
  "./keepalive_worker.js",
  "./sshcast_wasm.wasm",
  "./manifest.webmanifest",
  "./favicon.svg",
  "./icon-192.png",
  "./icon-512.png",
];

function getScopeInfo() {
  const scopeHref =
    self.registration && self.registration.scope
      ? self.registration.scope
      : new URL("./", self.location.href).href;
  const scopeUrl = new URL(scopeHref);
  const indexUrl = new URL("./index.html", scopeUrl);
  const shellUrls = SHELL_REL_PATHS.map((rel) => new URL(rel, scopeUrl));
  const shellPathnames = new Set(shellUrls.map((u) => u.pathname));
  return { scopeUrl, indexUrl, shellUrls, shellPathnames };
}

function isExcludedPath(pathname) {
  return (
    pathname === "/coordinators" ||
    pathname === "/web/coordinators" ||
    pathname === "/healthz" ||
    pathname.startsWith("/ws/")
  );
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    (async () => {
      const { shellUrls } = getScopeInfo();
      const cache = await caches.open(SHELL_CACHE);
      await Promise.allSettled(
        shellUrls.map(async (u) => {
          const resp = await fetch(u.href, { cache: "no-cache" });
          if (resp && resp.ok && resp.type === "basic") {
            await cache.put(u.href, resp);
          }
        })
      );
      await self.skipWaiting();
    })()
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter((key) => key !== SHELL_CACHE)
          .map((key) => caches.delete(key))
      );
      await self.clients.claim();
    })()
  );
});

self.addEventListener("fetch", (event) => {
  if (!event.request || event.request.method !== "GET") return;
  let url;
  try {
    url = new URL(event.request.url);
  } catch (_) {
    return;
  }
  if (url.origin !== self.location.origin) return;
  if (url.search !== "") return;
  if (isExcludedPath(url.pathname)) return;

  const { scopeUrl, indexUrl, shellPathnames } = getScopeInfo();
  const isNav =
    event.request.mode === "navigate" &&
    url.pathname.startsWith(scopeUrl.pathname);
  const isShellAsset = shellPathnames.has(url.pathname);
  if (!isNav && !isShellAsset) return;

  const cacheKey = isNav && url.pathname === scopeUrl.pathname ? scopeUrl.href : url.href;

  event.respondWith(
    (async () => {
      const cache = await caches.open(SHELL_CACHE);
      try {
        const networkResp = await fetch(event.request);
        if (networkResp && networkResp.ok && networkResp.type === "basic") {
          await cache.put(cacheKey, networkResp.clone());
        }
        return networkResp;
      } catch (_) {
        const cached =
          (await cache.match(cacheKey)) ||
          (isNav
            ? (await cache.match(scopeUrl.href)) || (await cache.match(indexUrl.href))
            : null);
        if (cached) return cached;
        return new Response(
          "Sshcast Browser Workstation is offline and no cached shell is available.",
          {
            status: 503,
            statusText: "Service Unavailable",
            headers: { "Content-Type": "text/plain; charset=utf-8" },
          }
        );
      }
    })()
  );
});

self.addEventListener("notificationclick", (event) => {
  const notif = event.notification;
  const tag = notif && notif.tag ? notif.tag : "";
  const data = notif && notif.data ? notif.data : null;
  if (notif) {
    notif.close();
  }

  event.waitUntil(
    (async () => {
      const { scopeUrl } = getScopeInfo();
      const windowClients = await self.clients.matchAll({
        type: "window",
        includeUncontrolled: true,
      });
      const matching = windowClients.filter(
        (c) => typeof c.url === "string" && c.url.startsWith(scopeUrl.href)
      );
      const target =
        matching.find((c) => c.focused) ||
        matching.find((c) => c.visibilityState === "visible") ||
        matching[0] ||
        windowClients[0];

      if (target) {
        if (typeof target.focus === "function") {
          try {
            await target.focus();
          } catch (_) {}
        }
        try {
          target.postMessage({ type: "notification_clicked", tag, data });
        } catch (_) {}
        return;
      }

      if (typeof self.clients.openWindow === "function") {
        await self.clients.openWindow(scopeUrl.href);
      }
    })()
  );
});
