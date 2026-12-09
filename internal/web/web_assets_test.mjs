import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const assetsDir = path.join(here, "assets");

function readAsset(rel) {
  return fs.readFileSync(path.join(assetsDir, rel), "utf8");
}

test("all app.js DOM IDs exist in index.html without duplicates", () => {
  const html = readAsset("index.html");
  const appJs = readAsset("app.js");

  const htmlIds = new Set();
  const duplicates = [];
  for (const m of html.matchAll(/\bid="([^"]+)"/g)) {
    const id = m[1];
    if (htmlIds.has(id)) duplicates.push(id);
    htmlIds.add(id);
  }
  assert.deepEqual(duplicates, [], `Duplicate IDs in index.html: ${duplicates.join(", ")}`);

  const referencedIds = new Set();
  for (const m of appJs.matchAll(/\$\(\s*"([^"]+)"\s*\)/g)) {
    referencedIds.add(m[1]);
  }
  for (const arrayMatch of appJs.matchAll(/(?:TOP_SECTION_IDS|ALL_DISCLOSURE_IDS)\s*=\s*\[([^\]]+)\]/gs)) {
    for (const idMatch of arrayMatch[1].matchAll(/"([^"]+)"/g)) {
      referencedIds.add(idMatch[1]);
    }
  }

  const missing = Array.from(referencedIds).filter((id) => !htmlIds.has(id));
  assert.deepEqual(missing, [], `IDs referenced in app.js but missing from index.html: ${missing.join(", ")}`);
});

test("index.html obeys accordion/popover accessibility invariants", () => {
  const html = readAsset("index.html");

  for (const m of html.matchAll(/<summary\b[^>]*>([\s\S]*?)<\/summary>/gi)) {
    assert.equal(
      /<h[1-6]\b/i.test(m[1]),
      false,
      `Heading element must not be placed inside <summary>: ${m[0]}`
    );
  }

  for (const m of html.matchAll(/<button\b[^>]*>/gi)) {
    const tag = m[0];
    const hasPopoverTarget = /\bpopovertarget\s*=/i.test(tag);
    const hasCommandFor = /\bcommandfor\s*=/i.test(tag);
    assert.equal(
      hasPopoverTarget && hasCommandFor,
      false,
      `Button must not combine popovertarget and commandfor: ${tag}`
    );
  }
});

test("index.html includes accessible non-intrusive app update banner", () => {
  const html = readAsset("index.html");
  assert.match(
    html,
    /<section\b[^>]*\bid="app-update-banner"[^>]*\brole="status"[^>]*\baria-live="polite"/s
  );
  assert.match(html, /\bid="btn-reload-app-update"/);
  assert.match(html, /\bid="btn-dismiss-app-update"/);
});

test("manifest.webmanifest has valid relative URLs and existing icon files", () => {
  const manifest = JSON.parse(readAsset("manifest.webmanifest"));
  assert.equal(manifest.id, "./");
  assert.equal(manifest.start_url, "./");
  assert.equal(manifest.scope, "./");
  assert.ok(Array.isArray(manifest.icons) && manifest.icons.length >= 3);
  for (const icon of manifest.icons) {
    assert.ok(icon.src.startsWith("./"), `Expected relative icon src, got ${icon.src}`);
    const full = path.join(assetsDir, icon.src.slice(2));
    assert.ok(fs.existsSync(full), `Missing icon file on disk: ${icon.src}`);
  }
});

test("keepalive_worker.js manages intervals, timeouts, and clear_all cleanly", () => {
  const code = readAsset("keepalive_worker.js");
  const posted = [];
  const scheduled = new Map();
  let nextHandle = 1;

  const sandbox = {
    Map,
    Date,
    setInterval(fn, ms) {
      const id = nextHandle++;
      scheduled.set(id, { kind: "interval", fn, ms, cleared: false });
      return id;
    },
    clearInterval(id) {
      const rec = scheduled.get(id);
      if (rec) rec.cleared = true;
    },
    setTimeout(fn, ms) {
      const id = nextHandle++;
      scheduled.set(id, { kind: "timeout", fn, ms, cleared: false });
      return id;
    },
    clearTimeout(id) {
      const rec = scheduled.get(id);
      if (rec) rec.cleared = true;
    },
    self: {
      onmessage: null,
      postMessage(msg) {
        posted.push(msg);
      },
    },
  };
  vm.runInNewContext(code, sandbox);
  assert.equal(typeof sandbox.self.onmessage, "function");

  sandbox.self.onmessage({ data: { op: "set_interval", id: "hb", ms: 25000 } });
  const hb = Array.from(scheduled.values())[0];
  assert.equal(hb.ms, 25000);
  hb.fn();
  assert.equal(posted.length, 1);
  assert.equal(posted[0].type, "tick");
  assert.equal(posted[0].id, "hb");

  sandbox.self.onmessage({ data: { op: "set_timeout", id: "rc", ms: 1500 } });
  const rc = Array.from(scheduled.values())[1];
  rc.fn();
  assert.equal(posted.length, 2);
  assert.equal(posted[1].type, "timeout");
  assert.equal(posted[1].id, "rc");

  sandbox.self.onmessage({ data: { op: "clear_all" } });
  assert.equal(hb.cleared, true);
});

test("sw.js uses network-first for shell, falls back offline, excludes APIs/WS, and focuses on notificationclick", async () => {
  const code = readAsset("sw.js");
  const listeners = new Map();
  const backingCache = new Map();
  let fetchImpl = async () => {
    throw new Error("offline");
  };
  const clientActions = [];
  const fakeClients = [
    {
      url: "https://app.sshcast.net/",
      focused: false,
      visibilityState: "hidden",
      async focus() {
        clientActions.push({ type: "focus", url: this.url });
      },
      postMessage(msg) {
        clientActions.push({ type: "postMessage", msg });
      },
    },
  ];

  const sandbox = {
    URL,
    Set,
    Promise,
    Response: class MockResponse {
      constructor(body, init = {}) {
        this.body = body;
        this.status = init.status || 200;
        this.ok = this.status >= 200 && this.status < 300;
        this.type = init.type || "basic";
        this.headers = init.headers || {};
      }
      clone() {
        return new MockResponse(this.body, {
          status: this.status,
          type: this.type,
          headers: this.headers,
        });
      }
    },
    caches: {
      async open(name) {
        if (!backingCache.has(name)) backingCache.set(name, new Map());
        const map = backingCache.get(name);
        return {
          async put(k, v) {
            map.set(k, v);
          },
          async match(k) {
            return map.get(k);
          },
        };
      },
      async keys() {
        return Array.from(backingCache.keys());
      },
      async delete(name) {
        backingCache.delete(name);
      },
    },
    fetch: (...args) => fetchImpl(...args),
    self: {
      location: { origin: "https://app.sshcast.net", href: "https://app.sshcast.net/sw.js" },
      registration: { scope: "https://app.sshcast.net/" },
      addEventListener(name, fn) {
        listeners.set(name, fn);
      },
      skipWaiting: async () => {},
      clients: {
        claim: async () => {},
        async matchAll() {
          return fakeClients;
        },
        async openWindow(url) {
          clientActions.push({ type: "openWindow", url });
        },
      },
    },
  };
  vm.runInNewContext(code, sandbox);

  const dispatchFetch = (req) => {
    let responded = null;
    listeners.get("fetch")({
      request: req,
      respondWith(p) {
        responded = p;
      },
    });
    return responded;
  };

  // Excluded API / WebSocket / cross-origin / POST paths must NOT be intercepted.
  for (const req of [
    { method: "GET", url: "https://app.sshcast.net/coordinators?domain=sshcast.net", mode: "cors" },
    { method: "GET", url: "https://app.sshcast.net/web/coordinators", mode: "cors" },
    { method: "GET", url: "https://app.sshcast.net/ws/workstation", mode: "same-origin" },
    { method: "GET", url: "https://app.sshcast.net/healthz", mode: "cors" },
    { method: "GET", url: "https://op.sshcast.net/api/v1/pairing/poll", mode: "cors" },
    { method: "HEAD", url: "https://app.sshcast.net/sshcast_wasm.wasm", mode: "same-origin" },
    { method: "POST", url: "https://app.sshcast.net/", mode: "cors" },
  ]) {
    assert.equal(dispatchFetch(req), null, `SW must not intercept ${req.method} ${req.url}`);
  }

  // Online shell request fetches fresh network response and populates cache.
  fetchImpl = async (req) => new sandbox.Response(`fresh:${req.url}`, { status: 200, type: "basic" });
  const onlinePromise = dispatchFetch({
    method: "GET",
    url: "https://app.sshcast.net/app.js",
    mode: "same-origin",
  });
  assert.ok(onlinePromise, "Expected SW to handle shell asset");
  const onlineResp = await onlinePromise;
  assert.equal(onlineResp.body, "fresh:https://app.sshcast.net/app.js");

  // Subsequent offline request serves cached shell copy.
  fetchImpl = async () => {
    throw new Error("network down");
  };
  const offlineResp = await dispatchFetch({
    method: "GET",
    url: "https://app.sshcast.net/app.js",
    mode: "same-origin",
  });
  assert.equal(offlineResp.status, 200);
  assert.equal(offlineResp.body, "fresh:https://app.sshcast.net/app.js");

  // Notification click closes notification, focuses window, and notifies client.
  let notifClosed = false;
  let waitPromise = null;
  listeners.get("notificationclick")({
    notification: {
      tag: "sign-123",
      data: { kind: "sign", requestId: "123" },
      close() {
        notifClosed = true;
      },
    },
    waitUntil(p) {
      waitPromise = p;
    },
  });
  await waitPromise;
  assert.equal(notifClosed, true);
  assert.deepEqual(JSON.parse(JSON.stringify(clientActions)), [
    { type: "focus", url: "https://app.sshcast.net/" },
    {
      type: "postMessage",
      msg: {
        type: "notification_clicked",
        tag: "sign-123",
        data: { kind: "sign", requestId: "123" },
      },
    },
  ]);
});
