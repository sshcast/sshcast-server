// Sshcast Browser Workstation (WASM + WebSocket Client)

(() => {
  "use strict";

  const DEFAULT_SWARM_DOMAIN = "sshcast.net";
  const CERT_RENEW_POLL_MS = 30 * 60 * 1000;
  const MAX_POLICY_TTL_MS = 15 * 60 * 1000;
  const SIGN_RESPONSE_WINDOW_MS = 60 * 1000;
  const WS_HEARTBEAT_INTERVAL_MS = 25 * 1000;
  const WS_STALE_TIMEOUT_MS = 65 * 1000;
  const WS_WAKE_PROBE_MS = 35 * 1000;
  const ALLOWED_WORKER_URLS = new Set([
    "./scrypt_worker.js",
    "./keepalive_worker.js",
    "./sw.js",
  ]);

  const vaultStore = window.SshcastVaultStore.create();
  const workerUrlPolicy = window.trustedTypes
    ? window.trustedTypes.createPolicy("sshcast-worker", {
        createScriptURL(url) {
          if (ALLOWED_WORKER_URLS.has(url)) return url;
          throw new TypeError(`Blocked untrusted worker URL: ${url}`);
        },
      })
    : null;

  function trustedWorkerUrl(relPath) {
    return workerUrlPolicy ? workerUrlPolicy.createScriptURL(relPath) : relPath;
  }

  let wasmEngine = null;
  let ws = null;
  let wsConnected = false;
  let wsAuthenticated = false;
  let manualDisconnect = false;
  let wantConnected = false;
  let pausedByOtherTab = false;
  let isRestoringState = false;
  let reconnectAttempt = 0;
  let certRenewInterval = null;
  let persistDebounceTimer = null;
  let lastInputEpochMs = Date.now();
  let lastServerActivityMs = 0;
  let initialZellijFetchedForSession = false;

  let swRegistration = null;
  let deferredInstallPrompt = null;
  let keepaliveScheduler = null;
  let sharedAudioCtx = null;
  let alertBlinkPhase = false;
  let lastConnBadgeState = "disconnected";
  const activeNotifications = new Map();

  let pipWindow = null;
  let pipLastRenderKey = "";

  const TOP_SECTION_IDS = [
    "section-account",
    "section-keys",
    "section-recovery",
    "section-hosts",
    "section-log",
  ];
  const ALL_DISCLOSURE_IDS = [
    ...TOP_SECTION_IDS,
    "enroll-form-details",
    "add-key-details",
    "manual-bundle-details",
  ];
  let sectionOverrides = {};
  const programmaticToggleTargets = new WeakMap();
  const reducedMotionMedia =
    typeof window.matchMedia === "function"
      ? window.matchMedia("(prefers-reduced-motion: reduce)")
      : null;

  let currentBundleInfo = null;
  let discoveredDefaultDomain = "";
  let discoveredOperatorUrl = "";
  let discoveredServers = [];
  let certRenewInFlight = false;

  let heldKeys = [];
  let pendingQueue = [];
  let activePromptReq = null;
  let approvalPolicies = [];
  let zellijHosts = [];
  const originalTitle = document.title;

  let enrollSeq = 0;
  let activeEnroll = null; // { token, operatorUrl, state, pollToken, authUrl, popup, pollTimer, pairingInfo, inFlight }

  let pairingListenerKey = "";
  let pairingPollAbort = null;
  let activeApproverPairing = null;
  const handledPairings = new Map(); // pairing_id -> handledAtMs

  let lastMintedBundle = "";
  let lastMintedCommand = "";

  const UPDATE_CHECK_MIN_INTERVAL_MS = 60_000;
  let loadedWebVersion = "";
  let latestDetectedWebVersion = "";
  let dismissedWebVersion = "";
  let lastUpdateCheckMs = 0;
  let updateCheckInFlight = false;
  let hasEverOpenedWs = false;
  let hadInitialSwController = false;

  const $ = (id) => document.getElementById(id);

  function randomBytesB64(len) {
    const buf = new Uint8Array(len);
    crypto.getRandomValues(buf);
    return uint8ArrayToB64(buf);
  }

  function formatShortPubkey(tok) {
    if (!tok) return "";
    return tok.length > 44 ? `${tok.slice(0, 22)}...${tok.slice(-10)}` : tok;
  }

  const tabInstanceId = randomBytesB64(12);
  const syncChannel =
    typeof BroadcastChannel !== "undefined"
      ? new BroadcastChannel("sshcast_workstation_sync_v1")
      : null;

  function updateLogCountBadge() {
    const container = $("event-log");
    const badge = $("log-count-badge");
    if (!container || !badge) return;
    const count = container.children.length;
    badge.textContent = count === 1 ? "1 Event" : `${count} Events`;
  }

  function logEvent(level, msg) {
    const container = $("event-log");
    if (!container) return;
    const now = new Date().toLocaleTimeString();
    const row = document.createElement("div");
    row.className = `log-row log-${level}`;
    row.textContent = `[${now}] ${msg}`;
    container.prepend(row);
    while (container.children.length > 200) {
      container.removeChild(container.lastChild);
    }
    updateLogCountBadge();
  }

  function createKeepaliveScheduler() {
    const handlers = new Map();
    let worker = null;

    if (typeof Worker !== "undefined") {
      try {
        worker = new Worker(trustedWorkerUrl("./keepalive_worker.js"));
        worker.onmessage = (ev) => {
          const msg = ev && ev.data ? ev.data : {};
          const entry = handlers.get(msg.id);
          if (!entry) return;
          if (msg.type === "timeout") {
            handlers.delete(msg.id);
          }
          try {
            entry.fn(msg.now || Date.now());
          } catch (err) {
            logEvent("warn", `Timer callback error (${msg.id}): ${err.message || err}`);
          }
        };
        worker.onerror = () => {
          if (worker) {
            try {
              worker.terminate();
            } catch (_) {}
            worker = null;
          }
        };
      } catch (_) {
        worker = null;
      }
    }

    function clear(id) {
      const entry = handlers.get(id);
      if (entry && entry.fallbackHandle != null) {
        if (entry.kind === "interval") {
          clearInterval(entry.fallbackHandle);
        } else {
          clearTimeout(entry.fallbackHandle);
        }
      }
      handlers.delete(id);
      if (worker) {
        worker.postMessage({ op: "clear_interval", id });
        worker.postMessage({ op: "clear_timeout", id });
      }
    }

    function setRepeating(id, ms, fn) {
      clear(id);
      if (worker) {
        handlers.set(id, { kind: "interval", fn, fallbackHandle: null });
        worker.postMessage({ op: "set_interval", id, ms });
      } else {
        const handle = setInterval(() => fn(Date.now()), ms);
        handlers.set(id, { kind: "interval", fn, fallbackHandle: handle });
      }
    }

    function setOnce(id, ms, fn) {
      clear(id);
      if (worker) {
        handlers.set(id, { kind: "timeout", fn, fallbackHandle: null });
        worker.postMessage({ op: "set_timeout", id, ms });
      } else {
        const handle = setTimeout(() => {
          handlers.delete(id);
          fn(Date.now());
        }, ms);
        handlers.set(id, { kind: "timeout", fn, fallbackHandle: handle });
      }
    }

    function has(id) {
      return handlers.has(id);
    }

    function destroy() {
      for (const id of Array.from(handlers.keys())) {
        clear(id);
      }
      if (worker) {
        try {
          worker.postMessage({ op: "clear_all" });
          worker.terminate();
        } catch (_) {}
        worker = null;
      }
    }

    return { setRepeating, setOnce, clear, has, destroy };
  }

  function isReducedMotion() {
    return Boolean(reducedMotionMedia && reducedMotionMedia.matches);
  }

  function buildFaviconSvgUrl(connState, pendingSignCount, hasPairing, blinkOn) {
    const totalAlert = pendingSignCount + (hasPairing ? 1 : 0);
    let ringColor = "#6e7681";
    let dotColor = "";
    let badgeHtml = "";

    if (totalAlert > 0) {
      ringColor = blinkOn ? "#f85149" : "#d29922";
      const label =
        totalAlert > 9
          ? "9+"
          : hasPairing && pendingSignCount === 0
          ? "!"
          : String(totalAlert);
      const fill = blinkOn ? "#da3633" : "#d29922";
      badgeHtml =
        `<circle cx="48" cy="16" r="14" fill="${fill}" stroke="#0d1117" stroke-width="3"/>` +
        `<text x="48" y="21" text-anchor="middle" font-family="system-ui,sans-serif" font-size="16" font-weight="700" fill="#ffffff">${label}</text>`;
    } else if (connState === "connected") {
      ringColor = "#34d399";
      dotColor = "#3fb950";
    } else if (connState === "connecting" || connState === "paused") {
      ringColor = "#d29922";
      dotColor = "#d29922";
    }

    const dotHtml = dotColor
      ? `<circle cx="49" cy="49" r="9" fill="${dotColor}" stroke="#0d1117" stroke-width="3"/>`
      : "";

    const svg =
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">` +
      `<path d="M32 5L10 13.5V30.5C10 44.8 19.4 55.6 32 59C44.6 55.6 54 44.8 54 30.5V13.5L32 5Z" fill="#0f172a" stroke="${ringColor}" stroke-width="3.5" stroke-linejoin="round"/>` +
      `<circle cx="24.5" cy="31" r="6.5" stroke="#f8fafc" stroke-width="3"/>` +
      `<circle cx="24.5" cy="31" r="2" fill="${ringColor}"/>` +
      `<path d="M31 31H44.5M38.5 31V36.5M43 31V35" stroke="#f8fafc" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>` +
      dotHtml +
      badgeHtml +
      `</svg>`;
    return `data:image/svg+xml,${encodeURIComponent(svg)}`;
  }

  function renderAttentionFrame() {
    const signTotal = pendingQueue.length + (activePromptReq ? 1 : 0);
    const hasPairing = Boolean(activeApproverPairing);
    const totalAlert = signTotal + (hasPairing ? 1 : 0);
    const blinkOn = isReducedMotion() ? true : alertBlinkPhase;

    const favEl = $("app-favicon");
    if (favEl) {
      favEl.href = buildFaviconSvgUrl(lastConnBadgeState, signTotal, hasPairing, blinkOn);
    }

    if (totalAlert === 0) {
      document.title = originalTitle;
      return;
    }

    if (signTotal > 0 && hasPairing) {
      document.title = blinkOn
        ? `(${totalAlert}) SSH & Pairing Request!`
        : "ACTION REQUIRED — Sshcast";
    } else if (signTotal > 0) {
      document.title = blinkOn
        ? `(${signTotal}) SSH Sign Request!`
        : "APPROVE SSH? — Sshcast";
    } else {
      document.title = blinkOn
        ? "(!) Device Pairing Request!"
        : "CONFIRM PAIRING — Sshcast";
    }
  }

  function syncAttentionIndicators() {
    const signTotal = pendingQueue.length + (activePromptReq ? 1 : 0);
    const totalAlert = signTotal + (activeApproverPairing ? 1 : 0);

    if (typeof navigator.setAppBadge === "function") {
      if (totalAlert > 0) {
        navigator.setAppBadge(totalAlert).catch(() => {});
      } else if (typeof navigator.clearAppBadge === "function") {
        navigator.clearAppBadge().catch(() => {});
      }
    }

    if (totalAlert > 0) {
      if (!isReducedMotion()) {
        if (keepaliveScheduler && !keepaliveScheduler.has("alert_blink")) {
          alertBlinkPhase = true;
          keepaliveScheduler.setRepeating("alert_blink", 900, () => {
            alertBlinkPhase = !alertBlinkPhase;
            renderAttentionFrame();
          });
        }
      } else {
        if (keepaliveScheduler) keepaliveScheduler.clear("alert_blink");
        alertBlinkPhase = true;
      }
    } else {
      if (keepaliveScheduler) keepaliveScheduler.clear("alert_blink");
      alertBlinkPhase = false;
    }
    renderAttentionFrame();
  }

  function focusRelevantBanner(tag) {
    try {
      window.focus();
    } catch (_) {}
    if (tag && tag.startsWith("pairing-") && activeApproverPairing) {
      $("pairing-approver-card")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    } else if (activePromptReq) {
      $("sign-approval-card")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }

  function showAppUpdateBanner(versionKey, reason) {
    const effectiveKey = versionKey || "sw-update";
    if (reason !== "sign_request_invalid" && dismissedWebVersion === effectiveKey) {
      return;
    }
    const isNewNotice = latestDetectedWebVersion !== effectiveKey;
    latestDetectedWebVersion = effectiveKey;
    let msg =
      reason === "sign_request_invalid"
        ? "A signing request failed verification and a newer Sshcast Browser Workstation & WASM runtime is available. Reload to update."
        : "A newer Sshcast Browser Workstation & WASM runtime is available. Reload to apply the update.";
    if (!vaultStore.isAvailable() || vaultStore.getMode() === "memory") {
      msg += " Note: Memory-only mode clears ephemeral keys on reload.";
    }
    const msgEl = $("app-update-message");
    const bannerEl = $("app-update-banner");
    if (msgEl) msgEl.textContent = msg;
    if (bannerEl) bannerEl.classList.remove("hidden");
    if (isNewNotice) {
      if (typeof document.ariaNotify === "function") {
        document.ariaNotify(`${msg} Actions available.`);
      }
      logEvent(
        "warn",
        `Browser Workstation update available (${effectiveKey}). Reload to load the latest WASM runtime.`
      );
    }
  }

  function dismissAppUpdateBanner() {
    dismissedWebVersion = latestDetectedWebVersion || "sw-update";
    const bannerEl = $("app-update-banner");
    if (bannerEl) bannerEl.classList.add("hidden");
  }

  async function reloadForAppUpdate() {
    const btn = $("btn-reload-app-update");
    if (btn) btn.disabled = true;
    try {
      await persistSnapshotNow();
    } finally {
      window.location.reload();
    }
  }

  async function checkForWebAppUpdate(opts = {}) {
    const force = Boolean(opts.force);
    const reason = opts.reason || "";
    if (updateCheckInFlight) return;
    if (!force && Date.now() - lastUpdateCheckMs < UPDATE_CHECK_MIN_INTERVAL_MS) return;
    updateCheckInFlight = true;
    lastUpdateCheckMs = Date.now();
    try {
      if (swRegistration && typeof swRegistration.update === "function") {
        swRegistration.update().catch(() => {});
      }
      const resp = await fetch("./sshcast_wasm.wasm", { method: "HEAD", cache: "no-cache" });
      if (!resp.ok) return;
      const remoteVer = (resp.headers.get("X-Sshcast-Web-Version") || "").trim();
      if (!remoteVer) return;
      if (!loadedWebVersion) {
        loadedWebVersion = remoteVer;
      } else if (remoteVer !== loadedWebVersion) {
        showAppUpdateBanner(remoteVer, reason);
      }
    } catch (_) {
    } finally {
      updateCheckInFlight = false;
    }
  }

  async function registerServiceWorker() {
    if (!("serviceWorker" in navigator) || !window.isSecureContext) return;
    try {
      hadInitialSwController = Boolean(navigator.serviceWorker.controller);
      navigator.serviceWorker.addEventListener("controllerchange", () => {
        if (hadInitialSwController) {
          showAppUpdateBanner(`sw-${Date.now()}`, "sw_controllerchange");
        }
      });
      swRegistration = await navigator.serviceWorker.register(trustedWorkerUrl("./sw.js"), {
        scope: "./",
      });
      if (swRegistration.waiting && navigator.serviceWorker.controller) {
        showAppUpdateBanner("sw-waiting", "sw_waiting");
      }
      swRegistration.addEventListener("updatefound", () => {
        const nw = swRegistration.installing;
        if (!nw) return;
        nw.addEventListener("statechange", () => {
          if (nw.state === "installed" && navigator.serviceWorker.controller) {
            showAppUpdateBanner("sw-installed", "sw_installed");
          }
        });
      });
      navigator.serviceWorker.addEventListener("message", (ev) => {
        const msg = ev && ev.data ? ev.data : {};
        if (msg.type === "notification_clicked") {
          focusRelevantBanner(msg.tag || "");
        }
      });
    } catch (err) {
      logEvent("warn", `Service Worker registration skipped: ${err.message || err}`);
    }
  }

  function syncNotificationUI() {
    const btn = $("btn-enable-notifications");
    const statusEl = $("settings-notif-status");
    if (!("Notification" in window)) {
      if (btn) {
        btn.textContent = "Alerts Unsupported";
        btn.disabled = true;
      }
      if (statusEl) statusEl.textContent = "Unsupported";
      return;
    }

    const perm = Notification.permission;
    if (perm === "granted") {
      if (btn) {
        btn.textContent = "Alerts: On";
        btn.disabled = false;
        btn.title = "Desktop alerts enabled (click to send a test notification)";
      }
      if (statusEl) {
        statusEl.textContent = "Enabled";
        statusEl.className = "mono-sm text-ok";
      }
    } else if (perm === "denied") {
      if (btn) {
        btn.textContent = "Alerts: Blocked";
        btn.disabled = true;
        btn.title = "Notifications blocked in browser site settings";
      }
      if (statusEl) {
        statusEl.textContent = "Blocked in browser";
        statusEl.className = "mono-sm text-err";
      }
    } else {
      if (btn) {
        btn.textContent = "Enable Alerts";
        btn.disabled = false;
        btn.title = "Enable OS desktop notifications for incoming requests";
      }
      if (statusEl) {
        statusEl.textContent = "Not enabled";
        statusEl.className = "mono-sm";
      }
    }
  }

  async function showOsNotification(tag, title, body, data) {
    if (!("Notification" in window) || Notification.permission !== "granted") {
      return;
    }
    const opts = {
      body,
      icon: "./icon-192.png",
      badge: "./icon-192.png",
      tag,
      renotify: true,
      requireInteraction: true,
      data: data || null,
    };

    if (swRegistration && typeof swRegistration.showNotification === "function") {
      try {
        await swRegistration.showNotification(title, opts);
        return;
      } catch (_) {}
    }

    try {
      const prev = activeNotifications.get(tag);
      if (prev) {
        try {
          prev.close();
        } catch (_) {}
      }
      const n = new Notification(title, opts);
      n.onclick = () => {
        focusRelevantBanner(tag);
        n.close();
      };
      n.onclose = () => {
        if (activeNotifications.get(tag) === n) {
          activeNotifications.delete(tag);
        }
      };
      activeNotifications.set(tag, n);
    } catch (_) {}
  }

  function closeOsNotification(tag) {
    if (!tag) return;
    const n = activeNotifications.get(tag);
    if (n) {
      activeNotifications.delete(tag);
      try {
        n.close();
      } catch (_) {}
    }
    if (swRegistration && typeof swRegistration.getNotifications === "function") {
      swRegistration
        .getNotifications({ tag })
        .then((list) => list.forEach((item) => item.close()))
        .catch(() => {});
    }
  }

  function closeAllOsNotifications() {
    for (const n of activeNotifications.values()) {
      try {
        n.close();
      } catch (_) {}
    }
    activeNotifications.clear();
    if (swRegistration && typeof swRegistration.getNotifications === "function") {
      swRegistration
        .getNotifications()
        .then((list) => list.forEach((item) => item.close()))
        .catch(() => {});
    }
  }

  function setDetailsOpenProgrammatic(el, wantOpen) {
    if (!el) return;
    const next = Boolean(wantOpen);
    if (el.open === next) return;
    programmaticToggleTargets.set(el, next);
    el.open = next;
  }

  function syncToggleAllSectionsButton() {
    const btn = $("btn-toggle-all-sections");
    if (!btn) return;
    const allOpen = TOP_SECTION_IDS.every((id) => Boolean($(id)?.open));
    btn.setAttribute("aria-expanded", String(allOpen));
    btn.textContent = allOpen ? "Collapse All Sections" : "Expand All Sections";
  }

  function applySectionDefaults() {
    const hasBundle = Boolean(currentBundleInfo);
    const hasKeys = heldKeys.length > 0;
    const defaults = {
      "section-account": !hasBundle || !wsAuthenticated || Boolean(activeEnroll),
      "enroll-form-details": !hasBundle && !activeEnroll,
      "section-keys": hasBundle && !hasKeys,
      "add-key-details": !hasKeys,
      "section-recovery": false,
      "section-hosts": false,
      "section-log": false,
      "manual-bundle-details": false,
    };

    for (const id of ALL_DISCLOSURE_IDS) {
      const el = $(id);
      if (!el) continue;
      const desired = Object.hasOwn(sectionOverrides, id)
        ? Boolean(sectionOverrides[id])
        : Boolean(defaults[id]);
      setDetailsOpenProgrammatic(el, desired);
    }
    syncToggleAllSectionsButton();
  }

  function b64ToUint8Array(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  }

  function uint8ArrayToB64(bytes) {
    let bin = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function sleepMs(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function normalizeHttpUrl(raw) {
    const trimmed = String(raw || "").trim().replace(/\/+$/, "");
    if (!trimmed) return "";
    if (/^https?:\/\//i.test(trimmed)) return trimmed;
    return `https://${trimmed}`;
  }

  function deriveWsFromCoordinatorUrl(raw) {
    const trimmed = String(raw || "").trim().replace(/\/+$/, "");
    if (!trimmed) return "";
    if (/^wss?:\/\//i.test(trimmed)) {
      return trimmed.endsWith("/ws/workstation") ? trimmed : `${trimmed}/ws/workstation`;
    }
    if (/^https:\/\//i.test(trimmed)) {
      return `${trimmed.replace(/^https:\/\//i, "wss://")}/ws/workstation`;
    }
    if (/^http:\/\//i.test(trimmed)) {
      return `${trimmed.replace(/^http:\/\//i, "ws://")}/ws/workstation`;
    }
    return `wss://${trimmed}/ws/workstation`;
  }

  function flashCopyButton(btn, label) {
    if (!btn) return;
    const prev = btn.textContent;
    btn.textContent = label || "Copied!";
    setTimeout(() => {
      btn.textContent = prev;
    }, 1400);
  }

  async function copyToClipboard(text, btn) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      flashCopyButton(btn, "Copied!");
    } catch (err) {
      logEvent("warn", `Clipboard copy failed: ${err.message || err}`);
    }
  }

  async function loadRustClientWasm() {
    const resp = await fetch("./sshcast_wasm.wasm", { cache: "no-cache" });
    if (!resp.ok) {
      throw new Error(`Failed to fetch sshcast_wasm.wasm: HTTP ${resp.status}`);
    }
    const hdrVer = (resp.headers.get("X-Sshcast-Web-Version") || "").trim();
    if (hdrVer) loadedWebVersion = hdrVer;
    const buf = await resp.arrayBuffer();
    const magic = new Uint8Array(buf, 0, 4);
    if (
      magic.length < 4 ||
      magic[0] !== 0x00 ||
      magic[1] !== 0x61 ||
      magic[2] !== 0x73 ||
      magic[3] !== 0x6d
    ) {
      throw new Error("Invalid WebAssembly magic header in sshcast_wasm.wasm");
    }
    const { instance } = await WebAssembly.instantiate(buf, {});
    const ex = instance.exports;
    if (
      typeof ex.sshcast_wasm_alloc !== "function" ||
      typeof ex.sshcast_wasm_call !== "function"
    ) {
      throw new Error("sshcast_wasm.wasm is missing sshcast-client FFI exports");
    }
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    return {
      type: "rust-wasm (sshcast-client)",
      call(reqObj) {
        const reqBytes = encoder.encode(JSON.stringify(reqObj));
        const ptr = ex.sshcast_wasm_alloc(reqBytes.length);
        new Uint8Array(ex.memory.buffer, ptr, reqBytes.length).set(reqBytes);
        const resLen = ex.sshcast_wasm_call(ptr, reqBytes.length);
        ex.sshcast_wasm_free(ptr, reqBytes.length);
        const resPtr = ex.sshcast_wasm_result_ptr();
        const resBytes = new Uint8Array(ex.memory.buffer, resPtr, resLen);
        const parsed = JSON.parse(decoder.decode(resBytes));
        resBytes.fill(0);
        return parsed;
      },
    };
  }

  async function deriveScryptKeyAsync(passphrase, saltB64, logN, r, p) {
    if (typeof Worker === "undefined") {
      return wasmEngine.call({
        op: "derive_scrypt_key",
        passphrase,
        salt_b64: saltB64,
        log_n: logN,
        r,
        p,
      });
    }
    const worker = new Worker(trustedWorkerUrl("./scrypt_worker.js"));
    try {
      return await new Promise((resolve, reject) => {
        worker.onmessage = (ev) => {
          resolve(ev.data || { ok: false, error: "Empty scrypt worker response" });
        };
        worker.onerror = (ev) => {
          reject(new Error(ev.message || "scrypt Web Worker failed"));
        };
        worker.postMessage({
          wasmUrl: new URL("./sshcast_wasm.wasm", window.location.href).href,
          passphrase,
          salt_b64: saltB64,
          log_n: logN,
          r,
          p,
        });
      });
    } finally {
      worker.terminate();
    }
  }

  async function initWasm() {
    const badge = $("wasm-engine-badge");
    const settingsWasm = $("settings-wasm-status");
    try {
      if (badge) {
        badge.textContent = "Loading WASM Engine...";
        badge.className = "badge badge-neutral";
      }
      if (settingsWasm) {
        settingsWasm.textContent = "Loading...";
        settingsWasm.className = "mono-sm";
      }
      const eng = await loadRustClientWasm();
      wasmEngine = eng;
      if (badge) {
        badge.textContent = `Engine: ${eng.type}`;
        badge.className = "badge badge-ok hidden";
      }
      if (settingsWasm) {
        settingsWasm.textContent = eng.type;
        settingsWasm.className = "mono-sm text-ok";
      }
      logEvent("info", `Initialized WebAssembly engine: ${eng.type}`);
      const restored = await restoreSavedState();
      await bootstrapDiscovery();
      applySectionDefaults();
      if (restored && restored.shouldConnect && !pausedByOtherTab) {
        if (currentOperatorUrl() && certNeedsRenewal(currentBundleInfo)) {
          await maybeRenewUserCert(false);
        }
        connectWebSocket();
      }
    } catch (err) {
      if (badge) {
        badge.textContent = "WASM Load Failed";
        badge.className = "badge badge-err";
      }
      if (settingsWasm) {
        settingsWasm.textContent = "Load Failed";
        settingsWasm.className = "mono-sm text-err";
      }
      logEvent("error", `Failed to load WASM engine: ${err.message || err}`);
    }
  }

  function defaultWsUrlFromLocation() {
    if (window.location.protocol === "https:") {
      return `wss://${window.location.host}/ws/workstation`;
    }
    if (window.location.protocol === "http:") {
      return `ws://${window.location.host}/ws/workstation`;
    }
    return "";
  }

  async function fetchCoordinators(domain) {
    const url = domain
      ? `./coordinators?domain=${encodeURIComponent(domain)}`
      : "./coordinators";
    const resp = await fetch(url, { cache: "no-cache" });
    if (!resp.ok) {
      throw new Error(`Discovery failed (HTTP ${resp.status})`);
    }
    return resp.json();
  }

  async function bootstrapDiscovery() {
    try {
      const savedDomain = $("enroll-domain-input").value.trim();
      const bundleDomain =
        currentBundleInfo &&
        Array.isArray(currentBundleInfo.dns_domains) &&
        currentBundleInfo.dns_domains.length > 0
          ? currentBundleInfo.dns_domains[0]
          : "";
      let data = await fetchCoordinators(bundleDomain || savedDomain || "");
      if (data && data.default_domain) {
        discoveredDefaultDomain = data.default_domain;
      }
      if (
        (!data || (!data.operator_url && (!Array.isArray(data.servers) || data.servers.length === 0))) &&
        !savedDomain
      ) {
        data = await fetchCoordinators(DEFAULT_SWARM_DOMAIN);
      }
      if (data) {
        if (data.operator_url && !discoveredOperatorUrl) {
          discoveredOperatorUrl = normalizeHttpUrl(data.operator_url);
        }
        if (Array.isArray(data.servers) && data.servers.length > 0 && discoveredServers.length === 0) {
          discoveredServers = data.servers;
        }
      }
      if (!$("enroll-domain-input").value.trim()) {
        $("enroll-domain-input").value =
          discoveredDefaultDomain || (data && data.domain) || DEFAULT_SWARM_DOMAIN;
      }
      if (discoveredOperatorUrl) {
        $("enroll-operator-input").placeholder = discoveredOperatorUrl;
      }
      if (!$("ws-url-input").value.trim()) {
        const locWs = defaultWsUrlFromLocation();
        const discWs =
          discoveredServers.length > 0 ? deriveWsFromCoordinatorUrl(discoveredServers[0]) : "";
        if (locWs || discWs) {
          $("ws-url-input").value = locWs || discWs;
        }
      }
      updateIdentityUI();
    } catch (_) {
      if (!$("enroll-domain-input").value.trim()) {
        $("enroll-domain-input").value = DEFAULT_SWARM_DOMAIN;
      }
    }
  }

  function currentOperatorUrl() {
    const explicit = normalizeHttpUrl($("enroll-operator-input").value);
    return explicit || discoveredOperatorUrl || "";
  }

  async function resolveOperatorAndServersForEnroll() {
    const explicitOp = normalizeHttpUrl($("enroll-operator-input").value);
    const domain = $("enroll-domain-input").value.trim() || discoveredDefaultDomain || DEFAULT_SWARM_DOMAIN;
    let opUrl = explicitOp || discoveredOperatorUrl;
    let servers = domain ? [domain] : discoveredServers.slice();

    if (!opUrl && domain) {
      const data = await fetchCoordinators(domain);
      if (data && data.operator_url) {
        opUrl = normalizeHttpUrl(data.operator_url);
        discoveredOperatorUrl = opUrl;
      }
      if (data && Array.isArray(data.servers) && data.servers.length > 0) {
        discoveredServers = data.servers;
      }
    }
    if (!opUrl) {
      throw new Error(
        `Could not discover Operator URL via _sshcast.${domain} DNS TXT; enter an Operator URL override.`
      );
    }
    if (servers.length === 0) {
      servers = [DEFAULT_SWARM_DOMAIN];
    }
    return { operatorUrl: opUrl, servers };
  }

  function updateStorageStatusUI() {
    const status = vaultStore.getStatus();
    const headerBadge = $("storage-status-badge");
    const detailBadge = $("persistence-detail-badge");
    const settingsStatus = $("settings-storage-status");
    const select = $("persistence-mode-select");
    const help = $("persistence-help-text");

    if (!status.available) {
      if (select) {
        select.value = "memory";
        select.disabled = true;
      }
      if (headerBadge) {
        headerBadge.textContent = "Vault: Unavailable";
        headerBadge.className = "badge badge-warn";
      }
      if (detailBadge) {
        detailBadge.textContent = "Memory Only (Insecure Context)";
        detailBadge.className = "badge badge-warn";
      }
      if (settingsStatus) {
        settingsStatus.textContent = "Unavailable (Memory Only)";
        settingsStatus.className = "mono-sm text-warn";
      }
      if (help) {
        help.textContent = `${status.reason}. Secrets stay in WASM memory only and clear on reload.`;
      }
      return;
    }

    if (select) {
      select.disabled = false;
      select.value = status.mode;
    }

    const savedTime = status.lastSavedAtMs
      ? new Date(status.lastSavedAtMs).toLocaleTimeString()
      : "";

    if (status.mode === "persistent") {
      if (headerBadge) {
        headerBadge.textContent = savedTime ? "Vault: Encrypted" : "Vault: Ready";
        headerBadge.className = savedTime ? "badge badge-ok hidden" : "badge badge-neutral hidden";
      }
      if (detailBadge) {
        detailBadge.textContent = savedTime
          ? `Encrypted (Saved ${savedTime})`
          : "Encrypted IndexedDB";
        detailBadge.className = savedTime ? "badge badge-ok" : "badge badge-neutral";
      }
      if (settingsStatus) {
        settingsStatus.textContent = savedTime ? `Encrypted (${savedTime})` : "Encrypted IndexedDB";
        settingsStatus.className = savedTime ? "mono-sm text-ok" : "mono-sm";
      }
      if (help) {
        help.textContent =
          "Encrypted with AES-256-GCM using a non-extractable WebCrypto key stored in IndexedDB. Survives reloads and browser restarts.";
      }
    } else if (status.mode === "tab") {
      if (headerBadge) {
        headerBadge.textContent = "Vault: Tab-Only";
        headerBadge.className = "badge badge-warn";
      }
      if (detailBadge) {
        detailBadge.textContent = savedTime
          ? `Tab-Only (Saved ${savedTime})`
          : "Tab-Only AES-GCM";
        detailBadge.className = "badge badge-warn";
      }
      if (settingsStatus) {
        settingsStatus.textContent = savedTime ? `Tab-Only (${savedTime})` : "Tab-Only AES-GCM";
        settingsStatus.className = "mono-sm text-warn";
      }
      if (help) {
        help.textContent =
          "Double-encrypted in sessionStorage. Survives F5 reloads in this tab and wipes automatically when the tab closes.";
      }
    } else {
      if (headerBadge) {
        headerBadge.textContent = "Vault: Ephemeral";
        headerBadge.className = "badge badge-neutral";
      }
      if (detailBadge) {
        detailBadge.textContent = "Memory Only";
        detailBadge.className = "badge badge-neutral";
      }
      if (settingsStatus) {
        settingsStatus.textContent = "Memory Only (Ephemeral)";
        settingsStatus.className = "mono-sm";
      }
      if (help) {
        help.textContent =
          "Persistence disabled. Identity, keys, and settings stay in WASM memory only and wipe on reload.";
      }
    }
  }

  function hasMeaningfulState() {
    if (currentBundleInfo || heldKeys.length > 0 || approvalPolicies.length > 0) {
      return true;
    }
    if (wasmEngine) {
      const id = wasmEngine.call({ op: "get_identity_status" });
      if (id && (id.has_bundle || id.has_user_root_key)) {
        return true;
      }
    }
    return Boolean($("enroll-operator-input").value.trim());
  }

  function buildPersistSnapshot() {
    const exported = wasmEngine
      ? wasmEngine.call({ op: "export_workstation_state" })
      : { ok: false };
    const now = Date.now();
    return {
      version: 1,
      savedAtMs: now,
      wasm: exported.ok && exported.state ? exported.state : { schema_version: 1, ssh_keys_pem: [] },
      connection: {
        wsUrl: $("ws-url-input").value.trim(),
        wantConnected: Boolean(wantConnected),
        operatorUrlOverride: $("enroll-operator-input").value.trim(),
        discoveredOperatorUrl,
        swarmDomain: $("enroll-domain-input").value.trim(),
        workstationName: $("enroll-node-input").value.trim(),
      },
      preferences: {
        forceActive: $("force-active-chk").checked,
        reportPresence: $("report-presence-chk").checked,
        enablePairingPoll: $("enable-pairing-poll-chk").checked,
        soundAlert: $("sound-alert-chk").checked,
        genKeyComment: $("gen-key-comment-input").value.trim(),
        manualDetailsOpen: Boolean($("manual-bundle-details").open),
        sectionOverrides: { ...sectionOverrides },
      },
      policies: {
        userId: currentBundleInfo ? currentBundleInfo.user_id : "",
        items: approvalPolicies
          .filter((p) => p.expiresAtMs > now)
          .map((p) => ({
            id: p.id,
            host: p.host,
            tool: p.tool,
            expiresAtMs: p.expiresAtMs,
          })),
      },
    };
  }

  function persistSnapshotNow() {
    if (!wasmEngine || isRestoringState || pausedByOtherTab) {
      return Promise.resolve();
    }
    if (!vaultStore.isAvailable() || vaultStore.getMode() === "memory") {
      updateStorageStatusUI();
      return Promise.resolve();
    }
    const snap = buildPersistSnapshot();
    return vaultStore
      .save(snap)
      .then(() => {
        updateStorageStatusUI();
      })
      .catch((err) => {
        logEvent("warn", `Failed to persist encrypted browser vault: ${err.message || err}`);
      });
  }

  function schedulePersistState(immediate) {
    if (!wasmEngine || isRestoringState || pausedByOtherTab) return;
    if (persistDebounceTimer) {
      clearTimeout(persistDebounceTimer);
      persistDebounceTimer = null;
    }
    if (!vaultStore.isAvailable() || vaultStore.getMode() === "memory") {
      updateStorageStatusUI();
      return;
    }
    if (immediate) {
      persistSnapshotNow();
      return;
    }
    persistDebounceTimer = setTimeout(() => {
      persistDebounceTimer = null;
      persistSnapshotNow();
    }, 150);
  }

  function broadcastClaimActive() {
    if (
      !syncChannel ||
      vaultStore.getMode() !== "persistent" ||
      !currentBundleInfo ||
      !currentBundleInfo.node_id
    ) {
      return;
    }
    try {
      syncChannel.postMessage({
        type: "claim_active",
        sender: tabInstanceId,
        nodeId: currentBundleInfo.node_id,
        userId: currentBundleInfo.user_id,
      });
    } catch (_) {}
  }

  async function restoreSavedState() {
    isRestoringState = true;
    let shouldConnect = false;
    let migratedLegacy = false;
    try {
      const defaultWs = defaultWsUrlFromLocation();
      if (defaultWs && !$("ws-url-input").value) {
        $("ws-url-input").value = defaultWs;
      }
      updateStorageStatusUI();

      const loaded = await vaultStore.load();
      if (!loaded.ok) {
        if (loaded.corrupted) {
          logEvent(
            "warn",
            `Cleared unreadable encrypted browser vault: ${loaded.error || "decryption failed"}`
          );
        }
        updateStorageStatusUI();
        updateIdentityUI();
        return { shouldConnect: false };
      }

      if (loaded.legacy && loaded.legacy.bundle) {
        if (loaded.legacy.wsUrl) {
          $("ws-url-input").value = loaded.legacy.wsUrl;
        }
        $("bundle-input").value = loaded.legacy.bundle;
        if (applyBundle(loaded.legacy.bundle, false)) {
          wantConnected = true;
          shouldConnect = true;
          migratedLegacy = true;
        }
      } else if (!loaded.state) {
        updateStorageStatusUI();
        updateIdentityUI();
      } else {
        const st = loaded.state;
        const prefs = st.preferences || {};
        if (typeof prefs.forceActive === "boolean") {
          $("force-active-chk").checked = prefs.forceActive;
        }
        if (typeof prefs.reportPresence === "boolean") {
          $("report-presence-chk").checked = prefs.reportPresence;
        }
        if (typeof prefs.enablePairingPoll === "boolean") {
          $("enable-pairing-poll-chk").checked = prefs.enablePairingPoll;
        }
        if (typeof prefs.soundAlert === "boolean") {
          $("sound-alert-chk").checked = prefs.soundAlert;
        }
        if (typeof prefs.genKeyComment === "string" && prefs.genKeyComment.trim()) {
          $("gen-key-comment-input").value = prefs.genKeyComment.trim();
        }
        sectionOverrides = {};
        if (prefs.sectionOverrides && typeof prefs.sectionOverrides === "object") {
          for (const id of ALL_DISCLOSURE_IDS) {
            if (typeof prefs.sectionOverrides[id] === "boolean") {
              sectionOverrides[id] = prefs.sectionOverrides[id];
            }
          }
        }
        if (
          typeof prefs.manualDetailsOpen === "boolean" &&
          !Object.hasOwn(sectionOverrides, "manual-bundle-details")
        ) {
          sectionOverrides["manual-bundle-details"] = prefs.manualDetailsOpen;
        }

        const conn = st.connection || {};
        if (typeof conn.wsUrl === "string" && conn.wsUrl.trim()) {
          $("ws-url-input").value = conn.wsUrl.trim();
        }
        if (typeof conn.operatorUrlOverride === "string") {
          $("enroll-operator-input").value = conn.operatorUrlOverride;
        }
        if (typeof conn.discoveredOperatorUrl === "string" && conn.discoveredOperatorUrl.trim()) {
          discoveredOperatorUrl = normalizeHttpUrl(conn.discoveredOperatorUrl);
          if (discoveredOperatorUrl) {
            $("enroll-operator-input").placeholder = discoveredOperatorUrl;
          }
        }
        if (typeof conn.swarmDomain === "string" && conn.swarmDomain.trim()) {
          $("enroll-domain-input").value = conn.swarmDomain.trim();
        }
        if (typeof conn.workstationName === "string" && conn.workstationName.trim()) {
          $("enroll-node-input").value = conn.workstationName.trim();
        }
        wantConnected = Boolean(conn.wantConnected);

        const imp = wasmEngine.call({
          op: "import_workstation_state",
          state: st.wasm || {},
          now_unix_sec: Math.floor(Date.now() / 1000),
        });
        if (!imp.ok) {
          logEvent("error", `Failed to restore encrypted workstation vault: ${imp.error || "invalid state"}`);
          await vaultStore.clearVaultOnly();
          updateStorageStatusUI();
          updateIdentityUI();
          return { shouldConnect: false };
        }

        if (Array.isArray(imp.key_errors)) {
          for (const kErr of imp.key_errors) {
            logEvent("warn", `Skipped unreadable saved SSH key (${kErr})`);
          }
        }

        // Restore SSH agent keys into WASM BEFORE connecting WebSocket so initial Status advertises them.
        refreshKeysUI();

        if (imp.has_bundle && imp.bundle) {
          currentBundleInfo = imp.bundle;
          $("bundle-input").value = imp.bundle.bundle_str || "";
          updateBundleStatusText();
          if (!$("ws-url-input").value.trim()) {
            $("ws-url-input").value = defaultWsUrlFromLocation() || imp.bundle.ws_url || "";
          }
          shouldConnect = wantConnected;
        } else {
          currentBundleInfo = null;
          wantConnected = false;
        }
        if (imp.bundle_upgraded) {
          migratedLegacy = true;
        }

        const now = Date.now();
        const savedPolicies = st.policies || {};
        if (
          currentBundleInfo &&
          savedPolicies.userId &&
          savedPolicies.userId === currentBundleInfo.user_id &&
          Array.isArray(savedPolicies.items)
        ) {
          approvalPolicies = savedPolicies.items
            .filter(
              (p) =>
                p &&
                typeof p.host === "string" &&
                typeof p.tool === "string" &&
                Number.isFinite(p.expiresAtMs) &&
                p.expiresAtMs > now
            )
            .map((p) => ({
              id: typeof p.id === "string" ? p.id : `${now}-${Math.random().toString(36).slice(2, 7)}`,
              host: p.host,
              tool: p.tool,
              expiresAtMs: Math.min(p.expiresAtMs, now + MAX_POLICY_TTL_MS),
            }));
        } else {
          approvalPolicies = [];
        }
        renderPoliciesUI();
        updateIdentityUI();
        updateStorageStatusUI();

        const nodeLabel = currentBundleInfo ? currentBundleInfo.node_id : "(none)";
        logEvent(
          "ok",
          `Restored workstation state from encrypted ${loaded.source} vault (node="${nodeLabel}", root key: ${imp.has_user_root_key ? "loaded" : "none"}, ${heldKeys.length} SSH key(s), ${approvalPolicies.length} active policy rule(s)).`
        );
      }
    } catch (err) {
      logEvent("warn", `Failed to restore saved vault: ${err.message || err}`);
      return { shouldConnect: false };
    } finally {
      isRestoringState = false;
    }

    if (migratedLegacy && currentBundleInfo) {
      await persistSnapshotNow();
      vaultStore.clearLegacyKeys();
      updateStorageStatusUI();
      logEvent("ok", "Migrated saved workstation bundle into encrypted v0.3.0 E2EE browser vault.");
    }
    return { shouldConnect };
  }

  function certNeedsRenewal(info) {
    if (!info || !info.has_user_cert) return false;
    if (info.user_cert_expired) return true;
    const exp = Number(info.cert_expires_at_unix_sec || 0);
    if (!exp) return false;
    const nowSec = Math.floor(Date.now() / 1000);
    if (nowSec >= exp) return true;
    const iss = Number(info.cert_issued_at_unix_sec || 0);
    const total = Math.max(0, exp - iss);
    const half = Math.floor(total / 2);
    const threshold = total >= 7200 ? Math.max(half, 3600) : half;
    return (exp - nowSec) <= threshold;
  }

  async function maybeRenewUserCert(force) {
    const opUrl = currentOperatorUrl();
    if (!wasmEngine || !currentBundleInfo || !opUrl || certRenewInFlight) {
      return false;
    }
    if (!force && !certNeedsRenewal(currentBundleInfo)) {
      return false;
    }
    certRenewInFlight = true;
    try {
      const authRes = wasmEngine.call({
        op: "build_renew_node_auth",
        now_unix_ms: Date.now(),
        nonce_b64: randomBytesB64(16),
      });
      if (!authRes.ok || !authRes.node_auth_proto_b64) {
        logEvent("warn", `Could not build cert renewal auth: ${authRes.error || "unknown"}`);
        return false;
      }
      const url = `${opUrl}/api/v1/renew`;
      const resp = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ node_auth_proto_b64: authRes.node_auth_proto_b64 }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok || !data.ok || !data.cert_token) {
        logEvent("warn", `Operator cert renewal rejected (${resp.status}): ${data.error || "unknown"}`);
        return false;
      }
      const nowSec = Math.floor(Date.now() / 1000);
      const upd = wasmEngine.call({
        op: "update_user_cert",
        cert_token: data.cert_token,
        now_unix_sec: nowSec,
      });
      if (!upd.ok) {
        logEvent("error", `Renewed cert rejected by WASM verifier: ${upd.error}`);
        return false;
      }
      currentBundleInfo.has_user_cert = true;
      currentBundleInfo.user_cert_expired = false;
      currentBundleInfo.cert_issued_at_unix_sec = upd.cert_issued_at_unix_sec;
      currentBundleInfo.cert_expires_at_unix_sec = upd.cert_expires_at_unix_sec;
      if (upd.updated_bundle_str) {
        currentBundleInfo.bundle_str = upd.updated_bundle_str;
        $("bundle-input").value = upd.updated_bundle_str;
      }
      schedulePersistState(true);
      updateBundleStatusText();
      logEvent("ok", `Renewed short-lived UserCert from ${opUrl}`);
      return true;
    } catch (err) {
      logEvent("warn", `Cert renewal request failed: ${err.message || err}`);
      return false;
    } finally {
      certRenewInFlight = false;
    }
  }

  function updateBundleStatusText() {
    if (!currentBundleInfo) {
      $("bundle-status").textContent = "";
      $("bundle-status").className = "status-text";
      return;
    }
    const res = currentBundleInfo;
    const certNote = res.has_user_cert
      ? res.user_cert_expired
        ? " [Operator-Cert Expired — renewing...]"
        : " [Operator-Certified]"
      : "";
    $("bundle-status").textContent = `Verified CLIENT grant: node="${res.node_id}" user="${res.user_id}"${certNote}`;
    $("bundle-status").className = res.user_cert_expired ? "status-text text-warn" : "status-text text-ok";
  }

  function updateQuickConnButtons() {
    const connBtn = $("btn-quick-connect");
    const discBtn = $("btn-quick-disconnect");
    if (!connBtn || !discBtn) return;
    if (!currentBundleInfo) {
      connBtn.classList.add("hidden");
      discBtn.classList.add("hidden");
      return;
    }
    const activeConn = Boolean(
      wsConnected ||
        (keepaliveScheduler && keepaliveScheduler.has("ws_reconnect")) ||
        (ws && ws.readyState === WebSocket.CONNECTING)
    );
    if (activeConn) {
      connBtn.classList.add("hidden");
      discBtn.classList.remove("hidden");
    } else {
      connBtn.textContent = pausedByOtherTab ? "Take Over Connection" : "Connect";
      connBtn.classList.remove("hidden");
      discBtn.classList.add("hidden");
    }
  }

  function applyLoadedBundleResult(res, connectAfter) {
    const previousUserId = currentBundleInfo ? currentBundleInfo.user_id : "";
    currentBundleInfo = res;
    if (previousUserId && res.user_id && previousUserId !== res.user_id) {
      approvalPolicies = [];
      renderPoliciesUI();
    }
    if (res.operator_url) {
      const normOp = normalizeHttpUrl(res.operator_url);
      if (normOp) {
        discoveredOperatorUrl = normOp;
        if (!$("enroll-operator-input").value.trim()) {
          $("enroll-operator-input").placeholder = normOp;
        }
      }
    }
    const cleanBundle = res.bundle_str || $("bundle-input").value.trim();
    $("bundle-input").value = cleanBundle;
    updateBundleStatusText();

    const currentWsInput = $("ws-url-input").value.trim();
    const locWs = defaultWsUrlFromLocation();
    if (!currentWsInput) {
      $("ws-url-input").value = locWs || res.ws_url || "";
    }

    if (Array.isArray(res.dns_domains) && res.dns_domains.length > 0) {
      const dom = res.dns_domains[0];
      fetchCoordinators(dom)
        .then(async (data) => {
          let changed = false;
          if (data && data.operator_url) {
            const normOp = normalizeHttpUrl(data.operator_url);
            if (normOp && normOp !== discoveredOperatorUrl) {
              discoveredOperatorUrl = normOp;
              changed = true;
            }
            $("enroll-operator-input").placeholder = discoveredOperatorUrl;
          }
          if (data && Array.isArray(data.servers) && data.servers.length > 0) {
            discoveredServers = data.servers;
            if (!res.ws_url) {
              const wsUrl = deriveWsFromCoordinatorUrl(data.servers[0]);
              logEvent(
                "info",
                `Resolved _sshcast.${dom} TXT coordinators: ${data.servers.join(", ")}`
              );
              if (!$("ws-url-input").value.trim()) {
                $("ws-url-input").value = wsUrl;
                changed = true;
              }
            }
          }
          updateIdentityUI();
          if (changed) {
            schedulePersistState(true);
          }
          if (currentOperatorUrl() && certNeedsRenewal(currentBundleInfo)) {
            await maybeRenewUserCert(false);
          }
        })
        .catch(() => {});
    } else if (currentOperatorUrl() && certNeedsRenewal(currentBundleInfo)) {
      maybeRenewUserCert(false);
    }

    if (connectAfter) {
      wantConnected = true;
      pausedByOtherTab = false;
    }
    schedulePersistState(true);

    logEvent(
      "info",
      `Loaded enrollment bundle for node="${res.node_id}" (${res.user_id})`
    );
    updateIdentityUI();
    if (connectAfter) {
      connectWebSocket();
    }
  }

  function applyBundle(bundleStr, connectAfter) {
    if (!wasmEngine) {
      logEvent("error", "WASM engine is not ready yet.");
      return false;
    }
    const trimmed = (bundleStr || "").trim();
    if (!trimmed) {
      logEvent(
        "warn",
        "Please sign in with GitHub or paste a valid sc2_... (or legacy sc1_...) client enrollment bundle."
      );
      return false;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    const res = wasmEngine.call({
      op: "set_bundle",
      bundle_str: trimmed,
      now_unix_sec: nowSec,
    });
    if (!res.ok) {
      $("bundle-status").textContent = res.error || "Invalid bundle";
      $("bundle-status").className = "status-text text-err";
      logEvent("error", res.error || "Invalid enrollment bundle");
      return false;
    }
    applyLoadedBundleResult(res, connectAfter);
    return true;
  }

  function updateIdentityUI() {
    if (!wasmEngine) return;
    const status = wasmEngine.call({ op: "get_identity_status" });
    if (!status.ok) return;

    const hasBundle = Boolean(status.has_bundle);
    const hasRk = Boolean(status.has_user_root_key);
    const hasKeys = heldKeys.length > 0;
    const opUrl = currentOperatorUrl();
    const persistMode = vaultStore.getMode();
    const canPersist = vaultStore.isAvailable() && persistMode !== "memory";

    const badge = $("root-key-badge");
    const summaryHint = $("account-summary-hint");
    const summaryBox = $("identity-summary-box");
    const signOutRow = $("sign-out-row");
    const signOutBtn = $("btn-sign-out");

    if (hasBundle || hasRk) {
      summaryBox.classList.remove("hidden");
      $("id-user-id").textContent = status.user_id || "-";
      $("id-user-pubkey").textContent = formatShortPubkey(status.user_pubkey_token) || "-";
      $("id-user-pubkey").title = status.user_pubkey_token || "";
      $("id-node-id").textContent = status.node_id || "(not enrolled)";
      if (summaryHint) {
        summaryHint.textContent = `${status.node_id || "(not enrolled)"} • ${status.user_id || ""}`;
      }
      let rkStateLabel = "Loaded in WASM Memory (Ephemeral — clears on reload)";
      if (canPersist && persistMode === "persistent") {
        rkStateLabel = "Loaded (Encrypted in IndexedDB)";
      } else if (canPersist && persistMode === "tab") {
        rkStateLabel = "Loaded (Tab-Only Encrypted Storage)";
      }
      $("id-root-key-state").textContent = hasRk
        ? rkStateLabel
        : "Not Loaded (Node-Only Mode)";
      if (hasRk) {
        badge.textContent = canPersist ? "Root Key Loaded" : "Root Key in Memory";
        badge.className = "badge badge-ok";
      } else {
        badge.textContent = "Node-Only Mode";
        badge.className = "badge badge-warn";
      }
    } else {
      summaryBox.classList.add("hidden");
      if (summaryHint) {
        summaryHint.textContent = "Not signed in";
      }
      badge.textContent = "Not Signed In";
      badge.className = "badge badge-neutral";
    }
    const showSignOut = Boolean(hasBundle || hasRk || hasKeys);
    if (signOutRow) signOutRow.classList.toggle("hidden", !showSignOut);
    signOutBtn.classList.toggle("hidden", !showSignOut);
    const deleteAccountBtn = $("btn-delete-account");
    if (deleteAccountBtn) {
      const showDelete = Boolean(hasRk && hasBundle);
      deleteAccountBtn.classList.toggle("hidden", !showDelete);
      deleteAccountBtn.disabled = !showDelete || !opUrl;
      deleteAccountBtn.title = !opUrl
        ? "Configure an Operator URL to delete your account."
        : "Permanently delete your account on the Operator and wipe local browser data.";
    }
    updateQuickConnButtons();
    applySectionDefaults();

    $("btn-export-root-key").disabled = !hasRk;
    $("btn-mint-bundle").disabled = !hasRk;
    $("root-key-required-hint").classList.toggle("hidden", hasRk);

    const canManageVault = Boolean(hasRk && hasBundle && opUrl);
    $("btn-set-vault").disabled = !canManageVault;
    $("btn-remove-vault").disabled = !canManageVault;
    if (!hasRk || !hasBundle) {
      $("vault-badge").textContent = "Unavailable";
      $("vault-badge").className = "badge badge-neutral";
      $("vault-status-text").textContent = hasRk
        ? "Enroll or load a client bundle to manage the Operator recovery vault."
        : "Requires a User Root key in WASM memory.";
    } else if (!opUrl) {
      $("vault-badge").textContent = "No Operator URL";
      $("vault-badge").className = "badge badge-warn";
      $("vault-status-text").textContent = "Configure an Operator URL to query or update the recovery vault.";
    }

    updateMintIncludeRootKeyState();
    syncPairingApproverListener(status, opUrl);
    if (canManageVault) {
      refreshRecoveryVaultStatus();
    }
  }

  function updateMintIncludeRootKeyState() {
    const role = $("mint-role-select").value;
    const chk = $("mint-include-rk-chk");
    const isClient = role === "CLIENT";
    chk.disabled = !isClient;
    if (!isClient) {
      chk.checked = false;
    }
  }

  async function postOperatorJson(opUrl, path, payload, bearerToken, signal) {
    const url = `${opUrl.replace(/\/+$/, "")}${path}`;
    const headers = { "Content-Type": "application/json" };
    if (bearerToken) {
      headers.Authorization = `Bearer ${bearerToken}`;
    }
    const resp = await fetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      signal,
    });
    const data = await resp.json().catch(() => ({}));
    return { status: resp.status, ok: resp.ok, data };
  }

  // =========================================================================
  // GitHub OAuth Signup / Pairing / Recovery Unlock / Lost-Key Reset
  // =========================================================================

  function closeEnrollPopup() {
    if (activeEnroll && activeEnroll.popup) {
      try {
        if (!activeEnroll.popup.closed) {
          activeEnroll.popup.close();
        }
      } catch (_) {}
      activeEnroll.popup = null;
    }
  }

  function clearActiveEnrollState() {
    if (!activeEnroll) return;
    if (activeEnroll.pollTimer) {
      clearTimeout(activeEnroll.pollTimer);
      activeEnroll.pollTimer = null;
    }
    closeEnrollPopup();
    activeEnroll = null;
  }

  function setEnrollProgressUI(visible, text, authUrl, levelClass) {
    const box = $("enroll-progress-box");
    const txt = $("enroll-progress-text");
    const link = $("enroll-auth-link");
    box.classList.toggle("hidden", !visible);
    txt.textContent = text || "";
    txt.className = levelClass ? `status-text ${levelClass}` : "status-text";
    if (authUrl) {
      link.href = authUrl;
      link.classList.remove("hidden");
    } else {
      link.href = "#";
      link.classList.add("hidden");
    }
  }

  function hidePairingRequiredUI() {
    $("pairing-required-box").classList.add("hidden");
    $("unlock-vault-section").classList.add("hidden");
    $("unlock-passphrase-input").value = "";
    $("unlock-vault-status").textContent = "";
  }

  function showPairingRequiredUI(info, sasCode) {
    const box = $("pairing-required-box");
    const isNewPairingId =
      !activeEnroll ||
      !activeEnroll.pairingInfo ||
      activeEnroll.pairingInfo.pairing_id !== info.pairing_id;

    if (activeEnroll) {
      activeEnroll.pairingInfo = info;
    }

    const shortPub = formatShortPubkey(info.existing_user_pubkey);
    const acctLabel = info.github_login
      ? `@${info.github_login} (${shortPub})`
      : shortPub;
    $("pairing-account-info").textContent = `Account: ${acctLabel}`;
    $("pairing-account-info").title = info.existing_user_pubkey || "";
    $("pairing-sas-code").textContent = sasCode || "---";

    const hasVault = Boolean(info.has_recovery_vault && info.recovery_vault);
    $("unlock-vault-section").classList.toggle("hidden", !hasVault);
    if (isNewPairingId) {
      $("unlock-passphrase-input").value = "";
      $("unlock-vault-status").textContent = "";
    }
    box.classList.remove("hidden");
    setDetailsOpenProgrammatic($("section-account"), true);
  }

  async function cancelActiveEnrollment(reasonMsg) {
    const cur = activeEnroll;
    if (!cur) return;
    clearActiveEnrollState();
    hidePairingRequiredUI();
    $("btn-github-login").disabled = false;
    if (wasmEngine) {
      wasmEngine.call({ op: "cancel_pending_enrollment" });
    }
    try {
      await postOperatorJson(
        cur.operatorUrl,
        "/api/v1/enroll/cancel",
        { state: cur.state },
        cur.pollToken
      );
    } catch (_) {}
    if (reasonMsg) {
      setEnrollProgressUI(true, reasonMsg, "", "text-warn");
      logEvent("warn", reasonMsg);
    } else {
      setEnrollProgressUI(false, "", "", "");
    }
  }

  async function startGitHubLogin() {
    if (!wasmEngine) {
      logEvent("error", "WASM engine is not ready yet.");
      return;
    }

    // Open the OAuth popup synchronously in the user click gesture before any await
    // so Safari/Firefox popup blockers allow it.
    let popup = null;
    try {
      popup = window.open("", "sshcast_github_oauth", "popup,width=640,height=760");
    } catch (_) {
      popup = null;
    }

    if (activeEnroll) {
      await cancelActiveEnrollment("");
    }

    hidePairingRequiredUI();
    $("btn-github-login").disabled = true;
    setDetailsOpenProgrammatic($("section-account"), true);
    setEnrollProgressUI(true, "Discovering operator and initializing enrollment...", "", "");

    try {
      const { operatorUrl, servers } = await resolveOperatorAndServersForEnroll();
      const nodeName = $("enroll-node-input").value.trim() || "browser-workstation";

      const beginRes = wasmEngine.call({
        op: "begin_github_enrollment",
        servers,
        operator_url: operatorUrl,
        node_name: nodeName,
        candidate_user_seed_b64: randomBytesB64(48),
        node_seed_b64: randomBytesB64(48),
        eph_secret_b64: randomBytesB64(64),
      });
      if (!beginRes.ok || !beginRes.start_body) {
        throw new Error(beginRes.error || "Failed to initialize enrollment keys in WASM");
      }

      const startResp = await postOperatorJson(
        operatorUrl,
        "/api/v1/enroll/start",
        beginRes.start_body,
        null
      );
      if (!startResp.ok || !startResp.data.ok || !startResp.data.auth_url) {
        throw new Error(
          startResp.data.error || `Operator /api/v1/enroll/start failed (HTTP ${startResp.status})`
        );
      }

      const { state, poll_token: pollToken, auth_url: authUrl } = startResp.data;
      const myToken = ++enrollSeq;
      activeEnroll = {
        token: myToken,
        operatorUrl,
        state,
        pollToken,
        authUrl,
        popup,
        pollTimer: null,
        pairingInfo: null,
        inFlight: false,
      };

      let popupNavigated = false;
      if (popup && !popup.closed) {
        try {
          popup.location.href = authUrl;
          popupNavigated = true;
        } catch (_) {}
      }

      setEnrollProgressUI(
        true,
        popupNavigated
          ? "Complete GitHub sign-in in the opened window. Waiting for authorization..."
          : "Popup blocked or unavailable. Click 'Open GitHub Sign-In' below to authenticate.",
        authUrl,
        ""
      );
      logEvent("info", `Started GitHub enrollment via ${operatorUrl}`);
      scheduleEnrollPoll(myToken, 1500);
    } catch (err) {
      if (popup && !popup.closed) {
        try {
          popup.close();
        } catch (_) {}
      }
      wasmEngine.call({ op: "cancel_pending_enrollment" });
      $("btn-github-login").disabled = false;
      setEnrollProgressUI(true, err.message || String(err), "", "text-err");
      logEvent("error", `GitHub enrollment failed: ${err.message || err}`);
    }
  }

  function scheduleEnrollPoll(token, delayMs) {
    if (!activeEnroll || activeEnroll.token !== token) return;
    activeEnroll.pollTimer = setTimeout(() => pollEnrollmentTick(token), delayMs);
  }

  async function pollEnrollmentTick(token) {
    const cur = activeEnroll;
    if (!cur || cur.token !== token) return;
    if (cur.inFlight) {
      scheduleEnrollPoll(token, 2000);
      return;
    }
    cur.inFlight = true;

    try {
      const pollUrl = `${cur.operatorUrl}/api/v1/enroll/poll?state=${encodeURIComponent(cur.state)}`;
      const resp = await fetch(pollUrl, {
        method: "GET",
        headers: { Authorization: `Bearer ${cur.pollToken}` },
        cache: "no-cache",
      });
      const data = await resp.json().catch(() => ({}));

      if (!activeEnroll || activeEnroll.token !== token) return;

      const statusStr = String(data.status || "");
      if (["banned", "denied", "canceled", "expired"].includes(statusStr)) {
        const msg = data.error ? `${statusStr}: ${data.error}` : statusStr;
        clearActiveEnrollState();
        hidePairingRequiredUI();
        wasmEngine.call({ op: "cancel_pending_enrollment" });
        $("btn-github-login").disabled = false;
        setEnrollProgressUI(true, `Enrollment rejected (${msg})`, "", "text-err");
        logEvent("error", `GitHub enrollment rejected (${msg})`);
        return;
      }

      if (resp.status >= 400 || data.ok === false) {
        const errMsg = data.error || `HTTP ${resp.status}`;
        if (resp.status >= 500) {
          scheduleEnrollPoll(token, 2500);
          return;
        }
        clearActiveEnrollState();
        hidePairingRequiredUI();
        wasmEngine.call({ op: "cancel_pending_enrollment" });
        $("btn-github-login").disabled = false;
        setEnrollProgressUI(true, `Enrollment failed: ${errMsg}`, "", "text-err");
        logEvent("error", `GitHub enrollment failed: ${errMsg}`);
        return;
      }

      switch (statusStr) {
        case "pending":
        case "": {
          scheduleEnrollPoll(token, 2000);
          break;
        }
        case "awaiting_approval": {
          closeEnrollPopup();
          setEnrollProgressUI(
            true,
            "GitHub sign-in completed; waiting for operator administrator approval in /console/...",
            "",
            "text-warn"
          );
          scheduleEnrollPoll(token, 2000);
          break;
        }
        case "approved": {
          closeEnrollPopup();
          clearActiveEnrollState();
          hidePairingRequiredUI();
          const nowSec = Math.floor(Date.now() / 1000);
          const fin = wasmEngine.call({
            op: "finalize_approved_enrollment",
            cert_token: data.cert_token,
            now_unix_sec: nowSec,
          });
          $("btn-github-login").disabled = false;
          if (!fin.ok) {
            setEnrollProgressUI(true, fin.error || "Enrollment finalization failed", "", "text-err");
            logEvent("error", `Enrollment finalization failed: ${fin.error}`);
            return;
          }
          setEnrollProgressUI(true, `Signed in as ${fin.user_id}!`, "", "text-ok");
          logEvent("ok", `Completed GitHub signup/login for ${fin.user_id}`);
          applyLoadedBundleResult(fin, true);
          break;
        }
        case "pairing_required": {
          closeEnrollPopup();
          const sasRes = wasmEngine.call({
            op: "compute_pairing_sas",
            existing_user_pubkey: data.existing_user_pubkey || "",
          });
          if (!sasRes.ok) {
            throw new Error(sasRes.error || "Failed to compute pairing SAS");
          }
          setEnrollProgressUI(
            true,
            "GitHub sign-in verified. Confirm this browser workstation below.",
            "",
            "text-warn"
          );
          showPairingRequiredUI(data, sasRes.sas_code);
          scheduleEnrollPoll(token, 2000);
          break;
        }
        case "paired": {
          closeEnrollPopup();
          clearActiveEnrollState();
          hidePairingRequiredUI();
          const nowSec = Math.floor(Date.now() / 1000);
          const pairedRes = wasmEngine.call({
            op: "complete_paired_enrollment",
            pairing_id: data.pairing_id,
            existing_user_pubkey: data.existing_user_pubkey,
            approver_eph_x25519_pub_b64: data.approver_eph_x25519_pub_b64,
            approver_signature_b64: data.approver_signature_b64,
            handoff_nonce_b64: data.handoff_nonce_b64,
            encrypted_handoff_b64: data.encrypted_handoff_b64,
            now_unix_sec: nowSec,
          });
          $("btn-github-login").disabled = false;
          if (!pairedRes.ok) {
            setEnrollProgressUI(
              true,
              pairedRes.error || "Failed to decrypt pairing handoff",
              "",
              "text-err"
            );
            logEvent("error", `Pairing handoff failed: ${pairedRes.error}`);
            return;
          }
          setEnrollProgressUI(
            true,
            `Paired with '${data.approver_node_id || "existing workstation"}' as ${pairedRes.user_id}!`,
            "",
            "text-ok"
          );
          logEvent(
            "ok",
            `Device pairing approved by '${data.approver_node_id || "workstation"}' for ${pairedRes.user_id}`
          );
          applyLoadedBundleResult(pairedRes, false);
          if (pairedRes.needs_cert_renewal) {
            await maybeRenewUserCert(true);
            updateIdentityUI();
          }
          connectWebSocket();
          break;
        }
        default: {
          scheduleEnrollPoll(token, 2000);
          break;
        }
      }
    } catch (err) {
      if (activeEnroll && activeEnroll.token === token) {
        logEvent("warn", `Enrollment poll transient error: ${err.message || err}`);
        scheduleEnrollPoll(token, 2500);
      }
    } finally {
      if (activeEnroll && activeEnroll.token === token) {
        activeEnroll.inFlight = false;
      }
    }
  }

  async function unlockWithRecoveryPassphrase() {
    if (!wasmEngine || !activeEnroll || !activeEnroll.pairingInfo) return;
    const info = activeEnroll.pairingInfo;
    const vault = info.recovery_vault;
    if (!vault || !vault.kdf_params) {
      $("unlock-vault-status").textContent = "Operator did not provide a recovery vault.";
      $("unlock-vault-status").className = "status-text text-err";
      return;
    }
    const passphrase = $("unlock-passphrase-input").value;
    if (!passphrase) {
      $("unlock-vault-status").textContent = "Enter your recovery passphrase.";
      $("unlock-vault-status").className = "status-text text-err";
      return;
    }

    const btn = $("btn-unlock-vault");
    btn.disabled = true;
    $("unlock-vault-status").textContent = "Deriving scrypt key in background worker...";
    $("unlock-vault-status").className = "status-text";

    try {
      const kdfRes = await deriveScryptKeyAsync(
        passphrase,
        vault.salt_b64,
        vault.kdf_params.log_n,
        vault.kdf_params.r,
        vault.kdf_params.p
      );
      if (!kdfRes.ok || !kdfRes.derived_key_b64) {
        throw new Error(kdfRes.error || "scrypt key derivation failed");
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const unlockRes = wasmEngine.call({
        op: "unlock_recovery_vault",
        vault,
        existing_user_pubkey: info.existing_user_pubkey,
        derived_key_b64: kdfRes.derived_key_b64,
        now_unix_sec: nowSec,
        now_unix_ms: Date.now(),
        auth_nonce_b64: randomBytesB64(16),
      });

      if (!unlockRes.ok) {
        if (unlockRes.wrong_passphrase) {
          $("unlock-vault-status").textContent =
            "Incorrect recovery passphrase. Try again or approve on an existing workstation.";
          $("unlock-vault-status").className = "status-text text-err";
          $("unlock-passphrase-input").select();
          return;
        }
        throw new Error(unlockRes.error || "Failed to decrypt recovery vault");
      }

      const opUrl = activeEnroll.operatorUrl;
      const state = activeEnroll.state;
      const pollToken = activeEnroll.pollToken;

      clearActiveEnrollState();
      hidePairingRequiredUI();
      $("btn-github-login").disabled = false;

      // Renew short-lived UserCert from operator immediately using the recovered root key's node grant
      if (opUrl && unlockRes.renew_node_auth_proto_b64) {
        try {
          const renewResp = await postOperatorJson(
            opUrl,
            "/api/v1/renew",
            { node_auth_proto_b64: unlockRes.renew_node_auth_proto_b64 },
            null
          );
          if (!renewResp.ok || !renewResp.data.ok || !renewResp.data.cert_token) {
            throw new Error(
              renewResp.data.error || `Operator renewal failed (HTTP ${renewResp.status})`
            );
          }
          const upd = wasmEngine.call({
            op: "update_user_cert",
            cert_token: renewResp.data.cert_token,
            now_unix_sec: Math.floor(Date.now() / 1000),
          });
          if (!upd.ok) {
            throw new Error(upd.error || "Operator returned invalid UserCert");
          }
          unlockRes.has_user_cert = true;
          unlockRes.user_cert_expired = false;
          unlockRes.cert_issued_at_unix_sec = upd.cert_issued_at_unix_sec;
          unlockRes.cert_expires_at_unix_sec = upd.cert_expires_at_unix_sec;
          if (upd.updated_bundle_str) {
            unlockRes.bundle_str = upd.updated_bundle_str;
          }
        } catch (renewErr) {
          logEvent("warn", `Initial UserCert renewal after unlock failed (${renewErr.message || renewErr}); will retry.`);
        }
      }

      // Cancel the pending pairing request on the operator so desktop approvers dismiss it
      postOperatorJson(opUrl, "/api/v1/enroll/cancel", { state }, pollToken).catch(() => {});

      setEnrollProgressUI(
        true,
        `Unlocked root key via recovery passphrase (${unlockRes.user_id})!`,
        "",
        "text-ok"
      );
      logEvent("ok", `Unlocked Sshcast root key via recovery passphrase for ${unlockRes.user_id}`);
      applyLoadedBundleResult(unlockRes, true);
    } catch (err) {
      $("unlock-vault-status").textContent = err.message || String(err);
      $("unlock-vault-status").className = "status-text text-err";
      logEvent("error", `Recovery vault unlock failed: ${err.message || err}`);
    } finally {
      btn.disabled = false;
    }
  }

  async function confirmResetRootKey() {
    if (!wasmEngine || !activeEnroll) return;
    const confirmText = $("reset-confirm-input").value.trim();
    if (confirmText !== "RESET") {
      $("reset-dialog-status").textContent = "Type RESET in all caps to confirm.";
      $("reset-dialog-status").className = "status-text text-err";
      return;
    }

    const btn = $("btn-confirm-reset-root-key");
    btn.disabled = true;
    $("reset-dialog-status").textContent = "Replacing account root key on Operator...";
    $("reset-dialog-status").className = "status-text";

    try {
      const { operatorUrl, state, pollToken } = activeEnroll;
      const replaceResp = await postOperatorJson(
        operatorUrl,
        "/api/v1/enroll/replace",
        { state },
        pollToken
      );
      if (!replaceResp.ok || !replaceResp.data.ok || !replaceResp.data.cert_token) {
        throw new Error(
          replaceResp.data.error || `Root key replacement failed (HTTP ${replaceResp.status})`
        );
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const fin = wasmEngine.call({
        op: "finalize_approved_enrollment",
        cert_token: replaceResp.data.cert_token,
        now_unix_sec: nowSec,
      });
      if (!fin.ok) {
        throw new Error(fin.error || "Failed to finalize replacement enrollment");
      }

      $("dialog-reset-root-key").close();
      $("reset-confirm-input").value = "";
      $("reset-dialog-status").textContent = "";
      clearActiveEnrollState();
      hidePairingRequiredUI();
      $("btn-github-login").disabled = false;

      setEnrollProgressUI(
        true,
        `Replaced lost root key and enrolled '${fin.node_id}'!`,
        "",
        "text-ok"
      );
      logEvent("ok", `Replaced lost Sshcast root key for ${fin.user_id}`);
      applyLoadedBundleResult(fin, true);
    } catch (err) {
      $("reset-dialog-status").textContent = err.message || String(err);
      $("reset-dialog-status").className = "status-text text-err";
      logEvent("error", `Root key reset failed: ${err.message || err}`);
    } finally {
      btn.disabled = false;
    }
  }

  // =========================================================================
  // Background Device Pairing Approver Listener (Desktop Parity)
  // =========================================================================

  function renderApproverPairingBanner(req, sasCode) {
    activeApproverPairing = req;
    $("approver-pairing-id-badge").textContent = req.pairing_id;
    $("approver-req-node").textContent = req.node_name || "(unknown)";
    $("approver-req-os").textContent = req.os_name || "(unknown)";
    $("approver-req-gh").textContent = req.github_login ? `@${req.github_login}` : "(unknown)";
    $("approver-req-sas").textContent = sasCode;
    $("approver-pairing-status").textContent = "";
    $("approver-pairing-status").className = "status-text";
    $("btn-approve-pairing").disabled = false;
    $("btn-deny-pairing").disabled = false;
    $("pairing-approver-card").classList.remove("hidden");

    playAlertBeep();
    syncAttentionIndicators();
    showOsNotification(
      `pairing-${req.pairing_id}`,
      `New Sshcast Device Pairing: ${req.node_name}`,
      `Verification Code: ${sasCode}\nOS: ${req.os_name || "unknown"}`,
      { kind: "pairing", pairingId: req.pairing_id }
    );
    renderPipWindow(true);
  }

  function hideApproverPairingBanner() {
    const prevId = activeApproverPairing ? activeApproverPairing.pairing_id : "";
    activeApproverPairing = null;
    $("pairing-approver-card").classList.add("hidden");
    if (prevId) {
      closeOsNotification(`pairing-${prevId}`);
    }
    syncAttentionIndicators();
    renderPipWindow(true);
  }

  function syncPairingApproverListener(idStatus, opUrl) {
    const pollingEnabled = $("enable-pairing-poll-chk").checked;
    const canListen = Boolean(
      pollingEnabled &&
        wasmEngine &&
        idStatus &&
        idStatus.has_user_root_key &&
        idStatus.has_bundle &&
        opUrl
    );
    const desiredKey = canListen
      ? `${idStatus.user_pubkey_token}|${idStatus.node_id}|${opUrl}`
      : "";
    if (desiredKey === pairingListenerKey) {
      return;
    }
    pairingListenerKey = desiredKey;
    if (pairingPollAbort) {
      pairingPollAbort.abort();
      pairingPollAbort = null;
    }
    hideApproverPairingBanner();
    if (desiredKey) {
      runPairingApproverLoop(desiredKey, opUrl);
    }
  }

  async function runPairingApproverLoop(sessionKey, opUrl) {
    let backoffMs = 2000;
    while (pairingListenerKey === sessionKey && wasmEngine) {
      const now = Date.now();
      for (const [pid, ts] of handledPairings.entries()) {
        if (now - ts > 10 * 60 * 1000) handledPairings.delete(pid);
      }

      const authRes = wasmEngine.call({
        op: "build_operator_node_auth",
        now_unix_ms: Date.now(),
        nonce_b64: randomBytesB64(16),
      });
      if (!authRes.ok || !authRes.node_auth_proto_b64) {
        await sleepMs(5000);
        continue;
      }

      pairingPollAbort = new AbortController();
      try {
        const resp = await postOperatorJson(
          opUrl,
          "/api/v1/pairing/poll",
          {
            node_auth_proto_b64: authRes.node_auth_proto_b64,
            timeout_secs: 25,
          },
          null,
          pairingPollAbort.signal
        );
        if (pairingListenerKey !== sessionKey) break;

        if (!resp.ok || !resp.data.ok) {
          throw new Error(resp.data.error || `HTTP ${resp.status}`);
        }
        backoffMs = 2000;
        const requests = Array.isArray(resp.data.requests) ? resp.data.requests : [];

        if (
          activeApproverPairing &&
          !requests.some((r) => r.pairing_id === activeApproverPairing.pairing_id)
        ) {
          hideApproverPairingBanner();
        }

        const nextReq = requests.find((r) => !handledPairings.has(r.pairing_id));
        if (
          nextReq &&
          (!activeApproverPairing || activeApproverPairing.pairing_id !== nextReq.pairing_id)
        ) {
          const sasRes = wasmEngine.call({
            op: "compute_incoming_pairing_sas",
            eph_x25519_pub_b64: nextReq.eph_x25519_pub_b64,
          });
          if (sasRes.ok && sasRes.sas_code) {
            renderApproverPairingBanner(nextReq, sasRes.sas_code);
            logEvent(
              "info",
              `Incoming pairing request from '${nextReq.node_name}' (SAS ${sasRes.sas_code})`
            );
          }
        }
      } catch (err) {
        if (err && err.name === "AbortError") break;
        if (pairingListenerKey !== sessionKey) break;
        await sleepMs(backoffMs);
        backoffMs = Math.min(backoffMs * 2, 30000);
      } finally {
        pairingPollAbort = null;
      }
    }
  }

  async function respondToActivePairing(approved) {
    if (!wasmEngine || !activeApproverPairing) return;
    const req = activeApproverPairing;
    const opUrl = currentOperatorUrl();
    if (!opUrl) return;

    $("btn-approve-pairing").disabled = true;
    $("btn-deny-pairing").disabled = true;
    $("approver-pairing-status").textContent = approved
      ? "Sealing encrypted pairing handoff..."
      : "Sending denial...";
    $("approver-pairing-status").className = "status-text";
    renderPipWindow(true);

    try {
      let payload;
      if (approved) {
        const handoff = wasmEngine.call({
          op: "approve_pairing_request",
          pairing_id: req.pairing_id,
          node_name: req.node_name,
          node_pubkey_b64: req.node_pubkey_b64,
          eph_x25519_pub_b64: req.eph_x25519_pub_b64,
          operator_url: opUrl,
          now_unix_sec: Math.floor(Date.now() / 1000),
          now_unix_ms: Date.now(),
          approver_eph_secret_b64: randomBytesB64(64),
          handoff_nonce_b64: randomBytesB64(12),
          auth_nonce_b64: randomBytesB64(16),
        });
        if (!handoff.ok || !handoff.envelope) {
          throw new Error(handoff.error || "Failed to encrypt pairing handoff");
        }
        payload = {
          node_auth_proto_b64: handoff.node_auth_proto_b64,
          pairing_id: req.pairing_id,
          approved: true,
          approver_eph_x25519_pub_b64: handoff.envelope.approver_eph_x25519_pub_b64,
          approver_signature_b64: handoff.envelope.approver_signature_b64,
          handoff_nonce_b64: handoff.envelope.handoff_nonce_b64,
          encrypted_handoff_b64: handoff.envelope.encrypted_handoff_b64,
        };
      } else {
        const authRes = wasmEngine.call({
          op: "build_operator_node_auth",
          now_unix_ms: Date.now(),
          nonce_b64: randomBytesB64(16),
        });
        if (!authRes.ok) {
          throw new Error(authRes.error || "Failed to build node auth");
        }
        payload = {
          node_auth_proto_b64: authRes.node_auth_proto_b64,
          pairing_id: req.pairing_id,
          approved: false,
        };
      }

      const resp = await postOperatorJson(opUrl, "/api/v1/pairing/respond", payload, null);
      if (!resp.ok || !resp.data.ok) {
        throw new Error(resp.data.error || `Operator error (HTTP ${resp.status})`);
      }

      handledPairings.set(req.pairing_id, Date.now());
      hideApproverPairingBanner();
      logEvent(
        approved ? "ok" : "warn",
        `${approved ? "Approved" : "Denied"} pairing request from '${req.node_name}' (${req.pairing_id}).`
      );
    } catch (err) {
      $("approver-pairing-status").textContent = err.message || String(err);
      $("approver-pairing-status").className = "status-text text-err";
      $("btn-approve-pairing").disabled = false;
      $("btn-deny-pairing").disabled = false;
      renderPipWindow(true);
      logEvent("error", `Pairing response failed: ${err.message || err}`);
    }
  }

  // =========================================================================
  // Recovery Passphrase Vault & Node Enrollment Bundle Minting
  // =========================================================================

  async function refreshRecoveryVaultStatus() {
    if (!wasmEngine) return;
    const opUrl = currentOperatorUrl();
    if (!opUrl || !currentBundleInfo) return;

    const authRes = wasmEngine.call({
      op: "build_operator_node_auth",
      now_unix_ms: Date.now(),
      nonce_b64: randomBytesB64(16),
    });
    if (!authRes.ok) return;

    try {
      const resp = await postOperatorJson(
        opUrl,
        "/api/v1/recovery-vault/status",
        { node_auth_proto_b64: authRes.node_auth_proto_b64 },
        null
      );
      if (!resp.ok || !resp.data.ok) {
        $("vault-badge").textContent = "Error";
        $("vault-badge").className = "badge badge-warn";
        $("vault-status-text").textContent = resp.data.error || `HTTP ${resp.status}`;
        return;
      }
      if (resp.data.configured) {
        const ts = resp.data.updated_at
          ? new Date(resp.data.updated_at * 1000).toLocaleString()
          : "unknown";
        $("vault-badge").textContent = "Configured";
        $("vault-badge").className = "badge badge-ok";
        $("vault-status-text").textContent = `Encrypted recovery vault stored on ${opUrl} (updated: ${ts}).`;
      } else {
        $("vault-badge").textContent = "Not Set";
        $("vault-badge").className = "badge badge-neutral";
        $("vault-status-text").textContent = `No recovery passphrase configured on ${opUrl}.`;
      }
    } catch (err) {
      $("vault-badge").textContent = "Unreachable";
      $("vault-badge").className = "badge badge-warn";
      $("vault-status-text").textContent = err.message || String(err);
    }
  }

  async function setRecoveryVault() {
    if (!wasmEngine) return;
    const opUrl = currentOperatorUrl();
    if (!opUrl) {
      $("vault-action-status").textContent = "No Operator URL configured.";
      $("vault-action-status").className = "status-text text-err";
      return;
    }

    const pass1 = $("vault-pass-1").value;
    const pass2 = $("vault-pass-2").value;
    if (pass1.length < 8) {
      $("vault-action-status").textContent = "Recovery passphrase must be at least 8 characters.";
      $("vault-action-status").className = "status-text text-err";
      return;
    }
    if (pass1 !== pass2) {
      $("vault-action-status").textContent = "Passphrases do not match.";
      $("vault-action-status").className = "status-text text-err";
      return;
    }

    $("btn-set-vault").disabled = true;
    $("btn-remove-vault").disabled = true;
    $("vault-action-status").textContent = "Deriving scrypt vault key in background worker...";
    $("vault-action-status").className = "status-text";

    try {
      const saltB64 = randomBytesB64(16);
      const nonceB64 = randomBytesB64(12);
      const kdfRes = await deriveScryptKeyAsync(pass1, saltB64, 15, 8, 1);
      if (!kdfRes.ok || !kdfRes.derived_key_b64) {
        throw new Error(kdfRes.error || "scrypt key derivation failed");
      }

      const encRes = wasmEngine.call({
        op: "encrypt_recovery_vault",
        derived_key_b64: kdfRes.derived_key_b64,
        salt_b64: saltB64,
        nonce_b64: nonceB64,
        log_n: 15,
        r: 8,
        p: 1,
        now_unix_ms: Date.now(),
        auth_nonce_b64: randomBytesB64(16),
      });
      if (!encRes.ok || !encRes.vault) {
        throw new Error(encRes.error || "Failed to encrypt recovery vault");
      }

      const resp = await postOperatorJson(
        opUrl,
        "/api/v1/recovery-vault",
        {
          node_auth_proto_b64: encRes.node_auth_proto_b64,
          vault: encRes.vault,
        },
        null
      );
      if (!resp.ok || !resp.data.ok) {
        throw new Error(resp.data.error || `Upload failed (HTTP ${resp.status})`);
      }

      $("vault-pass-1").value = "";
      $("vault-pass-2").value = "";
      $("vault-action-status").textContent = "Recovery passphrase vault encrypted and uploaded.";
      $("vault-action-status").className = "status-text text-ok";
      logEvent("ok", `Uploaded encrypted recovery vault to ${opUrl}`);
      await refreshRecoveryVaultStatus();
    } catch (err) {
      $("vault-action-status").textContent = err.message || String(err);
      $("vault-action-status").className = "status-text text-err";
      logEvent("error", `Failed to set recovery vault: ${err.message || err}`);
    } finally {
      updateIdentityUI();
    }
  }

  async function removeRecoveryVault() {
    if (!wasmEngine) return;
    const opUrl = currentOperatorUrl();
    if (!opUrl) return;

    const authRes = wasmEngine.call({
      op: "build_operator_node_auth",
      now_unix_ms: Date.now(),
      nonce_b64: randomBytesB64(16),
    });
    if (!authRes.ok) {
      $("vault-action-status").textContent = authRes.error || "Failed to authenticate";
      $("vault-action-status").className = "status-text text-err";
      return;
    }

    $("btn-remove-vault").disabled = true;
    try {
      const resp = await postOperatorJson(
        opUrl,
        "/api/v1/recovery-vault/delete",
        { node_auth_proto_b64: authRes.node_auth_proto_b64 },
        null
      );
      if (!resp.ok || !resp.data.ok) {
        throw new Error(resp.data.error || `HTTP ${resp.status}`);
      }
      $("vault-action-status").textContent = "Removed recovery vault from Operator.";
      $("vault-action-status").className = "status-text text-warn";
      logEvent("warn", `Removed recovery vault from ${opUrl}`);
      await refreshRecoveryVaultStatus();
    } catch (err) {
      $("vault-action-status").textContent = err.message || String(err);
      $("vault-action-status").className = "status-text text-err";
    } finally {
      updateIdentityUI();
    }
  }

  function mintNodeBundle() {
    if (!wasmEngine) return;
    const nodeId = $("mint-node-input").value.trim();
    const role = $("mint-role-select").value;
    const expiresDays = Math.max(0, parseInt($("mint-expires-input").value || "0", 10) || 0);
    const includeRootKey = role === "CLIENT" && $("mint-include-rk-chk").checked;
    const domain = $("enroll-domain-input").value.trim();
    const servers =
      currentBundleInfo && Array.isArray(currentBundleInfo.servers) && currentBundleInfo.servers.length > 0
        ? currentBundleInfo.servers
        : domain
        ? [domain]
        : [DEFAULT_SWARM_DOMAIN];

    const res = wasmEngine.call({
      op: "mint_enrollment_bundle",
      node_id: nodeId,
      role,
      servers,
      expires_days: expiresDays,
      include_root_key: includeRootKey,
      now_unix_sec: Math.floor(Date.now() / 1000),
      node_seed_b64: randomBytesB64(48),
    });
    if (!res.ok) {
      $("mint-status").textContent = res.error || "Failed to generate bundle";
      $("mint-status").className = "status-text text-err";
      $("mint-output-box").classList.add("hidden");
      return;
    }

    lastMintedBundle = res.bundle_str || "";
    lastMintedCommand = res.command_hint || "";
    $("mint-command-out").textContent = lastMintedCommand;
    $("mint-output-box").classList.remove("hidden");
    $("mint-status").textContent = `Generated signed ${res.role} bundle for "${res.node_id}".`;
    $("mint-status").className = "status-text text-ok";
    logEvent("ok", `Minted ${res.role} enrollment bundle for node "${res.node_id}"`);
  }

  // =========================================================================
  // Root Key Import / Export & Sign Out
  // =========================================================================

  function importRootKeyToken() {
    if (!wasmEngine) return;
    const tok = $("root-key-import-input").value.trim();
    if (!tok) {
      $("root-key-status").textContent = "Paste a scu2_... (or legacy scu1_...) user root key token first.";
      $("root-key-status").className = "status-text text-err";
      return;
    }
    const res = wasmEngine.call({
      op: "import_user_root_key",
      token: tok,
    });
    if (!res.ok) {
      $("root-key-status").textContent = res.error || "Invalid root key token";
      $("root-key-status").className = "status-text text-err";
      return;
    }
    $("root-key-import-input").value = "";
    const mode = vaultStore.getMode();
    const persistedNote =
      vaultStore.isAvailable() && mode !== "memory"
        ? `and sealed in encrypted ${mode} storage`
        : "in WASM memory only";
    $("root-key-status").textContent = `Loaded root key for ${res.user_id} (${persistedNote}).`;
    $("root-key-status").className = "status-text text-ok";
    logEvent("ok", `Imported root key for ${res.user_id}`);
    if (res.bundle_upgraded) {
      const idStatus = wasmEngine.call({ op: "get_identity_status" });
      if (idStatus.ok && idStatus.has_bundle) {
        logEvent("ok", "Automatically upgraded saved workstation grant to v0.3.0 E2EE.");
      }
    }
    schedulePersistState(true);
    updateIdentityUI();
  }

  function openExportRootKeyDialog() {
    if (!wasmEngine) return;
    const res = wasmEngine.call({ op: "export_user_root_key" });
    if (!res.ok || !res.root_key_token) {
      $("root-key-status").textContent = res.error || "No root key in WASM memory";
      $("root-key-status").className = "status-text text-err";
      return;
    }
    $("export-root-key-token").textContent = res.root_key_token;
    $("dialog-export-root-key").showModal();
  }

  async function deleteAccountOnOperator() {
    const statusEl = $("delete-dialog-status");
    const submitBtn = $("btn-confirm-delete-account");
    const confirmText = $("delete-confirm-input").value.trim();
    if (confirmText !== "DELETE") {
      statusEl.textContent = "Type DELETE in all caps to confirm permanent account deletion.";
      statusEl.className = "status-text text-err";
      return;
    }
    const opUrl = currentOperatorUrl();
    if (!opUrl) {
      statusEl.textContent = "No Operator URL configured. Use CLI or email privacy@sshcast.net.";
      statusEl.className = "status-text text-err";
      return;
    }
    if (!wasmEngine) {
      statusEl.textContent = "WASM engine is not ready yet.";
      statusEl.className = "status-text text-err";
      return;
    }
    submitBtn.disabled = true;
    statusEl.textContent = "Building signed account deletion request...";
    statusEl.className = "status-text";
    try {
      const reqRes = wasmEngine.call({
        op: "build_delete_account_request",
        timestamp_unix_ms: Date.now(),
        node_nonce_b64: randomBytesB64(16),
        delete_nonce_b64: randomBytesB64(16),
      });
      if (!reqRes.ok) {
        statusEl.textContent = reqRes.error || "Failed to sign account deletion request.";
        statusEl.className = "status-text text-err";
        return;
      }
      const resp = await postOperatorJson(opUrl, "/api/v1/account/delete", {
        node_auth_proto_b64: reqRes.node_auth_proto_b64,
        timestamp_unix_ms: reqRes.timestamp_unix_ms,
        nonce_b64: reqRes.nonce_b64,
        user_signature_b64: reqRes.user_signature_b64,
      });
      if (!resp.ok || !resp.data.ok) {
        const msg =
          resp.data.error ||
          `HTTP ${resp.status}. For suspended accounts or help, email privacy@sshcast.net.`;
        statusEl.textContent = msg;
        statusEl.className = "status-text text-err";
        return;
      }
      $("delete-confirm-input").value = "";
      statusEl.textContent = "";
      statusEl.className = "status-text";
      $("dialog-delete-account").close();
      await signOutAndClearMemory();
      logEvent("info", "Account permanently deleted on Operator and local browser data wiped.");
    } catch (err) {
      statusEl.textContent = `${err.message || err}. For suspended accounts or help, email privacy@sshcast.net.`;
      statusEl.className = "status-text text-err";
    } finally {
      submitBtn.disabled = false;
    }
  }

  async function signOutAndClearMemory(opts) {
    const fromOtherTab = Boolean(opts && opts.fromOtherTab);
    if (persistDebounceTimer) {
      clearTimeout(persistDebounceTimer);
      persistDebounceTimer = null;
    }
    pausedByOtherTab = false;
    wantConnected = false;
    disconnectWebSocket({
      preserveWantConnected: true,
      reason: fromOtherTab ? "Signed out in another tab" : "Signed out",
    });
    await cancelActiveEnrollment("");
    syncPairingApproverListener(null, "");
    hidePairingRequiredUI();

    currentBundleInfo = null;
    heldKeys = [];
    approvalPolicies = [];
    pendingQueue = [];
    activePromptReq = null;
    zellijHosts = [];
    lastMintedBundle = "";
    lastMintedCommand = "";
    sectionOverrides = {};
    closeAllOsNotifications();

    $("bundle-input").value = "";
    $("root-key-import-input").value = "";
    $("ssh-key-pem-input").value = "";
    $("ssh-key-passphrase-input").value = "";
    $("root-key-status").textContent = "";
    $("bundle-status").textContent = "";
    $("vault-action-status").textContent = "";
    $("key-add-status").textContent = "";
    $("mint-status").textContent = "";
    $("gen-key-pub-line").textContent = "";
    $("gen-key-output").classList.add("hidden");
    $("mint-output-box").classList.add("hidden");
    $("sign-approval-card").classList.add("hidden");
    $("sign-idle-box").classList.remove("hidden");
    setEnrollProgressUI(false, "", "", "");

    if (wasmEngine) {
      wasmEngine.call({ op: "clear_identity", clear_keys: true });
    }
    refreshKeysUI();
    renderPoliciesUI();
    renderQueuePreview();
    updatePendingBadge();
    renderZellijHosts();
    renderPipWindow(true);

    if (!fromOtherTab) {
      await vaultStore.wipeAll();
      if (vaultStore.getMode() === "persistent" && syncChannel) {
        try {
          syncChannel.postMessage({ type: "sign_out", sender: tabInstanceId });
        } catch (_) {}
      }
    }

    updateIdentityUI();
    updateStorageStatusUI();
    logEvent(
      "info",
      fromOtherTab
        ? "Signed out and cleared local session (triggered by another tab)."
        : "Signed out and wiped identity, SSH keys, policies, and encrypted browser vault."
    );
  }

  // =========================================================================
  // Coordinator WebSocket & SSH Signing Engine
  // =========================================================================

  function updateReadyDotUI() {
    const idleBox = $("sign-idle-box");
    const dot = idleBox ? idleBox.firstElementChild : null;
    if (dot && dot.classList && dot.classList.contains("ready-dot")) {
      dot.classList.toggle("ready-dot-online", Boolean(wsAuthenticated));
    }
  }

  function updateConnBadge(state, detail) {
    lastConnBadgeState = state;
    const badge = $("conn-status-badge");
    const sub = $("conn-detail-text");
    if (state === "connected") {
      badge.textContent = "Connected & Authenticated";
      badge.className = "badge badge-ok";
    } else if (state === "connecting") {
      badge.textContent = "Connecting...";
      badge.className = "badge badge-warn";
    } else if (state === "paused") {
      badge.textContent = "Paused (Other Tab)";
      badge.className = "badge badge-warn";
    } else {
      badge.textContent = "Disconnected";
      badge.className = "badge badge-neutral";
    }
    if (sub && detail !== undefined) {
      sub.textContent = detail;
    }
    updateReadyDotUI();
    updateQuickConnButtons();
    renderAttentionFrame();
    renderPipWindow(false);
  }

  function sendFrameB64(frameB64) {
    if (!ws || ws.readyState !== WebSocket.OPEN || !frameB64) return false;
    const raw = b64ToUint8Array(frameB64);
    ws.send(raw.buffer);
    return true;
  }

  function sendStatusFrame() {
    if (!wasmEngine || !ws || ws.readyState !== WebSocket.OPEN) return;
    const forceActive = $("force-active-chk").checked;
    const reportPresence = $("report-presence-chk").checked;
    const res = wasmEngine.call({
      op: "build_status_frame",
      last_input_epoch_ms: lastInputEpochMs,
      now_unix_ms: Date.now(),
      force_active: forceActive,
      report_presence: reportPresence,
      os: "browser-wasm",
      nonce_b64: randomBytesB64(12),
    });
    if (res.ok && res.frame_b64) {
      sendFrameB64(res.frame_b64);
    }
  }

  function requestZellijHosts(refresh) {
    if (!wasmEngine || !ws || ws.readyState !== WebSocket.OPEN) return;
    const res = wasmEngine.call({
      op: "build_request_zellij_hosts_frame",
      refresh: Boolean(refresh),
    });
    if (res.ok && res.frame_b64) {
      sendFrameB64(res.frame_b64);
    }
  }

  function connectWebSocket() {
    if (!wasmEngine) return;
    if (!currentBundleInfo) {
      const bundleText = $("bundle-input").value.trim();
      if (!applyBundle(bundleText, false)) return;
    }
    const wsUrl = $("ws-url-input").value.trim() || currentBundleInfo.ws_url;
    if (!wsUrl) {
      logEvent("error", "Missing Coordinator WebSocket URL (wss://.../ws/workstation)");
      return;
    }

    manualDisconnect = false;
    wantConnected = true;
    pausedByOtherTab = false;
    initialZellijFetchedForSession = false;
    broadcastClaimActive();
    schedulePersistState(true);

    if (keepaliveScheduler) {
      keepaliveScheduler.clear("ws_reconnect");
      keepaliveScheduler.clear("ws_heartbeat");
    }
    if (ws) {
      try {
        ws.onclose = null;
        ws.close();
      } catch (_) {}
      ws = null;
    }

    updateConnBadge("connecting", `Connecting to ${wsUrl}...`);
    logEvent("info", `Opening WebSocket connection to ${wsUrl}...`);

    try {
      ws = new WebSocket(wsUrl);
      ws.binaryType = "arraybuffer";
    } catch (err) {
      updateConnBadge("disconnected", `Failed: ${err.message || err}`);
      scheduleReconnect();
      return;
    }

    ws.onopen = () => {
      if (hasEverOpenedWs) {
        checkForWebAppUpdate({ force: true, reason: "ws_reconnect" });
      }
      hasEverOpenedWs = true;
      wsConnected = true;
      wsAuthenticated = false;
      reconnectAttempt = 0;
      lastServerActivityMs = Date.now();
      const hs = wasmEngine.call({
        op: "build_auth_handshake_frame",
        now_unix_ms: Date.now(),
        nonce_hex: Array.from(crypto.getRandomValues(new Uint8Array(16)))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join(""),
      });
      if (!hs.ok) {
        logEvent("error", `Failed to build AuthHandshake: ${hs.error}`);
        ws.close();
        return;
      }
      sendFrameB64(hs.frame_b64);
      sendStatusFrame();
      if (keepaliveScheduler) {
        keepaliveScheduler.setRepeating("ws_heartbeat", WS_HEARTBEAT_INTERVAL_MS, () => {
          sendStatusFrame();
        });
      }
    };

    ws.onmessage = (ev) => {
      if (!(ev.data instanceof ArrayBuffer)) return;
      lastServerActivityMs = Date.now();
      const bytes = new Uint8Array(ev.data);
      const b64 = uint8ArrayToB64(bytes);
      const decoded = wasmEngine.call({
        op: "decode_server_frame",
        frame_b64: b64,
        now_unix_sec: Math.floor(Date.now() / 1000),
      });
      if (!decoded.ok) {
        logEvent("warn", `Failed to decode server frame: ${decoded.error}`);
        return;
      }
      handleServerFrame(decoded);
    };

    ws.onerror = () => {
      logEvent("warn", "WebSocket transport error.");
    };

    ws.onclose = (ev) => {
      const wasAuthed = wsAuthenticated;
      wsConnected = false;
      wsAuthenticated = false;
      lastServerActivityMs = 0;
      initialZellijFetchedForSession = false;
      if (keepaliveScheduler) {
        keepaliveScheduler.clear("ws_heartbeat");
      }
      updateConnBadge(
        "disconnected",
        `Closed (code ${ev.code}${ev.reason ? ": " + ev.reason : ""})`
      );
      applySectionDefaults();
      logEvent("warn", `WebSocket disconnected (code ${ev.code}).`);
      if (!manualDisconnect) {
        if (!wasAuthed && currentOperatorUrl() && currentBundleInfo && currentBundleInfo.has_user_cert) {
          maybeRenewUserCert(true).finally(() => scheduleReconnect());
        } else {
          scheduleReconnect();
        }
      }
    };
  }

  function scheduleReconnect() {
    if (manualDisconnect || !keepaliveScheduler || keepaliveScheduler.has("ws_reconnect")) return;
    const delayMs = Math.min(1000 * Math.pow(1.6, reconnectAttempt), 15000);
    reconnectAttempt++;
    updateConnBadge(
      "connecting",
      `Reconnecting in ${(delayMs / 1000).toFixed(1)}s...`
    );
    keepaliveScheduler.setOnce("ws_reconnect", delayMs, () => {
      connectWebSocket();
    });
  }

  function disconnectWebSocket(opts) {
    const preserveWantConnected = Boolean(opts && opts.preserveWantConnected);
    const reason = (opts && opts.reason) || "Disconnected by user";
    const badgeState = (opts && opts.badgeState) || "disconnected";
    manualDisconnect = true;
    wsConnected = false;
    wsAuthenticated = false;
    lastServerActivityMs = 0;
    initialZellijFetchedForSession = false;
    if (!preserveWantConnected) {
      wantConnected = false;
    }
    if (keepaliveScheduler) {
      keepaliveScheduler.clear("ws_reconnect");
      keepaliveScheduler.clear("ws_heartbeat");
    }
    if (ws) {
      try {
        ws.onclose = null;
        ws.close();
      } catch (_) {}
      ws = null;
    }
    updateConnBadge(badgeState, reason);
    applySectionDefaults();
    if (!preserveWantConnected) {
      schedulePersistState(true);
      logEvent("info", "Disconnected from coordinator.");
    }
  }

  function handleServerFrame(decoded) {
    switch (decoded.frame_type) {
      case "heartbeat": {
        if (!wsAuthenticated) {
          wsAuthenticated = true;
          logEvent(
            "ok",
            `Authenticated with coordinator as "${currentBundleInfo ? currentBundleInfo.node_id : "workstation"}" (${heldKeys.length} SSH key(s) advertised)`
          );
          sendStatusFrame();
          applySectionDefaults();
          if (!initialZellijFetchedForSession) {
            initialZellijFetchedForSession = true;
            requestZellijHosts(false);
          }
        }
        const ts = new Date().toLocaleTimeString();
        updateConnBadge(
          "connected",
          `Node: ${currentBundleInfo ? currentBundleInfo.node_id : ""} | Last heartbeat: ${ts}`
        );
        break;
      }
      case "zellij_host_list": {
        zellijHosts = decoded.hosts || [];
        renderZellijHosts();
        break;
      }
      case "cancel_sign_request": {
        const reqId = decoded.request_id;
        logEvent("info", `SignRequest ${reqId} cancelled by coordinator (handled elsewhere or timed out).`);
        closeOsNotification(`sign-${reqId}`);
        pendingQueue = pendingQueue.filter((r) => r.request_id !== reqId);
        if (activePromptReq && activePromptReq.request_id === reqId) {
          activePromptReq = null;
          showNextPendingRequest();
        }
        updatePendingBadge();
        renderQueuePreview();
        renderPipWindow(true);
        break;
      }
      case "sign_request_invalid": {
        if (decoded.ack_frame_b64) sendFrameB64(decoded.ack_frame_b64);
        if (decoded.deny_frame_b64) sendFrameB64(decoded.deny_frame_b64);
        logEvent(
          "error",
          `REJECTED invalid SignRequest ${decoded.request_id}: ${decoded.error}`
        );
        checkForWebAppUpdate({ force: true, reason: "sign_request_invalid" });
        break;
      }
      case "sign_request": {
        if (decoded.ack_frame_b64) {
          sendFrameB64(decoded.ack_frame_b64);
        }
        const req = decoded.request;
        const nowMs = Date.now();
        req.receivedAtMs = nowMs;
        req.expiresAtMs = nowMs + SIGN_RESPONSE_WINDOW_MS;
        logEvent(
          "info",
          `Incoming SignRequest ${req.request_id} from ${req.verified_node_id}: tool="${req.primary_tool}" cmd="${req.primary_cmdline}" key=${req.key_fingerprint}`
        );

        if (req.has_matching_key && matchesApprovalPolicy(req)) {
          logEvent(
            "ok",
            `Auto-approved SignRequest ${req.request_id} (${req.primary_tool} on ${req.verified_node_id}) via 15m policy`
          );
          executeSignDecision(req.request_id, true);
          return;
        }

        if (
          (activePromptReq && activePromptReq.request_id === req.request_id) ||
          pendingQueue.some((r) => r.request_id === req.request_id)
        ) {
          return;
        }

        pendingQueue.push(req);
        updatePendingBadge();
        notifyUserOfSignRequest(req);
        if (!activePromptReq) {
          showNextPendingRequest();
        } else {
          renderQueuePreview();
          renderPipWindow(true);
        }
        break;
      }
    }
  }

  function ensureAudioContext() {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return null;
    if (!sharedAudioCtx || sharedAudioCtx.state === "closed") {
      sharedAudioCtx = new Ctx();
    }
    if (sharedAudioCtx.state === "suspended" && typeof sharedAudioCtx.resume === "function") {
      sharedAudioCtx.resume().catch(() => {});
    }
    return sharedAudioCtx;
  }

  function playChimeTone(ctx) {
    try {
      const t = ctx.currentTime;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(880, t);
      osc.frequency.setValueAtTime(1174.66, t + 0.09);
      gain.gain.setValueAtTime(0.12, t);
      gain.gain.exponentialRampToValueAtTime(0.001, t + 0.25);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.onended = () => {
        try {
          osc.disconnect();
          gain.disconnect();
        } catch (_) {}
      };
      osc.start(t);
      osc.stop(t + 0.25);
    } catch (_) {}
  }

  function playAlertBeep(forceTest) {
    if (!forceTest && !$("sound-alert-chk").checked) return;
    try {
      const ctx = ensureAudioContext();
      if (!ctx) return;
      if (ctx.state === "suspended" && typeof ctx.resume === "function") {
        ctx
          .resume()
          .then(() => {
            if (ctx.state === "running") {
              playChimeTone(ctx);
            }
          })
          .catch(() => {});
        return;
      }
      playChimeTone(ctx);
    } catch (_) {}
  }

  function notifyUserOfSignRequest(req) {
    playAlertBeep();
    syncAttentionIndicators();
    showOsNotification(
      `sign-${req.request_id}`,
      `SSH Sign Request: ${req.primary_tool} @ ${req.verified_node_id}`,
      `${req.primary_cmdline}\nTarget user: ${req.target_username || "N/A"}\nKey: ${req.key_comment || req.key_fingerprint}`,
      { kind: "sign", requestId: req.request_id }
    );
  }

  function updatePendingBadge() {
    const total = pendingQueue.length + (activePromptReq ? 1 : 0);
    const badge = $("pending-count-badge");
    if (badge) {
      badge.textContent = `${total} Pending`;
      badge.className = total > 0 ? "badge badge-warn" : "badge badge-neutral";
    }
    syncAttentionIndicators();
  }

  function updateCountdownDisplay(barEl, textEl, expiresAtMs) {
    if (!barEl && !textEl) return;
    const remainingMs = Math.max(0, expiresAtMs - Date.now());
    const remSec = Math.ceil(remainingMs / 1000);
    if (barEl) {
      barEl.max = SIGN_RESPONSE_WINDOW_MS;
      barEl.value = Math.min(SIGN_RESPONSE_WINDOW_MS, remainingMs);
      barEl.classList.toggle("countdown-urgent", remainingMs <= 15000);
    }
    if (textEl) {
      textEl.textContent = `${remSec}s left`;
    }
  }

  function renderQueuePreview() {
    const el = $("req-queue-preview");
    if (!el) return;
    if (pendingQueue.length === 0) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    const items = pendingQueue
      .slice(0, 3)
      .map((r) => `${r.primary_tool} @ ${r.verified_node_id}`)
      .join(" · ");
    const extra = pendingQueue.length > 3 ? ` (+${pendingQueue.length - 3} more)` : "";
    el.textContent = `Queued next (${pendingQueue.length}): ${items}${extra}`;
    el.classList.remove("hidden");
  }

  function tickActiveRequestCountdown() {
    const nowMs = Date.now();
    if (pendingQueue.length > 0) {
      const kept = [];
      let droppedAny = false;
      for (const q of pendingQueue) {
        if (q.expiresAtMs && nowMs - q.expiresAtMs >= 2000) {
          droppedAny = true;
          closeOsNotification(`sign-${q.request_id}`);
          logEvent("warn", `Queued SignRequest ${q.request_id} expired (60s coordinator window elapsed).`);
        } else {
          kept.push(q);
        }
      }
      if (droppedAny) {
        pendingQueue = kept;
        updatePendingBadge();
        renderQueuePreview();
        renderPipWindow(true);
      }
    }

    if (!activePromptReq) return;
    const expiresAt = activePromptReq.expiresAtMs || nowMs + SIGN_RESPONSE_WINDOW_MS;
    if (nowMs - expiresAt >= 2000) {
      const expiredId = activePromptReq.request_id;
      closeOsNotification(`sign-${expiredId}`);
      logEvent("warn", `SignRequest ${expiredId} expired (60s coordinator window elapsed).`);
      activePromptReq = null;
      showNextPendingRequest();
      return;
    }

    updateCountdownDisplay($("req-countdown-progress"), $("req-countdown-text"), expiresAt);
    if (pipWindow && !pipWindow.closed) {
      const pipDoc = pipWindow.document;
      updateCountdownDisplay(
        pipDoc.getElementById("pip-countdown-progress"),
        pipDoc.getElementById("pip-countdown-text"),
        expiresAt
      );
    }
  }

  function showNextPendingRequest() {
    const modal = $("sign-approval-card");
    const idleBox = $("sign-idle-box");
    if (pendingQueue.length === 0) {
      activePromptReq = null;
      modal.classList.add("hidden");
      idleBox.classList.remove("hidden");
      renderQueuePreview();
      updatePendingBadge();
      renderPipWindow(true);
      return;
    }
    activePromptReq = pendingQueue.shift();
    updatePendingBadge();

    const r = activePromptReq;
    const fullCmd = r.primary_cmdline || r.cmdline || r.comm;
    $("req-host").textContent = r.verified_node_id || r.hostname;
    $("req-target-user").textContent = r.is_userauth_request
      ? `${r.target_username} (${r.service_name || "ssh-connection"})`
      : "Raw Challenge (Non-userauth)";
    $("req-tool").textContent = fullCmd && fullCmd !== r.primary_tool
      ? `${r.primary_tool} (${fullCmd})`
      : r.primary_tool;
    $("req-cmdline").textContent = fullCmd;
    $("req-cwd").textContent = r.cwd || "(unknown)";
    $("req-proc").textContent = `${r.comm} (pid=${r.pid}, uid=${r.uid})`;
    $("req-key").textContent = r.key_comment
      ? `${r.key_comment} (${r.key_fingerprint})`
      : r.key_fingerprint;
    $("req-id").textContent = r.request_id;

    const ancList = $("req-ancestors");
    ancList.textContent = "";
    if (r.ancestors && r.ancestors.length > 0) {
      for (const a of r.ancestors) {
        const li = document.createElement("li");
        li.textContent = `[pid ${a.pid}] ${a.comm}: ${a.cmdline}`;
        ancList.appendChild(li);
      }
    } else {
      const li = document.createElement("li");
      li.textContent = "(no parent process ancestry reported)";
      ancList.appendChild(li);
    }

    const warnEl = $("req-missing-key-warn");
    const approveBtns = [
      $("btn-approve-once"),
      $("btn-approve-tool-15m"),
      $("btn-approve-host-15m"),
    ];
    if (!r.has_matching_key) {
      warnEl.classList.remove("hidden");
      approveBtns.forEach((b) => (b.disabled = true));
    } else {
      warnEl.classList.add("hidden");
      approveBtns.forEach((b) => (b.disabled = false));
    }

    $("btn-approve-tool-15m-label").textContent = `Approve '${r.primary_tool}' on ${r.verified_node_id} (15m)`;
    $("btn-approve-host-15m").textContent = `Approve ALL on ${r.verified_node_id} (15m)`;

    updateCountdownDisplay(
      $("req-countdown-progress"),
      $("req-countdown-text"),
      r.expiresAtMs || Date.now() + SIGN_RESPONSE_WINDOW_MS
    );
    renderQueuePreview();

    idleBox.classList.add("hidden");
    modal.classList.remove("hidden");
    renderPipWindow(true);
  }

  function approveActiveOnce() {
    if (!activePromptReq || !activePromptReq.has_matching_key) return;
    const reqId = activePromptReq.request_id;
    activePromptReq = null;
    closeOsNotification(`sign-${reqId}`);
    executeSignDecision(reqId, true);
    showNextPendingRequest();
  }

  function approveActiveTool15m() {
    if (!activePromptReq || !activePromptReq.has_matching_key) return;
    const req = activePromptReq;
    activePromptReq = null;
    closeOsNotification(`sign-${req.request_id}`);
    addApprovalPolicy(req.verified_node_id, req.primary_tool);
    executeSignDecision(req.request_id, true);
    showNextPendingRequest();
  }

  function approveActiveHost15m() {
    if (!activePromptReq || !activePromptReq.has_matching_key) return;
    const req = activePromptReq;
    activePromptReq = null;
    closeOsNotification(`sign-${req.request_id}`);
    addApprovalPolicy(req.verified_node_id, "*");
    executeSignDecision(req.request_id, true);
    showNextPendingRequest();
  }

  function denyActiveRequest() {
    if (!activePromptReq) return;
    const reqId = activePromptReq.request_id;
    activePromptReq = null;
    closeOsNotification(`sign-${reqId}`);
    executeSignDecision(reqId, false);
    showNextPendingRequest();
  }

  function isSettingsPopoverOpen() {
    const pop = $("settings-popover");
    if (!pop) return false;
    try {
      if (pop.matches(":popover-open")) return true;
    } catch (_) {}
    return pop.classList.contains("popover-open-fallback");
  }

  function hasOpenModalDialog() {
    return Boolean(
      ($("dialog-reset-root-key") && $("dialog-reset-root-key").open) ||
        ($("dialog-export-root-key") && $("dialog-export-root-key").open)
    );
  }

  function handleApprovalShortcut(ev) {
    if (!activePromptReq) return;
    if (hasOpenModalDialog()) return;
    const target = ev.target;
    const tag = target && target.tagName ? target.tagName.toUpperCase() : "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    if (ev.ctrlKey || ev.metaKey) return;

    const key = String(ev.key || "").toLowerCase();
    if (ev.altKey && key === "a") {
      if (activePromptReq.has_matching_key) {
        ev.preventDefault();
        approveActiveOnce();
      }
    } else if (ev.altKey && key === "t") {
      if (activePromptReq.has_matching_key) {
        ev.preventDefault();
        approveActiveTool15m();
      }
    } else if (
      (ev.altKey && key === "d") ||
      (!ev.altKey && key === "escape" && !isSettingsPopoverOpen())
    ) {
      ev.preventDefault();
      denyActiveRequest();
    }
  }

  function isPipSupported() {
    return Boolean(
      window.documentPictureInPicture &&
        typeof window.documentPictureInPicture.requestWindow === "function"
    );
  }

  function syncPopoutButtonUI() {
    const btn = $("btn-popout-pip");
    if (!btn) return;
    if (!isPipSupported()) {
      btn.classList.add("hidden");
      return;
    }
    btn.classList.remove("hidden");
    const open = Boolean(pipWindow && !pipWindow.closed);
    btn.textContent = open ? "Close Pop-Out" : "Pop Out";
  }

  function makePipEl(doc, tag, className, text) {
    const el = doc.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  }

  function addPipKvRow(doc, grid, label, value) {
    grid.appendChild(makePipEl(doc, "div", "kv-key", label));
    grid.appendChild(makePipEl(doc, "div", "kv-val", value));
  }

  function renderPipWindow(force) {
    if (!pipWindow || pipWindow.closed) return;
    const doc = pipWindow.document;
    const renderKey = JSON.stringify({
      conn: lastConnBadgeState,
      node: currentBundleInfo ? currentBundleInfo.node_id : "",
      pairing: activeApproverPairing ? activeApproverPairing.pairing_id : "",
      pairingBusy: activeApproverPairing ? Boolean($("btn-approve-pairing")?.disabled) : false,
      req: activePromptReq ? activePromptReq.request_id : "",
      queueLen: pendingQueue.length,
      keysLen: heldKeys.length,
      policies: approvalPolicies.map((p) => p.id).join(","),
    });
    if (!force && renderKey === pipLastRenderKey) {
      if (activePromptReq) {
        updateCountdownDisplay(
          doc.getElementById("pip-countdown-progress"),
          doc.getElementById("pip-countdown-text"),
          activePromptReq.expiresAtMs || Date.now() + SIGN_RESPONSE_WINDOW_MS
        );
      }
      return;
    }
    pipLastRenderKey = renderKey;
    doc.body.textContent = "";

    const header = makePipEl(doc, "div", "pip-header");
    const brand = makePipEl(doc, "div", "pip-brand");
    const connBadge = makePipEl(doc, "span", "badge");
    if (lastConnBadgeState === "connected") {
      connBadge.classList.add("badge-ok");
      connBadge.textContent = "Connected";
    } else if (lastConnBadgeState === "connecting") {
      connBadge.classList.add("badge-warn");
      connBadge.textContent = "Connecting";
    } else if (lastConnBadgeState === "paused") {
      connBadge.classList.add("badge-warn");
      connBadge.textContent = "Paused";
    } else {
      connBadge.classList.add("badge-neutral");
      connBadge.textContent = "Disconnected";
    }
    brand.appendChild(connBadge);
    brand.appendChild(
      makePipEl(
        doc,
        "span",
        "pip-node-label",
        currentBundleInfo ? currentBundleInfo.node_id : "Not signed in"
      )
    );
    const focusBtn = makePipEl(doc, "button", "btn btn-sm", "Focus App");
    focusBtn.type = "button";
    focusBtn.addEventListener("click", () => focusRelevantBanner(""));
    header.appendChild(brand);
    header.appendChild(focusBtn);
    doc.body.appendChild(header);

    if (activeApproverPairing) {
      const p = activeApproverPairing;
      const card = makePipEl(doc, "div", "pip-card pip-pairing");
      card.appendChild(makePipEl(doc, "div", "pip-title", "New Device Pairing Request"));
      const grid = makePipEl(doc, "div", "pip-kv");
      addPipKvRow(doc, grid, "Device:", p.node_name || "(unknown)");
      addPipKvRow(doc, grid, "OS:", p.os_name || "(unknown)");
      addPipKvRow(doc, grid, "GitHub:", p.github_login ? `@${p.github_login}` : "(unknown)");
      addPipKvRow(doc, grid, "SAS Code:", $("approver-req-sas")?.textContent || "---");
      card.appendChild(grid);

      const busy = Boolean($("btn-approve-pairing")?.disabled);
      const row = makePipEl(doc, "div", "row mt-0");
      const appBtn = makePipEl(doc, "button", "btn btn-sm btn-success", "Approve Pairing");
      appBtn.type = "button";
      appBtn.disabled = busy;
      appBtn.addEventListener("click", () => respondToActivePairing(true));
      const denyBtn = makePipEl(doc, "button", "btn btn-sm btn-danger", "Deny");
      denyBtn.type = "button";
      denyBtn.disabled = busy;
      denyBtn.addEventListener("click", () => respondToActivePairing(false));
      row.appendChild(appBtn);
      row.appendChild(denyBtn);
      card.appendChild(row);
      doc.body.appendChild(card);
      return;
    }

    if (activePromptReq) {
      const r = activePromptReq;
      const card = makePipEl(doc, "div", "pip-card pip-alert");
      const titleRow = makePipEl(doc, "div", "row row-between mt-0 mb-6");
      titleRow.appendChild(makePipEl(doc, "div", "pip-title m-0", "SSH Sign Request"));
      if (pendingQueue.length > 0) {
        titleRow.appendChild(makePipEl(doc, "span", "badge badge-warn", `+${pendingQueue.length} queued`));
      }
      card.appendChild(titleRow);

      const cdWrap = makePipEl(doc, "div", "countdown-wrap");
      const cdMeta = makePipEl(doc, "div", "countdown-meta");
      cdMeta.appendChild(makePipEl(doc, "span", "", "Approval window"));
      const cdText = makePipEl(doc, "span", "mono-sm", "");
      cdText.id = "pip-countdown-text";
      cdMeta.appendChild(cdText);
      const cdBar = makePipEl(doc, "progress", "countdown-bar");
      cdBar.id = "pip-countdown-progress";
      cdBar.max = SIGN_RESPONSE_WINDOW_MS;
      cdWrap.appendChild(cdMeta);
      cdWrap.appendChild(cdBar);
      card.appendChild(cdWrap);

      if (!r.has_matching_key) {
        card.appendChild(
          makePipEl(
            doc,
            "div",
            "status-text text-err missing-key-warn",
            "Matching SSH private key not loaded in WASM agent."
          )
        );
      }

      const fullCmd = r.primary_cmdline || r.cmdline || r.comm;
      const grid = makePipEl(doc, "div", "pip-kv");
      addPipKvRow(doc, grid, "Host:", r.verified_node_id || r.hostname);
      addPipKvRow(
        doc,
        grid,
        "User:",
        r.is_userauth_request ? r.target_username || "(unknown)" : "Raw Challenge"
      );
      addPipKvRow(doc, grid, "Tool:", r.primary_tool);
      addPipKvRow(doc, grid, "Cmd:", fullCmd);
      addPipKvRow(doc, grid, "CWD:", r.cwd || "(unknown)");
      addPipKvRow(doc, grid, "Proc:", `${r.comm} (pid=${r.pid})`);
      addPipKvRow(doc, grid, "Key:", r.key_comment || r.key_fingerprint);
      if (r.ancestors && r.ancestors.length > 0) {
        const ancSummary = r.ancestors
          .slice(0, 3)
          .map((a) => `${a.comm}[${a.pid}]`)
          .join(" <- ");
        addPipKvRow(doc, grid, "Ancestry:", ancSummary);
      }
      card.appendChild(grid);

      const row = makePipEl(doc, "div", "row mt-0");
      const bOnce = makePipEl(doc, "button", "btn btn-sm btn-success", "Approve Once");
      bOnce.type = "button";
      bOnce.disabled = !r.has_matching_key;
      bOnce.addEventListener("click", approveActiveOnce);

      const bTool = makePipEl(doc, "button", "btn btn-sm btn-primary", `${r.primary_tool} (15m)`);
      bTool.type = "button";
      bTool.disabled = !r.has_matching_key;
      bTool.addEventListener("click", approveActiveTool15m);

      const bHost = makePipEl(doc, "button", "btn btn-sm", `${r.verified_node_id} (15m)`);
      bHost.type = "button";
      bHost.disabled = !r.has_matching_key;
      bHost.addEventListener("click", approveActiveHost15m);

      const bDeny = makePipEl(doc, "button", "btn btn-sm btn-danger", "Deny");
      bDeny.type = "button";
      bDeny.addEventListener("click", denyActiveRequest);

      row.appendChild(bOnce);
      row.appendChild(bTool);
      row.appendChild(bHost);
      row.appendChild(bDeny);
      card.appendChild(row);
      doc.body.appendChild(card);

      updateCountdownDisplay(
        cdBar,
        cdText,
        r.expiresAtMs || Date.now() + SIGN_RESPONSE_WINDOW_MS
      );
      return;
    }

    const idleCard = makePipEl(doc, "div", "pip-card");
    const idleBar = makePipEl(doc, "div", "sign-idle-bar muted");
    const dot = makePipEl(
      doc,
      "span",
      wsAuthenticated ? "ready-dot ready-dot-online" : "ready-dot"
    );
    idleBar.appendChild(dot);
    idleBar.appendChild(
      makePipEl(
        doc,
        "span",
        "",
        wsAuthenticated
          ? `Listening (${heldKeys.length} SSH key(s) loaded)`
          : "Waiting for connection..."
      )
    );
    idleCard.appendChild(idleBar);

    if (approvalPolicies.length > 0) {
      const polTitle = makePipEl(doc, "div", "muted mt-10 mb-4", "Active 15m auto-approve rules:");
      idleCard.appendChild(polTitle);
      const now = Date.now();
      for (const pol of approvalPolicies) {
        const remSec = Math.max(0, Math.ceil((pol.expiresAtMs - now) / 1000));
        const pRow = makePipEl(doc, "div", "pip-policy-row");
        pRow.appendChild(
          makePipEl(
            doc,
            "span",
            "",
            `${pol.host} • ${pol.tool === "*" ? "ALL (*)" : pol.tool} (${Math.floor(remSec / 60)}m)`
          )
        );
        const rev = makePipEl(doc, "button", "btn btn-sm btn-danger", "Revoke");
        rev.type = "button";
        rev.addEventListener("click", () => {
          approvalPolicies = approvalPolicies.filter((item) => item.id !== pol.id);
          renderPoliciesUI();
          schedulePersistState(true);
        });
        pRow.appendChild(rev);
        idleCard.appendChild(pRow);
      }
    }
    doc.body.appendChild(idleCard);
  }

  async function togglePipWindow() {
    if (!isPipSupported()) return;
    if (pipWindow && !pipWindow.closed) {
      pipWindow.close();
      return;
    }
    try {
      const win = await window.documentPictureInPicture.requestWindow({
        width: 420,
        height: 360,
      });
      pipWindow = win;
      pipLastRenderKey = "";
      const doc = win.document;
      doc.title = "Sshcast Monitor";
      const link = doc.createElement("link");
      link.rel = "stylesheet";
      link.href = new URL("./styles.css", window.location.href).href;
      doc.head.appendChild(link);
      doc.body.className = "pip-body";
      win.addEventListener("keydown", handleApprovalShortcut);
      win.addEventListener("pagehide", () => {
        if (pipWindow === win) {
          pipWindow = null;
          pipLastRenderKey = "";
          syncPopoutButtonUI();
        }
      });
      syncPopoutButtonUI();
      renderPipWindow(true);
    } catch (err) {
      logEvent("warn", `Could not open Pop-Out window: ${err.message || err}`);
    }
  }

  function executeSignDecision(requestId, approved) {
    if (!wasmEngine) return;
    const res = wasmEngine.call({
      op: "decide_sign_request",
      request_id: requestId,
      approved: Boolean(approved),
      eph_p384_seed_b64: randomBytesB64(48),
      mlkem_m_b64: randomBytesB64(32),
      nonce_b64: randomBytesB64(12),
    });
    if (res.frame_b64) {
      sendFrameB64(res.frame_b64);
    }
    if (!res.ok) {
      logEvent("error", `Sign decision for ${requestId} failed: ${res.error}`);
    } else if (approved) {
      logEvent("ok", `Signed and approved request ${requestId}.`);
    } else {
      logEvent("warn", `Denied SignRequest ${requestId}.`);
    }
  }

  function addApprovalPolicy(host, tool) {
    const expiresAtMs = Date.now() + MAX_POLICY_TTL_MS;
    approvalPolicies = approvalPolicies.filter(
      (p) => !(p.host === host && p.tool === tool)
    );
    approvalPolicies.push({
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      host,
      tool,
      expiresAtMs,
    });
    renderPoliciesUI();
    schedulePersistState(true);
    logEvent(
      "info",
      `Added 15-minute auto-approve rule: tool="${tool}" on host="${host}"`
    );
  }

  function matchesApprovalPolicy(req) {
    const now = Date.now();
    const prevLen = approvalPolicies.length;
    approvalPolicies = approvalPolicies.filter((p) => p.expiresAtMs > now);
    if (approvalPolicies.length !== prevLen) {
      renderPoliciesUI();
      schedulePersistState(true);
    }
    for (const p of approvalPolicies) {
      if (
        p.host === req.verified_node_id &&
        (p.tool === "*" || p.tool === req.primary_tool)
      ) {
        return true;
      }
    }
    return false;
  }

  function renderPoliciesUI() {
    const now = Date.now();
    approvalPolicies = approvalPolicies.filter((p) => p.expiresAtMs > now);
    const polSec = $("policies-section");
    if (polSec) {
      polSec.classList.toggle("hidden", approvalPolicies.length === 0);
    }
    const tbody = $("policies-tbody");
    if (!tbody) return;
    tbody.textContent = "";
    if (approvalPolicies.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "empty-cell";
      td.textContent = "No active 15-minute auto-approve rules.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      renderPipWindow(false);
      return;
    }
    for (const p of approvalPolicies) {
      const remSec = Math.max(0, Math.ceil((p.expiresAtMs - now) / 1000));
      const mins = Math.floor(remSec / 60);
      const secs = remSec % 60;

      const tr = document.createElement("tr");

      const tdHost = document.createElement("td");
      const hostCode = document.createElement("code");
      hostCode.textContent = p.host;
      tdHost.appendChild(hostCode);

      const tdTool = document.createElement("td");
      const toolCode = document.createElement("code");
      toolCode.textContent = p.tool === "*" ? "ALL (*)" : p.tool;
      tdTool.appendChild(toolCode);

      const tdExp = document.createElement("td");
      tdExp.textContent = `${mins}m ${secs}s`;

      const tdAct = document.createElement("td");
      const revokeBtn = document.createElement("button");
      revokeBtn.type = "button";
      revokeBtn.className = "btn btn-sm btn-danger";
      revokeBtn.textContent = "Revoke";
      revokeBtn.addEventListener("click", () => {
        approvalPolicies = approvalPolicies.filter((item) => item.id !== p.id);
        renderPoliciesUI();
        schedulePersistState(true);
      });
      tdAct.appendChild(revokeBtn);

      tr.appendChild(tdHost);
      tr.appendChild(tdTool);
      tr.appendChild(tdExp);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
    renderPipWindow(false);
  }

  function refreshKeysUI() {
    if (!wasmEngine) return;
    const res = wasmEngine.call({ op: "list_ssh_keys" });
    if (!res.ok) return;
    heldKeys = res.keys || [];
    const tbody = $("keys-tbody");
    tbody.textContent = "";
    if (heldKeys.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "empty-cell";
      td.textContent = "No SSH keys loaded in browser WASM agent yet. Generate or import a key below.";
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      for (const k of heldKeys) {
        const tr = document.createElement("tr");

        const tdType = document.createElement("td");
        const typeSpan = document.createElement("span");
        typeSpan.className = "badge badge-ok";
        typeSpan.textContent = k.key_type;
        tdType.appendChild(typeSpan);

        const tdFp = document.createElement("td");
        const fpCode = document.createElement("code");
        fpCode.textContent = k.fingerprint_sha256;
        tdFp.appendChild(fpCode);

        const tdComment = document.createElement("td");
        tdComment.textContent = k.comment || "(no comment)";

        const tdAct = document.createElement("td");
        const actRow = document.createElement("div");
        actRow.className = "row mt-0";

        if (k.authorized_key_line) {
          const copyBtn = document.createElement("button");
          copyBtn.type = "button";
          copyBtn.className = "btn btn-sm";
          copyBtn.textContent = "Copy Pub";
          copyBtn.addEventListener("click", () => {
            copyToClipboard(k.authorized_key_line, copyBtn);
          });
          actRow.appendChild(copyBtn);
        }

        const rmBtn = document.createElement("button");
        rmBtn.type = "button";
        rmBtn.className = "btn btn-sm btn-danger";
        rmBtn.textContent = "Remove";
        rmBtn.addEventListener("click", () => {
          wasmEngine.call({ op: "remove_ssh_key", fingerprint_sha256: k.fingerprint_sha256 });
          logEvent("info", `Removed SSH key ${k.fingerprint_sha256} from WASM agent.`);
          refreshKeysUI();
          updateIdentityUI();
          sendStatusFrame();
          schedulePersistState(true);
        });
        actRow.appendChild(rmBtn);
        tdAct.appendChild(actRow);

        tr.appendChild(tdType);
        tr.appendChild(tdFp);
        tr.appendChild(tdComment);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      }
    }
    $("keys-count-badge").textContent = `${heldKeys.length} Key(s)`;
  }

  function generateEphemeralSshKey() {
    if (!wasmEngine) return;
    const keyType = $("gen-key-type-select").value || "ecdsa-sha2-nistp384";
    const seedLen =
      keyType === "ssh-ed25519" ? 32 : keyType === "ecdsa-sha2-nistp521" ? 80 : 64;
    const comment = $("gen-key-comment-input").value.trim() || "browser-workstation";
    const res = wasmEngine.call({
      op: "generate_ssh_key",
      key_type: keyType,
      seed_b64: randomBytesB64(seedLen),
      comment,
    });
    if (!res.ok || !res.added_key) {
      $("key-add-status").textContent = res.error || "Failed to generate SSH key";
      $("key-add-status").className = "status-text text-err";
      return;
    }
    const k = res.added_key;
    $("gen-key-pub-line").textContent = k.authorized_key_line || "";
    $("gen-key-output").classList.remove("hidden");
    $("key-add-status").textContent = `Generated ${k.key_type} ${k.fingerprint_sha256} (${k.comment})`;
    $("key-add-status").className = "status-text text-ok";
    logEvent(
      "ok",
      `Generated SSH key in WASM agent: ${k.fingerprint_sha256} (${k.comment})`
    );
    refreshKeysUI();
    updateIdentityUI();
    sendStatusFrame();
    schedulePersistState(true);
  }

  function addKeyFromPemInput() {
    if (!wasmEngine) return;
    const pem = $("ssh-key-pem-input").value.trim();
    const passphrase = $("ssh-key-passphrase-input").value;
    if (!pem) {
      $("key-add-status").textContent = "Paste or select an OpenSSH private key first.";
      $("key-add-status").className = "status-text text-err";
      return;
    }
    const res = wasmEngine.call({
      op: "add_ssh_key",
      pem,
      passphrase,
    });
    if (!res.ok) {
      $("key-add-status").textContent = res.error || "Failed to load key";
      $("key-add-status").className = "status-text text-err";
      if (res.needs_passphrase) {
        $("ssh-key-passphrase-input").focus();
      }
      logEvent("error", `Failed to add SSH key: ${res.error}`);
      return;
    }
    $("ssh-key-pem-input").value = "";
    $("ssh-key-passphrase-input").value = "";
    $("ssh-key-file-input").value = "";
    const k = res.added_key;
    $("key-add-status").textContent = `Loaded ${k.key_type} ${k.fingerprint_sha256} (${k.comment || "no comment"})`;
    $("key-add-status").className = "status-text text-ok";
    logEvent(
      "ok",
      `Loaded SSH private key into WASM agent: ${k.fingerprint_sha256} (${k.comment || "no comment"})`
    );
    refreshKeysUI();
    updateIdentityUI();
    sendStatusFrame();
    schedulePersistState(true);
  }

  function renderZellijHosts() {
    const tbody = $("zellij-hosts-tbody");
    const hostsBadge = $("hosts-count-badge");
    const onlineCount = (zellijHosts || []).length;
    if (hostsBadge) {
      hostsBadge.textContent = `${onlineCount} Online`;
      hostsBadge.className = onlineCount > 0 ? "badge badge-ok" : "badge badge-neutral";
    }
    if (!tbody) return;
    tbody.textContent = "";
    if (!zellijHosts || zellijHosts.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 3;
      td.className = "empty-cell";
      td.textContent = "No online Zellij relay hosts reported for this user.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const h of zellijHosts) {
      const tr = document.createElement("tr");

      const tdNode = document.createElement("td");
      const nodeCode = document.createElement("code");
      nodeCode.textContent = h.node_id;
      tdNode.appendChild(nodeCode);

      const tdStatus = document.createElement("td");
      const stBadge = document.createElement("span");
      stBadge.className = h.zellij_enabled ? "badge badge-ok" : "badge badge-neutral";
      stBadge.textContent = h.zellij_enabled ? "Online" : "Disabled";
      tdStatus.appendChild(stBadge);

      const tdSess = document.createElement("td");
      const sessions = h.sessions || [];
      if (sessions.length === 0) {
        const empty = document.createElement("span");
        empty.className = "muted";
        empty.textContent = "No active sessions";
        tdSess.appendChild(empty);
      } else {
        for (const s of sessions) {
          const sb = document.createElement("span");
          sb.className = `badge session-badge ${s.exited ? "badge-neutral" : "badge-ok"}`;
          sb.textContent = s.created_info ? `${s.name} (${s.created_info})` : s.name;
          tdSess.appendChild(sb);
        }
      }

      tr.appendChild(tdNode);
      tr.appendChild(tdStatus);
      tr.appendChild(tdSess);
      tbody.appendChild(tr);
    }
  }

  function probeConnectionOnWake() {
    syncNotificationUI();
    maybeRenewUserCert(false);
    checkForWebAppUpdate({ force: false, reason: "wake" });
    if (!wantConnected || pausedByOtherTab || manualDisconnect || !currentBundleInfo) {
      return;
    }
    if (!ws || ws.readyState === WebSocket.CLOSED || ws.readyState === WebSocket.CLOSING) {
      connectWebSocket();
      return;
    }
    if (ws.readyState === WebSocket.OPEN) {
      if (lastServerActivityMs > 0 && Date.now() - lastServerActivityMs > WS_STALE_TIMEOUT_MS) {
        logEvent("warn", "WebSocket connection stale after sleep/offline; reconnecting...");
        lastServerActivityMs = 0;
        connectWebSocket();
      } else if (!lastServerActivityMs || Date.now() - lastServerActivityMs > WS_WAKE_PROBE_MS) {
        sendStatusFrame();
      }
    }
  }

  function wireEvents() {
    keepaliveScheduler = createKeepaliveScheduler();

    const markActivity = () => {
      lastInputEpochMs = Date.now();
    };
    const unlockAudioOnce = () => {
      ensureAudioContext();
    };
    window.addEventListener("pointerdown", unlockAudioOnce, { once: true, passive: true });
    window.addEventListener("keydown", unlockAudioOnce, { once: true, passive: true });
    window.addEventListener("mousemove", markActivity, { passive: true });
    window.addEventListener("keydown", markActivity, { passive: true });
    window.addEventListener("click", markActivity, { passive: true });
    window.addEventListener("keydown", handleApprovalShortcut);

    window.addEventListener("beforeunload", () => {
      if (pipWindow && !pipWindow.closed) {
        try {
          pipWindow.close();
        } catch (_) {}
      }
      if (keepaliveScheduler) {
        keepaliveScheduler.destroy();
      }
      if (activeEnroll) {
        closeEnrollPopup();
        try {
          fetch(`${activeEnroll.operatorUrl}/api/v1/enroll/cancel`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${activeEnroll.pollToken}`,
            },
            body: JSON.stringify({ state: activeEnroll.state }),
            keepalive: true,
          });
        } catch (_) {}
      }
    });

    // PWA Install prompt
    window.addEventListener("beforeinstallprompt", (ev) => {
      ev.preventDefault();
      deferredInstallPrompt = ev;
      $("btn-install-pwa")?.classList.remove("hidden");
    });
    window.addEventListener("appinstalled", () => {
      deferredInstallPrompt = null;
      $("btn-install-pwa")?.classList.add("hidden");
      logEvent("ok", "Installed Sshcast Browser Workstation as a standalone PWA.");
    });
    $("btn-install-pwa")?.addEventListener("click", async () => {
      if (!deferredInstallPrompt) return;
      deferredInstallPrompt.prompt();
      try {
        await deferredInstallPrompt.userChoice;
      } catch (_) {}
      deferredInstallPrompt = null;
      $("btn-install-pwa")?.classList.add("hidden");
    });

    // Settings popover & fallback
    const settingsBtn = $("btn-settings-popover");
    const settingsPop = $("settings-popover");
    if (settingsBtn && settingsPop) {
      if (Object.hasOwn(HTMLElement.prototype, "popover")) {
        settingsPop.addEventListener("toggle", (ev) => {
          settingsBtn.setAttribute("aria-expanded", String(ev.newState === "open"));
        });
      } else {
        settingsBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          const isOpen = settingsPop.classList.toggle("popover-open-fallback");
          settingsBtn.setAttribute("aria-expanded", String(isOpen));
        });
        document.addEventListener("click", (ev) => {
          if (
            settingsPop.classList.contains("popover-open-fallback") &&
            !settingsPop.contains(ev.target) &&
            ev.target !== settingsBtn
          ) {
            settingsPop.classList.remove("popover-open-fallback");
            settingsBtn.setAttribute("aria-expanded", "false");
          }
        });
        document.addEventListener("keydown", (ev) => {
          if (ev.key === "Escape" && settingsPop.classList.contains("popover-open-fallback")) {
            settingsPop.classList.remove("popover-open-fallback");
            settingsBtn.setAttribute("aria-expanded", "false");
          }
        });
      }
    }

    $("btn-test-chime")?.addEventListener("click", () => {
      playAlertBeep(true);
    });

    $("btn-toggle-all-sections")?.addEventListener("click", () => {
      const expand = $("btn-toggle-all-sections").getAttribute("aria-expanded") !== "true";
      for (const id of TOP_SECTION_IDS) {
        sectionOverrides[id] = expand;
        setDetailsOpenProgrammatic($(id), expand);
      }
      if (expand && wsAuthenticated) {
        requestZellijHosts(false);
      }
      syncToggleAllSectionsButton();
      schedulePersistState(true);
    });

    $("btn-popout-pip")?.addEventListener("click", () => {
      togglePipWindow();
    });

    $("btn-clear-log")?.addEventListener("click", () => {
      const logBox = $("event-log");
      if (logBox) logBox.textContent = "";
      updateLogCountBadge();
    });

    // GitHub OAuth & Pairing / Recovery events
    $("github-enroll-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      startGitHubLogin();
    });

    $("btn-cancel-enroll").addEventListener("click", () => {
      cancelActiveEnrollment("GitHub enrollment canceled.");
    });

    $("btn-sign-out").addEventListener("click", () => {
      signOutAndClearMemory();
    });

    $("btn-delete-account").addEventListener("click", () => {
      $("delete-confirm-input").value = "";
      $("delete-dialog-status").textContent = "";
      $("dialog-delete-account").showModal();
      $("delete-confirm-input").focus();
    });

    $("btn-close-delete-dialog").addEventListener("click", () => {
      $("dialog-delete-account").close();
    });

    $("delete-account-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      deleteAccountOnOperator();
    });

    $("unlock-vault-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      unlockWithRecoveryPassphrase();
    });

    $("btn-open-reset-dialog").addEventListener("click", () => {
      $("reset-confirm-input").value = "";
      $("reset-dialog-status").textContent = "";
      $("dialog-reset-root-key").showModal();
      $("reset-confirm-input").focus();
    });

    $("btn-close-reset-dialog").addEventListener("click", () => {
      $("dialog-reset-root-key").close();
    });

    $("reset-root-key-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      confirmResetRootKey();
    });

    // Approver pairing events
    $("btn-approve-pairing").addEventListener("click", () => {
      respondToActivePairing(true);
    });
    $("btn-deny-pairing").addEventListener("click", () => {
      respondToActivePairing(false);
    });

    // Manual bundle & root key import/export
    $("btn-connect").addEventListener("click", () => {
      if (applyBundle($("bundle-input").value, false)) {
        connectWebSocket();
      }
    });

    $("btn-disconnect").addEventListener("click", () => {
      disconnectWebSocket();
    });

    $("btn-quick-connect").addEventListener("click", () => {
      connectWebSocket();
    });

    $("btn-quick-disconnect").addEventListener("click", () => {
      disconnectWebSocket();
    });

    $("btn-clear-storage").addEventListener("click", async () => {
      await vaultStore.clearVaultOnly();
      updateStorageStatusUI();
      logEvent("info", "Cleared encrypted vault from browser storage (in-memory state unchanged).");
    });

    $("persistence-mode-select").addEventListener("change", async (ev) => {
      const nextMode = ev.target.value;
      const prevMode = vaultStore.getMode();
      if (persistDebounceTimer) {
        clearTimeout(persistDebounceTimer);
        persistDebounceTimer = null;
      }
      try {
        const snap =
          nextMode !== "memory" && hasMeaningfulState() ? buildPersistSnapshot() : null;
        await vaultStore.setMode(nextMode, snap);
        updateStorageStatusUI();
        updateIdentityUI();
        logEvent("info", `Switched browser persistence mode to '${nextMode}'.`);
      } catch (err) {
        ev.target.value = prevMode;
        updateStorageStatusUI();
        logEvent("error", `Failed to switch persistence mode: ${err.message || err}`);
      }
    });

    $("btn-import-root-key").addEventListener("click", () => {
      importRootKeyToken();
    });

    $("btn-export-root-key").addEventListener("click", () => {
      openExportRootKeyDialog();
    });

    $("btn-copy-exported-rk").addEventListener("click", (ev) => {
      copyToClipboard($("export-root-key-token").textContent, ev.currentTarget);
    });

    $("btn-close-export-dialog").addEventListener("click", () => {
      $("export-root-key-token").textContent = "";
      $("dialog-export-root-key").close();
    });

    $("dialog-export-root-key").addEventListener("close", () => {
      $("export-root-key-token").textContent = "";
    });

    // Recovery Vault & Bundle Minting
    $("set-vault-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      setRecoveryVault();
    });

    $("btn-remove-vault").addEventListener("click", () => {
      removeRecoveryVault();
    });

    $("mint-role-select").addEventListener("change", () => {
      updateMintIncludeRootKeyState();
    });

    $("mint-bundle-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      mintNodeBundle();
    });

    $("btn-copy-mint-cmd").addEventListener("click", (ev) => {
      copyToClipboard(lastMintedCommand, ev.currentTarget);
    });

    $("btn-copy-mint-token").addEventListener("click", (ev) => {
      copyToClipboard(lastMintedBundle, ev.currentTarget);
    });

    $("enroll-operator-input").addEventListener("change", () => {
      updateIdentityUI();
      schedulePersistState(true);
    });

    for (const id of [
      "enroll-node-input",
      "enroll-domain-input",
      "enroll-operator-input",
      "ws-url-input",
      "gen-key-comment-input",
    ]) {
      $(id).addEventListener("input", () => {
        schedulePersistState(false);
      });
    }

    for (const id of ALL_DISCLOSURE_IDS) {
      const el = $(id);
      if (!el) continue;
      el.addEventListener("toggle", () => {
        if (programmaticToggleTargets.has(el)) {
          const expected = programmaticToggleTargets.get(el);
          programmaticToggleTargets.delete(el);
          if (el.open === expected) {
            return;
          }
        }
        sectionOverrides[id] = Boolean(el.open);
        if (id === "section-hosts" && el.open && wsAuthenticated) {
          requestZellijHosts(false);
        }
        syncToggleAllSectionsButton();
        schedulePersistState(true);
      });
    }

    // Header controls & notifications
    $("force-active-chk").addEventListener("change", () => {
      sendStatusFrame();
      schedulePersistState(true);
    });

    $("report-presence-chk").addEventListener("change", () => {
      sendStatusFrame();
      schedulePersistState(true);
    });

    $("enable-pairing-poll-chk").addEventListener("change", () => {
      if (wasmEngine) {
        const status = wasmEngine.call({ op: "get_identity_status" });
        syncPairingApproverListener(status.ok ? status : null, currentOperatorUrl());
      }
      schedulePersistState(true);
    });

    $("sound-alert-chk").addEventListener("change", (ev) => {
      if (ev.target.checked) {
        ensureAudioContext();
      }
      schedulePersistState(true);
    });

    $("btn-enable-notifications").addEventListener("click", async () => {
      if (!("Notification" in window)) {
        logEvent("warn", "Browser desktop notifications are not supported in this context.");
        return;
      }
      if (Notification.permission === "granted") {
        await showOsNotification(
          "sshcast-test",
          "Sshcast Alerts Active",
          "Incoming SSH signing and pairing requests will surface this alert.",
          { kind: "test" }
        );
        return;
      }
      const perm = await Notification.requestPermission();
      syncNotificationUI();
      logEvent("info", `Desktop notification permission: ${perm}`);
    });

    // SSH Key Ring controls
    $("btn-generate-ssh-key").addEventListener("click", () => {
      generateEphemeralSshKey();
    });

    $("btn-copy-gen-pubkey").addEventListener("click", (ev) => {
      copyToClipboard($("gen-key-pub-line").textContent, ev.currentTarget);
    });

    $("ssh-key-file-input").addEventListener("change", (ev) => {
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        $("ssh-key-pem-input").value = String(reader.result || "");
        $("key-add-status").textContent = `Selected file "${file.name}". Click "Load Key into WASM Agent" (enter passphrase if encrypted).`;
        $("key-add-status").className = "status-text";
      };
      reader.readAsText(file);
    });

    $("btn-add-ssh-key").addEventListener("click", () => {
      addKeyFromPemInput();
    });

    // Signing approvals
    $("btn-approve-once").addEventListener("click", approveActiveOnce);
    $("btn-approve-tool-15m").addEventListener("click", approveActiveTool15m);
    $("btn-approve-host-15m").addEventListener("click", approveActiveHost15m);
    $("btn-deny-req").addEventListener("click", denyActiveRequest);

    $("btn-refresh-zellij").addEventListener("click", () => {
      requestZellijHosts(true);
    });

    $("btn-reload-app-update").addEventListener("click", () => {
      reloadForAppUpdate();
    });
    $("btn-dismiss-app-update").addEventListener("click", () => {
      dismissAppUpdateBanner();
    });

    if (syncChannel) {
      syncChannel.addEventListener("message", (ev) => {
        const msg = ev.data || {};
        if (!msg || msg.sender === tabInstanceId) return;
        if (vaultStore.getMode() !== "persistent") return;
        if (msg.type === "claim_active") {
          if (
            currentBundleInfo &&
            currentBundleInfo.node_id &&
            currentBundleInfo.node_id === msg.nodeId &&
            (ws || (keepaliveScheduler && keepaliveScheduler.has("ws_reconnect")))
          ) {
            pausedByOtherTab = true;
            disconnectWebSocket({
              preserveWantConnected: true,
              badgeState: "paused",
              reason: "Paused (active in another tab)",
            });
            logEvent(
              "info",
              "Paused WebSocket connection because another tab took ownership of this workstation node."
            );
          }
        } else if (msg.type === "sign_out") {
          signOutAndClearMemory({ fromOtherTab: true });
        }
      });
    }

    keepaliveScheduler.setRepeating("ui_second_tick", 1000, () => {
      if (approvalPolicies.length > 0) {
        renderPoliciesUI();
      }
      tickActiveRequestCountdown();
      if (
        wsConnected &&
        wsAuthenticated &&
        wantConnected &&
        !pausedByOtherTab &&
        lastServerActivityMs > 0 &&
        Date.now() - lastServerActivityMs > WS_STALE_TIMEOUT_MS
      ) {
        logEvent("warn", "Coordinator heartbeat stalled (>65s); reconnecting WebSocket...");
        lastServerActivityMs = 0;
        connectWebSocket();
      }
    });

    certRenewInterval = setInterval(() => {
      maybeRenewUserCert(false);
      checkForWebAppUpdate({ force: false, reason: "periodic" });
    }, CERT_RENEW_POLL_MS);

    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) {
        probeConnectionOnWake();
      }
    });

    window.addEventListener("online", () => {
      logEvent("info", "Browser network came back online; checking workstation connection...");
      probeConnectionOnWake();
    });
  }

  window.addEventListener("DOMContentLoaded", () => {
    syncNotificationUI();
    syncPopoutButtonUI();
    renderAttentionFrame();
    updateLogCountBadge();
    registerServiceWorker();
    wireEvents();
    initWasm();
  });
})();
