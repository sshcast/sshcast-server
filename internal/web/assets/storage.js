// Sshcast Browser Workstation Encrypted Persistence Store
// Uses IndexedDB + a non-extractable WebCrypto AES-256-GCM wrapping key in persistent mode,
// and a double-encrypted sessionStorage envelope in tab-only mode.

((root) => {
  "use strict";

  const DB_NAME = "sshcast_workstation_vault_v1";
  const DB_VERSION = 1;
  const KEY_STORE = "keys";
  const VAULT_STORE = "vault";
  const KEY_RECORD_ID = "device_wrapping_key_v1";
  const VAULT_RECORD_ID = "workstation_state_v1";

  const LS_MODE_KEY = "sshcast_wasm_persist_mode_v1";
  const SS_TAB_MODE_KEY = "sshcast_wasm_tab_mode_v1";
  const SS_TAB_SECRET_KEY = "sshcast_wasm_tab_secret_v1";
  const SS_TAB_VAULT_KEY = "sshcast_wasm_tab_vault_v1";

  const LEGACY_BUNDLE_KEY = "sshcast_wasm_bundle_v1";
  const LEGACY_WS_URL_KEY = "sshcast_wasm_ws_url_v1";

  const AAD_PERSISTENT = "sshcast-browser-workstation:v1:persistent";
  const AAD_TAB_INNER = "sshcast-browser-workstation:v1:tab-inner";
  const AAD_TAB_OUTER = "sshcast-browser-workstation:v1:tab-outer";

  const VALID_MODES = new Set(["persistent", "tab", "memory"]);

  function safeStorage(storage) {
    if (!storage) return null;
    try {
      return {
        getItem(k) {
          try {
            return storage.getItem(k);
          } catch (_) {
            return null;
          }
        },
        setItem(k, v) {
          try {
            storage.setItem(k, v);
            return true;
          } catch (_) {
            return false;
          }
        },
        removeItem(k) {
          try {
            storage.removeItem(k);
            return true;
          } catch (_) {
            return false;
          }
        },
      };
    } catch (_) {
      return null;
    }
  }

  function bytesToB64(bytes) {
    if (typeof Buffer !== "undefined" && typeof btoa !== "function") {
      return Buffer.from(bytes).toString("base64");
    }
    let bin = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function b64ToBytes(b64) {
    if (typeof Buffer !== "undefined" && typeof atob !== "function") {
      return new Uint8Array(Buffer.from(b64, "base64"));
    }
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  }

  function createVaultStore(env) {
    const g = env || root;
    const indexedDBApi = g.indexedDB || null;
    const cryptoApi = g.crypto || null;
    const subtle = cryptoApi && cryptoApi.subtle ? cryptoApi.subtle : null;
    const localStorageApi = safeStorage(g.localStorage);
    const sessionStorageApi = safeStorage(g.sessionStorage);
    const isSecure = g.isSecureContext !== false;

    const encoder = new TextEncoder();
    const decoder = new TextDecoder();

    let dbPromise = null;
    let keyPromise = null;
    let generation = 0;
    let opChain = Promise.resolve();
    let lastSavedAtMs = null;

    function isAvailable() {
      return Boolean(
        isSecure &&
          cryptoApi &&
          typeof cryptoApi.getRandomValues === "function" &&
          subtle &&
          indexedDBApi &&
          typeof indexedDBApi.open === "function"
      );
    }

    function unavailableReason() {
      if (!isSecure) {
        return "Requires HTTPS or localhost (Secure Context)";
      }
      if (!cryptoApi || !subtle || typeof cryptoApi.getRandomValues !== "function") {
        return "WebCrypto AES-GCM unavailable";
      }
      if (!indexedDBApi || typeof indexedDBApi.open !== "function") {
        return "IndexedDB unavailable";
      }
      return "";
    }

    function getMode() {
      if (sessionStorageApi) {
        const tabMode = sessionStorageApi.getItem(SS_TAB_MODE_KEY);
        if (tabMode === "tab" || tabMode === "memory") {
          return tabMode;
        }
      }
      if (localStorageApi) {
        const lsMode = localStorageApi.getItem(LS_MODE_KEY);
        if (lsMode === "memory") {
          return "memory";
        }
      }
      return "persistent";
    }

    function enqueue(fn) {
      const next = opChain.then(fn, fn);
      opChain = next.catch(() => {});
      return next;
    }

    function openDb() {
      if (!indexedDBApi) {
        return Promise.reject(new Error("IndexedDB is not available"));
      }
      if (dbPromise) return dbPromise;
      dbPromise = new Promise((resolve, reject) => {
        let req;
        try {
          req = indexedDBApi.open(DB_NAME, DB_VERSION);
        } catch (err) {
          dbPromise = null;
          reject(err);
          return;
        }
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains(KEY_STORE)) {
            db.createObjectStore(KEY_STORE, { keyPath: "id" });
          }
          if (!db.objectStoreNames.contains(VAULT_STORE)) {
            db.createObjectStore(VAULT_STORE, { keyPath: "id" });
          }
        };
        req.onblocked = () => {
          dbPromise = null;
          reject(new Error("IndexedDB open blocked by another connection"));
        };
        req.onerror = () => {
          dbPromise = null;
          reject(req.error || new Error("Failed to open IndexedDB vault"));
        };
        req.onsuccess = () => {
          const db = req.result;
          db.onversionchange = () => {
            try {
              db.close();
            } catch (_) {}
            dbPromise = null;
            keyPromise = null;
          };
          db.onclose = () => {
            dbPromise = null;
            keyPromise = null;
          };
          resolve(db);
        };
      });
      return dbPromise;
    }

    async function idbGet(storeName, id) {
      const db = await openDb();
      return new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, "readonly");
        const store = tx.objectStore(storeName);
        const req = store.get(id);
        let settled = false;
        const fail = (err) => {
          if (settled) return;
          settled = true;
          reject(err || new Error(`IndexedDB get failed on ${storeName}`));
        };
        req.onsuccess = () => {
          if (settled) return;
          settled = true;
          resolve(req.result || null);
        };
        req.onerror = () => fail(req.error);
        tx.onerror = () => fail(tx.error);
        tx.onabort = () => fail(tx.error);
      });
    }

    async function idbPut(storeName, value) {
      const db = await openDb();
      return new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, "readwrite");
        const store = tx.objectStore(storeName);
        const req = store.put(value);
        let settled = false;
        const fail = (err) => {
          if (settled) return;
          settled = true;
          reject(err || new Error(`IndexedDB put failed on ${storeName}`));
        };
        tx.oncomplete = () => {
          if (settled) return;
          settled = true;
          resolve();
        };
        req.onerror = () => fail(req.error);
        tx.onerror = () => fail(tx.error);
        tx.onabort = () => fail(tx.error);
      });
    }

    async function idbDelete(storeName, id) {
      const db = await openDb();
      return new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, "readwrite");
        const store = tx.objectStore(storeName);
        const req = store.delete(id);
        let settled = false;
        const fail = (err) => {
          if (settled) return;
          settled = true;
          reject(err || new Error(`IndexedDB delete failed on ${storeName}`));
        };
        tx.oncomplete = () => {
          if (settled) return;
          settled = true;
          resolve();
        };
        req.onerror = () => fail(req.error);
        tx.onerror = () => fail(tx.error);
        tx.onabort = () => fail(tx.error);
      });
    }

    // Never await WebCrypto inside an open IndexedDB transaction; Safari/Firefox auto-commit
    // IDB transactions across non-IDB microtasks.
    function getOrCreateDeviceKey() {
      if (!isAvailable()) {
        return Promise.reject(new Error(unavailableReason() || "Encrypted storage unavailable"));
      }
      if (keyPromise) return keyPromise;
      keyPromise = (async () => {
        const existing = await idbGet(KEY_STORE, KEY_RECORD_ID);
        if (existing && existing.key) {
          return existing.key;
        }
        const key = await subtle.generateKey(
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"]
        );
        await idbPut(KEY_STORE, {
          id: KEY_RECORD_ID,
          key,
          createdAtMs: Date.now(),
        });
        return key;
      })().catch((err) => {
        keyPromise = null;
        throw err;
      });
      return keyPromise;
    }

    async function getDeviceKeyIfPresent() {
      if (!isAvailable()) return null;
      const existing = await idbGet(KEY_STORE, KEY_RECORD_ID);
      return existing && existing.key ? existing.key : null;
    }

    async function encryptJson(key, value, aadStr) {
      const iv = cryptoApi.getRandomValues(new Uint8Array(12));
      const pt = encoder.encode(JSON.stringify(value));
      const aad = encoder.encode(aadStr);
      try {
        const ctBuf = await subtle.encrypt(
          { name: "AES-GCM", iv, additionalData: aad },
          key,
          pt
        );
        return {
          v: 1,
          alg: "AES-256-GCM",
          iv: bytesToB64(iv),
          ct: bytesToB64(new Uint8Array(ctBuf)),
        };
      } finally {
        pt.fill(0);
      }
    }

    async function decryptJson(key, box, aadStr) {
      if (!box || box.v !== 1 || typeof box.iv !== "string" || typeof box.ct !== "string") {
        throw new Error("Invalid encrypted vault envelope");
      }
      const iv = b64ToBytes(box.iv);
      if (iv.length !== 12) {
        throw new Error("Invalid AES-GCM IV length");
      }
      const ct = b64ToBytes(box.ct);
      const aad = encoder.encode(aadStr);
      const ptBuf = await subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        key,
        ct
      );
      const ptBytes = new Uint8Array(ptBuf);
      try {
        return JSON.parse(decoder.decode(ptBytes));
      } finally {
        ptBytes.fill(0);
      }
    }

    async function importTabInnerKey(createIfMissing) {
      if (!sessionStorageApi) {
        throw new Error("sessionStorage is unavailable for tab-only mode");
      }
      let secretB64 = sessionStorageApi.getItem(SS_TAB_SECRET_KEY);
      if (!secretB64) {
        if (!createIfMissing) {
          throw new Error("Missing per-tab encryption secret");
        }
        const raw = cryptoApi.getRandomValues(new Uint8Array(32));
        try {
          secretB64 = bytesToB64(raw);
          if (!sessionStorageApi.setItem(SS_TAB_SECRET_KEY, secretB64)) {
            throw new Error("Failed to store per-tab encryption secret");
          }
        } finally {
          raw.fill(0);
        }
      }
      const rawKey = b64ToBytes(secretB64);
      try {
        if (rawKey.length !== 32) {
          throw new Error("Invalid per-tab secret length");
        }
        return await subtle.importKey(
          "raw",
          rawKey,
          { name: "AES-GCM" },
          false,
          ["encrypt", "decrypt"]
        );
      } finally {
        rawKey.fill(0);
      }
    }

    async function savePersistentInternal(snapshot, expectedGen) {
      const key = await getOrCreateDeviceKey();
      const envelope = await encryptJson(key, snapshot, AAD_PERSISTENT);
      if (expectedGen !== generation) {
        return { ok: true, skipped: true };
      }
      const nowMs = Date.now();
      await idbPut(VAULT_STORE, {
        id: VAULT_RECORD_ID,
        envelope,
        updatedAtMs: nowMs,
      });
      lastSavedAtMs = nowMs;
      return { ok: true, mode: "persistent", savedAtMs: nowMs };
    }

    async function saveTabInternal(snapshot, expectedGen) {
      const innerKey = await importTabInnerKey(true);
      const innerBox = await encryptJson(innerKey, snapshot, AAD_TAB_INNER);
      const deviceKey = await getOrCreateDeviceKey();
      const outerBox = await encryptJson(
        deviceKey,
        { v: 1, inner: innerBox },
        AAD_TAB_OUTER
      );
      if (expectedGen !== generation) {
        return { ok: true, skipped: true };
      }
      const nowMs = Date.now();
      const payload = JSON.stringify({
        v: 1,
        wrapped: true,
        updatedAtMs: nowMs,
        outer: outerBox,
      });
      if (!sessionStorageApi || !sessionStorageApi.setItem(SS_TAB_VAULT_KEY, payload)) {
        throw new Error("Failed to write encrypted tab state to sessionStorage");
      }
      lastSavedAtMs = nowMs;
      return { ok: true, mode: "tab", savedAtMs: nowMs };
    }

    function removeTabVaultEntries() {
      if (sessionStorageApi) {
        sessionStorageApi.removeItem(SS_TAB_VAULT_KEY);
        sessionStorageApi.removeItem(SS_TAB_SECRET_KEY);
      }
    }

    function clearLegacyKeys() {
      if (sessionStorageApi) {
        sessionStorageApi.removeItem(LEGACY_BUNDLE_KEY);
        sessionStorageApi.removeItem(LEGACY_WS_URL_KEY);
      }
      if (localStorageApi) {
        localStorageApi.removeItem(LEGACY_BUNDLE_KEY);
        localStorageApi.removeItem(LEGACY_WS_URL_KEY);
      }
    }

    function readLegacyBundle() {
      const bundle =
        (sessionStorageApi && sessionStorageApi.getItem(LEGACY_BUNDLE_KEY)) ||
        (localStorageApi && localStorageApi.getItem(LEGACY_BUNDLE_KEY)) ||
        "";
      const wsUrl =
        (sessionStorageApi && sessionStorageApi.getItem(LEGACY_WS_URL_KEY)) ||
        (localStorageApi && localStorageApi.getItem(LEGACY_WS_URL_KEY)) ||
        "";
      if (bundle && bundle.trim()) {
        return { bundle: bundle.trim(), wsUrl: wsUrl.trim() };
      }
      return null;
    }

    function save(snapshot) {
      const expectedGen = generation;
      if (!isAvailable() || getMode() === "memory") {
        return Promise.resolve({ ok: true, skipped: true });
      }
      return enqueue(async () => {
        if (expectedGen !== generation || !isAvailable()) {
          return { ok: true, skipped: true };
        }
        const mode = getMode();
        if (mode === "memory") {
          return { ok: true, skipped: true };
        }
        if (mode === "tab") {
          return saveTabInternal(snapshot, expectedGen);
        }
        return savePersistentInternal(snapshot, expectedGen);
      });
    }

    function load() {
      return enqueue(async () => {
        if (!isAvailable()) {
          return {
            ok: false,
            unavailable: true,
            state: null,
            source: "none",
            error: unavailableReason(),
          };
        }
        const mode = getMode();
        if (mode === "memory") {
          return { ok: true, state: null, source: "none" };
        }

        if (mode === "tab") {
          const rawVault = sessionStorageApi ? sessionStorageApi.getItem(SS_TAB_VAULT_KEY) : null;
          if (rawVault) {
            try {
              const parsed = JSON.parse(rawVault);
              let innerBox;
              if (parsed && parsed.wrapped) {
                const deviceKey = await getDeviceKeyIfPresent();
                if (!deviceKey) {
                  throw new Error("Missing device wrapping key for tab vault");
                }
                const unwrapped = await decryptJson(deviceKey, parsed.outer, AAD_TAB_OUTER);
                innerBox = unwrapped && unwrapped.inner;
              } else {
                innerBox = parsed && parsed.inner;
              }
              const innerKey = await importTabInnerKey(false);
              const state = await decryptJson(innerKey, innerBox, AAD_TAB_INNER);
              lastSavedAtMs =
                (parsed && parsed.updatedAtMs) || (state && state.savedAtMs) || Date.now();
              return { ok: true, state, source: "tab" };
            } catch (err) {
              removeTabVaultEntries();
              lastSavedAtMs = null;
              return {
                ok: false,
                corrupted: true,
                state: null,
                source: "tab",
                error: err && err.message ? err.message : String(err),
              };
            }
          }
          const legacy = readLegacyBundle();
          if (legacy) {
            return { ok: true, state: null, legacy, source: "legacy" };
          }
          return { ok: true, state: null, source: "none" };
        }

        const record = await idbGet(VAULT_STORE, VAULT_RECORD_ID);
        if (record) {
          try {
            const deviceKey = await getDeviceKeyIfPresent();
            if (!deviceKey) {
              throw new Error("Missing device wrapping key for persistent vault");
            }
            const state = await decryptJson(deviceKey, record.envelope, AAD_PERSISTENT);
            lastSavedAtMs = record.updatedAtMs || (state && state.savedAtMs) || Date.now();
            return { ok: true, state, source: "persistent" };
          } catch (err) {
            await idbDelete(VAULT_STORE, VAULT_RECORD_ID).catch(() => {});
            lastSavedAtMs = null;
            return {
              ok: false,
              corrupted: true,
              state: null,
              source: "persistent",
              error: err && err.message ? err.message : String(err),
            };
          }
        }

        const legacy = readLegacyBundle();
        if (legacy) {
          return { ok: true, state: null, legacy, source: "legacy" };
        }
        return { ok: true, state: null, source: "none" };
      });
    }

    function setMode(nextMode, currentSnapshot) {
      if (!VALID_MODES.has(nextMode)) {
        return Promise.reject(new Error(`Unsupported persistence mode: ${nextMode}`));
      }
      generation += 1;
      const expectedGen = generation;

      if (nextMode === "persistent") {
        if (sessionStorageApi) sessionStorageApi.removeItem(SS_TAB_MODE_KEY);
        if (localStorageApi) localStorageApi.setItem(LS_MODE_KEY, "persistent");
      } else if (nextMode === "tab") {
        if (sessionStorageApi) sessionStorageApi.setItem(SS_TAB_MODE_KEY, "tab");
      } else if (nextMode === "memory") {
        if (sessionStorageApi) sessionStorageApi.setItem(SS_TAB_MODE_KEY, "memory");
      }

      return enqueue(async () => {
        if (expectedGen !== generation) {
          return getStatus();
        }
        if (nextMode === "persistent") {
          removeTabVaultEntries();
          if (currentSnapshot && isAvailable()) {
            await savePersistentInternal(currentSnapshot, expectedGen);
          } else {
            lastSavedAtMs = null;
          }
        } else if (nextMode === "tab") {
          if (isAvailable()) {
            await idbDelete(VAULT_STORE, VAULT_RECORD_ID).catch(() => {});
          }
          if (currentSnapshot && isAvailable()) {
            await saveTabInternal(currentSnapshot, expectedGen);
          } else {
            removeTabVaultEntries();
            lastSavedAtMs = null;
          }
        } else if (nextMode === "memory") {
          removeTabVaultEntries();
          if (isAvailable()) {
            await idbDelete(VAULT_STORE, VAULT_RECORD_ID).catch(() => {});
          }
          lastSavedAtMs = null;
        }
        return getStatus();
      });
    }

    function clearVaultOnly() {
      generation += 1;
      return enqueue(async () => {
        if (isAvailable()) {
          await idbDelete(VAULT_STORE, VAULT_RECORD_ID).catch(() => {});
        }
        removeTabVaultEntries();
        clearLegacyKeys();
        lastSavedAtMs = null;
        return getStatus();
      });
    }

    function wipeAll() {
      generation += 1;
      keyPromise = null;
      return enqueue(async () => {
        keyPromise = null;
        if (isAvailable()) {
          await idbDelete(VAULT_STORE, VAULT_RECORD_ID).catch(() => {});
          await idbDelete(KEY_STORE, KEY_RECORD_ID).catch(() => {});
        }
        removeTabVaultEntries();
        clearLegacyKeys();
        lastSavedAtMs = null;
        return getStatus();
      });
    }

    function flush() {
      return opChain;
    }

    function getStatus() {
      const available = isAvailable();
      return {
        available,
        reason: available ? "" : unavailableReason(),
        mode: getMode(),
        lastSavedAtMs,
      };
    }

    return {
      isAvailable,
      getMode,
      getStatus,
      save,
      load,
      setMode,
      clearVaultOnly,
      clearLegacyKeys,
      wipeAll,
      flush,
    };
  }

  const exported = {
    create: createVaultStore,
    DB_NAME,
    DB_VERSION,
    KEY_STORE,
    VAULT_STORE,
    KEY_RECORD_ID,
    VAULT_RECORD_ID,
    LS_MODE_KEY,
    SS_TAB_MODE_KEY,
    SS_TAB_SECRET_KEY,
    SS_TAB_VAULT_KEY,
    LEGACY_BUNDLE_KEY,
    LEGACY_WS_URL_KEY,
  };

  root.SshcastVaultStore = exported;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
