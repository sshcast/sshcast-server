import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const VaultStore = require("./assets/storage.js");

function createFakeStorage() {
  const map = new Map();
  return {
    getItem(k) {
      return map.has(k) ? map.get(k) : null;
    },
    setItem(k, v) {
      map.set(String(k), String(v));
    },
    removeItem(k) {
      map.delete(String(k));
    },
    clear() {
      map.clear();
    },
    _dump() {
      return Object.fromEntries(map.entries());
    },
    _size() {
      return map.size;
    },
  };
}

function createFakeIndexedDB() {
  const databases = new Map(); // name -> { version, stores: Map<string, Map<any, any>> }

  function makeDBHandle(rec) {
    const storeNames = new Set(rec.stores.keys());
    const db = {
      name: rec.name,
      version: rec.version,
      onversionchange: null,
      onclose: null,
      objectStoreNames: {
        contains(name) {
          return storeNames.has(name);
        },
      },
      createObjectStore(name) {
        if (!rec.stores.has(name)) {
          rec.stores.set(name, new Map());
        }
        storeNames.add(name);
        return {};
      },
      close() {},
      transaction(storeName, mode = "readonly") {
        if (!rec.stores.has(storeName)) {
          throw new Error(`Missing object store: ${storeName}`);
        }
        const backing = rec.stores.get(storeName);
        const tx = {
          mode,
          error: null,
          oncomplete: null,
          onerror: null,
          onabort: null,
          _pendingOps: 0,
          _completedScheduled: false,
          _maybeComplete() {
            if (tx._pendingOps === 0 && !tx._completedScheduled) {
              tx._completedScheduled = true;
              queueMicrotask(() => {
                if (typeof tx.oncomplete === "function") tx.oncomplete();
              });
            }
          },
          objectStore(name) {
            assert.equal(name, storeName);
            return {
              get(key) {
                const req = { result: undefined, error: null, onsuccess: null, onerror: null };
                tx._pendingOps++;
                queueMicrotask(() => {
                  req.result = backing.has(key) ? backing.get(key) : undefined;
                  if (typeof req.onsuccess === "function") req.onsuccess();
                  tx._pendingOps--;
                  tx._maybeComplete();
                });
                return req;
              },
              put(val) {
                if (mode !== "readwrite") {
                  throw new Error("Transaction is readonly");
                }
                const req = { result: undefined, error: null, onsuccess: null, onerror: null };
                tx._pendingOps++;
                queueMicrotask(() => {
                  backing.set(val.id, val);
                  req.result = val.id;
                  if (typeof req.onsuccess === "function") req.onsuccess();
                  tx._pendingOps--;
                  tx._maybeComplete();
                });
                return req;
              },
              delete(key) {
                if (mode !== "readwrite") {
                  throw new Error("Transaction is readonly");
                }
                const req = { result: undefined, error: null, onsuccess: null, onerror: null };
                tx._pendingOps++;
                queueMicrotask(() => {
                  backing.delete(key);
                  if (typeof req.onsuccess === "function") req.onsuccess();
                  tx._pendingOps--;
                  tx._maybeComplete();
                });
                return req;
              },
            };
          },
        };
        return tx;
      },
    };
    return db;
  }

  return {
    _databases: databases,
    open(name, version = 1) {
      const req = {
        result: null,
        error: null,
        onupgradeneeded: null,
        onsuccess: null,
        onerror: null,
        onblocked: null,
      };
      queueMicrotask(() => {
        let rec = databases.get(name);
        const needsUpgrade = !rec || rec.version < version;
        if (!rec) {
          rec = { name, version, stores: new Map() };
          databases.set(name, rec);
        } else if (rec.version < version) {
          rec.version = version;
        }
        const db = makeDBHandle(rec);
        req.result = db;
        if (needsUpgrade && typeof req.onupgradeneeded === "function") {
          req.onupgradeneeded();
        }
        if (typeof req.onsuccess === "function") {
          req.onsuccess();
        }
      });
      return req;
    },
  };
}

function makeEnv(overrides = {}) {
  return {
    indexedDB: createFakeIndexedDB(),
    crypto: globalThis.crypto,
    localStorage: createFakeStorage(),
    sessionStorage: createFakeStorage(),
    isSecureContext: true,
    ...overrides,
  };
}

function sampleSnapshot() {
  return {
    version: 1,
    savedAtMs: 1_750_000_000_000,
    wasm: {
      schema_version: 1,
      bundle_str: "sc1_secret_bundle_payload_token",
      user_root_key_token: "scu1_secret_root_key_seed_token",
      ssh_keys_pem: [
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3NzaC1lZDI1NTE5SECRET\n-----END OPENSSH PRIVATE KEY-----\n",
      ],
    },
    connection: {
      wsUrl: "wss://c2.sshcast.net/ws/workstation",
      wantConnected: true,
      operatorUrlOverride: "https://op.example.net",
      discoveredOperatorUrl: "https://op.sshcast.net",
      swarmDomain: "example.net",
      workstationName: "travel-laptop",
    },
    preferences: {
      forceActive: false,
      soundAlert: true,
      genKeyComment: "travel-key",
      manualDetailsOpen: true,
    },
    policies: {
      userId: "user-123",
      items: [
        {
          id: "pol-1",
          host: "prod-bastion",
          tool: "ssh",
          expiresAtMs: Date.now() + 600_000,
        },
      ],
    },
  };
}

test("persistent save/load roundtrip preserves full snapshot across simulated reload", async () => {
  const env = makeEnv();
  const store1 = VaultStore.create(env);
  assert.equal(store1.isAvailable(), true);
  assert.equal(store1.getMode(), "persistent");

  const snap = sampleSnapshot();
  const saveRes = await store1.save(snap);
  assert.equal(saveRes.ok, true);
  assert.equal(saveRes.mode, "persistent");

  // Simulate page reload with a fresh store instance backed by the same browser storage
  const store2 = VaultStore.create(env);
  const loaded = await store2.load();
  assert.equal(loaded.ok, true);
  assert.equal(loaded.source, "persistent");
  assert.deepEqual(loaded.state, snap);
});

test("wrapping key stored in IndexedDB is non-extractable", async () => {
  const env = makeEnv();
  const store = VaultStore.create(env);
  await store.save(sampleSnapshot());

  const dbRec = env.indexedDB._databases.get(VaultStore.DB_NAME);
  const keyRecord = dbRec.stores.get(VaultStore.KEY_STORE).get(VaultStore.KEY_RECORD_ID);
  assert.ok(keyRecord);
  assert.equal(keyRecord.key.extractable, false);
  await assert.rejects(() => globalThis.crypto.subtle.exportKey("raw", keyRecord.key));
});

test("stored IndexedDB and sessionStorage payloads never expose plaintext secrets", async () => {
  const env = makeEnv();
  const store = VaultStore.create(env);
  const snap = sampleSnapshot();

  await store.save(snap);
  const dbRec = env.indexedDB._databases.get(VaultStore.DB_NAME);
  const idbJson = JSON.stringify(dbRec.stores.get(VaultStore.VAULT_STORE).get(VaultStore.VAULT_RECORD_ID));
  for (const needle of ["sc1_secret_bundle", "scu1_secret_root", "OPENSSH PRIVATE KEY", "travel-laptop"]) {
    assert.equal(idbJson.includes(needle), false, `IDB payload leaked ${needle}`);
  }

  await store.setMode("tab", snap);
  const ssDump = JSON.stringify(env.sessionStorage._dump());
  for (const needle of ["sc1_secret_bundle", "scu1_secret_root", "OPENSSH PRIVATE KEY", "travel-laptop"]) {
    assert.equal(ssDump.includes(needle), false, `sessionStorage payload leaked ${needle}`);
  }
});

test("tampered ciphertext is rejected and self-healed by deleting corrupt record", async () => {
  const env = makeEnv();
  const store1 = VaultStore.create(env);
  await store1.save(sampleSnapshot());

  const dbRec = env.indexedDB._databases.get(VaultStore.DB_NAME);
  const vaultMap = dbRec.stores.get(VaultStore.VAULT_STORE);
  const record = vaultMap.get(VaultStore.VAULT_RECORD_ID);
  const bytes = Buffer.from(record.envelope.ct, "base64");
  bytes[0] ^= 0xff;
  record.envelope.ct = bytes.toString("base64");

  const store2 = VaultStore.create(env);
  const loaded = await store2.load();
  assert.equal(loaded.ok, false);
  assert.equal(loaded.corrupted, true);
  assert.equal(loaded.state, null);
  assert.equal(vaultMap.has(VaultStore.VAULT_RECORD_ID), false);
});

test("tab-only mode wipes IDB vault, survives F5 reload, and disappears when tab closes", async () => {
  const env = makeEnv();
  const store1 = VaultStore.create(env);
  const snap = sampleSnapshot();

  await store1.save(snap);
  await store1.setMode("tab", snap);

  const dbRec = env.indexedDB._databases.get(VaultStore.DB_NAME);
  assert.equal(dbRec.stores.get(VaultStore.VAULT_STORE).has(VaultStore.VAULT_RECORD_ID), false);
  assert.ok(env.sessionStorage.getItem(VaultStore.SS_TAB_VAULT_KEY));
  assert.ok(env.sessionStorage.getItem(VaultStore.SS_TAB_SECRET_KEY));

  // Simulated F5 reload (same sessionStorage + IDB)
  const storeReloaded = VaultStore.create(env);
  assert.equal(storeReloaded.getMode(), "tab");
  const reloaded = await storeReloaded.load();
  assert.equal(reloaded.ok, true);
  assert.equal(reloaded.source, "tab");
  assert.deepEqual(reloaded.state, snap);

  // Simulated tab close -> new tab has empty sessionStorage
  const closedEnv = { ...env, sessionStorage: createFakeStorage() };
  const storeNewTab = VaultStore.create(closedEnv);
  assert.equal(storeNewTab.getMode(), "persistent");
  const afterClose = await storeNewTab.load();
  assert.equal(afterClose.ok, true);
  assert.equal(afterClose.state, null);
});

test("tab -> persistent migration removes tab entries and writes encrypted IDB vault", async () => {
  const env = makeEnv();
  const store = VaultStore.create(env);
  const snap = sampleSnapshot();

  await store.setMode("tab", snap);
  assert.ok(env.sessionStorage.getItem(VaultStore.SS_TAB_VAULT_KEY));

  await store.setMode("persistent", snap);
  assert.equal(env.sessionStorage.getItem(VaultStore.SS_TAB_VAULT_KEY), null);
  assert.equal(env.sessionStorage.getItem(VaultStore.SS_TAB_SECRET_KEY), null);
  assert.equal(store.getMode(), "persistent");

  const reloaded = await VaultStore.create(env).load();
  assert.equal(reloaded.ok, true);
  assert.equal(reloaded.source, "persistent");
  assert.deepEqual(reloaded.state, snap);
});

test("memory mode wipes persisted vaults and skips subsequent saves", async () => {
  const env = makeEnv();
  const store = VaultStore.create(env);
  const snap = sampleSnapshot();

  await store.save(snap);
  await store.setMode("memory", snap);

  const dbRec = env.indexedDB._databases.get(VaultStore.DB_NAME);
  assert.equal(dbRec.stores.get(VaultStore.VAULT_STORE).has(VaultStore.VAULT_RECORD_ID), false);
  assert.equal(env.sessionStorage.getItem(VaultStore.SS_TAB_VAULT_KEY), null);

  const saveRes = await store.save(snap);
  assert.equal(saveRes.skipped, true);
  assert.equal(dbRec.stores.get(VaultStore.VAULT_STORE).has(VaultStore.VAULT_RECORD_ID), false);

  const loaded = await VaultStore.create(env).load();
  assert.equal(loaded.ok, true);
  assert.equal(loaded.state, null);
});

test("wipeAll destroys IDB vault, wrapping key, tab state, and legacy Web Storage", async () => {
  const env = makeEnv();
  const store = VaultStore.create(env);
  const snap = sampleSnapshot();

  await store.save(snap);
  env.sessionStorage.setItem(VaultStore.SS_TAB_VAULT_KEY, "leftover");
  env.sessionStorage.setItem(VaultStore.SS_TAB_SECRET_KEY, "leftover");
  env.sessionStorage.setItem(VaultStore.LEGACY_BUNDLE_KEY, "sc1_legacy");
  env.localStorage.setItem(VaultStore.LEGACY_BUNDLE_KEY, "sc1_legacy_ls");
  env.localStorage.setItem(VaultStore.LEGACY_WS_URL_KEY, "wss://old");

  await store.wipeAll();

  const dbRec = env.indexedDB._databases.get(VaultStore.DB_NAME);
  assert.equal(dbRec.stores.get(VaultStore.VAULT_STORE).has(VaultStore.VAULT_RECORD_ID), false);
  assert.equal(dbRec.stores.get(VaultStore.KEY_STORE).has(VaultStore.KEY_RECORD_ID), false);
  assert.equal(env.sessionStorage.getItem(VaultStore.SS_TAB_VAULT_KEY), null);
  assert.equal(env.sessionStorage.getItem(VaultStore.SS_TAB_SECRET_KEY), null);
  assert.equal(env.sessionStorage.getItem(VaultStore.LEGACY_BUNDLE_KEY), null);
  assert.equal(env.localStorage.getItem(VaultStore.LEGACY_BUNDLE_KEY), null);
  assert.equal(env.localStorage.getItem(VaultStore.LEGACY_WS_URL_KEY), null);
});

test("overlapping save followed immediately by wipeAll never leaves resurrected state", async () => {
  const env = makeEnv();
  const store = VaultStore.create(env);
  const snap = sampleSnapshot();

  const pSave = store.save(snap);
  const pWipe = store.wipeAll();
  await Promise.all([pSave, pWipe]);
  await store.flush();

  const dbRec = env.indexedDB._databases.get(VaultStore.DB_NAME);
  assert.equal(dbRec.stores.get(VaultStore.VAULT_STORE).has(VaultStore.VAULT_RECORD_ID), false);
  assert.equal(dbRec.stores.get(VaultStore.KEY_STORE).has(VaultStore.KEY_RECORD_ID), false);

  const loaded = await store.load();
  assert.equal(loaded.ok, true);
  assert.equal(loaded.state, null);
});

test("legacy bundle migration is surfaced once and cleared cleanly", async () => {
  const env = makeEnv();
  env.sessionStorage.setItem(VaultStore.LEGACY_BUNDLE_KEY, "sc1_legacy_bundle");
  env.sessionStorage.setItem(VaultStore.LEGACY_WS_URL_KEY, "wss://legacy.example/ws/workstation");

  const store = VaultStore.create(env);
  const loaded = await store.load();
  assert.equal(loaded.ok, true);
  assert.equal(loaded.source, "legacy");
  assert.deepEqual(loaded.legacy, {
    bundle: "sc1_legacy_bundle",
    wsUrl: "wss://legacy.example/ws/workstation",
  });

  store.clearLegacyKeys();
  assert.equal(env.sessionStorage.getItem(VaultStore.LEGACY_BUNDLE_KEY), null);
  assert.equal(env.sessionStorage.getItem(VaultStore.LEGACY_WS_URL_KEY), null);
});

test("insecure context reports unavailable and never writes secrets", async () => {
  const env = makeEnv({ isSecureContext: false });
  const store = VaultStore.create(env);
  assert.equal(store.isAvailable(), false);
  assert.equal(store.getStatus().available, false);
  assert.match(store.getStatus().reason, /HTTPS|Secure Context/i);

  const saveRes = await store.save(sampleSnapshot());
  assert.equal(saveRes.skipped, true);
  const loadRes = await store.load();
  assert.equal(loadRes.unavailable, true);
  assert.equal(loadRes.state, null);
  assert.equal(env.indexedDB._databases.size, 0);
  assert.equal(env.sessionStorage._size(), 0);
});
