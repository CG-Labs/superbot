// Where the desktop app keeps session secrets (ADR 0372). Electron's safeStorage encrypts
// each one with the OS's own credential store: DPAPI under the Windows account (the key
// Credential Manager guards), the macOS Keychain, or libsecret/KWallet on Linux. Only the
// ciphertext touches disk. A store is `{ get, set, delete, keys, clear }`, all async, so
// the vault can be tested against the in-memory one.
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";

export class CredentialStoreUnavailable extends Error {
  constructor(message) {
    super(message);
    this.name = "CredentialStoreUnavailable";
  }
}

const KEY = /^[A-Za-z0-9._:/@%-]{1,512}$/;
function checkKey(key) {
  if (typeof key !== "string" || !KEY.test(key)) throw new TypeError("invalid credential key");
  return key;
}

/** For tests and for a machine with no OS store: nothing leaves memory. */
export function memoryStore() {
  const map = new Map();
  return {
    kind: "memory",
    get: async (key) => map.get(checkKey(key)) ?? null,
    set: async (key, value) => void map.set(checkKey(key), String(value)),
    delete: async (key) => void map.delete(checkKey(key)),
    keys: async () => [...map.keys()],
    clear: async () => map.clear(),
  };
}

/** Linux backends that are no store at all: `basic_text` is a fixed, well-known key. */
const WEAK_LINUX_BACKENDS = new Set(["basic_text", "unknown"]);

/**
 * Whether safeStorage is backed by a real OS store on this machine. On Linux without
 * libsecret or KWallet, Chromium falls back to a hard-coded key; refuse that rather than
 * write a token anyone can decrypt.
 */
export async function osStoreAvailable(safeStorage, platform) {
  if (!(await safeStorage.isAsyncEncryptionAvailable())) return false;
  if (platform === "linux" && WEAK_LINUX_BACKENDS.has(safeStorage.getSelectedStorageBackend())) return false;
  return true;
}

const fileName = (key) => `${crypto.createHash("sha256").update(key, "utf8").digest("hex")}.bin`;

/**
 * One file per secret under `dir` (in the app's userData), named by a hash of its key and
 * holding `{ key, value }` encrypted as one blob, so neither the key (server and account)
 * nor the value is readable without the OS store. Written with mode 0600 and renamed into
 * place, so a crash never leaves half a secret.
 */
export function safeStorageStore({ safeStorage, dir, platform }) {
  let checked = false;
  async function ready() {
    if (checked) return;
    if (!(await osStoreAvailable(safeStorage, platform))) {
      throw new CredentialStoreUnavailable("This computer has no secure credential store, so SuperBot can't keep you signed in.");
    }
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    checked = true;
  }
  async function readFile(file) {
    let blob;
    try {
      blob = await fs.readFile(path.join(dir, file));
    } catch (e) {
      if (e.code === "ENOENT") return null;
      throw e;
    }
    try {
      const { result, shouldReEncrypt } = await safeStorage.decryptStringAsync(blob);
      const entry = JSON.parse(result);
      if (typeof entry?.key !== "string" || typeof entry?.value !== "string") return null;
      if (shouldReEncrypt) await writeEntry(entry.key, entry.value);
      return entry;
    } catch {
      // Another OS user's file, or a rotated key we can't read: treat as gone.
      return null;
    }
  }
  async function writeEntry(key, value) {
    const blob = await safeStorage.encryptStringAsync(JSON.stringify({ key, value }));
    const file = path.join(dir, fileName(key));
    const tmp = `${file}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    await fs.writeFile(tmp, blob, { mode: 0o600 });
    await fs.rename(tmp, file);
  }
  async function listFiles() {
    try {
      return (await fs.readdir(dir)).filter((f) => f.endsWith(".bin"));
    } catch (e) {
      if (e.code === "ENOENT") return [];
      throw e;
    }
  }
  return {
    kind: "os",
    async get(key) {
      checkKey(key);
      await ready();
      const entry = await readFile(fileName(key));
      return entry && entry.key === key ? entry.value : null;
    },
    async set(key, value) {
      checkKey(key);
      await ready();
      await writeEntry(key, String(value));
    },
    async delete(key) {
      checkKey(key);
      await fs.rm(path.join(dir, fileName(key)), { force: true });
    },
    async keys() {
      await ready();
      const out = [];
      for (const f of await listFiles()) {
        const entry = await readFile(f);
        if (entry) out.push(entry.key);
      }
      return out;
    },
    /** Every file, readable or not: a purge leaves nothing behind. */
    async clear() {
      for (const f of await listFiles()) await fs.rm(path.join(dir, f), { force: true });
      try {
        for (const f of await fs.readdir(dir)) if (f.endsWith(".tmp")) await fs.rm(path.join(dir, f), { force: true });
      } catch {
        // No folder, nothing to clear.
      }
    },
  };
}
