// The desktop app's sessions (ADR 0372): one per Server and Account, each token in the OS
// credential store under its own key, with lock, switch, sign-out and a full purge. The
// renderer gets `status()` views only; tokens leave this module solely through
// `tokenFor`, for the main process's own requests (W4), never over IPC.
import crypto from "node:crypto";
import { CredentialStoreUnavailable } from "./credentials.mjs";
import { isLabel, isProvider, revokeSession, serverBase, serverId, signIn as runSignIn, SignInError } from "./login.mjs";

export const INDEX_KEY = "superbot/index";
const SESSION_PREFIX = "superbot/session/";
const hash = (s, n) => crypto.createHash("sha256").update(s, "utf8").digest("hex").slice(0, n);
/** Every session of one Account at one Server is kept under this prefix. */
export const accountPrefix = (sid, accountId) => `${SESSION_PREFIX}${sid}/${hash(accountId, 32)}/`;
/** Each session has its own key, so a new one never overwrites the one in use. */
export const secretKey = (sid, accountId, sessionId) => `${accountPrefix(sid, accountId)}${hash(String(sessionId), 16)}`;
const entryKey = (a) => secretKey(a.serverId, a.accountId, a.sessionId);

const SERVER_ID = /^[0-9a-f]{32}$/;
const isAccountId = (a) => typeof a === "string" && a.length > 0 && a.length <= 256;
const EMPTY = Object.freeze({ locked: false, active: null, accounts: [] });

function parseIndex(raw) {
  try {
    const v = JSON.parse(raw ?? "null");
    if (!v || typeof v !== "object" || !Array.isArray(v.accounts)) return structuredClone(EMPTY);
    const accounts = v.accounts.filter((a) => a && SERVER_ID.test(a.serverId) && isAccountId(a.accountId) && serverBase(a.server) === a.server && serverId(a.server) === a.serverId);
    const active = v.active && accounts.some((a) => a.serverId === v.active.serverId && a.accountId === v.active.accountId) ? { serverId: v.active.serverId, accountId: v.active.accountId } : null;
    return { locked: v.locked === true, active, accounts };
  } catch {
    return structuredClone(EMPTY);
  }
}

const same = (a, b) => !!a && !!b && a.serverId === b.serverId && a.accountId === b.accountId;

/** What the renderer may know: who is signed in where, never a token or session secret. */
function view(index, available) {
  return {
    available,
    locked: index.locked,
    active: index.active ? { ...index.active } : null,
    accounts: index.accounts.map((a) => ({
      serverId: a.serverId,
      server: a.server,
      accountId: a.accountId,
      name: a.name ?? null,
      email: a.email ?? null,
      expiresAt: a.expiresAt ?? null,
      active: same(a, index.active),
    })),
  };
}

export class SessionError extends Error {
  constructor(message, code) {
    super(message);
    this.name = "SessionError";
    this.code = code;
  }
}

/** The vault over a credential store. Every change is serialized, so two windows can't race the index. */
export function createVault({ store, fetch, now = Date.now }) {
  let queue = Promise.resolve();
  const serial = (fn) => {
    const run = queue.then(fn, fn);
    queue = run.catch(() => {});
    return run;
  };
  const load = async () => parseIndex(await store.get(INDEX_KEY));
  const save = (index) => store.set(INDEX_KEY, JSON.stringify(index));

  async function status() {
    try {
      return view(await load(), true);
    } catch (e) {
      if (e instanceof CredentialStoreUnavailable) return view(EMPTY, false);
      throw e;
    }
  }

  return {
    status: () => serial(status),

    /** Throws CredentialStoreUnavailable before any browser opens, if there's nowhere safe to keep a session. */
    ensureAvailable: () => serial(async () => void (await store.get(INDEX_KEY))),

    /**
     * Keeps a new session. Its token goes under its own key and the index switches to it in
     * one write; only then is the replaced session revoked and its token deleted. A failed
     * index write deletes the new token and nothing else, so the account stays as it was
     * even on a full disk.
     */
    add: ({ base, token, account, session }) =>
      serial(async () => {
        const index = await load();
        if (index.locked) throw new SessionError("Unlock SuperBot first.", "locked");
        const sid = serverId(base);
        const entry = { serverId: sid, server: base, accountId: account.id, name: account.name, email: account.email, sessionId: session.id, expiresAt: session.expiresAt, addedAt: now() };
        const old = index.accounts.find((a) => same(a, entry));
        const key = entryKey(entry);
        const oldKey = old && entryKey(old);
        const oldToken = oldKey && oldKey !== key ? await store.get(oldKey) : null;
        await store.set(key, token);
        index.accounts = [...index.accounts.filter((a) => !same(a, entry)), entry];
        index.active = { serverId: sid, accountId: account.id };
        try {
          await save(index);
        } catch (e) {
          // The caller revokes the new token.
          if (key !== oldKey) await store.delete(key).catch(() => {});
          throw e;
        }
        if (oldToken && oldToken !== token) await revokeSession(base, oldToken, { fetch });
        if (oldKey && oldKey !== key) await store.delete(oldKey).catch(() => {});
        return view(index, true);
      }),

    switchTo: ({ serverId: sid, accountId }) =>
      serial(async () => {
        const index = await load();
        if (index.locked) throw new SessionError("Unlock SuperBot first.", "locked");
        const target = { serverId: sid, accountId };
        if (!index.accounts.some((a) => same(a, target))) throw new SessionError("That account isn't signed in here.", "not_found");
        index.active = target;
        await save(index);
        return view(index, true);
      }),

    lock: () =>
      serial(async () => {
        const index = await load();
        index.locked = true;
        await save(index);
        return view(index, true);
      }),

    unlock: () =>
      serial(async () => {
        const index = await load();
        index.locked = false;
        await save(index);
        return view(index, true);
      }),

    /**
     * Ends one account's session at its Server and removes every local trace of it. The
     * index goes first, so a failed write leaves the account as it was; the token is held
     * until its revocation has been tried.
     */
    signOut: ({ serverId: sid, accountId }) =>
      serial(async () => {
        const index = await load();
        const target = { serverId: sid, accountId };
        const entry = index.accounts.find((a) => same(a, target));
        const key = entry && entryKey(entry);
        const token = key ? await store.get(key) : null;
        index.accounts = index.accounts.filter((a) => !same(a, target));
        if (same(index.active, target)) {
          const next = index.accounts.at(-1);
          index.active = next ? { serverId: next.serverId, accountId: next.accountId } : null;
        }
        await save(index);
        if (entry && token) await revokeSession(entry.server, token, { fetch });
        if (key) await store.delete(key);
        return view(index, true);
      }),

    /** Signs out of everything and deletes the whole store, unreadable leftovers included. */
    purge: () =>
      serial(async () => {
        let index = structuredClone(EMPTY);
        try {
          index = await load();
        } catch {
          // An unreadable index: still clear what's on disk.
        }
        const revoke = [];
        for (const a of index.accounts) {
          let token = null;
          try {
            token = await store.get(entryKey(a));
          } catch {
            // Can't read it, can still delete it.
          }
          if (token) revoke.push([a.server, token]);
        }
        await store.clear();
        await Promise.all(revoke.map(([base, token]) => revokeSession(base, token, { fetch })));
        return view(EMPTY, true);
      }),

    /**
     * Main process only (W4's transport): the active account's token for a Server, or null
     * when locked, signed out or expired. Never registered as an IPC handler.
     */
    tokenFor: (sid) =>
      serial(async () => {
        const index = await load();
        if (index.locked || !index.active || (sid && index.active.serverId !== sid)) return null;
        const entry = index.accounts.find((a) => same(a, index.active));
        if (!entry || (typeof entry.expiresAt === "number" && entry.expiresAt <= now())) return null;
        const token = await store.get(entryKey(entry));
        return token ? { server: entry.server, token } : null;
      }),
  };
}

/** Argument checks for the bridge's session calls; null refuses the call. */
export const parseSignIn = (v) => {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const keys = Object.keys(v);
  if (keys.some((k) => !["server", "provider", "label"].includes(k))) return null;
  const server = serverBase(v.server);
  if (!server || !isProvider(v.provider)) return null;
  if (v.label !== undefined && !isLabel(v.label)) return null;
  return v.label === undefined ? { server, provider: v.provider } : { server, provider: v.provider, label: v.label };
};

export const parseAccount = (v) => {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const keys = Object.keys(v);
  if (keys.length !== 2 || !SERVER_ID.test(v.serverId) || !isAccountId(v.accountId)) return null;
  return { serverId: v.serverId, accountId: v.accountId };
};

/** Errors the renderer may see: a fixed message and code, never a stack, URL, code or token. */
function safeError(e) {
  if (e instanceof SignInError || e instanceof SessionError) return new SessionError(e.message, e.code);
  if (e instanceof CredentialStoreUnavailable) return new SessionError(e.message, "no_secure_store");
  return new SessionError("Something went wrong signing in. Try again.", "failed");
}

/**
 * The session calls behind `window.superbotDesktop`. Each returns a fresh status view;
 * a new sign-in cancels one still waiting on the browser.
 */
export function sessionActions({ vault, openExternal, fetch, signIn = runSignIn, listen }) {
  let pending = null;
  const guard = (fn) => async (...args) => {
    try {
      return await fn(...args);
    } catch (e) {
      throw safeError(e);
    }
  };
  return {
    status: guard(() => vault.status()),
    signIn: guard(async (request) => {
      // Registered before any await, so a cancel, lock or purge from now on reaches it.
      pending?.abort();
      const controller = new AbortController();
      pending = controller;
      const cancelled = () => new SessionError("The sign-in was cancelled.", "cancelled");
      try {
        const current = await vault.status();
        if (current.locked) throw new SessionError("Unlock SuperBot first.", "locked");
        await vault.ensureAvailable();
        if (controller.signal.aborted) throw cancelled();
        const result = await signIn(request, { openExternal, fetch, signal: controller.signal, ...(listen ? { listen } : {}) });
        try {
          if (controller.signal.aborted) throw cancelled();
          return await vault.add(result);
        } catch (e) {
          // Cancelled, locked meanwhile, or the store failed: don't leave a live session nobody holds.
          await revokeSession(result.base, result.token, { fetch });
          throw e;
        }
      } finally {
        if (pending === controller) pending = null;
      }
    }),
    cancelSignIn: guard(async () => {
      pending?.abort();
      pending = null;
      return vault.status();
    }),
    switchAccount: guard((account) => vault.switchTo(account)),
    lock: guard(async () => {
      pending?.abort();
      pending = null;
      return vault.lock();
    }),
    unlock: guard(() => vault.unlock()),
    signOut: guard((account) => vault.signOut(account)),
    purge: guard(async () => {
      pending?.abort();
      pending = null;
      return vault.purge();
    }),
  };
}
