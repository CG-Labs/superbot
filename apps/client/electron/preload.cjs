// Runs sandboxed in each window before the app (ADR 0358). A sandboxed preload can't
// require local files, so the channels are repeated from security.mjs; a test checks they match.
"use strict";

const { contextBridge, ipcRenderer } = require("electron");

const CHANNELS = Object.freeze({
  appInfo: "superbot:app-info",
  openExternal: "superbot:open-external",
  sessionStatus: "superbot:session-status",
  signIn: "superbot:session-sign-in",
  cancelSignIn: "superbot:session-cancel",
  switchAccount: "superbot:session-switch",
  lockSession: "superbot:session-lock",
  unlockSession: "superbot:session-unlock",
  signOut: "superbot:session-sign-out",
  purgeSessions: "superbot:session-purge",
});

/**
 * Earlier desktop builds kept session tokens and passwords in the page's localStorage.
 * Sessions now live only in the main process's OS credential store (ADR 0372), so any
 * left over are deleted before the app runs.
 */
function clearLegacyKeys(storage) {
  try {
    if (!storage) return;
    for (let i = storage.length - 1; i >= 0; i--) {
      const key = storage.key(i);
      if (typeof key !== "string") continue;
      if (key === "superbot.token" || key === "superbot.password" || key.startsWith("superbot.token.") || key.startsWith("superbot.password.")) {
        storage.removeItem(key);
      }
    }
  } catch {
    // Storage unavailable: nothing was kept there either.
  }
}

clearLegacyKeys(globalThis.localStorage);

const isObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);

/** Copies only the named string fields, so nothing else the page passes crosses over. */
function pick(v, required, optional) {
  if (!isObject(v)) return null;
  const out = {};
  for (const k of required) {
    if (typeof v[k] !== "string") return null;
    out[k] = v[k];
  }
  for (const k of optional) {
    if (v[k] === undefined) continue;
    if (typeof v[k] !== "string") return null;
    out[k] = v[k];
  }
  return out;
}

const refuse = (what) => Promise.reject(new TypeError(what));

/**
 * `window.superbotDesktop`: the only way the app reaches the main process. The renderer
 * never gets `ipcRenderer` or a channel name; the main process checks every call again.
 * Session calls resolve to a status view (who is signed in where, locked or not); no call
 * ever returns a token, code or verifier.
 *
 * @typedef {{ name: string, version: string, platform: string }} AppInfo
 * @typedef {{ serverId: string, accountId: string }} AccountRef
 * @typedef {{ serverId: string, server: string, accountId: string, name: string | null, email: string | null, expiresAt: number | null, active: boolean }} SessionAccount
 * @typedef {{ available: boolean, locked: boolean, active: AccountRef | null, accounts: SessionAccount[] }} SessionStatus
 * @type {{
 *   appInfo(): Promise<AppInfo>,
 *   openExternal(url: string): Promise<void>,
 *   sessionStatus(): Promise<SessionStatus>,
 *   signIn(request: { server: string, provider: string, label?: string }): Promise<SessionStatus>,
 *   cancelSignIn(): Promise<SessionStatus>,
 *   switchAccount(account: AccountRef): Promise<SessionStatus>,
 *   lockSession(): Promise<SessionStatus>,
 *   unlockSession(): Promise<SessionStatus>,
 *   signOut(account: AccountRef): Promise<SessionStatus>,
 *   purgeSessions(): Promise<SessionStatus>,
 * }}
 */
const api = Object.freeze({
  appInfo: () => ipcRenderer.invoke(CHANNELS.appInfo),
  openExternal: (url) =>
    typeof url === "string"
      ? ipcRenderer.invoke(CHANNELS.openExternal, url)
      : refuse("openExternal needs a URL string"),
  sessionStatus: () => ipcRenderer.invoke(CHANNELS.sessionStatus),
  signIn: (request) => {
    const r = pick(request, ["server", "provider"], ["label"]);
    return r ? ipcRenderer.invoke(CHANNELS.signIn, r) : refuse("signIn needs { server, provider, label? }");
  },
  cancelSignIn: () => ipcRenderer.invoke(CHANNELS.cancelSignIn),
  switchAccount: (account) => {
    const a = pick(account, ["serverId", "accountId"], []);
    return a ? ipcRenderer.invoke(CHANNELS.switchAccount, a) : refuse("switchAccount needs { serverId, accountId }");
  },
  lockSession: () => ipcRenderer.invoke(CHANNELS.lockSession),
  unlockSession: () => ipcRenderer.invoke(CHANNELS.unlockSession),
  signOut: (account) => {
    const a = pick(account, ["serverId", "accountId"], []);
    return a ? ipcRenderer.invoke(CHANNELS.signOut, a) : refuse("signOut needs { serverId, accountId }");
  },
  purgeSessions: () => ipcRenderer.invoke(CHANNELS.purgeSessions),
});

contextBridge.exposeInMainWorld("superbotDesktop", api);
