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
  protocolState: "superbot:protocol-state",
  protocolDiscover: "superbot:protocol-discover",
  protocolGet: "superbot:protocol-get",
  protocolCommand: "superbot:protocol-command",
  protocolChallenge: "superbot:protocol-challenge",
  protocolSubscribe: "superbot:protocol-subscribe",
  protocolUnsubscribe: "superbot:protocol-unsubscribe",
  protocolBriefing: "superbot:protocol-briefing",
});

/** Main to page only (ADR 0375); transport.mjs's PUSH. */
const PUSH = Object.freeze({
  event: "superbot:protocol-event",
  lifecycle: "superbot:protocol-lifecycle",
});

/** The largest command the page may hand over (transport.mjs's MAX_BODY_BYTES); the main process checks again. */
const MAX_COMMAND_BYTES = 1024 * 1024;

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
 * Copies a protocol call's fields by kind: "generation" a positive integer, "string" or
 * "string?" a string, "object" plain JSON data (a copy, so nothing live crosses), "fields"
 * a nested set of strings. Anything else, or any other field, refuses the call.
 */
function fields(v, spec) {
  if (!isObject(v)) return null;
  for (const k of Object.keys(v)) if (!(k in spec)) return null;
  const out = {};
  for (const [k, kind] of Object.entries(spec)) {
    const x = v[k];
    if (kind === "generation") {
      if (!Number.isSafeInteger(x) || x <= 0) return null;
      out[k] = x;
    } else if (kind === "string" || kind === "string?") {
      if (x === undefined && kind === "string?") continue;
      if (typeof x !== "string") return null;
      out[k] = x;
    } else if (kind === "object") {
      const copy = jsonCopy(x);
      if (!copy) return null;
      out[k] = copy;
    } else if (Array.isArray(kind)) {
      const nested = pick(x, kind, ["protocolVersion"]);
      if (!nested) return null;
      out[k] = nested;
    }
  }
  return out;
}

function jsonCopy(x) {
  try {
    const text = JSON.stringify(x);
    if (typeof text !== "string" || text.length > MAX_COMMAND_BYTES) return null;
    const copy = JSON.parse(text);
    return isObject(copy) ? copy : null;
  } catch {
    return null;
  }
}

const call = (channel, v, spec, what) => {
  const r = fields(v, spec);
  return r ? ipcRenderer.invoke(channel, r) : refuse(what);
};

/** Subscribes `fn` to one push channel; the page gets the payload only, never the IPC event. */
const listen = (channel, fn) => {
  if (typeof fn !== "function") throw new TypeError("a listener must be a function");
  const handler = (_event, payload) => fn(payload);
  ipcRenderer.on(channel, handler);
  return () => ipcRenderer.removeListener(channel, handler);
};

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
 *   protocolState(): Promise<object>,
 *   protocolDiscover(request: { generation: number, server?: string }): Promise<object>,
 *   protocolGet(request: { generation: number, resource: string, id?: string }): Promise<object>,
 *   protocolCommand(request: { generation: number, command: object }): Promise<object>,
 *   protocolChallenge(request: { generation: number, cardId: string, request: { rev: string, digest: string } }): Promise<object>,
 *   protocolSubscribe(request: { generation: number, subscriptionId: string, cursor: string }): Promise<object>,
 *   protocolUnsubscribe(request: { subscriptionId: string }): Promise<void>,
 *   protocolBriefing(request: { generation: number, call: string, ref?: string, time?: string, timezone?: string }): Promise<object>,
 *   onProtocolEvent(fn: (event: object) => void): () => void,
 *   onProtocolLifecycle(fn: (state: object) => void): () => void,
 * }}
 *
 * The protocol calls (ADR 0375) run every protocol v1 request and stream in the main process
 * with the active session; they answer with a generation, a status and a JSON body, and
 * stream bytes arrive through `onProtocolEvent`. `protocolBriefing` names one of the Daily
 * Briefing's calls (ADR 0390); the main process picks its method and path.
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
  protocolState: () => ipcRenderer.invoke(CHANNELS.protocolState),
  protocolDiscover: (r) => call(CHANNELS.protocolDiscover, r, { generation: "generation", server: "string?" }, "protocolDiscover needs { generation, server? }"),
  protocolGet: (r) => call(CHANNELS.protocolGet, r, { generation: "generation", resource: "string", id: "string?" }, "protocolGet needs { generation, resource, id? }"),
  protocolCommand: (r) => call(CHANNELS.protocolCommand, r, { generation: "generation", command: "object" }, "protocolCommand needs { generation, command }"),
  protocolChallenge: (r) =>
    call(CHANNELS.protocolChallenge, r, { generation: "generation", cardId: "string", request: ["rev", "digest"] }, "protocolChallenge needs { generation, cardId, request }"),
  protocolSubscribe: (r) =>
    call(CHANNELS.protocolSubscribe, r, { generation: "generation", subscriptionId: "string", cursor: "string" }, "protocolSubscribe needs { generation, subscriptionId, cursor }"),
  protocolUnsubscribe: (r) => call(CHANNELS.protocolUnsubscribe, r, { subscriptionId: "string" }, "protocolUnsubscribe needs { subscriptionId }"),
  protocolBriefing: (r) =>
    call(
      CHANNELS.protocolBriefing,
      r,
      { generation: "generation", call: "string", ref: "string?", time: "string?", timezone: "string?" },
      "protocolBriefing needs { generation, call, ref?, time?, timezone? }",
    ),
  onProtocolEvent: (fn) => listen(PUSH.event, fn),
  onProtocolLifecycle: (fn) => listen(PUSH.lifecycle, fn),
});

contextBridge.exposeInMainWorld("superbotDesktop", api);
