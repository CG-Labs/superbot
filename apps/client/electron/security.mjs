// The desktop app's security policy (ADR 0358). Nothing here imports Electron, so the
// rules run under plain `node --test`; desktop.mjs applies them to the real app.
import fs from "node:fs";
import path from "node:path";
import { parseAccount, parseSignIn } from "./sessions.mjs";
import { parseBriefing, parseChallenge, parseCommand, parseDiscover, parseGet, parseSubscribe, parseUnsubscribe } from "./transport.mjs";

/** The app is served from this privileged scheme rather than file://, so it has one origin. */
export const APP_SCHEME = "app";
export const APP_HOST = "superbot";
export const APP_ORIGIN = `${APP_SCHEME}://${APP_HOST}`;
export const APP_ENTRY = `${APP_ORIGIN}/`;

export const PRIVILEGED_SCHEME = Object.freeze({
  scheme: APP_SCHEME,
  privileges: Object.freeze({ standard: true, secure: true, supportFetchAPI: true }),
});

/** Every window gets exactly these; nothing may loosen them. */
export const SECURE_WEB_PREFERENCES = Object.freeze({
  sandbox: true,
  contextIsolation: true,
  nodeIntegration: false,
  nodeIntegrationInWorker: false,
  nodeIntegrationInSubFrames: false,
  webSecurity: true,
  allowRunningInsecureContent: false,
  webviewTag: false,
  experimentalFeatures: false,
  navigateOnDragDrop: false,
  safeDialogs: true,
});

export function windowOptions(preload) {
  return {
    width: 1280,
    height: 840,
    minWidth: 900,
    minHeight: 600,
    backgroundColor: "#171717",
    title: "SuperBot",
    webPreferences: { ...SECURE_WEB_PREFERENCES, preload },
  };
}

/** Must match preload.cjs, which a sandbox can't let import this file. */
export const IPC = Object.freeze({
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

export const MAX_URL_LENGTH = 2048;

function parse(url) {
  if (typeof url !== "string" || url.length > MAX_URL_LENGTH) return null;
  try {
    return new URL(url);
  } catch {
    return null;
  }
}

/** A page of the app itself. Node gives custom schemes an opaque origin, so compare parts. */
export function isAppUrl(url) {
  const u = parse(url);
  return !!u && u.protocol === `${APP_SCHEME}:` && u.host === APP_HOST && !u.username && !u.password;
}

/** The URL to hand to the system browser, or null: only http(s), with a host and no credentials. */
export function externalUrl(url) {
  const u = parse(url);
  if (!u || (u.protocol !== "https:" && u.protocol !== "http:")) return null;
  if (!u.hostname || u.username || u.password) return null;
  return u.href;
}

/**
 * Only the top frame of one of the app's own windows, showing the app, may call the main
 * process. An iframe (a Bot's screen) or a page navigated elsewhere is refused.
 */
export function isTrustedSender(event, isAppContents) {
  const frame = event?.senderFrame;
  if (!frame || frame.parent) return false;
  if (!event.sender || !isAppContents(event.sender)) return false;
  return isAppUrl(frame.url);
}

const noArgs = (args) => (args.length === 0 ? [] : null);
const oneArg = (check) => (args) => {
  if (args.length !== 1) return null;
  const v = check(args[0]);
  return v ? [v] : null;
};

/** A transport call that throws unexpectedly answers with a fixed error, never its message. */
const settled = (fn) => async (...args) => {
  try {
    return await fn(...args);
  } catch {
    return { kind: "error", generation: 0, code: "network", message: "Couldn't reach the Server." };
  }
};

/**
 * Each channel parses its arguments; anything else is refused before it runs. The session
 * calls (ADR 0372) answer with status views only; the protocol calls (ADR 0375) with a
 * status and JSON body, or stream bytes pushed to the calling window. No channel returns a
 * token. `run` gets the parsed arguments, then the calling web contents.
 */
export function ipcHandlers({ appInfo, openExternal, session, transport }) {
  return {
    [IPC.protocolState]: { parse: noArgs, run: () => transport.lifecycle() },
    [IPC.protocolDiscover]: { parse: oneArg(parseDiscover), run: settled((r) => transport.discover(r)) },
    [IPC.protocolGet]: { parse: oneArg(parseGet), run: settled((r) => transport.get(r)) },
    [IPC.protocolCommand]: { parse: oneArg(parseCommand), run: settled((r) => transport.command(r)) },
    [IPC.protocolChallenge]: { parse: oneArg(parseChallenge), run: settled((r) => transport.challenge(r)) },
    [IPC.protocolSubscribe]: { parse: oneArg(parseSubscribe), run: settled((r, sender) => transport.subscribe(r.generation, r, sender)) },
    [IPC.protocolUnsubscribe]: { parse: oneArg(parseUnsubscribe), run: (r, sender) => transport.unsubscribe(r, sender) },
    [IPC.protocolBriefing]: { parse: oneArg(parseBriefing), run: settled((r) => transport.briefing(r)) },
    [IPC.sessionStatus]: { parse: noArgs, run: () => session.status() },
    [IPC.signIn]: { parse: oneArg(parseSignIn), run: (request) => session.signIn(request) },
    [IPC.cancelSignIn]: { parse: noArgs, run: () => session.cancelSignIn() },
    [IPC.switchAccount]: { parse: oneArg(parseAccount), run: (account) => session.switchAccount(account) },
    [IPC.lockSession]: { parse: noArgs, run: () => session.lock() },
    [IPC.unlockSession]: { parse: noArgs, run: () => session.unlock() },
    [IPC.signOut]: { parse: oneArg(parseAccount), run: (account) => session.signOut(account) },
    [IPC.purgeSessions]: { parse: noArgs, run: () => session.purge() },
    [IPC.appInfo]: {
      parse: (args) => (args.length === 0 ? [] : null),
      run: () => appInfo(),
    },
    [IPC.openExternal]: {
      parse: (args) => {
        if (args.length !== 1) return null;
        const url = externalUrl(args[0]);
        return url ? [url] : null;
      },
      run: async (url) => {
        await openExternal(url);
      },
    },
  };
}

export function registerIpc(ipcMain, handlers, isAppContents) {
  for (const [channel, { parse: parseArgs, run }] of Object.entries(handlers)) {
    ipcMain.handle(channel, (event, ...args) => {
      if (!isTrustedSender(event, isAppContents)) throw new Error(`${channel}: sender refused`);
      const parsed = parseArgs(args);
      if (!parsed) throw new Error(`${channel}: invalid arguments`);
      return run(...parsed, event.sender);
    });
  }
}

/**
 * Keeps a window on the app: leaving navigations are stopped, and http(s) ones open in the
 * system browser instead, as do new windows. Nothing else (file:, javascript:, data:,
 * custom schemes) goes anywhere.
 */
export function guardContents(contents, openExternal) {
  const handOff = (url) => {
    const safe = externalUrl(url);
    if (safe) void Promise.resolve(openExternal(safe)).catch(() => {});
  };
  contents.on("will-navigate", (event, legacyUrl) => {
    const url = event.url ?? legacyUrl;
    if (isAppUrl(url)) return;
    event.preventDefault();
    handOff(url);
  });
  contents.on("will-redirect", (event, legacyUrl) => {
    const url = event.url ?? legacyUrl;
    if (event.isMainFrame !== false && !isAppUrl(url)) event.preventDefault();
  });
  contents.on("will-attach-webview", (event) => event.preventDefault());
  contents.setWindowOpenHandler(({ url }) => {
    handOff(url);
    return { action: "deny" };
  });
}

/**
 * The file under `dist` that an app:// request asks for, or null. Paths that don't name a
 * file are app routes and get index.html; nothing outside `dist` is served, links included.
 */
export function resolveAppFile(url, dist) {
  if (!isAppUrl(url)) return null;
  let rel;
  try {
    rel = decodeURIComponent(new URL(url).pathname);
  } catch {
    return null;
  }
  if (rel.includes("\0")) return null;
  let root;
  try {
    root = fs.realpathSync(dist);
  } catch {
    return null;
  }
  const inside = (p) => {
    const r = path.relative(root, p);
    return r === "" || (!r.startsWith("..") && !path.isAbsolute(r));
  };
  const fileInside = (p) => {
    let real;
    try {
      real = fs.realpathSync(p);
    } catch {
      return undefined;
    }
    if (!inside(real)) return null;
    return fs.statSync(real).isFile() ? real : undefined;
  };
  const target = path.resolve(root, `.${rel}`);
  if (!inside(target)) return null;
  const file = fileInside(target);
  if (file !== undefined) return file;
  if (path.extname(target) && !fs.existsSync(target)) return null;
  return fileInside(path.join(root, "index.html")) ?? null;
}
