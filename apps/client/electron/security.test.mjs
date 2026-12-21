import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import {
  APP_ENTRY,
  IPC,
  PRIVILEGED_SCHEME,
  SECURE_WEB_PREFERENCES,
  externalUrl,
  guardContents,
  ipcHandlers,
  isAppUrl,
  isTrustedSender,
  registerIpc,
  resolveAppFile,
  windowOptions,
} from "./security.mjs";

describe("webPreferences", () => {
  it("sandboxes the renderer with no Node and full web security", () => {
    const prefs = windowOptions("/app/electron/preload.cjs").webPreferences;
    assert.equal(prefs.sandbox, true);
    assert.equal(prefs.contextIsolation, true);
    assert.equal(prefs.nodeIntegration, false);
    assert.equal(prefs.nodeIntegrationInWorker, false);
    assert.equal(prefs.nodeIntegrationInSubFrames, false);
    assert.equal(prefs.webSecurity, true);
    assert.equal(prefs.allowRunningInsecureContent, false);
    assert.equal(prefs.webviewTag, false);
    assert.equal(prefs.experimentalFeatures, false);
    assert.equal(prefs.preload, "/app/electron/preload.cjs");
  });

  it("can't be loosened at run time", () => {
    assert.ok(Object.isFrozen(SECURE_WEB_PREFERENCES));
    assert.throws(() => {
      SECURE_WEB_PREFERENCES.sandbox = false;
    });
  });

  it("serves the app from a secure, standard scheme", () => {
    assert.deepEqual(PRIVILEGED_SCHEME.privileges, { standard: true, secure: true, supportFetchAPI: true });
    assert.ok(isAppUrl(APP_ENTRY));
  });
});

describe("isAppUrl", () => {
  it("accepts only the app's own origin", () => {
    assert.ok(isAppUrl("app://superbot/"));
    assert.ok(isAppUrl("app://superbot/chat?x=1#y"));
    for (const url of [
      "app://evil/",
      "app://superbot.evil/",
      "app://user:pw@superbot/",
      "file:///etc/passwd",
      "https://superbot/",
      "javascript:alert(1)",
      "not a url",
      "",
      null,
      42,
      `app://superbot/${"a".repeat(3000)}`,
    ]) {
      assert.equal(isAppUrl(url), false, String(url));
    }
  });
});

describe("externalUrl", () => {
  it("allows http(s) links", () => {
    assert.equal(externalUrl("https://example.com/a?b=1"), "https://example.com/a?b=1");
    assert.equal(externalUrl("http://example.com"), "http://example.com/");
  });

  it("refuses every other scheme, credentials, and junk", () => {
    for (const url of [
      "javascript:alert(1)",
      "file:///etc/passwd",
      "data:text/html,<script>alert(1)</script>",
      "vbscript:msgbox",
      "ms-settings:",
      "smb://host/share",
      "superbot://auth",
      "app://superbot/",
      "https://user:pw@example.com/",
      "https://",
      "//example.com",
      "",
      undefined,
      {},
      `https://example.com/${"a".repeat(3000)}`,
    ]) {
      assert.equal(externalUrl(url), null, String(url));
    }
  });
});

const appContents = { id: 1 };
const foreignContents = { id: 2 };
const isApp = (c) => c === appContents;
const topFrame = (url = "app://superbot/") => ({ url, parent: null });

describe("isTrustedSender", () => {
  it("trusts the top frame of an app window showing the app", () => {
    assert.ok(isTrustedSender({ sender: appContents, senderFrame: topFrame() }, isApp));
  });

  it("refuses iframes, foreign windows, other pages and gone frames", () => {
    const cases = {
      iframe: { sender: appContents, senderFrame: { url: "app://superbot/", parent: topFrame() } },
      foreignWindow: { sender: foreignContents, senderFrame: topFrame() },
      navigatedAway: { sender: appContents, senderFrame: topFrame("https://evil.example/") },
      fileFrame: { sender: appContents, senderFrame: topFrame("file:///tmp/x.html") },
      destroyedFrame: { sender: appContents, senderFrame: null },
      noSender: { senderFrame: topFrame() },
      nothing: undefined,
    };
    for (const [name, event] of Object.entries(cases)) assert.equal(isTrustedSender(event, isApp), false, name);
  });
});

function fakeIpcMain() {
  const handlers = new Map();
  return {
    handlers,
    handle: (channel, fn) => handlers.set(channel, fn),
    on: () => assert.fail("no fire-and-forget channels"),
  };
}

describe("IPC", () => {
  const trusted = { sender: appContents, senderFrame: topFrame() };

  function setup() {
    const opened = [];
    const ipc = fakeIpcMain();
    const info = { name: "SuperBot", version: "1.0.0", platform: "win32" };
    registerIpc(ipc, ipcHandlers({ appInfo: () => info, openExternal: async (u) => opened.push(u) }), isApp);
    return { ipc, opened, info };
  }

  it("registers exactly the allowlisted channels", () => {
    const { ipc } = setup();
    assert.deepEqual([...ipc.handlers.keys()].sort(), Object.values(IPC).sort());
  });

  it("answers trusted callers", async () => {
    const { ipc, opened, info } = setup();
    assert.deepEqual(await ipc.handlers.get(IPC.appInfo)(trusted), info);
    assert.equal(await ipc.handlers.get(IPC.openExternal)(trusted, "https://example.com/x"), undefined);
    assert.deepEqual(opened, ["https://example.com/x"]);
  });

  it("refuses untrusted senders before running anything", () => {
    const { ipc, opened } = setup();
    const iframe = { sender: appContents, senderFrame: { url: "app://superbot/", parent: topFrame() } };
    const foreign = { sender: foreignContents, senderFrame: topFrame() };
    for (const event of [iframe, foreign, { sender: appContents, senderFrame: null }]) {
      assert.throws(() => ipc.handlers.get(IPC.openExternal)(event, "https://example.com"), /sender refused/);
      assert.throws(() => ipc.handlers.get(IPC.appInfo)(event), /sender refused/);
    }
    assert.deepEqual(opened, []);
  });

  it("refuses bad payloads", () => {
    const { ipc, opened } = setup();
    const open = ipc.handlers.get(IPC.openExternal);
    for (const args of [[], ["javascript:alert(1)"], ["file:///etc/passwd"], [{ href: "https://x.example" }], ["https://a.example", "extra"]]) {
      assert.throws(() => open(trusted, ...args), /invalid arguments/, JSON.stringify(args));
    }
    assert.throws(() => ipc.handlers.get(IPC.appInfo)(trusted, "extra"), /invalid arguments/);
    assert.deepEqual(opened, []);
  });
});

describe("protocol IPC (ADR 0375)", () => {
  const trusted = { sender: appContents, senderFrame: topFrame() };

  function setup(overrides = {}) {
    const calls = [];
    const record = (name) => async (...args) => {
      calls.push([name, ...args]);
      return { kind: "response", generation: 1, status: 200, json: true, body: {} };
    };
    const transport = {
      lifecycle: record("lifecycle"),
      discover: record("discover"),
      get: record("get"),
      command: record("command"),
      challenge: record("challenge"),
      subscribe: record("subscribe"),
      unsubscribe: (...args) => void calls.push(["unsubscribe", ...args]),
      ...overrides,
    };
    const ipc = fakeIpcMain();
    registerIpc(ipc, ipcHandlers({ appInfo: () => ({}), openExternal: async () => {}, transport }), isApp);
    const call = (channel, ...args) => ipc.handlers.get(channel)(trusted, ...args);
    return { ipc, calls, call };
  }

  it("hands the transport parsed arguments, and the calling window to stream calls", async () => {
    const { calls, call } = setup();
    await call(IPC.protocolState);
    await call(IPC.protocolGet, { generation: 1, resource: "snapshot" });
    await call(IPC.protocolSubscribe, { generation: 1, subscriptionId: "sub_00000001", cursor: "c1" });
    await call(IPC.protocolUnsubscribe, { subscriptionId: "sub_00000001" });
    assert.deepEqual(calls[0][0], "lifecycle");
    assert.deepEqual(calls[1], ["get", { generation: 1, resource: "snapshot" }]);
    assert.deepEqual(calls[2], ["subscribe", 1, { generation: 1, subscriptionId: "sub_00000001", cursor: "c1" }, appContents]);
    assert.deepEqual(calls[3], ["unsubscribe", { subscriptionId: "sub_00000001" }, appContents]);
  });

  it("refuses untrusted senders and malformed calls before the transport runs", () => {
    const { ipc, calls, call } = setup();
    const iframe = { sender: appContents, senderFrame: { url: "app://superbot/", parent: topFrame() } };
    const foreign = { sender: foreignContents, senderFrame: topFrame() };
    for (const channel of [IPC.protocolState, IPC.protocolGet, IPC.protocolCommand, IPC.protocolSubscribe]) {
      for (const event of [iframe, foreign]) assert.throws(() => ipc.handlers.get(channel)(event, { generation: 1, resource: "snapshot" }), /sender refused/);
    }
    for (const [channel, args] of [
      [IPC.protocolState, ["extra"]],
      [IPC.protocolGet, [{ generation: 1, resource: "snapshot", path: "/api/admin" }]],
      [IPC.protocolGet, [{ generation: 1, resource: "reply", id: "../x" }]],
      [IPC.protocolCommand, [{ generation: 1, command: { kind: "message.send" } }]],
      [IPC.protocolDiscover, [{ generation: 1, server: "javascript:alert(1)" }]],
      [IPC.protocolSubscribe, [{ generation: 1, subscriptionId: "sub_00000001", cursor: "a\nb" }]],
      [IPC.protocolUnsubscribe, [{}]],
    ]) {
      assert.throws(() => call(channel, ...args), /invalid arguments/, `${channel} ${JSON.stringify(args)}`);
    }
    assert.deepEqual(calls, []);
  });

  it("answers an unexpected failure with a fixed error, never its message", async () => {
    const boom = async () => {
      throw new Error(`fetch failed https://bots.example.test Bearer sbs_${"1".repeat(64)}`);
    };
    const { call } = setup({ get: boom, subscribe: boom });
    for (const answer of [await call(IPC.protocolGet, { generation: 1, resource: "snapshot" }), await call(IPC.protocolSubscribe, { generation: 1, subscriptionId: "sub_00000001", cursor: "c" })]) {
      assert.deepEqual(answer, { kind: "error", generation: 0, code: "network", message: "Couldn't reach the Server." });
    }
  });
});

function fakeContents() {
  const listeners = {};
  return {
    listeners,
    on: (name, fn) => (listeners[name] = fn),
    setWindowOpenHandler: (fn) => (listeners.windowOpen = fn),
  };
}

function navEvent(url, extra = {}) {
  return { url, prevented: false, preventDefault() { this.prevented = true; }, ...extra };
}

describe("guardContents", () => {
  function setup() {
    const opened = [];
    const contents = fakeContents();
    guardContents(contents, async (u) => opened.push(u));
    return { contents, opened };
  }

  it("lets the app navigate within itself", () => {
    const { contents, opened } = setup();
    const e = navEvent("app://superbot/chat");
    contents.listeners["will-navigate"](e, e.url);
    assert.equal(e.prevented, false);
    assert.deepEqual(opened, []);
  });

  it("stops leaving navigations, sending only http(s) to the browser", async () => {
    const { contents, opened } = setup();
    for (const url of ["https://example.com/", "file:///etc/passwd", "javascript:alert(1)", "app://evil/", "data:text/html,x"]) {
      const e = navEvent(url);
      contents.listeners["will-navigate"](e, url);
      assert.equal(e.prevented, true, url);
    }
    await Promise.resolve();
    assert.deepEqual(opened, ["https://example.com/"]);
  });

  it("stops redirects off the app", () => {
    const { contents } = setup();
    const away = navEvent("https://evil.example/", { isMainFrame: true });
    contents.listeners["will-redirect"](away, away.url);
    assert.equal(away.prevented, true);
    const home = navEvent("app://superbot/", { isMainFrame: true });
    contents.listeners["will-redirect"](home, home.url);
    assert.equal(home.prevented, false);
  });

  it("never opens a window, handing http(s) to the browser", async () => {
    const { contents, opened } = setup();
    for (const url of ["https://example.com/a", "app://superbot/", "javascript:alert(1)", "file:///C:/Windows/"]) {
      assert.deepEqual(contents.listeners.windowOpen({ url }), { action: "deny" }, url);
    }
    await Promise.resolve();
    assert.deepEqual(opened, ["https://example.com/a"]);
  });

  it("refuses <webview>", () => {
    const { contents } = setup();
    const e = navEvent("");
    contents.listeners["will-attach-webview"](e);
    assert.equal(e.prevented, true);
  });

  it("survives the browser failing to open", async () => {
    const contents = fakeContents();
    guardContents(contents, () => Promise.reject(new Error("no browser")));
    assert.deepEqual(contents.listeners.windowOpen({ url: "https://example.com" }), { action: "deny" });
    await new Promise((r) => setImmediate(r));
  });
});

describe("resolveAppFile", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "superbot-dist-"));
  const dist = path.join(tmp, "dist");
  fs.mkdirSync(path.join(dist, "_expo", "static"), { recursive: true });
  fs.writeFileSync(path.join(dist, "index.html"), "<div id=root>");
  fs.writeFileSync(path.join(dist, "_expo", "static", "entry.js"), "1");
  fs.writeFileSync(path.join(tmp, "secret.txt"), "secret");
  fs.symlinkSync(path.join(tmp, "secret.txt"), path.join(dist, "leak.txt"));
  const real = fs.realpathSync(dist);
  after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  it("serves files in dist and index.html for app routes", () => {
    assert.equal(resolveAppFile("app://superbot/_expo/static/entry.js", dist), path.join(real, "_expo", "static", "entry.js"));
    assert.equal(resolveAppFile("app://superbot/", dist), path.join(real, "index.html"));
    assert.equal(resolveAppFile("app://superbot/settings/account", dist), path.join(real, "index.html"));
    assert.equal(resolveAppFile("app://superbot/_expo", dist), path.join(real, "index.html"));
  });

  it("serves nothing outside dist", () => {
    for (const url of [
      "app://superbot/../secret.txt",
      "app://superbot/..%2fsecret.txt",
      "app://superbot/%2e%2e/secret.txt",
      "app://superbot/leak.txt",
      "app://superbot/missing.js",
      "app://superbot/%00",
      "app://superbot/%E0%A4%A",
      "app://other/index.html",
      "file:///etc/passwd",
    ]) {
      assert.equal(resolveAppFile(url, dist), null, url);
    }
  });

  it("refuses the index.html fallback when it links outside dist", () => {
    const linked = path.join(tmp, "linked-dist");
    fs.mkdirSync(path.join(linked, "_expo"), { recursive: true });
    fs.symlinkSync(path.join(tmp, "secret.txt"), path.join(linked, "index.html"));
    for (const url of [
      "app://superbot/",
      "app://superbot/settings/account",
      "app://superbot/_expo",
      "app://superbot/index.html",
    ]) {
      assert.equal(resolveAppFile(url, linked), null, url);
    }
  });

  it("serves nothing when dist is missing", () => {
    assert.equal(resolveAppFile("app://superbot/", path.join(tmp, "nope")), null);
  });
});
