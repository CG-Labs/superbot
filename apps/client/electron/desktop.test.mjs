import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { startDesktop } from "./desktop.mjs";
import { fakeSafeStorage, standInBotd, standInBrowser } from "./testing.mjs";
import { APP_ENTRY, APP_SCHEME, IPC, SECURE_WEB_PREFERENCES } from "./security.mjs";
import { PROTOCOL_VERSION, PUSH } from "./transport.mjs";

/** Just enough of Electron to watch what the app asks of it. */
function fakeElectron({ fetch = async () => assert.fail("no network"), openExternal, primary = true } = {}) {
  const userData = fs.mkdtempSync(path.join(os.tmpdir(), "superbot-desktop-"));
  const calls = [];
  const appListeners = {};
  const windows = [];
  const handlers = new Map();
  let ready = false;
  let protocolHandler;
  let nextId = 1;

  class BrowserWindow {
    constructor(options) {
      this.options = options;
      this.listeners = {};
      this.webContents = {
        id: nextId++,
        sent: [],
        send(channel, payload) {
          this.sent.push([channel, payload]);
        },
        isDestroyed: () => false,
        once: () => {},
      };
      windows.push(this);
    }
    on(name, fn) {
      this.listeners[name] = fn;
    }
    isMinimized() {
      return this.minimized === true;
    }
    restore() {
      this.minimized = false;
    }
    focus() {
      this.focused = true;
    }
    loadURL(url) {
      this.loaded = url;
      return Promise.resolve();
    }
    static getAllWindows() {
      return windows;
    }
  }

  const electron = {
    app: {
      enableSandbox: () => {
        assert.equal(ready, false, "the sandbox is forced before the app is ready");
        calls.push("enableSandbox");
      },
      on: (name, fn) => (appListeners[name] = fn),
      whenReady: () => {
        ready = true;
        return Promise.resolve();
      },
      quit: () => calls.push("quit"),
      requestSingleInstanceLock: () => {
        calls.push("singleInstance");
        return primary;
      },
      getName: () => "SuperBot",
      getPath: (name) => {
        assert.equal(name, "userData");
        return userData;
      },
      getVersion: () => "1.2.3",
    },
    BrowserWindow,
    ipcMain: {
      handle: (channel, fn) => handlers.set(channel, fn),
      on: () => assert.fail("no fire-and-forget channels"),
    },
    net: { fetch: async (url, init) => (String(url).startsWith("file:") ? { fetched: url } : fetch(url, init)) },
    protocol: {
      registerSchemesAsPrivileged: (schemes) => {
        assert.equal(ready, false, "schemes are registered before the app is ready");
        calls.push(["schemes", schemes]);
      },
      handle: (scheme, fn) => {
        assert.equal(scheme, APP_SCHEME);
        protocolHandler = fn;
      },
    },
    safeStorage: fakeSafeStorage(),
    shell: {
      openExternal: async (url) => {
        calls.push(["openExternal", url]);
        await openExternal?.(url);
      },
    },
  };
  return { electron, calls, appListeners, windows, handlers, userData, protocol: () => protocolHandler };
}

async function start(platform = "win32", options) {
  const fake = fakeElectron(options);
  await startDesktop(fake.electron, { dist: "/nonexistent/dist", preload: "/x/preload.cjs", platform });
  return fake;
}

const topFrame = { url: "app://superbot/", parent: null };

describe("startDesktop", () => {
  it("forces the sandbox and registers the app scheme before ready", async () => {
    const { calls } = await start();
    assert.equal(calls[0], "singleInstance");
    assert.equal(calls[1], "enableSandbox");
    assert.equal(calls[2][0], "schemes");
    assert.equal(calls[2][1][0].scheme, APP_SCHEME);
    assert.equal(calls[2][1][0].privileges.secure, true);
  });

  it("runs one instance only, so two can't share the credential store", async () => {
    const second = await start("win32", { primary: false });
    assert.deepEqual(second.calls, ["singleInstance", "quit"]);
    assert.equal(second.windows.length, 0);
    assert.equal(second.handlers.size, 0);

    const first = await start();
    first.windows[0].minimized = true;
    first.appListeners["second-instance"]();
    assert.equal(first.windows[0].minimized, false);
    assert.equal(first.windows[0].focused, true);
  });

  it("opens every window with the secure webPreferences and the app's origin", async () => {
    const { windows, appListeners, electron } = await start("darwin");
    windows.length = 0;
    appListeners.activate();
    assert.equal(windows.length, 1);
    for (const win of electron.BrowserWindow.getAllWindows()) {
      assert.deepEqual(win.options.webPreferences, { ...SECURE_WEB_PREFERENCES, preload: "/x/preload.cjs" });
      assert.equal(win.loaded, APP_ENTRY);
    }
  });

  it("guards every web contents the app creates", async () => {
    const { appListeners } = await start();
    const attached = [];
    const contents = { on: (name) => attached.push(name), setWindowOpenHandler: () => attached.push("windowOpen") };
    appListeners["web-contents-created"]({}, contents);
    assert.deepEqual(attached.sort(), ["will-attach-webview", "will-navigate", "will-redirect", "windowOpen"]);
  });

  it("answers IPC only from its own windows, and not after they close", async () => {
    const { handlers, windows, electron } = await start();
    assert.deepEqual([...handlers.keys()].sort(), Object.values(IPC).sort());
    const win = windows[0];
    const info = handlers.get(IPC.appInfo);
    assert.deepEqual(await info({ sender: win.webContents, senderFrame: topFrame }), {
      name: "SuperBot",
      version: "1.2.3",
      platform: "win32",
    });
    const stranger = new electron.BrowserWindow({});
    assert.throws(() => info({ sender: stranger.webContents, senderFrame: topFrame }), /sender refused/);
    win.listeners.closed();
    assert.throws(() => info({ sender: win.webContents, senderFrame: topFrame }), /sender refused/);
  });

  it("opens only http(s) links in the system browser", async () => {
    const { handlers, windows, calls } = await start();
    const event = { sender: windows[0].webContents, senderFrame: topFrame };
    await handlers.get(IPC.openExternal)(event, "https://example.com/");
    assert.throws(() => handlers.get(IPC.openExternal)(event, "file:///C:/Windows/System32/calc.exe"), /invalid arguments/);
    assert.deepEqual(calls.filter((c) => c[0] === "openExternal"), [["openExternal", "https://example.com/"]]);
  });

  it("serves only GET and HEAD, and 404s what isn't in dist", async () => {
    const { protocol } = await start();
    const handler = protocol();
    assert.equal(handler({ method: "POST", url: "app://superbot/" }).status, 405);
    assert.equal(handler({ method: "GET", url: "app://superbot/" }).status, 404);
  });

  it("quits when the last window closes, except on macOS", async () => {
    const win = await start("win32");
    win.appListeners["window-all-closed"]();
    assert.ok(win.calls.includes("quit"));
    const mac = await start("darwin");
    mac.appListeners["window-all-closed"]();
    assert.ok(!mac.calls.includes("quit"));
  });
});

/** Every file under `dir`, as bytes. */
function filesUnder(dir) {
  return fs.readdirSync(dir, { recursive: true, withFileTypes: true }).filter((d) => d.isFile()).map((d) => fs.readFileSync(path.join(d.parentPath ?? d.path, d.name)));
}

describe("main-process sign-in (ADR 0372)", () => {
  async function signedIn() {
    const botd = await standInBotd();
    const browser = standInBrowser();
    const fake = await start("win32", { fetch: (url, init) => fetch(url, init), openExternal: (url) => browser.open(url) });
    const event = { sender: fake.windows[0].webContents, senderFrame: topFrame };
    const call = (channel, ...args) => fake.handlers.get(channel)(event, ...args);
    return { botd, browser, fake, call };
  }

  it("signs in through the system browser and hands the renderer no secret", async () => {
    const { botd, browser, fake, call } = await signedIn();
    try {
      const status = await call(IPC.signIn, { server: botd.url, provider: "microsoft", label: "Work laptop" });
      await browser.done();
      const [token] = botd.seen.issued;
      assert.ok(token);
      assert.equal(status.active.accountId, "u_alice");
      assert.equal(status.accounts[0].email, "alice@example.com");
      const opened = fake.calls.filter((c) => c[0] === "openExternal").map((c) => new URL(c[1]));
      assert.equal(opened.length, 1);
      assert.equal(opened[0].pathname, "/api/auth/session/start");
      const [start] = botd.seen.starts;
      assert.equal(start.client, "windows");
      assert.equal(start.code_challenge_method, "S256");
      assert.match(start.redirect_uri, /^http:\/\/127\.0\.0\.1:\d+\/superbot\/auth$/);
      assert.equal(botd.seen.exchanges.length, 1, "the code is traded exactly once");
      const [exchange] = botd.seen.exchanges;
      assert.equal(exchange.state, start.state);
      assert.equal(exchange.redirectUri, start.redirect_uri);

      const returned = JSON.stringify([status, await call(IPC.sessionStatus)]);
      for (const secret of [token, exchange.code, exchange.codeVerifier]) assert.ok(!returned.includes(secret), "no secret crosses IPC");
      const callbackPage = browser.hits.at(-1);
      assert.equal(callbackPage.status, 200);
      assert.ok(!callbackPage.body.includes(exchange.code));
      assert.equal(callbackPage.headers["cache-control"], "no-store");

      const disk = filesUnder(fake.userData);
      assert.ok(disk.length >= 2, "the index and the session are on disk");
      for (const bytes of disk) {
        for (const plain of [token, "alice@example.com", "u_alice", botd.url]) assert.ok(!bytes.includes(plain), `${plain} is encrypted at rest`);
      }

      const replay = await fetch(callbackPage.url).then(() => "answered", () => "refused");
      assert.equal(replay, "refused", "the loopback listener is gone once the code came");
    } finally {
      await botd.close();
    }
  });

  it("signs out at the Server and leaves nothing on disk after a purge", async () => {
    const { botd, browser, fake, call } = await signedIn();
    try {
      const status = await call(IPC.signIn, { server: botd.url, provider: "microsoft" });
      await browser.done();
      const account = { serverId: status.active.serverId, accountId: status.active.accountId };
      assert.equal((await call(IPC.lockSession)).locked, true);
      await assert.rejects(call(IPC.switchAccount, account), /Unlock SuperBot first/);
      assert.equal((await call(IPC.unlockSession)).locked, false);
      const after = await call(IPC.signOut, account);
      assert.deepEqual(after.accounts, []);
      assert.deepEqual(botd.seen.revoked, botd.seen.issued);
      await call(IPC.purgeSessions);
      assert.deepEqual(filesUnder(fake.userData), []);
    } finally {
      await botd.close();
    }
  });

  it("refuses sign-in requests the main process can't trust", async () => {
    const { botd, fake, call } = await signedIn();
    await botd.close();
    for (const bad of [
      { server: "http://bots.example.com", provider: "microsoft" },
      { server: "https://user:pw@bots.example.com", provider: "microsoft" },
      { server: "https://bots.example.com/?x=1", provider: "microsoft" },
      { server: "file:///C:/", provider: "microsoft" },
      { server: "https://bots.example.com", provider: "../x" },
      { server: "https://bots.example.com", provider: "microsoft", redirectUri: "http://evil.test/" },
      { server: "https://bots.example.com", provider: "microsoft", token: "sbs_injected" },
    ]) {
      assert.throws(() => call(IPC.signIn, bad), /invalid arguments/, JSON.stringify(bad));
    }
    assert.throws(() => call(IPC.signIn), /invalid arguments/);
    assert.equal(fake.calls.filter((c) => c[0] === "openExternal").length, 0);
  });
});

describe("main-process protocol transport (ADR 0375)", () => {
  async function until(check, what) {
    for (let i = 0; i < 300; i++) {
      if (await check()) return;
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.fail(`timed out waiting for ${what}`);
  }

  /** Two Servers, each with its own Account, signed in through the real wiring. */
  async function twoServers() {
    const home = await standInBotd();
    const work = await standInBotd({ user: { id: "u_bob", email: "bob@example.com", name: "Bob" } });
    const browser = standInBrowser();
    const fake = await start("win32", { fetch: (url, init) => fetch(url, init), openExternal: (url) => browser.open(url) });
    const contents = fake.windows[0].webContents;
    const event = { sender: contents, senderFrame: topFrame };
    const answers = [];
    const call = async (channel, ...args) => {
      const out = await fake.handlers.get(channel)(event, ...args);
      answers.push(out);
      return out;
    };
    const homeStatus = await call(IPC.signIn, { server: home.url, provider: "microsoft" });
    await browser.done();
    const workStatus = await call(IPC.signIn, { server: work.url, provider: "microsoft" });
    await browser.done();
    const homeAccount = homeStatus.active;
    const workAccount = workStatus.active;
    const pushed = (channel) => contents.sent.filter(([c]) => c === channel).map(([, p]) => p);
    const state = () => call(IPC.protocolState);
    const close = async () => {
      await home.close();
      await work.close();
    };
    return { home, work, fake, contents, call, answers, pushed, state, homeAccount, workAccount, close };
  }

  it("runs requests and the event stream with the active session, and the page never sees a token", async () => {
    const t = await twoServers();
    try {
      const s = await t.state();
      assert.equal(s.active.server, t.work.url, "the newest sign-in is active");
      assert.equal(s.locked, false);
      const snap = await t.call(IPC.protocolGet, { generation: s.generation, resource: "snapshot" });
      assert.equal(snap.status, 200);
      assert.equal(snap.body.accountId, "u_bob");
      const req = t.work.seen.requests.at(-1);
      assert.equal(req.headers.authorization, `Bearer ${t.work.seen.issued[0]}`);
      assert.equal(req.headers["superbot-protocol-version"], PROTOCOL_VERSION);
      assert.equal(req.headers["superbot-client-build"], "windows/1.2.3");

      const receipt = await t.call(IPC.protocolCommand, { generation: s.generation, command: { commandId: "cmd_00000001", kind: "message.send", threadId: "t1", text: "hi" } });
      assert.equal(receipt.status, 200);
      assert.equal(t.work.seen.requests.at(-1).body.protocolVersion, PROTOCOL_VERSION);

      const open = await t.call(IPC.protocolSubscribe, { generation: s.generation, subscriptionId: "sub_00000001", cursor: "cur_1" });
      assert.equal(open.kind, "stream");
      const [stream] = t.work.seen.streams;
      assert.equal(stream.lastEventId, "cur_1");
      stream.write("event: commit\nid: cur_2\ndata: {}\n\n");
      await until(() => t.pushed(PUSH.event).some((e) => e.type === "data"), "the bytes");

      const everything = JSON.stringify([t.answers, t.contents.sent.map(([c, p]) => [c, { ...p, chunk: p.chunk ? Buffer.from(p.chunk).toString() : undefined }])]);
      for (const token of [...t.home.seen.issued, ...t.work.seen.issued]) assert.ok(!everything.includes(token), "no token crosses IPC");
    } finally {
      await t.close();
    }
  });

  it("closes streams and refuses the old session's answers on lock, and resumes after unlock", async () => {
    const t = await twoServers();
    try {
      const g1 = (await t.state()).generation;
      await t.call(IPC.protocolSubscribe, { generation: g1, subscriptionId: "sub_00000001", cursor: "cur_1" });
      const [stream] = t.work.seen.streams;
      let release;
      t.work.protocol.hold = new Promise((r) => (release = r));
      const pending = t.call(IPC.protocolGet, { generation: g1, resource: "snapshot" });
      await until(() => t.work.seen.requests.some((r) => r.path === "/api/v1/snapshot"), "the request in flight");

      const locked = await t.call(IPC.lockSession);
      assert.equal(locked.locked, true);
      assert.equal((await pending).code, "session_changed", "the in-flight answer never reaches the page");
      await until(() => stream.isClosed, "botd to see the stream closed");
      assert.equal(t.pushed(PUSH.event).at(-1).type, "closed");
      stream.write("event: commit\nid: cur_9\ndata: {}\n\n");
      release();
      t.work.protocol.hold = null;

      const after = await t.state();
      assert.ok(after.generation > g1);
      assert.equal(after.locked, true);
      await until(() => t.pushed(PUSH.lifecycle).some((l) => l.locked && l.generation === after.generation), "the locked lifecycle");
      assert.equal((await t.call(IPC.protocolGet, { generation: g1, resource: "snapshot" })).code, "session_changed");
      assert.equal((await t.call(IPC.protocolGet, { generation: after.generation, resource: "snapshot" })).code, "locked");
      assert.equal((await t.call(IPC.protocolSubscribe, { generation: after.generation, subscriptionId: "sub_00000002", cursor: "cur_1" })).code, "locked");
      assert.equal(t.pushed(PUSH.event).filter((e) => e.type === "data").length, 0);

      await t.call(IPC.unlockSession);
      const unlocked = await t.state();
      assert.ok(unlocked.generation > after.generation);
      assert.equal((await t.call(IPC.protocolGet, { generation: unlocked.generation, resource: "snapshot" })).status, 200);
    } finally {
      await t.close();
    }
  });

  it("switching accounts and Servers ends the other's stream and sends the new one's token", async () => {
    const t = await twoServers();
    try {
      const g1 = (await t.state()).generation;
      await t.call(IPC.protocolSubscribe, { generation: g1, subscriptionId: "sub_00000001", cursor: "cur_1" });
      const [workStream] = t.work.seen.streams;

      await t.call(IPC.switchAccount, t.homeAccount);
      await until(() => workStream.isClosed, "the work stream to close");
      const s = await t.state();
      assert.equal(s.active.server, t.home.url);
      assert.equal(s.active.accountId, "u_alice");
      assert.equal((await t.call(IPC.protocolGet, { generation: g1, resource: "snapshot" })).code, "session_changed");
      const snap = await t.call(IPC.protocolGet, { generation: s.generation, resource: "snapshot" });
      assert.equal(snap.body.accountId, "u_alice");
      assert.equal(t.home.seen.requests.at(-1).headers.authorization, `Bearer ${t.home.seen.issued[0]}`);
      assert.ok(t.work.seen.requests.every((r) => r.headers.authorization !== `Bearer ${t.home.seen.issued[0]}`), "one Server never sees another's token");
      await until(() => t.pushed(PUSH.lifecycle).some((l) => l.generation === s.generation && l.active.server === t.home.url), "the switch lifecycle");
    } finally {
      await t.close();
    }
  });

  it("signing out or purging closes everything and leaves no session to use", async () => {
    const t = await twoServers();
    try {
      const g1 = (await t.state()).generation;
      await t.call(IPC.protocolSubscribe, { generation: g1, subscriptionId: "sub_00000001", cursor: "cur_1" });
      const [stream] = t.work.seen.streams;
      await t.call(IPC.signOut, t.workAccount);
      await until(() => stream.isClosed, "the stream to close");
      const s = await t.state();
      assert.equal(s.active.server, t.home.url, "the other account takes over");
      assert.equal((await t.call(IPC.protocolGet, { generation: g1, resource: "snapshot" })).code, "session_changed");

      await t.call(IPC.purgeSessions);
      const purged = await t.state();
      assert.equal(purged.active, null);
      assert.equal((await t.call(IPC.protocolGet, { generation: purged.generation, resource: "snapshot" })).code, "no_session");
      assert.equal((await t.call(IPC.protocolDiscover, { generation: purged.generation })).code, "no_session");
      const pub = await t.call(IPC.protocolDiscover, { generation: purged.generation, server: t.home.url });
      assert.equal(pub.status, 200, "discovery needs no session");
      assert.equal(pub.body.protocolVersion, PROTOCOL_VERSION);
      assert.equal(t.home.seen.requests.at(-1).headers.authorization, undefined);
    } finally {
      await t.close();
    }
  });
});
