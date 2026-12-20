import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { startDesktop } from "./desktop.mjs";
import { APP_ENTRY, APP_SCHEME, IPC, SECURE_WEB_PREFERENCES } from "./security.mjs";

/** Just enough of Electron to watch what the app asks of it. */
function fakeElectron() {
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
      this.webContents = { id: nextId++ };
      windows.push(this);
    }
    on(name, fn) {
      this.listeners[name] = fn;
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
      getName: () => "SuperBot",
      getVersion: () => "1.2.3",
    },
    BrowserWindow,
    ipcMain: {
      handle: (channel, fn) => handlers.set(channel, fn),
      on: () => assert.fail("no fire-and-forget channels"),
    },
    net: { fetch: async (url) => ({ fetched: url }) },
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
    shell: { openExternal: async (url) => calls.push(["openExternal", url]) },
  };
  return { electron, calls, appListeners, windows, handlers, protocol: () => protocolHandler };
}

async function start(platform = "win32") {
  const fake = fakeElectron();
  await startDesktop(fake.electron, { dist: "/nonexistent/dist", preload: "/x/preload.cjs", platform });
  return fake;
}

const topFrame = { url: "app://superbot/", parent: null };

describe("startDesktop", () => {
  it("forces the sandbox and registers the app scheme before ready", async () => {
    const { calls } = await start();
    assert.equal(calls[0], "enableSandbox");
    assert.equal(calls[1][0], "schemes");
    assert.equal(calls[1][1][0].scheme, APP_SCHEME);
    assert.equal(calls[1][1][0].privileges.secure, true);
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
