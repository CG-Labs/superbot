import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { IPC } from "./security.mjs";

const source = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "preload.cjs"), "utf8");

/** Runs preload.cjs the way a sandbox does: CommonJS, with only `electron` to require. */
function loadPreload() {
  const exposed = {};
  const invoked = [];
  const ipcRenderer = {
    invoke: async (channel, ...args) => {
      invoked.push([channel, ...args]);
      return { channel };
    },
    send: () => assert.fail("no fire-and-forget IPC"),
    sendSync: () => assert.fail("no synchronous IPC"),
    on: () => assert.fail("no listeners"),
  };
  const contextBridge = {
    exposeInMainWorld: (key, api) => {
      assert.ok(!(key in exposed), `${key} exposed twice`);
      exposed[key] = api;
    },
  };
  const required = [];
  const require = (name) => {
    required.push(name);
    if (name !== "electron") throw new Error(`a sandboxed preload can't require ${name}`);
    return { contextBridge, ipcRenderer };
  };
  const module = { exports: {} };
  vm.runInNewContext(source, { require, module, exports: module.exports, Promise, TypeError, Object });
  return { exposed, invoked, required, ipcRenderer };
}

describe("preload", () => {
  it("exposes one frozen API with only the allowlisted calls", () => {
    const { exposed, required } = loadPreload();
    assert.deepEqual(Object.keys(exposed), ["superbotDesktop"]);
    const api = exposed.superbotDesktop;
    assert.ok(Object.isFrozen(api));
    assert.deepEqual(Object.keys(api).sort(), ["appInfo", "openExternal"]);
    for (const fn of Object.values(api)) assert.equal(typeof fn, "function");
    assert.deepEqual(required, ["electron"]);
  });

  it("never hands the page ipcRenderer or Electron", () => {
    const { exposed, ipcRenderer } = loadPreload();
    const api = exposed.superbotDesktop;
    for (const value of Object.values(api)) {
      assert.notEqual(value, ipcRenderer);
      assert.notEqual(value, ipcRenderer.invoke);
    }
    assert.ok(!/ipcRenderer|contextBridge|require/.test(JSON.stringify(Object.keys(api))));
  });

  it("calls only the channels the main process registers", async () => {
    const { exposed, invoked } = loadPreload();
    const api = exposed.superbotDesktop;
    await api.appInfo();
    await api.openExternal("https://example.com");
    assert.deepEqual(invoked, [[IPC.appInfo], [IPC.openExternal, "https://example.com"]]);
    assert.deepEqual(new Set(invoked.map(([c]) => c)), new Set(Object.values(IPC)));
  });

  it("drops extra arguments and refuses non-strings without calling the main process", async () => {
    const { exposed, invoked } = loadPreload();
    const api = exposed.superbotDesktop;
    await api.appInfo("smuggled");
    await assert.rejects(api.openExternal({ toString: () => "https://example.com" }), TypeError);
    await assert.rejects(api.openExternal(undefined), TypeError);
    assert.deepEqual(invoked, [[IPC.appInfo]]);
  });
});
