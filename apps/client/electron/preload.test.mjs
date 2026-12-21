import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { IPC } from "./security.mjs";
import { MAX_BODY_BYTES, PUSH } from "./transport.mjs";

const source = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "preload.cjs"), "utf8");

/** A page's localStorage, as an earlier desktop build left it. */
function fakeStorage(entries = {}) {
  const map = new Map(Object.entries(entries));
  return {
    map,
    get length() {
      return map.size;
    },
    key: (i) => [...map.keys()][i] ?? null,
    removeItem: (k) => void map.delete(k),
  };
}

/** Runs preload.cjs the way a sandbox does: CommonJS, with only `electron` to require. */
function loadPreload({ localStorage, reply } = {}) {
  const exposed = {};
  const invoked = [];
  const listeners = [];
  const ipcRenderer = {
    invoke: async (channel, ...args) => {
      invoked.push([channel, ...args]);
      return reply ? reply(channel, ...args) : { channel };
    },
    send: () => assert.fail("no fire-and-forget IPC"),
    sendSync: () => assert.fail("no synchronous IPC"),
    on: (channel, fn) => {
      assert.ok(Object.values(PUSH).includes(channel), `listens only to push channels, not ${channel}`);
      listeners.push([channel, fn]);
    },
    removeListener: (channel, fn) => {
      const i = listeners.findIndex(([c, f]) => c === channel && f === fn);
      if (i >= 0) listeners.splice(i, 1);
    },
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
  vm.runInNewContext(source, { require, module, exports: module.exports, Promise, TypeError, Object, Array, globalThis: { localStorage } });
  return { exposed, invoked, required, ipcRenderer, listeners };
}

describe("preload", () => {
  it("exposes one frozen API with only the allowlisted calls", () => {
    const { exposed, required } = loadPreload();
    assert.deepEqual(Object.keys(exposed), ["superbotDesktop"]);
    const api = exposed.superbotDesktop;
    assert.ok(Object.isFrozen(api));
    assert.deepEqual(Object.keys(api).sort(), [
      "appInfo",
      "cancelSignIn",
      "lockSession",
      "onProtocolEvent",
      "onProtocolLifecycle",
      "openExternal",
      "protocolBriefing",
      "protocolChallenge",
      "protocolCommand",
      "protocolDiscover",
      "protocolGet",
      "protocolState",
      "protocolSubscribe",
      "protocolUnsubscribe",
      "purgeSessions",
      "sessionStatus",
      "signIn",
      "signOut",
      "switchAccount",
      "unlockSession",
    ]);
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
    const account = { serverId: "a".repeat(32), accountId: "u1" };
    await api.appInfo();
    await api.openExternal("https://example.com");
    await api.sessionStatus();
    await api.signIn({ server: "https://bots.example.com", provider: "microsoft" });
    await api.cancelSignIn();
    await api.switchAccount(account);
    await api.lockSession();
    await api.unlockSession();
    await api.signOut(account);
    await api.purgeSessions();
    const command = { commandId: "cmd_00000001", kind: "read.advance", threadId: "t1", seq: "3" };
    const digest = `sha256:${"a".repeat(64)}`;
    await api.protocolState();
    await api.protocolDiscover({ generation: 1 });
    await api.protocolGet({ generation: 1, resource: "snapshot" });
    await api.protocolCommand({ generation: 1, command });
    await api.protocolChallenge({ generation: 1, cardId: "card_1", request: { rev: "2", digest, protocolVersion: "1.0" } });
    await api.protocolSubscribe({ generation: 1, subscriptionId: "sub_00000001", cursor: "cur_1" });
    await api.protocolUnsubscribe({ subscriptionId: "sub_00000001" });
    await api.protocolBriefing({ generation: 1, call: "setRoutine", time: "07:30", timezone: "Europe/London" });
    assert.deepEqual(JSON.parse(JSON.stringify(invoked)), [
      [IPC.appInfo],
      [IPC.openExternal, "https://example.com"],
      [IPC.sessionStatus],
      [IPC.signIn, { server: "https://bots.example.com", provider: "microsoft" }],
      [IPC.cancelSignIn],
      [IPC.switchAccount, account],
      [IPC.lockSession],
      [IPC.unlockSession],
      [IPC.signOut, account],
      [IPC.purgeSessions],
      [IPC.protocolState],
      [IPC.protocolDiscover, { generation: 1 }],
      [IPC.protocolGet, { generation: 1, resource: "snapshot" }],
      [IPC.protocolCommand, { generation: 1, command }],
      [IPC.protocolChallenge, { generation: 1, cardId: "card_1", request: { rev: "2", digest, protocolVersion: "1.0" } }],
      [IPC.protocolSubscribe, { generation: 1, subscriptionId: "sub_00000001", cursor: "cur_1" }],
      [IPC.protocolUnsubscribe, { subscriptionId: "sub_00000001" }],
      [IPC.protocolBriefing, { generation: 1, call: "setRoutine", time: "07:30", timezone: "Europe/London" }],
    ]);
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

  it("copies only the named string fields of session calls and refuses the rest", async () => {
    const { exposed, invoked } = loadPreload();
    const api = exposed.superbotDesktop;
    await api.signIn({ server: "https://b.test", provider: "m", label: "PC", token: "sbs_x", redirectUri: "http://evil.test" });
    await api.signOut({ serverId: "a".repeat(32), accountId: "u", extra: { toString: () => "x" } });
    assert.deepEqual(JSON.parse(JSON.stringify(invoked)), [
      [IPC.signIn, { server: "https://b.test", provider: "m", label: "PC" }],
      [IPC.signOut, { serverId: "a".repeat(32), accountId: "u" }],
    ]);
    for (const bad of [undefined, null, "https://b.test", [], { server: "https://b.test" }, { server: 1, provider: "m" }, { server: "https://b.test", provider: "m", label: 5 }]) {
      await assert.rejects(api.signIn(bad), TypeError);
    }
    for (const bad of [undefined, {}, { serverId: "a" }, { serverId: 1, accountId: "u" }]) {
      await assert.rejects(api.switchAccount(bad), TypeError);
      await assert.rejects(api.signOut(bad), TypeError);
    }
    assert.equal(invoked.length, 2);
  });

  it("deletes tokens and passwords an earlier build left in localStorage, and nothing else", () => {
    const localStorage = fakeStorage({
      "superbot.token": "sbs_old",
      "superbot.token.abc": "sbs_old2",
      "superbot.password": "pw",
      "superbot.password.abc": "pw2",
      "superbot.servers": "[]",
      "superbot.currentServer": "abc",
      "superbot.signedOut": "1",
      "other.token": "keep",
    });
    loadPreload({ localStorage });
    assert.deepEqual([...localStorage.map.keys()].sort(), ["other.token", "superbot.currentServer", "superbot.servers", "superbot.signedOut"]);
  });

  it("starts even when localStorage throws", () => {
    const localStorage = {
      get length() {
        throw new Error("SecurityError");
      },
    };
    const { exposed } = loadPreload({ localStorage });
    assert.ok(exposed.superbotDesktop);
  });

  it("holds no session state: it passes the main process's status through as is", async () => {
    const status = { available: true, locked: false, active: null, accounts: [] };
    const { exposed } = loadPreload({ reply: () => status });
    assert.equal(await exposed.superbotDesktop.sessionStatus(), status);
    const code = source
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "")
      .replace(/"superbot\.(token|password)\.?"/g, "");
    assert.doesNotMatch(code, /token|verifier|secret|password/i);
    assert.doesNotMatch(code, /^(let|var) /m, "no mutable module state");
  });

  it("matches the page's typed session bridge in src/desktopSession.ts", () => {
    const ts = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "../src/desktopSession.ts"), "utf8");
    const calls = JSON.parse(ts.match(/const CALLS: [^=]+= (\[[^\]]+\]);/)[1]);
    const api = loadPreload().exposed.superbotDesktop;
    const sessionCalls = Object.keys(api).filter((k) => k !== "appInfo" && k !== "openExternal" && !/protocol/i.test(k));
    assert.deepEqual([...calls].sort(), sessionCalls.sort());
  });

  it("matches the page's typed protocol bridge in src/protocol/desktop.ts", () => {
    const ts = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "../src/protocol/desktop.ts"), "utf8");
    const calls = JSON.parse(ts.match(/export const PROTOCOL_CALLS: [^=]+= (\[[^\]]+\]);/)[1].replace(/,\s*\]/, "]"));
    const api = loadPreload().exposed.superbotDesktop;
    assert.deepEqual([...calls].sort(), Object.keys(api).filter((k) => /protocol/i.test(k)).sort());
  });

  it("repeats the main process's push channels exactly", () => {
    const pushed = Object.fromEntries([...source.match(/const PUSH = Object\.freeze\(\{([^}]+)\}\)/)[1].matchAll(/(\w+): "([^"]+)"/g)].map((m) => [m[1], m[2]]));
    assert.deepEqual(pushed, { ...PUSH });
  });

  it("caps commands where the main process does", () => {
    const [, expr] = source.match(/const MAX_COMMAND_BYTES = ([^;]+);/);
    assert.equal(Function(`return ${expr}`)(), MAX_BODY_BYTES);
  });

  it("copies only the named fields of protocol calls and refuses the rest", async () => {
    const { exposed, invoked } = loadPreload();
    const api = exposed.superbotDesktop;
    await api.protocolGet({ generation: 2, resource: "reply", id: "r1" });
    await api.protocolChallenge({ generation: 2, cardId: "c1", request: { rev: "1", digest: "d" } });
    const live = { commandId: "cmd_00000001", kind: "message.send", text: "hi", toJSON: undefined };
    await api.protocolCommand({ generation: 2, command: live });
    assert.equal(invoked.length, 3);
    assert.notEqual(invoked[2][1].command, live, "the command is a copy");
    // The largest Draft the contract allows crosses, however its characters escape.
    for (const text of ["\u{1F600}".repeat(100_000), "\u0001".repeat(100_000)]) {
      await api.protocolCommand({ generation: 2, command: { commandId: "cmd_00000002", kind: "draft.save", threadId: "th_1", baseRev: "0", text } });
      assert.equal(invoked.at(-1)[1].command.text, text);
    }
    invoked.splice(3);
    for (const [fn, bad] of [
      ["protocolGet", { generation: 0, resource: "snapshot" }],
      ["protocolGet", { generation: 1.5, resource: "snapshot" }],
      ["protocolGet", { generation: "1", resource: "snapshot" }],
      ["protocolGet", { generation: 1, resource: "snapshot", url: "https://evil.test/" }],
      ["protocolGet", { generation: 1, resource: "snapshot", headers: { Authorization: "x" } }],
      ["protocolDiscover", { generation: 1, server: 5 }],
      ["protocolCommand", { generation: 1, command: "message.send" }],
      ["protocolCommand", { generation: 1, command: { text: "x".repeat(1024 * 1024) } }],
      ["protocolChallenge", { generation: 1, cardId: "c1", request: { rev: "1" } }],
      ["protocolChallenge", { generation: 1, cardId: "c1", request: { rev: 1, digest: "d" } }],
      ["protocolSubscribe", { generation: 1, subscriptionId: "s", cursor: 1 }],
      ["protocolUnsubscribe", { subscriptionId: "s", generation: 1 }],
      ["protocolUnsubscribe", undefined],
      ["protocolBriefing", { generation: 1 }],
      ["protocolBriefing", { generation: 1, call: 2 }],
      ["protocolBriefing", { generation: 1, call: "message", ref: { toString: () => "m1" } }],
      ["protocolBriefing", { generation: 1, call: "sources", path: "/api/v1/snapshot" }],
      ["protocolBriefing", { generation: 1, call: "sources", headers: { Authorization: "x" } }],
    ]) {
      await assert.rejects(api[fn](bad), TypeError, `${fn} ${JSON.stringify(bad)?.slice(0, 80)}`);
    }
    assert.equal(invoked.length, 3);
  });

  it("hands push listeners the payload only, never the IPC event, and lets them go", () => {
    const { exposed, listeners } = loadPreload();
    const api = exposed.superbotDesktop;
    const got = [];
    const off = api.onProtocolEvent((...args) => got.push(args));
    const offLifecycle = api.onProtocolLifecycle((...args) => got.push(args));
    assert.deepEqual(listeners.map(([c]) => c), [PUSH.event, PUSH.lifecycle]);
    const event = { sender: { invoke: () => {} }, ports: [] };
    for (const [, fn] of listeners) fn(event, { generation: 1 });
    assert.deepEqual(got, [[{ generation: 1 }], [{ generation: 1 }]]);
    off();
    offLifecycle();
    assert.equal(listeners.length, 0);
    assert.throws(() => api.onProtocolEvent("not a function"), TypeError);
  });
});
