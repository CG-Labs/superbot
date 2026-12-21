import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { standInBotd } from "./testing.mjs";
import {
  BRIEFING_CALLS,
  BUILD_HEADER,
  LAST_EVENT_ID_HEADER,
  LOCAL_TIME,
  MAX_STREAMS_PER_WINDOW,
  PATTERNS,
  PROTOCOL_VERSION,
  PUSH,
  VERSION_HEADER,
  TIME_ZONE,
  createTransport,
  parseBriefing,
  parseChallenge,
  parseCommand,
  parseDiscover,
  parseGet,
  parseSubscribe,
  parseUnsubscribe,
  updateWatcher,
  withTransport,
} from "./transport.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const TOKEN = `sbs_${"7".repeat(64)}`;
const SID = "a".repeat(32);

/** The vault's two calls the transport uses, with state a test can change. */
function fakeVault(server, token = TOKEN) {
  const state = { locked: false, active: { serverId: SID, accountId: "u_alice" }, server, token };
  return {
    state,
    status: async () => ({
      available: true,
      locked: state.locked,
      active: state.active,
      accounts: state.active ? [{ ...state.active, server: state.server, name: null, email: null, expiresAt: null, active: true }] : [],
    }),
    tokenFor: async () => (state.locked || !state.active ? null : { server: state.server, token: state.token }),
  };
}

/** A window's web contents: what the main process pushed to it. */
function fakeContents(id = 1) {
  const listeners = {};
  return {
    id,
    sent: [],
    destroyed: false,
    send(channel, payload) {
      this.sent.push([channel, payload]);
    },
    isDestroyed() {
      return this.destroyed;
    },
    once: (name, fn) => (listeners[name] = fn),
    destroy() {
      this.destroyed = true;
      listeners.destroyed?.();
    },
  };
}

async function until(check, what = "condition") {
  for (let i = 0; i < 200; i++) {
    if (await check()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.fail(`timed out waiting for ${what}`);
}

const events = (contents, id) => contents.sent.filter(([c, p]) => c === PUSH.event && (!id || p.subscriptionId === id)).map(([, p]) => p);
const text = (contents, id) => Buffer.concat(events(contents, id).filter((e) => e.type === "data").map((e) => Buffer.from(e.chunk))).toString("utf8");
const lifecycles = (contents) => contents.sent.filter(([c]) => c === PUSH.lifecycle).map(([, p]) => p);

async function setup(options = {}) {
  const botd = await standInBotd({ tokens: [TOKEN] });
  const vault = fakeVault(botd.url);
  const win = fakeContents(1);
  const transport = createTransport({ vault, fetch: (url, init) => fetch(url, init), windows: () => [win], clientBuild: "windows/1.2.3", ...options });
  return { botd, vault, win, transport, gen: () => transport.generation };
}

describe("the main-process transport (ADR 0375)", () => {
  it("sends each protocol v1 request with the session, the exact version and no token back", async () => {
    const { botd, transport, gen } = await setup();
    try {
      const snap = await transport.get({ generation: gen(), resource: "snapshot" });
      assert.equal(snap.kind, "response");
      assert.equal(snap.status, 200);
      assert.equal(snap.body.accountId, "u_alice");
      const req = botd.seen.requests.at(-1);
      assert.equal(req.path, "/api/v1/snapshot");
      assert.equal(req.headers.authorization, `Bearer ${TOKEN}`);
      assert.equal(req.headers[VERSION_HEADER.toLowerCase()], PROTOCOL_VERSION);
      assert.equal(req.headers[BUILD_HEADER.toLowerCase()], "windows/1.2.3");
      assert.ok(!JSON.stringify(snap).includes(TOKEN.slice(4)), "the answer carries no token");

      const discovered = await transport.discover({ generation: gen() });
      assert.equal(discovered.body.protocolVersion, "1.0");
      assert.equal(botd.seen.requests.at(-1).headers.authorization, undefined, "discovery is public: no credentials");
    } finally {
      await botd.close();
    }
  });

  it("builds every path itself and stamps commands and challenges with its own version", async () => {
    const sent = [];
    const vault = fakeVault("https://bots.example.test");
    const transport = createTransport({
      vault,
      fetch: async (url, init) => {
        sent.push({ url, init });
        return new Response("{}", { status: 200 });
      },
    });
    const g = transport.generation;
    await transport.get({ generation: g, resource: "history", id: "page.1~x" });
    await transport.get({ generation: g, resource: "reply", id: "rep_1" });
    await transport.get({ generation: g, resource: "command", id: "cmd_00000001" });
    await transport.get({ generation: g, resource: "capabilities" });
    await transport.command({ generation: g, command: { commandId: "cmd_00000002", kind: "message.send", protocolVersion: "0.9" } });
    await transport.challenge({ generation: g, cardId: "card_1", request: { rev: "3", digest: `sha256:${"0".repeat(64)}` } });
    assert.deepEqual(
      sent.map((s) => `${s.init.method} ${s.url}`),
      [
        "GET https://bots.example.test/api/v1/history?token=page.1~x",
        "GET https://bots.example.test/api/v1/replies/rep_1",
        "GET https://bots.example.test/api/v1/commands/cmd_00000001",
        "GET https://bots.example.test/api/v1/capabilities",
        "POST https://bots.example.test/api/v1/commands",
        "POST https://bots.example.test/api/v1/cards/card_1/challenges",
      ],
    );
    assert.equal(JSON.parse(sent[4].init.body).protocolVersion, PROTOCOL_VERSION, "the page can't pick the version");
    assert.equal(JSON.parse(sent[5].init.body).protocolVersion, PROTOCOL_VERSION);
    for (const s of sent) assert.equal(s.init.redirect, "error", "a redirect never carries the token elsewhere");
  });

  it("refuses an old generation, a locked app and no session before any request", async () => {
    const { botd, vault, transport, gen } = await setup();
    try {
      const before = botd.seen.requests.length;
      assert.equal((await transport.get({ generation: gen() + 1, resource: "snapshot" })).code, "session_changed");
      vault.state.locked = true;
      assert.equal((await transport.get({ generation: gen(), resource: "snapshot" })).code, "locked");
      assert.equal((await transport.subscribe(gen(), { subscriptionId: "sub_locked1", cursor: "c1" }, fakeContents())).code, "locked");
      vault.state.locked = false;
      vault.state.active = null;
      assert.equal((await transport.get({ generation: gen(), resource: "snapshot" })).code, "no_session");
      assert.equal((await transport.discover({ generation: gen() })).code, "no_session");
      assert.equal(botd.seen.requests.length, before);
      assert.deepEqual(transport.openStreams(), []);
    } finally {
      await botd.close();
    }
  });

  it("streams events to the window that asked, resuming with Last-Event-ID", async () => {
    const { botd, win, transport, gen } = await setup();
    try {
      const open = await transport.subscribe(gen(), { subscriptionId: "sub_00000001", cursor: "cur_1_30" }, win);
      assert.deepEqual(open, { kind: "stream", generation: gen(), subscriptionId: "sub_00000001", status: 200 });
      const [stream] = botd.seen.streams;
      assert.equal(stream.lastEventId, "cur_1_30");
      const req = botd.seen.requests.at(-1);
      assert.equal(req.headers[LAST_EVENT_ID_HEADER.toLowerCase()], "cur_1_30");
      assert.equal(req.headers.accept, "text/event-stream");
      assert.equal(req.headers.authorization, `Bearer ${TOKEN}`);
      stream.write("event: commit\nid: cur_1_31\ndata: {}\n\n");
      stream.write(": heartbeat\n\n");
      await until(() => text(win, "sub_00000001").includes("heartbeat"), "both chunks");
      assert.equal(text(win, "sub_00000001"), "event: commit\nid: cur_1_31\ndata: {}\n\n: heartbeat\n\n");
      for (const e of events(win)) {
        assert.equal(e.generation, gen());
        if (e.type === "data") assert.ok(e.chunk instanceof Uint8Array);
      }
      stream.end();
      await until(() => events(win).some((e) => e.type === "end"), "the end");
      assert.deepEqual(transport.openStreams(), []);
      assert.ok(!JSON.stringify(win.sent).includes(TOKEN.slice(4)), "nothing pushed carries the token");
    } finally {
      await botd.close();
    }
  });

  it("aborts requests and closes streams the moment the session changes, and drops what they answer", async () => {
    const { botd, win, transport, gen } = await setup();
    try {
      const g1 = gen();
      await transport.subscribe(g1, { subscriptionId: "sub_00000001", cursor: "c1" }, win);
      const [stream] = botd.seen.streams;
      let release;
      botd.protocol.hold = new Promise((r) => (release = r));
      const pending = transport.get({ generation: g1, resource: "snapshot" });
      await until(() => botd.seen.requests.some((r) => r.path === "/api/v1/snapshot"), "the request in flight");

      const g2 = transport.reset("lock");
      assert.equal(g2, g1 + 1);
      assert.deepEqual(await pending, { kind: "error", generation: g1, code: "session_changed", message: "The session changed. Start again." });
      assert.deepEqual(events(win, "sub_00000001").at(-1), { subscriptionId: "sub_00000001", generation: g1, type: "closed", reason: "lock" });
      await until(() => stream.isClosed, "botd to see the stream closed");
      assert.deepEqual(transport.openStreams(), []);

      const pushed = win.sent.length;
      stream.write("event: commit\nid: c2\ndata: {}\n\n");
      release();
      botd.protocol.hold = null;
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(events(win).filter((e) => e.type === "data").length, 0, "nothing of the old stream arrives");
      assert.ok(win.sent.slice(pushed).every(([c]) => c === PUSH.lifecycle));
      await until(() => lifecycles(win).some((l) => l.generation === g2), "the new lifecycle");
      assert.equal(lifecycles(win).at(-1).reason, "lock");

      assert.equal((await transport.get({ generation: g1, resource: "snapshot" })).code, "session_changed", "an old generation stays refused");
      assert.equal((await transport.get({ generation: g2, resource: "snapshot" })).status, 200);
    } finally {
      await botd.close();
    }
  });

  it("drops a stream that opened after the session changed while it was connecting", async () => {
    const { botd, win, transport, gen } = await setup();
    try {
      let release;
      botd.protocol.hold = new Promise((r) => (release = r));
      const g1 = gen();
      const opening = transport.subscribe(g1, { subscriptionId: "sub_00000001", cursor: "c1" }, win);
      await until(() => botd.seen.requests.some((r) => r.path === "/api/v1/events"), "the stream request");
      transport.reset("switch");
      release();
      botd.protocol.hold = null;
      assert.equal((await opening).code, "session_changed");
      assert.deepEqual(transport.openStreams(), []);
      assert.equal(events(win).filter((e) => e.type === "data").length, 0);
    } finally {
      await botd.close();
    }
  });

  it("uses the new account's token after a switch, never the old one's", async () => {
    const { botd, vault, transport } = await setup();
    try {
      const other = `sbs_${"8".repeat(64)}`;
      botd.protocol.users.set(other, "u_bob");
      transport.reset("switch");
      vault.state.active = { serverId: SID, accountId: "u_bob" };
      vault.state.token = other;
      transport.reset("switch");
      const snap = await transport.get({ generation: transport.generation, resource: "snapshot" });
      assert.equal(snap.body.accountId, "u_bob");
      assert.equal(botd.seen.requests.at(-1).headers.authorization, `Bearer ${other}`);
    } finally {
      await botd.close();
    }
  });

  it("shuts the version gate on a 426 and holds commands until discovery matches again (Q21)", async () => {
    const { botd, win, transport, gen } = await setup();
    try {
      botd.protocol.version = "2.0";
      const res = await transport.get({ generation: gen(), resource: "snapshot" });
      assert.equal(res.status, 426);
      assert.equal(res.body.code, "update_required");
      await until(() => lifecycles(win).some((l) => l.updateRequired), "the update state");
      assert.equal((await transport.lifecycle()).update.serverVersion, "2.0");

      const before = botd.seen.requests.length;
      const held = await transport.command({ generation: gen(), command: { commandId: "cmd_00000001", kind: "message.send" } });
      assert.equal(held.status, 426);
      assert.equal(held.local, true);
      assert.equal(held.body.serverVersion, "2.0");
      const challenge = await transport.challenge({ generation: gen(), cardId: "c1", request: { rev: "1", digest: `sha256:${"0".repeat(64)}` } });
      assert.equal(challenge.status, 426);
      assert.equal(botd.seen.requests.length, before, "nothing interactive reached botd");

      await transport.discover({ generation: gen() });
      assert.equal((await transport.lifecycle()).updateRequired, true, "still another version");
      botd.protocol.version = "1.0";
      await transport.discover({ generation: gen() });
      assert.equal((await transport.lifecycle()).updateRequired, false);
      const sent = await transport.command({ generation: gen(), command: { commandId: "cmd_00000001", kind: "message.send" } });
      assert.equal(sent.status, 200);
    } finally {
      await botd.close();
    }
  });

  it("shuts the gate when an open stream says update_required", async () => {
    const { botd, win, transport, gen } = await setup();
    try {
      await transport.subscribe(gen(), { subscriptionId: "sub_00000001", cursor: "c1" }, win);
      const [stream] = botd.seen.streams;
      stream.write("event: update_req");
      stream.write("uired\r\ndata: {}\r\n\r\n");
      await until(async () => (await transport.lifecycle()).updateRequired, "the gate to shut");
      const held = await transport.command({ generation: gen(), command: { commandId: "cmd_00000001", kind: "message.send" } });
      assert.equal(held.status, 426);
    } finally {
      await botd.close();
    }
  });

  it("reports a 426 on the stream request itself, and a new session clears it", async () => {
    const { botd, win, transport, gen } = await setup();
    try {
      botd.protocol.version = "1.1";
      const res = await transport.subscribe(gen(), { subscriptionId: "sub_00000001", cursor: "c1" }, win);
      assert.equal(res.kind, "response");
      assert.equal(res.status, 426);
      assert.deepEqual(transport.openStreams(), []);
      assert.equal((await transport.lifecycle()).updateRequired, true);
      transport.reset("switch");
      assert.equal((await transport.lifecycle()).updateRequired, false, "another Server may match");
    } finally {
      await botd.close();
    }
  });

  it("limits streams per window, lets only their window close them, and closes them with it", async () => {
    const { botd, win, transport, gen } = await setup();
    try {
      for (let i = 0; i < MAX_STREAMS_PER_WINDOW; i++) {
        assert.equal((await transport.subscribe(gen(), { subscriptionId: `sub_0000000${i}`, cursor: "c1" }, win)).kind, "stream");
      }
      assert.equal((await transport.subscribe(gen(), { subscriptionId: "sub_00000009", cursor: "c1" }, win)).code, "busy");
      assert.equal((await transport.subscribe(gen(), { subscriptionId: "sub_00000000", cursor: "c1" }, fakeContents(2))).code, "invalid", "IDs are unique");
      const other = fakeContents(2);
      transport.unsubscribe({ subscriptionId: "sub_00000000" }, other);
      assert.equal(transport.openStreams().length, MAX_STREAMS_PER_WINDOW, "another window can't close it");
      transport.unsubscribe({ subscriptionId: "sub_00000000" }, win);
      assert.equal(transport.openStreams().length, MAX_STREAMS_PER_WINDOW - 1);
      win.destroy();
      assert.deepEqual(transport.openStreams(), []);
      await until(() => botd.seen.streams.every((s) => s.isClosed), "botd to see every stream closed");
    } finally {
      await botd.close();
    }
  });

  it("gives fixed errors for a dropped connection, a slow Server and an oversized answer", async () => {
    const vault = fakeVault("https://bots.example.test");
    const failing = createTransport({ vault, fetch: async () => Promise.reject(new Error(`ECONNREFUSED https://bots.example.test ${TOKEN}`)) });
    const dropped = await failing.get({ generation: 1, resource: "snapshot" });
    assert.deepEqual(dropped, { kind: "error", generation: 1, code: "network", message: "Couldn't reach the Server." });

    const slow = createTransport({
      vault,
      timeoutMs: 20,
      fetch: (_url, init) => new Promise((_r, reject) => init.signal.addEventListener("abort", () => reject(new Error("aborted")))),
    });
    assert.equal((await slow.get({ generation: 1, resource: "snapshot" })).code, "timeout");

    const big = createTransport({ vault, fetch: async () => new Response(new Uint8Array(9 * 1024 * 1024).fill(32), { status: 200 }) });
    assert.equal((await big.get({ generation: 1, resource: "snapshot" })).code, "too_large");

    const notJson = createTransport({ vault, fetch: async () => new Response("<html>", { status: 502 }) });
    assert.deepEqual(await notJson.get({ generation: 1, resource: "snapshot" }), { kind: "response", generation: 1, status: 502, json: false, body: null });
  });

  it("keeps a Server's path prefix on every request, discovery before sign-in included", async () => {
    const urls = [];
    const transport = createTransport({
      vault: fakeVault("https://example.com/superbot"),
      fetch: async (url) => {
        urls.push(url);
        return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
      },
    });
    await transport.get({ generation: 1, resource: "snapshot" });
    await transport.discover(parseDiscover({ generation: 1, server: "https://example.com/superbot/" }));
    assert.deepEqual(urls, ["https://example.com/superbot/api/v1/snapshot", "https://example.com/superbot/api/protocol"]);
  });

  it("sends each window the lifecycle on every change, newest only", async () => {
    const { botd, vault, win, transport } = await setup();
    try {
      transport.reset("lock");
      vault.state.locked = true;
      transport.reset("lock");
      await until(() => lifecycles(win).length > 0, "a lifecycle");
      await new Promise((r) => setTimeout(r, 20));
      const seen = lifecycles(win);
      assert.equal(seen.at(-1).generation, transport.generation);
      assert.equal(seen.at(-1).locked, true);
      assert.equal(seen.at(-1).active.server, botd.url);
      assert.ok(seen.every((l, i) => i === 0 || l.generation >= seen[i - 1].generation), "never goes back");
      assert.ok(!JSON.stringify(seen).includes(TOKEN.slice(4)));
    } finally {
      await botd.close();
    }
  });

  it("sends the Daily Briefing's calls to their fixed routes with the session (ADR 0390)", async () => {
    const sent = [];
    const transport = createTransport({
      vault: fakeVault("https://bots.example.test/superbot"),
      fetch: async (url, init) => {
        sent.push({ url, init });
        return new Response('{"ok":true}', { status: 200, headers: { "Content-Type": "application/json" } });
      },
    });
    const g = transport.generation;
    for (const call of ["sources", "connect", "disconnect", "routine", "pause", "resume", "removeRoutine"]) {
      const res = await transport.briefing({ generation: g, call });
      assert.deepEqual(res, { kind: "response", generation: g, status: 200, json: true, body: { ok: true } });
    }
    await transport.briefing({ generation: g, call: "message", ref: "AAMk.x~1" });
    await transport.briefing({ generation: g, call: "setRoutine", time: "07:30", timezone: "Europe/London" });
    assert.deepEqual(
      sent.map((s) => `${s.init.method} ${s.url.replace("https://bots.example.test/superbot", "")}`),
      [
        "GET /api/sources",
        "POST /api/sources/m365/connect",
        "DELETE /api/sources/m365",
        "GET /api/briefing/routine",
        "POST /api/briefing/routine/pause",
        "POST /api/briefing/routine/resume",
        "DELETE /api/briefing/routine",
        "GET /api/sources/m365/messages/AAMk.x~1",
        "PUT /api/briefing/routine",
      ],
    );
    assert.deepEqual(JSON.parse(sent.at(-1).init.body), { time: "07:30", timezone: "Europe/London" });
    for (const s of sent) {
      assert.equal(s.init.headers.Authorization, `Bearer ${TOKEN}`, "these routes need the person's session");
      assert.equal(s.init.redirect, "error");
    }
  });

  it("holds only the briefing calls that start something while the versions differ (Q21)", async () => {
    const { botd, transport, gen } = await setup();
    try {
      botd.protocol.version = "2.0";
      assert.equal((await transport.get({ generation: gen(), resource: "snapshot" })).status, 426);
      const before = botd.seen.requests.length;
      for (const r of [{ call: "connect" }, { call: "resume" }, { call: "setRoutine", time: "07:00", timezone: "UTC" }]) {
        const held = await transport.briefing({ generation: gen(), ...r });
        assert.equal(held.status, 426, r.call);
        assert.equal(held.local, true);
      }
      assert.equal(botd.seen.requests.length, before, "nothing that starts work reached botd");
      for (const call of ["pause", "disconnect", "removeRoutine", "sources", "routine"]) {
        await transport.briefing({ generation: gen(), call });
      }
      assert.deepEqual(
        botd.seen.requests.slice(before).map((r) => r.path),
        ["/api/briefing/routine/pause", "/api/sources/m365", "/api/briefing/routine", "/api/sources", "/api/briefing/routine"],
        "stopping and reading never wait",
      );
      assert.equal((await transport.briefing({ generation: gen() + 1, call: "sources" })).code, "session_changed");
    } finally {
      await botd.close();
    }
  });
});

describe("withTransport: session changes end the generation", () => {
  function recorder() {
    const log = [];
    const transport = { reset: (reason) => log.push(`reset:${reason}`) };
    const action = (name, fail = false) => async () => {
      log.push(name);
      if (fail) throw new Error(name);
      return { name };
    };
    return { log, transport, action };
  }

  it("resets before and after lock, switch, sign-out and purge, even when they fail", async () => {
    const { log, transport, action } = recorder();
    const s = withTransport({ lock: action("lock"), switchAccount: action("switch", true), signOut: action("signOut"), purge: action("purge"), signIn: action("signIn"), unlock: action("unlock"), status: action("status") }, transport);
    await s.lock();
    await assert.rejects(s.switchAccount(), /switch/);
    await s.signOut();
    await s.purge();
    assert.deepEqual(log, ["reset:lock", "lock", "reset:lock", "reset:switch", "switch", "reset:switch", "reset:sign_out", "signOut", "reset:sign_out", "reset:purge", "purge", "reset:purge"]);
  });

  it("resets after a sign-in or unlock succeeds, and not when it fails or for status", async () => {
    const { log, transport, action } = recorder();
    const ok = withTransport({ signIn: action("signIn"), unlock: action("unlock"), status: action("status") }, transport);
    await ok.signIn();
    await ok.unlock();
    await ok.status();
    const bad = withTransport({ signIn: action("signIn", true), unlock: action("unlock") }, transport);
    await assert.rejects(bad.signIn(), /signIn/);
    assert.deepEqual(log, ["signIn", "reset:sign_in", "unlock", "reset:unlock", "status", "signIn"]);
  });
});

describe("protocol call argument checks", () => {
  it("accept only well-formed calls and refuse anything that could steer a request", () => {
    assert.deepEqual(parseGet({ generation: 1, resource: "snapshot" }), { generation: 1, resource: "snapshot" });
    assert.deepEqual(parseGet({ generation: 1, resource: "reply", id: "r_1" }), { generation: 1, resource: "reply", id: "r_1" });
    for (const bad of [
      { generation: 1, resource: "admin" },
      { generation: 1, resource: "snapshot", id: "x" },
      { generation: 1, resource: "reply", id: "../../api/admin" },
      { generation: 1, resource: "reply", id: "r?x=1" },
      { generation: 1, resource: "history", id: "a&b" },
      { generation: 1, resource: "command", id: "short" },
      { generation: 0, resource: "snapshot" },
      { generation: 1, resource: "snapshot", url: "https://evil.test" },
      null,
      [],
    ]) {
      assert.equal(parseGet(bad), null, JSON.stringify(bad));
    }
    assert.deepEqual(parseDiscover({ generation: 2 }), { generation: 2 });
    assert.deepEqual(parseDiscover({ generation: 2, server: "https://bots.example.com/" }), { generation: 2, server: "https://bots.example.com" });
    for (const bad of [{ generation: 2, server: "http://bots.example.com" }, { generation: 2, server: "https://u:p@b.test" }, { generation: 2, server: "file:///" }]) {
      assert.equal(parseDiscover(bad), null, JSON.stringify(bad));
    }
    const command = { commandId: "cmd_00000001", kind: "message.send", text: "hi" };
    assert.deepEqual(parseCommand({ generation: 1, command }), { generation: 1, command });
    // The largest Draft the contract allows crosses, however its characters escape.
    for (const text of ["\u{1F600}".repeat(100_000), "\u0001".repeat(100_000)]) {
      const save = { commandId: "cmd_00000002", kind: "draft.save", threadId: "th_1", baseRev: "0", text };
      assert.deepEqual(parseCommand({ generation: 1, command: save }), { generation: 1, command: save });
    }
    for (const bad of [
      { generation: 1, command: { ...command, kind: "admin.wipe" } },
      { generation: 1, command: { ...command, commandId: "x" } },
      { generation: 1, command: { ...command, text: "x".repeat(1024 * 1024) } },
      { generation: 1, command: "message.send" },
      { generation: 1, command, extra: 1 },
    ]) {
      assert.equal(parseCommand(bad), null);
    }
    const digest = `sha256:${"a".repeat(64)}`;
    assert.deepEqual(parseChallenge({ generation: 1, cardId: "c1", request: { rev: "2", digest, protocolVersion: "1.0" } }), { generation: 1, cardId: "c1", request: { rev: "2", digest } });
    for (const bad of [
      { generation: 1, cardId: "../c", request: { rev: "2", digest } },
      { generation: 1, cardId: "c1", request: { rev: "-1", digest } },
      { generation: 1, cardId: "c1", request: { rev: "2", digest: "md5:x" } },
      { generation: 1, cardId: "c1", request: { rev: "2", digest, extra: "x" } },
    ]) {
      assert.equal(parseChallenge(bad), null);
    }
    assert.deepEqual(parseSubscribe({ generation: 1, subscriptionId: "sub_00000001", cursor: "cur_1" }), { generation: 1, subscriptionId: "sub_00000001", cursor: "cur_1" });
    for (const bad of [
      { generation: 1, subscriptionId: "short", cursor: "c" },
      { generation: 1, subscriptionId: "sub_00000001", cursor: "c\r\nAuthorization: x" },
      { generation: 1, subscriptionId: "sub_00000001", cursor: "" },
      { generation: 1, subscriptionId: "sub_00000001", cursor: "c", via: "query" },
    ]) {
      assert.equal(parseSubscribe(bad), null);
    }
    assert.deepEqual(parseUnsubscribe({ subscriptionId: "sub_00000001" }), { subscriptionId: "sub_00000001" });
    assert.equal(parseUnsubscribe({ subscriptionId: "sub_00000001", generation: 1 }), null);

    assert.deepEqual(parseBriefing({ generation: 1, call: "sources" }), { generation: 1, call: "sources" });
    assert.deepEqual(parseBriefing({ generation: 1, call: "message", ref: "m_1" }), { generation: 1, call: "message", ref: "m_1" });
    assert.deepEqual(parseBriefing({ generation: 1, call: "setRoutine", time: "23:59", timezone: "America/Argentina/Buenos_Aires" }), {
      generation: 1,
      call: "setRoutine",
      time: "23:59",
      timezone: "America/Argentina/Buenos_Aires",
    });
    for (const bad of [
      { generation: 1, call: "admin" },
      { generation: 1, call: "toString" },
      { generation: 1, call: "__proto__" },
      { generation: 1, call: "message" },
      { generation: 1, call: "message", ref: "../../api/v1/snapshot" },
      { generation: 1, call: "message", ref: "a/b" },
      { generation: 1, call: "sources", ref: "m_1" },
      { generation: 1, call: "setRoutine", time: "7:30", timezone: "UTC" },
      { generation: 1, call: "setRoutine", time: "24:00", timezone: "UTC" },
      { generation: 1, call: "setRoutine", time: "07:30", timezone: "../etc" },
      { generation: 1, call: "setRoutine", time: "07:30" },
      { generation: 1, call: "pause", time: "07:30" },
      { generation: 1, call: "sources", path: "/api/admin" },
      { generation: 0, call: "sources" },
      null,
    ]) {
      assert.equal(parseBriefing(bad), null, JSON.stringify(bad));
    }
  });
});

describe("updateWatcher", () => {
  it("spots an update_required record split anywhere, with any line ending, and nothing else", () => {
    const record = "event: commit\nid: c1\ndata: {\"event: update_required\":1}\n\nevent: update_required\r\ndata: {}\r\n\r\n";
    const bytes = Buffer.from(record);
    for (let cut = 1; cut < bytes.length; cut++) {
      const watch = updateWatcher();
      const hits = [watch(bytes.subarray(0, cut)), watch(bytes.subarray(cut))];
      assert.ok(hits.includes(true), `split at ${cut}`);
    }
    const watch = updateWatcher();
    assert.equal(watch(Buffer.from('event: commit\ndata: "event: update_required"\n\n')), false);
    assert.equal(watch(Buffer.from(`data: ${"x".repeat(100000)}\n`)), false);
    assert.equal(watch(Buffer.from("event:update_required\n")), true);
  });
});

describe("one contract across the main process and the page", () => {
  it("speaks src/protocol/schema.ts's version and decode.ts's patterns", () => {
    const schema = fs.readFileSync(path.join(here, "../src/protocol/schema.ts"), "utf8");
    assert.equal(schema.match(/export const PROTOCOL_VERSION = "([^"]+)";/)[1], PROTOCOL_VERSION);
    assert.equal(schema.match(/export const VERSION_HEADER = "([^"]+)";/)[1], VERSION_HEADER);
    assert.equal(schema.match(/export const BUILD_HEADER = "([^"]+)";/)[1], BUILD_HEADER);
    assert.equal(schema.match(/export const LAST_EVENT_ID_HEADER = "([^"]+)";/)[1], LAST_EVENT_ID_HEADER);
    const decode = fs.readFileSync(path.join(here, "../src/protocol/decode.ts"), "utf8");
    for (const [name, re] of Object.entries(PATTERNS)) {
      const m = decode.match(new RegExp(`^  ${name}: (/.+/),$`, "m"));
      assert.ok(m, `decode.ts has ${name}`);
      assert.equal(m[1], String(re), name);
    }
  });

  it("names the Daily Briefing's routes, time and zone checks as src/protocol/briefing.ts does", () => {
    const ts = fs.readFileSync(path.join(here, "../src/protocol/briefing.ts"), "utf8");
    const routes = Object.fromEntries([...ts.matchAll(/^  (\w+): \{ method: "(\w+)", path: "([^"]+)" \},$/gm)].map((m) => [m[1], { method: m[2], path: m[3] }]));
    assert.deepEqual(routes, Object.fromEntries(Object.entries(BRIEFING_CALLS).map(([k, { method, path: p }]) => [k, { method, path: p }])));
    assert.equal(ts.match(/^export const LOCAL_TIME = (\/.+\/);$/m)[1], String(LOCAL_TIME));
    assert.equal(ts.match(/^const ZONE_SHAPE = (\/.+\/);$/m)[1], String(TIME_ZONE));
  });
});

