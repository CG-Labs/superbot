// C3, the Entra checkpoint (ADR 0380), on Windows: two people on two desktops, each signed in
// to both Servers through the fake Entra tenant, driving the real main process (sign-in,
// credential store, transport) against the botds `protocol/checkpoints/entra.sh` serves.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { startDesktop } from "./desktop.mjs";
import { IPC } from "./security.mjs";
import { checkpointHarness, entraBrowser, fakeElectron, proveCheckpoint } from "./testing.mjs";
import { PROTOCOL_VERSION, PUSH } from "./transport.mjs";

const SUITE = "apps/client/electron/checkpoint.test.mjs";
const harness = checkpointHarness();
const topFrame = { url: "app://superbot/", parent: null };
const SECRET = /\bsb[sh]_[A-Za-z0-9_-]{16,}/;
const [one, two] = harness?.servers ?? [];

const proved = (invariants, test) => proveCheckpoint("windows", invariants, SUITE, test);

async function until(check, what) {
  for (let i = 0; i < 500; i++) {
    if (await check()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.fail(`timed out waiting for ${what}`);
}

/** Every file under `dir`, as bytes. */
const filesUnder = (dir) =>
  fs.readdirSync(dir, { recursive: true, withFileTypes: true }).filter((d) => d.isFile()).map((d) => fs.readFileSync(path.join(d.parentPath ?? d.path, d.name)));

/**
 * One person's Windows desktop, signed in to Server 1 then Server 2. `bearers` is what the
 * main process sent each Server, watched from outside the app so a test can prove where a
 * token went and that it stops working; the app itself never hands one out.
 */
async function desktop(person) {
  const browser = entraBrowser(harness, person);
  const bearers = new Map();
  const watched = (url, init) => {
    const auth = new Headers(init?.headers).get("authorization");
    if (auth) {
      const origin = new URL(url).origin;
      bearers.set(origin, new Set([...(bearers.get(origin) ?? []), auth]));
    }
    return fetch(url, init);
  };
  const fake = fakeElectron({ fetch: watched, openExternal: (url) => browser.open(url) });
  await startDesktop(fake.electron, { dist: "/nonexistent/dist", preload: "/x/preload.cjs", platform: "win32" });
  const contents = fake.windows[0].webContents;
  const event = { sender: contents, senderFrame: topFrame };
  const answers = [];
  const call = async (channel, ...args) => {
    const out = await fake.handlers.get(channel)(event, ...args);
    answers.push(out);
    return out;
  };
  const signIn = async (server) => {
    const status = await call(IPC.signIn, { server: server.url, provider: server.provider, label: "C3 Windows" });
    await browser.done();
    return status;
  };
  const statuses = [await signIn(one), await signIn(two)];
  const accountOn = (server) => statuses.flatMap((s) => s.accounts).find((a) => a.server === server.url);
  const state = () => call(IPC.protocolState);
  const get = async (resource, id) => call(IPC.protocolGet, { generation: (await state()).generation, resource, ...(id ? { id } : {}) });
  const command = async (body) => call(IPC.protocolCommand, { generation: (await state()).generation, command: body });
  const use = (server) => call(IPC.switchAccount, { serverId: accountOn(server).serverId, accountId: accountOn(server).accountId });
  const pushed = (channel) => contents.sent.filter(([c]) => c === channel).map(([, p]) => p);
  return { person, fake, browser, bearers, call, signIn, statuses, accountOn, state, get, command, use, pushed, answers, contents };
}

let commands = 0;
const advance = (d, seeded) =>
  d.command({ commandId: `cmd_c3win_${process.pid}_${++commands}`, kind: "read.advance", threadId: seeded.thread, messageId: seeded.message, seq: seeded.seq });
const unread = (snapshot, thread) => snapshot.body.unread.threads.find((t) => t.threadId === thread)?.count ?? 0;

async function openStream(d) {
  const s = await d.state();
  const snap = await d.call(IPC.protocolGet, { generation: s.generation, resource: "snapshot" });
  assert.equal(snap.status, 200);
  const subscriptionId = `sub_c3win_${++commands}`;
  const open = await d.call(IPC.protocolSubscribe, { generation: s.generation, subscriptionId, cursor: snap.body.cursor });
  assert.equal(open.kind, "stream", JSON.stringify(open));
  const events = () => d.pushed(PUSH.event).filter((e) => e.subscriptionId === subscriptionId);
  const text = () => events().filter((e) => e.type === "data").map((e) => Buffer.from(e.chunk).toString()).join("");
  await until(() => text().includes("caught_up"), "the stream to catch up");
  return { generation: s.generation, subscriptionId, events, ended: () => events().some((e) => e.type !== "data") };
}

/** A raw request with a token the app sent, to show what botd still accepts. */
const raw = (server, bearer, version = PROTOCOL_VERSION) =>
  fetch(`${server.url}/api/v1/snapshot`, { headers: { authorization: bearer, "SuperBot-Protocol-Version": version } });

describe("C3 Entra checkpoint on Windows (ADR 0380)", { skip: harness ? false : "protocol/checkpoints/entra.sh serves the topology" }, () => {
  it("signs both people in to both Servers through Entra with PKCE, at exactly protocol v1", async () => {
    for (const person of ["a", "b"]) {
      const d = await desktop(person);
      assert.equal(d.statuses[1].accounts.length, 2);
      for (const server of [one, two]) {
        const account = d.accountOn(server);
        assert.equal(account.accountId, server.people[person].account, `${person} on ${server.key}`);
        assert.equal(account.email, harness.people.find((p) => p.key === person).email);
      }
      // Each sign-in went botd → Entra → botd → the app's own loopback, with PKCE and state.
      const starts = d.browser.hits.filter((h) => h.url.includes("/api/auth/session/start")).map((h) => new URL(h.url));
      assert.equal(starts.length, 2);
      for (const start of starts) {
        assert.equal(start.searchParams.get("client"), "windows");
        assert.equal(start.searchParams.get("code_challenge_method"), "S256");
        assert.match(start.searchParams.get("code_challenge"), /^[A-Za-z0-9_-]{43}$/);
        assert.match(start.searchParams.get("state"), /^[A-Za-z0-9_-]{22,128}$/);
        assert.match(start.searchParams.get("redirect_uri"), /^http:\/\/127\.0\.0\.1:\d+\/superbot\/auth$/);
      }
      assert.equal(d.browser.hits.filter((h) => h.url.startsWith(harness.entra.authority)).length, 2, "Entra, not botd, signed the person in");
      const callbacks = d.browser.hits.filter((h) => new URL(h.url).pathname === "/superbot/auth");
      assert.deepEqual(callbacks.map((h) => h.status), [200, 200]);
      const replay = await fetch(callbacks[0].url).then(() => "answered", () => "refused");
      assert.equal(replay, "refused", "the one-use code can't be delivered twice");

      // Version gate: the transport sends exactly 1.0, botd agrees, and another version is refused.
      const discovered = await d.call(IPC.protocolDiscover, { generation: (await d.state()).generation });
      assert.equal(discovered.status, 200);
      assert.equal(discovered.body.protocolVersion, PROTOCOL_VERSION);
      assert.equal((await d.get("snapshot")).status, 200);
      const [bearer] = d.bearers.get(two.url);
      for (const [version, direction] of [["1.1", "client_newer"], ["0.9", "client_older"]]) {
        const res = await raw(two, bearer, version);
        assert.equal(res.status, 426);
        assert.equal((await res.json()).direction, direction);
      }
      await d.call(IPC.purgeSessions);
    }
    proved(["version-gate", "pkce-exchange", "two-users-two-servers"], "signs both people in to both Servers through Entra with PKCE, at exactly protocol v1");
  });

  it("shares the Bot's thread but keeps each person's private thread and read state their own", async () => {
    const a = await desktop("a");
    const b = await desktop("b");
    for (const server of [one, two]) {
      await a.use(server);
      await b.use(server);
      const team = server.people.a.team.windows;
      const bTeam = server.people.b.team.windows;
      assert.equal(team.thread, bTeam.thread, "one shared thread");
      const before = await b.get("snapshot");
      const snapA = await a.get("snapshot");
      assert.ok(snapA.body.unread.bots.some((x) => x.botId === harness.bot), "A sees the shared Bot");
      assert.ok(before.body.unread.bots.some((x) => x.botId === harness.bot), "B sees the shared Bot");
      assert.ok(!JSON.stringify(snapA.body).includes(server.people.b.private.thread), "A never sees B's private thread");
      assert.ok(!JSON.stringify(before.body).includes(server.people.a.private.thread), "B never sees A's private thread");

      const moved = await advance(a, team);
      assert.equal(moved.status, 200, JSON.stringify(moved.body));
      assert.equal(unread(await a.get("snapshot"), team.thread), 0);
      assert.equal(unread(await b.get("snapshot"), team.thread), unread(before, team.thread), "A's read marker isn't B's");

      const foreign = await advance(a, server.people.b.private);
      assert.equal(foreign.status, 422);
      assert.equal(foreign.body.code, "invalid_target", "A can't move B's private marker");
      const bCommand = `cmd_c3win_b_${process.pid}_${++commands}`;
      assert.equal((await b.command({ commandId: bCommand, kind: "read.advance", threadId: bTeam.thread, messageId: bTeam.message, seq: bTeam.seq })).status, 200);
      assert.equal((await a.get("command", bCommand)).status, 404, "A can't read B's command");
      assert.equal((await b.get("command", bCommand)).status, 200);
    }
    for (const d of [a, b]) await d.call(IPC.purgeSessions);
    proved(["shared-bot", "private-isolation"], "shares the Bot's thread but keeps each person's private thread and read state their own");
  });

  it("switching Server or person carries no credential, stream or cached answer across", async () => {
    const a = await desktop("a");
    const b = await desktop("b");
    const stream = await openStream(a);
    await a.use(one);
    await until(stream.ended, "Server 2's stream to end on the switch");
    const s = await a.state();
    assert.equal(s.active.server, one.url);
    assert.equal((await a.call(IPC.protocolGet, { generation: stream.generation, resource: "snapshot" })).code, "session_changed");
    const snap = await a.get("snapshot");
    assert.deepEqual(snap.body.scope, { serverId: one.serverId, accountId: one.people.a.account });

    // Each Server only ever saw its own token, and neither works on the other.
    const [onOne] = a.bearers.get(one.url);
    const [onTwo] = a.bearers.get(two.url);
    assert.notEqual(onOne, onTwo);
    assert.equal((await raw(two, onOne)).status, 401);
    assert.equal((await raw(one, onTwo)).status, 401);
    await b.use(one);
    assert.deepEqual((await b.get("snapshot")).body.scope, { serverId: one.serverId, accountId: one.people.b.account });
    assert.equal((await raw(one, [...b.bearers.get(one.url)][0])).status, 200, "B's own token still works");

    // The two people's credential stores are their own: nothing readable on disk, nothing shared.
    for (const d of [a, b]) {
      const other = d === a ? b : a;
      for (const bytes of filesUnder(d.fake.userData)) {
        assert.ok(!SECRET.test(bytes.toString("latin1")), "no token at rest in the clear");
        for (const plain of [one.url, harness.people[0].email, harness.people[1].email]) assert.ok(!bytes.includes(plain));
      }
      assert.ok(!d.statuses[1].accounts.some((x) => other.statuses[1].accounts.some((y) => y.accountId === x.accountId)), "no account in both stores");
    }
    for (const d of [a, b]) await d.call(IPC.purgeSessions);
    proved(["server-isolation", "switch-isolation"], "switching Server or person carries no credential, stream or cached answer across");
  });

  it("lock stops calls and streams until unlock, and neither person's lock touches the other", async () => {
    const a = await desktop("a");
    const b = await desktop("b");
    const stream = await openStream(a);
    const bStream = await openStream(b);
    assert.equal((await a.call(IPC.lockSession)).locked, true);
    await until(stream.ended, "the stream to close on lock");
    assert.equal((await a.get("snapshot")).code, "locked");
    const locked = await a.state();
    assert.equal((await a.call(IPC.protocolSubscribe, { generation: locked.generation, subscriptionId: "sub_c3win_locked", cursor: "c" })).code, "locked");
    await assert.rejects(a.use(one), /Unlock SuperBot first/);
    assert.equal(bStream.ended(), false, "B's stream is untouched");
    assert.equal((await b.get("snapshot")).status, 200);
    await a.call(IPC.unlockSession);
    assert.equal((await a.get("snapshot")).status, 200);
    for (const d of [a, b]) await d.call(IPC.purgeSessions);
    proved(["lock"], "lock stops calls and streams until unlock, and neither person's lock touches the other");
  });

  it("sign-out ends that session at the Server and its stream, and nothing else", async () => {
    const a = await desktop("a");
    const b = await desktop("b");
    const stream = await openStream(a);
    const bStream = await openStream(b);
    const [revoked] = a.bearers.get(two.url);
    const after = await a.call(IPC.signOut, { serverId: a.accountOn(two).serverId, accountId: a.accountOn(two).accountId });
    assert.deepEqual(after.accounts.map((x) => x.server), [one.url]);
    await until(stream.ended, "the stream to end on sign-out");
    assert.equal((await raw(two, revoked)).status, 401, "the Server ended the session");
    assert.equal((await a.call(IPC.protocolGet, { generation: stream.generation, resource: "snapshot" })).code, "session_changed");
    assert.equal((await a.get("snapshot")).body.scope.serverId, one.serverId, "Server 1's session goes on");
    assert.equal(bStream.ended(), false, "B's stream on the same Server goes on");
    assert.equal((await b.get("snapshot")).status, 200);
    for (const d of [a, b]) await d.call(IPC.purgeSessions);
    proved(["sign-out"], "sign-out ends that session at the Server and its stream, and nothing else");
  });

  it("purge signs out everywhere, empties the store and stops every call", async () => {
    const a = await desktop("a");
    const b = await desktop("b");
    const stream = await openStream(a);
    await a.call(IPC.purgeSessions);
    await until(stream.ended, "the stream to end on purge");
    const s = await a.state();
    assert.equal(s.active, null);
    assert.equal((await a.get("snapshot")).code, "no_session");
    assert.deepEqual(filesUnder(a.fake.userData), [], "nothing left on disk");
    for (const server of [one, two]) {
      for (const bearer of a.bearers.get(server.url)) assert.equal((await raw(server, bearer)).status, 401, `${server.key} ended A's session`);
    }
    assert.equal((await b.get("snapshot")).status, 200, "B's desktop is untouched");

    // No answer the page ever got, and nothing pushed to it, held a token or code.
    for (const d of [a, b]) {
      const everything = JSON.stringify([d.answers, d.contents.sent.map(([c, p]) => [c, { ...p, chunk: p.chunk ? Buffer.from(p.chunk).toString() : undefined }])]);
      assert.ok(!SECRET.test(everything), "no secret crosses IPC");
      for (const set of d.bearers.values()) for (const bearer of set) assert.ok(!everything.includes(bearer.replace(/^Bearer /, "")));
    }
    await b.call(IPC.purgeSessions);
    proved(["purge", "no-token-exposure"], "purge signs out everywhere, empties the store and stops every call");
  });
});
