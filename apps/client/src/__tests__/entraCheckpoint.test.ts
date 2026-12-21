/**
 * @jest-environment node
 */
// C3, the Entra checkpoint (ADR 0380), on the web: each person's browser profile signs in to
// both Servers' `/app/` through the fake Entra tenant and drives the real `BrowserSession`
// against the botds `protocol/checkpoints/entra.sh` serves.
import { BrowserSession, CSRF_HEADER, type SessionEnd } from "../protocol/browserSession";
import { ProtocolClient, versionGate } from "../protocol/client";
import type { StreamItem } from "../protocol/stream";
import { TabSync } from "../protocol/tabSync";
import { ChannelHub, SharedStorage } from "../testing/browserFakes";
import { BrowserProfile, checkpointHarness, proveCheckpoint, rawRequest, SESSION_COOKIE, type HarnessServer, type Seeded } from "../testing/checkpointBrowser";

const SUITE = "apps/client/src/__tests__/entraCheckpoint.test.ts";
const harness = checkpointHarness();
const SECRET = /\bsb[sh]_[A-Za-z0-9_-]{16,}/;
const proved = (invariants: string[], test: string) => proveCheckpoint("web", invariants, SUITE, test);
const run = harness ? describe : describe.skip;
const [one, two] = harness?.servers ?? [];

const open: BrowserSession[] = [];
afterEach(() => open.splice(0).forEach((s) => s.close()));

async function until(check: () => boolean, what: string) {
  for (let i = 0; i < 500; i++) {
    if (check()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error(`timed out waiting for ${what}`);
}

/** A person's browser: tabs of a Server's `/app/` share its cookie jar and, per origin, tab sync. */
function browser(person: string) {
  const profile = new BrowserProfile(harness!, person);
  const origins = new Map<string, { hub: ChannelHub; storage: SharedStorage }>();
  let tabs = 0;
  const tab = (server: HarnessServer) => {
    const shared = origins.get(server.url) ?? { hub: new ChannelHub(), storage: new SharedStorage() };
    origins.set(server.url, shared);
    const name = `${person}-${++tabs}`;
    const sync = new TabSync({ ...shared.storage.tab(), BroadcastChannel: shared.hub.ctor() }, name);
    const fetch = profile.fetchFor(server.url);
    const session = new BrowserSession({ baseUrl: server.url, pageOrigin: server.url, fetch, sync, clientBuild: "web/c3" });
    open.push(session);
    const ended: SessionEnd[] = [];
    session.onEnd((r) => ended.push(r));
    return { session, ended, fetch, server, cookie: () => profile.cookieFor(server.url) };
  };
  /** Signs this person in on a new tab of `server`'s web app. */
  const signIn = async (server: HarnessServer) => {
    const t = tab(server);
    const auth = await profile.authorize(server);
    const result = await t.session.exchange(auth);
    if (result.kind !== "ok") throw new Error(`exchange failed: ${JSON.stringify(result)}`);
    return { ...t, auth, result };
  };
  return { profile, origins, tab, signIn };
}

type Tab = ReturnType<ReturnType<typeof browser>["tab"]>;

let commands = 0;
const commandId = () => `cmd_c3web_${process.pid}_${++commands}`;
const advance = (t: Tab, s: Seeded, id = commandId()) =>
  t.session.client.command({ commandId: id, kind: "read.advance", threadId: s.thread, messageId: s.message, seq: s.seq } as never);

async function snapshot(t: Tab) {
  const res = await t.session.client.snapshot();
  if (res.kind !== "ok") throw new Error(`snapshot: ${JSON.stringify(res)}`);
  return res.body as unknown as {
    cursor: string;
    scope: { serverId: string; accountId: string };
    unread: { threads: { threadId: string; count: number }[]; bots: { botId: string }[] };
  };
}
const unread = (snap: Awaited<ReturnType<typeof snapshot>>, thread: string) => snap.unread.threads.find((t) => t.threadId === thread)?.count ?? 0;

/** Opens the tab's event stream from its snapshot and reads it in the background. */
async function stream(t: Tab) {
  const snap = await snapshot(t);
  const res = await t.session.events({ cursor: snap.cursor });
  if (res.kind !== "ok") throw new Error(`events: ${JSON.stringify(res)}`);
  const items: StreamItem[] = [];
  let done = false;
  void res.body.run((i) => items.push(i)).finally(() => (done = true));
  await until(() => items.some((i) => i.kind === "record" && i.record.event === "caught_up"), "the stream to catch up");
  return { stream: res.body, ended: () => done || res.body.isClosed };
}

const write = (server: HarnessServer, cookie: string | undefined, csrf: string | undefined, origin = server.url) =>
  rawRequest(`${server.url}/api/v1/commands`, {
    method: "POST",
    cookie,
    csrf,
    origin,
    body: { protocolVersion: "1.0", commandId: commandId(), kind: "read.advance", threadId: "thr_none", messageId: "msg_none", seq: "1" },
  });

run("C3 Entra checkpoint on the web (ADR 0380)", () => {
  test("signs both people in to both Servers through Entra with PKCE, at exactly protocol v1", async () => {
    for (const person of ["a", "b"]) {
      const b = browser(person);
      for (const server of [one, two]) {
        const t = await b.signIn(server);
        expect(t.result.state.user.id).toBe(server.people[person].account);
        expect(t.result.state.user.email).toBe(harness!.people.find((p) => p.key === person)!.email);
        const set = b.profile.setCookies.filter((c) => c.origin === server.url && c.header.startsWith(`${SESSION_COOKIE}=`));
        expect(set).toHaveLength(1);
        expect(set[0].header).toMatch(/;\s*HttpOnly/i);
        expect(set[0].header).toMatch(/;\s*SameSite=Strict/i);
        expect(set[0].header).toMatch(/;\s*Path=\//i);

        // The code is one-use and bound to this verifier.
        const again = await t.session.exchange(t.auth);
        expect(again).toMatchObject({ kind: "error", status: 401 });
        const fresh = await b.profile.authorize(server);
        const probe = b.tab(server);
        expect(await probe.session.exchange({ ...fresh, codeVerifier: `${fresh.codeVerifier.slice(1)}x` })).toMatchObject({ kind: "error", status: 401 });
        expect(await probe.session.exchange(fresh)).toMatchObject({ kind: "error", status: 401 });

        // Version gate: botd and this build agree on exactly 1.0; any other version is refused.
        const info = await t.session.client.discover();
        if (info.kind !== "ok") throw new Error("discovery failed");
        expect(versionGate(info.body, "1.0").match).toBe("exact");
        expect((await snapshot(t)).scope).toEqual({ serverId: server.serverId, accountId: server.people[person].account });
        const fetch = b.profile.fetchFor(server.url);
        for (const version of ["1.1", "0.9"]) {
          const other = new ProtocolClient({
            baseUrl: server.url,
            protocolVersion: version,
            fetch: (url, init) => fetch(url, { ...init, credentials: "include", mode: "same-origin", cache: "no-store" }),
          });
          expect((await other.snapshot()).kind).toBe("update_required");
        }
      }
      expect(b.profile.navigations.filter((n) => n.url.startsWith(harness!.entra.authority))).toHaveLength(4);
    }
    proved(["version-gate", "pkce-exchange", "two-users-two-servers"], "signs both people in to both Servers through Entra with PKCE, at exactly protocol v1");
  });

  test("shares the Bot's thread but keeps each person's private thread and read state their own", async () => {
    const a = browser("a");
    const b = browser("b");
    for (const server of [one, two]) {
      const ta = await a.signIn(server);
      const tb = await b.signIn(server);
      const team = server.people.a.team.web;
      expect(server.people.b.team.web.thread).toBe(team.thread);
      const before = await snapshot(tb);
      const snapA = await snapshot(ta);
      expect(snapA.unread.bots.map((x) => x.botId)).toContain(harness!.bot);
      expect(before.unread.bots.map((x) => x.botId)).toContain(harness!.bot);
      expect(JSON.stringify(snapA)).not.toContain(server.people.b.private.thread);
      expect(JSON.stringify(before)).not.toContain(server.people.a.private.thread);

      expect((await advance(ta, team)).kind).toBe("ok");
      expect(unread(await snapshot(ta), team.thread)).toBe(0);
      expect(unread(await snapshot(tb), team.thread)).toBe(unread(before, team.thread));

      expect(await advance(ta, server.people.b.private)).toMatchObject({ status: 422, code: "invalid_target" });
      const mine = commandId();
      expect((await advance(tb, server.people.b.team.web, mine)).kind).toBe("ok");
      expect((await ta.session.client.lookup(mine)).status).toBe(404);
      expect((await tb.session.client.lookup(mine)).kind).toBe("ok");
    }
    proved(["shared-bot", "private-isolation"], "shares the Bot's thread but keeps each person's private thread and read state their own");
  });

  test("each Server's cookie and CSRF token work only there, and a switch of person drops the old ones", async () => {
    const a = browser("a");
    const onOne = await a.signIn(one);
    const onTwo = await a.signIn(two);
    const cookieOne = a.profile.cookieFor(one.url)!;
    const cookieTwo = a.profile.cookieFor(two.url)!;
    expect(cookieOne).not.toBe(cookieTwo);
    expect(onOne.fetch.sent.every((s) => s.url.startsWith(`${one.url}/`))).toBe(true);
    expect(onTwo.fetch.sent.every((s) => s.url.startsWith(`${two.url}/`))).toBe(true);
    expect(() => new BrowserSession({ baseUrl: two.url, pageOrigin: one.url, sync: null })).toThrow(/page's own origin/);
    expect((await rawRequest(`${two.url}/api/v1/snapshot`, { method: "GET", cookie: cookieOne })).status).toBe(401);
    expect((await rawRequest(`${one.url}/api/v1/snapshot`, { method: "GET", cookie: cookieTwo })).status).toBe(401);
    expect((await rawRequest(`${one.url}/api/v1/snapshot`, { method: "GET", cookie: cookieOne })).status).toBe(200);
    proved(["server-isolation"], "each Server's cookie and CSRF token work only there, and a switch of person drops the old ones");

    // B signs in on the same browser, in another tab of Server 1's web app: a switch of person.
    const other = a.tab(one);
    await other.session.refresh();
    const live = await stream(onOne);
    const oldCsrf = csrfOf(onOne.session);
    const asB = new BrowserProfile(harness!, "b");
    const auth = await asB.authorize(one);
    expect((await onOne.session.exchange(auth)).kind).toBe("ok");
    expect(onOne.ended).toEqual(["switched"]);
    await until(live.ended, "A's stream to close on the switch");
    await until(() => other.session.state.status === "signed_in" && other.session.state.user.id === one.people.b.account, "the other tab to follow");
    expect(other.ended).toEqual(["switched"]);
    expect((await snapshot(onOne)).scope).toEqual({ serverId: one.serverId, accountId: one.people.b.account });
    const cookieB = a.profile.cookieFor(one.url)!;
    expect(cookieB).not.toBe(cookieOne);
    expect((await write(one, cookieB, oldCsrf)).status).toBe(403);
    expect((await write(one, cookieB, csrfOf(onOne.session))).status).toBe(422);
    // Server 2's tab is another origin: the switch on Server 1 leaves it alone.
    expect(onTwo.session.state).toMatchObject({ status: "signed_in", user: { id: two.people.a.account } });
    proved(["switch-isolation"], "each Server's cookie and CSRF token work only there, and a switch of person drops the old ones");
  });

  test("a cookie write needs its own session's CSRF token from its own origin", async () => {
    const a = await browser("a").signIn(one);
    const b = await browser("b").signIn(one);
    const ca = a.session;
    const jarA = a.cookie()!;
    const jarB = b.cookie()!;
    expect((await write(one, jarA, undefined)).status).toBe(403);
    expect((await write(one, jarA, csrfOf(b.session))).status).toBe(403);
    expect((await write(one, jarB, csrfOf(ca))).status).toBe(403);
    expect((await write(one, jarA, csrfOf(ca), "http://evil.example.test")).status).toBe(403);
    expect((await write(one, jarA, csrfOf(ca))).status).toBe(422);
    const sent = a.fetch.sent.filter((s) => s.init.method !== "GET");
    expect(sent.length).toBeGreaterThan(0);
    for (const s of sent.filter((x) => !x.url.endsWith("/api/auth/session/exchange"))) {
      expect(Object.entries(s.init.headers).filter(([k]) => k.toLowerCase() === CSRF_HEADER.toLowerCase())).toHaveLength(1);
    }
    proved(["csrf"], "a cookie write needs its own session's CSRF token from its own origin");
  });

  test("sign-out ends the session at the Server and in every tab, and nothing else", async () => {
    const a = browser("a");
    const first = await a.signIn(one);
    const second = a.tab(one);
    await second.session.refresh();
    const elsewhere = await a.signIn(two);
    const bTab = await browser("b").signIn(one);
    const s1 = await stream(first);
    const s2 = await stream(second);
    const sb = await stream(bTab);
    const cookie = a.profile.cookieFor(one.url)!;

    expect(await first.session.signOut()).toBe(true);
    await until(s1.ended, "this tab's stream to close");
    await until(s2.ended, "the other tab's stream to close");
    await until(() => second.ended.length > 0, "the other tab to hear");
    expect(first.ended).toEqual(["signed_out"]);
    expect(second.ended).toEqual(["signed_out"]);
    expect(second.session.state.status).toBe("signed_out");
    expect(a.profile.cookieFor(one.url)).toBeUndefined();
    expect((await rawRequest(`${one.url}/api/v1/snapshot`, { method: "GET", cookie })).status).toBe(401);
    expect((await first.session.client.snapshot()).status).toBe(401);

    expect(sb.ended()).toBe(false);
    expect((await snapshot(bTab)).scope.accountId).toBe(one.people.b.account);
    expect((await snapshot(elsewhere)).scope.accountId).toBe(two.people.a.account);
    proved(["sign-out"], "sign-out ends the session at the Server and in every tab, and nothing else");
  });

  test("the page never holds a token or code: the session rides an HttpOnly cookie", async () => {
    const a = browser("a");
    const t = await a.signIn(one);
    await stream(t);
    await t.session.signOut();
    const seen = JSON.stringify([
      t.result,
      t.session.state,
      [...a.origins.values()].map((o) => [o.hub.posted, o.storage.writes, [...o.storage.data]]),
    ]);
    expect(seen).not.toMatch(SECRET);
    for (const c of a.profile.setCookies) {
      const value = c.header.split(";")[0].split("=").slice(1).join("=");
      if (value) expect(seen).not.toContain(value);
    }
    for (const s of t.fetch.sent) {
      expect(Object.keys(s.init.headers).map((k) => k.toLowerCase())).not.toContain("authorization");
      expect(s.init.credentials).toBe("include");
      expect(s.init.mode).toBe("same-origin");
    }
    proved(["no-token-exposure"], "the page never holds a token or code: the session rides an HttpOnly cookie");
  });
});

/** The session's in-memory CSRF token: the page holds it, never the cookie. */
function csrfOf(session: BrowserSession): string {
  const csrf = (session as unknown as { csrf: string | null }).csrf;
  if (!csrf) throw new Error("no CSRF token");
  return csrf;
}
