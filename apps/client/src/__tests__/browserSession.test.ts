import { BrowserSession, CSRF_HEADER, decodeSessionReply, type SessionEnd } from "../protocol/browserSession";
import { BUILD_HEADER, PROTOCOL_VERSION, VERSION_HEADER } from "../protocol/schema";
import { TabSync, type TabScope } from "../protocol/tabSync";
import { ChannelHub, FakeServer, flush, header, ORIGIN, respond, SharedStorage } from "../testing/browserFakes";

const COMMAND = { commandId: "cmd_test_0001", kind: "read.advance", threadId: "th_1", seq: "4" } as never;

function tab(server: FakeServer, name: string, scope: TabScope | null = null) {
  const sync = scope ? new TabSync(scope, name) : null;
  const session = new BrowserSession({ baseUrl: ORIGIN, pageOrigin: ORIGIN, fetch: server.fetchFor(name), sync, clientBuild: "web/test" });
  const ended: SessionEnd[] = [];
  session.onEnd((r) => ended.push(r));
  return { session, ended, sent: () => server.sent.filter((s) => s.tab === name) };
}

const sessions: BrowserSession[] = [];
afterEach(() => {
  sessions.splice(0).forEach((s) => s.close());
  jest.useRealTimers();
});
function track<T extends { session: BrowserSession }>(t: T): T {
  sessions.push(t.session);
  return t;
}

describe("BrowserSession: same origin only", () => {
  test("refuses a Server that isn't the page's own origin", () => {
    const make = (baseUrl: string, pageOrigin: string | null) => () => new BrowserSession({ baseUrl, pageOrigin, fetch: async () => respond(200, {}), sync: null });
    expect(make("https://evil.example.test", ORIGIN)).toThrow(/page's own origin/);
    expect(make(ORIGIN, "http://superbot.example.test")).toThrow(/page's own origin/);
    expect(make(ORIGIN, null)).toThrow(/page's own origin/);
    expect(make(`${ORIGIN}/app`, ORIGIN)).toThrow(/origin/);
    expect(make("ftp://superbot.example.test", ORIGIN)).toThrow(/origin/);
    expect(make(`${ORIGIN}/`, ORIGIN)).not.toThrow();
  });

  test("never sends a request to another origin", async () => {
    const server = new FakeServer();
    const { session } = track(tab(server, "a"));
    const send = (session as unknown as { send(url: string, init: object): Promise<unknown> }).send.bind(session);
    await expect(send("https://evil.example.test/api/v1/commands", { method: "POST", headers: {} })).rejects.toThrow(/page's own origin/);
    expect(server.sent).toHaveLength(0);
  });
});

describe("BrowserSession: cookie transport", () => {
  test("every request, the event stream included, carries the cookie and never a bearer token", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, sent } = track(tab(server, "a"));
    expect(await session.refresh()).toMatchObject({ status: "signed_in", user: { id: "ana" } });
    expect((await session.client.capabilities()).kind).toBe("ok");
    expect((await session.client.command(COMMAND)).kind).toBe("ok");
    const events = await session.events({ cursor: "cur_1_30" });
    expect(events.kind).toBe("ok");
    expect(await session.signOut()).toBe(true);
    expect(sent().map((s) => `${s.init.method} ${s.path}`)).toEqual([
      "GET /api/auth/session",
      "GET /api/v1/capabilities",
      "POST /api/v1/commands",
      "GET /api/v1/events",
      "DELETE /api/auth/session",
    ]);
    for (const s of sent()) {
      expect(s.init.credentials).toBe("include");
      expect(s.init.mode).toBe("same-origin");
      expect(s.init.cache).toBe("no-store");
      expect(header(s.init.headers, "Authorization")).toEqual([]);
      expect(s.url.startsWith(`${ORIGIN}/`)).toBe(true);
    }
    const v1 = sent().filter((s) => s.path.startsWith("/api/v1/"));
    for (const s of v1) {
      expect(header(s.init.headers, VERSION_HEADER)).toEqual([PROTOCOL_VERSION]);
      expect(header(s.init.headers, BUILD_HEADER)).toEqual(["web/test"]);
    }
    expect(header(v1[2].init.headers, "Last-Event-ID")).toEqual(["cur_1_30"]);
    expect(header(v1[2].init.headers, "Accept")).toEqual(["text/event-stream"]);
  });

  test("without credentials the cookie wouldn't go, so the Server would see no session", async () => {
    // Guards the fake itself: dropping `credentials: "include"` must break the session.
    const server = new FakeServer();
    server.signIn("ana");
    const f = server.fetchFor("x");
    const res = await f(`${ORIGIN}/api/auth/session`, { method: "GET", headers: {}, credentials: "omit" as never, mode: "same-origin", cache: "no-store" });
    expect(res.status).toBe(404);
  });

  test("426 update_required passes through untouched: no retry, no sign-out", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    server.serverVersion = "1.1";
    const { session, ended, sent } = track(tab(server, "a"));
    await session.refresh();
    const res = await session.client.command(COMMAND);
    expect(res).toEqual({ kind: "update_required", status: 426, body: OLDER_DECODED });
    expect((await session.events({ cursor: "cur_1_30" })).kind).toBe("update_required");
    expect(sent().filter((s) => s.path === "/api/v1/commands")).toHaveLength(1);
    expect(header(sent()[1].init.headers, VERSION_HEADER)).toEqual(["1.0"]);
    expect(session.state.status).toBe("signed_in");
    expect(ended).toEqual([]);
  });

  test("a caller can't change or drop the version header", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, sent } = track(tab(server, "a"));
    const send = (session as unknown as { send(url: string, init: object): Promise<unknown> }).send.bind(session);
    await session.refresh();
    await session.client.capabilities();
    await send(`${ORIGIN}/api/v1/capabilities`, { method: "GET", headers: { [VERSION_HEADER]: "1.0" } });
    expect(header(sent()[1].init.headers, VERSION_HEADER)).toEqual(["1.0"]);
    expect(header(sent()[2].init.headers, VERSION_HEADER)).toEqual(["1.0"]);
  });
});

const OLDER_DECODED = {
  code: "update_required",
  error: "This Server speaks protocol 1.1. This app speaks 1.0.",
  serverVersion: "1.1",
  clientVersion: "1.0",
  direction: "client_older",
  action: "update_client",
  readOnlyFormats: [],
};

describe("BrowserSession: CSRF", () => {
  test("writes carry exactly one CSRF header, safe methods none", async () => {
    const server = new FakeServer();
    const token = server.signIn("ana");
    const { session, sent } = track(tab(server, "a"));
    const send = (session as unknown as { send(url: string, init: object): Promise<{ status: number }> }).send.bind(session);
    await session.refresh();
    for (const method of ["GET", "POST", "PUT", "PATCH", "DELETE"]) {
      await send(`${ORIGIN}/api/v1/capabilities`, { method, headers: { "superbot-csrf-token": "smuggled", Accept: "application/json" } });
    }
    const got = sent().slice(1).map((s) => [s.init.method, header(s.init.headers, CSRF_HEADER)]);
    expect(got).toEqual([
      ["GET", []],
      ["POST", [server.csrfFor(token)]],
      ["PUT", [server.csrfFor(token)]],
      ["PATCH", [server.csrfFor(token)]],
      ["DELETE", [server.csrfFor(token)]],
    ]);
  });

  test("the first write reads the session for its token when the page doesn't hold one", async () => {
    const server = new FakeServer();
    const token = server.signIn("ana");
    const { session, sent } = track(tab(server, "a"));
    expect((await session.client.command(COMMAND)).kind).toBe("ok");
    expect(sent().map((s) => `${s.init.method} ${s.path}`)).toEqual(["GET /api/auth/session", "POST /api/v1/commands"]);
    expect(header(sent()[1].init.headers, CSRF_HEADER)).toEqual([server.csrfFor(token)]);
    expect(header(sent()[0].init.headers, CSRF_HEADER)).toEqual([]);
  });

  test("a rotated token is read again and the write retried once", async () => {
    const server = new FakeServer();
    const first = server.signIn("ana");
    const { session, sent, ended } = track(tab(server, "a"));
    await session.refresh();
    server.rotate();
    const res = await session.client.command(COMMAND);
    expect(res.kind).toBe("ok");
    const posts = sent().filter((s) => s.path === "/api/v1/commands");
    expect(posts.map((s) => header(s.init.headers, CSRF_HEADER)[0])).toEqual([server.csrfFor(first), server.csrfFor(server.cookie!)]);
    expect(posts[0].init.body).toBe(posts[1].init.body);
    expect(session.state).toMatchObject({ status: "signed_in", user: { id: "ana" } });
    expect(ended).toEqual([]);
  });

  test("a 403 the same token can't fix isn't retried", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, sent } = track(tab(server, "a"));
    await session.refresh();
    server.intercept = (s) => (s.path === "/api/v1/commands" ? respond(403, { code: "forbidden", error: "Not yours." }) : undefined);
    expect(await session.client.command(COMMAND)).toEqual({ kind: "error", status: 403, code: "forbidden", message: "Not yours." });
    expect(sent().filter((s) => s.path === "/api/v1/commands")).toHaveLength(1);
  });

  test("a 403 on a read is never retried", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, sent } = track(tab(server, "a"));
    await session.refresh();
    server.intercept = (s) => (s.path === "/api/v1/capabilities" ? respond(403, { code: "forbidden", error: "No." }) : undefined);
    expect((await session.client.capabilities()).kind).toBe("error");
    expect(sent().filter((s) => s.path === "/api/auth/session")).toHaveLength(1);
  });

  test("sign-out retried after a rotated token clears every tab", async () => {
    const server = new FakeServer();
    const hub = new ChannelHub();
    const scope: TabScope = { BroadcastChannel: hub.ctor() };
    server.signIn("ana");
    const a = track(tab(server, "a", scope));
    const b = track(tab(server, "b", scope));
    await Promise.all([a.session.refresh(), b.session.refresh()]);
    const sa = await a.session.events({ cursor: "cur_1_30" });
    const sb = await b.session.events({ cursor: "cur_1_30" });
    server.rotate();
    expect(await a.session.signOut()).toBe(true);
    const deletes = a.sent().filter((s) => s.init.method === "DELETE");
    expect(deletes).toHaveLength(2);
    expect(server.cookie).toBeNull();
    expect(a.session.state).toEqual({ status: "signed_out", reason: "signed_out" });
    expect(a.ended).toEqual(["signed_out"]);
    expect(sa.kind === "ok" && sa.body.isClosed).toBe(true);
    await flush();
    expect(b.session.state).toEqual({ status: "signed_out", reason: "signed_out" });
    expect(b.ended).toEqual(["signed_out"]);
    expect(sb.kind === "ok" && sb.body.isClosed).toBe(true);
  });

  test("sign-out whose retry after a rotated token fails still clears every tab", async () => {
    const server = new FakeServer();
    const hub = new ChannelHub();
    const scope: TabScope = { BroadcastChannel: hub.ctor() };
    server.signIn("ana");
    const a = track(tab(server, "a", scope));
    const b = track(tab(server, "b", scope));
    await Promise.all([a.session.refresh(), b.session.refresh()]);
    const sa = await a.session.events({ cursor: "cur_1_30" });
    const sb = await b.session.events({ cursor: "cur_1_30" });
    server.rotate();
    let deletes = 0;
    server.intercept = (s) => {
      if (s.init.method === "DELETE" && ++deletes === 2) throw new TypeError("Failed to fetch");
      return undefined;
    };
    expect(await a.session.signOut()).toBe(false);
    expect(deletes).toBe(2);
    expect(a.session.state).toEqual({ status: "signed_out", reason: "signed_out" });
    expect(a.ended).toEqual(["signed_out"]);
    expect(sa.kind === "ok" && sa.body.isClosed).toBe(true);
    await flush();
    expect(b.session.state).toEqual({ status: "signed_out", reason: "signed_out" });
    expect(b.ended).toEqual(["signed_out"]);
    expect(sb.kind === "ok" && sb.body.isClosed).toBe(true);
  });

  test("sign-out leaves alone another account it finds while reading a new token", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, ended, sent } = track(tab(server, "a"));
    await session.refresh();
    server.intercept = (s) => {
      if (s.init.method !== "DELETE") return undefined;
      server.intercept = null;
      server.signIn("bob");
      return respond(403, { code: "forbidden", error: "Missing or wrong CSRF token." });
    };
    expect(await session.signOut()).toBe(false);
    expect(sent().filter((s) => s.init.method === "DELETE")).toHaveLength(1);
    expect(session.state).toMatchObject({ status: "signed_in", user: { id: "bob" } });
    expect(ended).toEqual(["switched"]);
    expect(server.cookie).not.toBeNull();
  });

  test("sign-out sends the CSRF token, and other origins can't read it from storage", async () => {
    const server = new FakeServer();
    const storage = new SharedStorage();
    const token = server.signIn("ana");
    const { session, sent } = track(tab(server, "a", storage.tab()));
    await session.refresh();
    await session.client.command(COMMAND);
    await session.signOut();
    const del = sent().find((s) => s.init.method === "DELETE")!;
    expect(header(del.init.headers, CSRF_HEADER)).toEqual([server.csrfFor(token)]);
    for (const w of storage.writes) {
      expect(w.value).not.toContain(token);
      expect(w.value).not.toContain(server.csrfFor(token));
      expect(w.value).not.toContain("ana");
    }
    expect(storage.data.size).toBe(0);
  });
});

describe("BrowserSession: the person's own routes (ADR 0390)", () => {
  test("reach only the Daily Briefing's routes, with the CSRF header on writes", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, sent } = track(tab(server, "a"));
    await session.refresh();
    server.intercept = (s) => (/^\/api\/(sources|briefing)/.test(s.path) ? respond(200, { ok: s.path }) : undefined);
    expect(await session.personal("GET", "/api/sources")).toEqual({ status: 200, body: { ok: "/api/sources" } });
    expect(await session.personal("PUT", "/api/briefing/routine", { time: "07:30", timezone: "UTC" })).toEqual({ status: 200, body: { ok: "/api/briefing/routine" } });
    await session.personal("GET", "/api/sources/m365/messages/AAMk.x~1");
    const [get, put] = sent().slice(-3);
    expect(header(get.init.headers, CSRF_HEADER)).toEqual([]);
    expect(header(put.init.headers, CSRF_HEADER)).toEqual([expect.stringMatching(/^[A-Za-z0-9_-]{43}$/)]);
    expect(put.init.body).toBe('{"time":"07:30","timezone":"UTC"}');
    const before = sent().length;
    for (const path of ["/api/v1/snapshot", "/api/admin/users", "/api/sources/m365/messages/a/b", "/api/briefing/routine/../../admin", "/api/sources?x=1", "https://evil.example.test/api/sources"]) {
      await expect(session.personal("GET", path)).rejects.toThrow(TypeError);
    }
    expect(sent()).toHaveLength(before);
  });

  test("a 401 on them ends the session", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, ended } = track(tab(server, "a"));
    await session.refresh();
    server.intercept = (s) => (s.path === "/api/briefing/routine" ? respond(401, { code: "unauthorized" }) : undefined);
    expect((await session.personal("GET", "/api/briefing/routine")).status).toBe(401);
    expect(session.state).toEqual({ status: "signed_out", reason: "expired" });
    expect(ended).toEqual(["expired"]);
  });
});

describe("BrowserSession: expiry", () => {
  test("a 401 on a v1 request ends the session, closes its streams and aborts its requests", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, ended } = track(tab(server, "a"));
    await session.refresh();
    const events = await session.events({ cursor: "cur_1_30" });
    if (events.kind !== "ok") throw new Error("no stream");
    let aborted = false;
    server.intercept = (s) =>
      s.path === "/api/v1/replies/rp_1"
        ? new Promise((_, reject) =>
            s.init.signal!.addEventListener("abort", () => {
              aborted = true;
              reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
            }),
          )
        : undefined;
    const pending = session.client.reply("rp_1").catch((e: Error) => e.name);
    await flush();
    server.intercept = null;
    server.expire();
    expect(await session.client.capabilities()).toEqual({ kind: "unauthorized", status: 401 });
    expect(session.state).toEqual({ status: "signed_out", reason: "expired" });
    expect(ended).toEqual(["expired"]);
    expect(events.body.isClosed).toBe(true);
    expect(server.streams[0].cancelled).toBe(true);
    expect(await pending).toBe("AbortError");
    expect(aborted).toBe(true);
  });

  test("the session's end time triggers a check, and a 404 then ends it", async () => {
    jest.useFakeTimers({ doNotFake: ["queueMicrotask", "nextTick", "setImmediate"] });
    const now = 1_800_000_000_000;
    jest.setSystemTime(now);
    const server = new FakeServer();
    server.endsAt = now + 60_000;
    server.signIn("ana");
    const { session, ended } = track(tab(server, "a"));
    await session.refresh();
    server.expire();
    await jest.advanceTimersByTimeAsync(59_000);
    expect(session.state.status).toBe("signed_in");
    await jest.advanceTimersByTimeAsync(2_000);
    expect(session.state).toEqual({ status: "signed_out", reason: "expired" });
    expect(ended).toEqual(["expired"]);
  });

  test("an expiry check botd can't answer is tried again until it can", async () => {
    jest.useFakeTimers({ doNotFake: ["queueMicrotask", "nextTick", "setImmediate"] });
    const now = 1_800_000_000_000;
    jest.setSystemTime(now);
    const server = new FakeServer();
    server.endsAt = now + 60_000;
    server.signIn("ana");
    const { session, ended, sent } = track(tab(server, "a"));
    await session.refresh();
    server.expire();
    server.intercept = (s) => (s.path === "/api/auth/session" ? respond(503, { code: "unavailable" }) : undefined);
    await jest.advanceTimersByTimeAsync(61_000);
    await jest.advanceTimersByTimeAsync(15_000);
    expect(session.state.status).toBe("signed_in");
    expect(sent().filter((s) => s.path === "/api/auth/session")).toHaveLength(3);
    server.intercept = null;
    await jest.advanceTimersByTimeAsync(30_000);
    expect(session.state).toEqual({ status: "signed_out", reason: "expired" });
    expect(ended).toEqual(["expired"]);
  });

  test("a tab that never held a session doesn't tell the others it expired", async () => {
    const server = new FakeServer();
    const hub = new ChannelHub();
    const scope: TabScope = { BroadcastChannel: hub.ctor() };
    const a = track(tab(server, "a", scope));
    expect(await a.session.client.capabilities()).toEqual({ kind: "unauthorized", status: 401 });
    expect(await a.session.refresh()).toMatchObject({ status: "signed_out" });
    await flush();
    expect(hub.posted).toEqual([]);
  });

  test("a stream that opens after the session ended is closed at once", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session } = track(tab(server, "a"));
    await session.refresh();
    server.intercept = async (s) => {
      if (s.path !== "/api/v1/events") return undefined;
      await session.signOut();
      server.intercept = null;
      server.signIn("ana");
      return undefined;
    };
    expect(await session.events({ cursor: "cur_1_30" })).toEqual({ kind: "unauthorized", status: 401 });
  });

  test("an unreadable session answer is an error, not a session", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session } = track(tab(server, "a"));
    server.intercept = () => respond(200, { user: { id: "ana" }, session: { id: "s" }, transport: "bearer", csrfToken: "x".repeat(43) });
    await expect(session.refresh()).rejects.toThrow(/isn't a browser session/);
    server.intercept = () => respond(500, { code: "internal" });
    await expect(session.refresh()).rejects.toThrow(/500/);
    expect(session.state.status).toBe("unknown");
  });
});

describe("BrowserSession: across tabs", () => {
  function browser(scopeFor: () => TabScope) {
    const server = new FakeServer();
    server.signIn("ana");
    const a = track(tab(server, "a", scopeFor()));
    const b = track(tab(server, "b", scopeFor()));
    const c = track(tab(server, "c", scopeFor()));
    return { server, a, b, c };
  }

  describe.each(["BroadcastChannel", "storage events"])("over %s", (path) => {
    // A fresh browser per test: one hub or one storage, shared by its tabs only.
    let scopeFor: () => TabScope;
    beforeEach(() => {
      if (path === "BroadcastChannel") {
        const hub = new ChannelHub();
        scopeFor = () => ({ BroadcastChannel: hub.ctor() });
      } else {
        const storage = new SharedStorage();
        scopeFor = () => storage.tab();
      }
    });

    test("signing out in one tab clears every other tab and closes its streams", async () => {
      const { a, b, c, server } = browser(scopeFor);
      await Promise.all([a.session.refresh(), b.session.refresh(), c.session.refresh()]);
      const sb = await b.session.events({ cursor: "cur_1_30" });
      const sc = await c.session.events({ cursor: "cur_1_30" });
      if (sb.kind !== "ok" || sc.kind !== "ok") throw new Error("no stream");
      expect(await a.session.signOut()).toBe(true);
      expect(a.session.state).toEqual({ status: "signed_out", reason: "signed_out" });
      await flush();
      for (const t of [b, c]) {
        expect(t.session.state).toEqual({ status: "signed_out", reason: "signed_out" });
        expect(t.ended).toEqual(["signed_out"]);
      }
      expect(sb.body.isClosed && sc.body.isClosed).toBe(true);
      expect(server.streams.every((s) => s.cancelled)).toBe(true);
      // The other tabs just drop what they hold; they don't each call the Server.
      expect(server.sent.filter((s) => s.tab !== "a" && s.init.method === "DELETE")).toEqual([]);
      expect((b.session as unknown as { csrf: string | null }).csrf).toBeNull();
    });

    test("an expiry one tab sees reaches the others", async () => {
      const { a, b, server } = browser(scopeFor);
      await Promise.all([a.session.refresh(), b.session.refresh()]);
      const sb = await b.session.events({ cursor: "cur_1_30" });
      server.expire();
      expect((await a.session.client.capabilities()).kind).toBe("unauthorized");
      await flush();
      expect(b.session.state).toEqual({ status: "signed_out", reason: "expired" });
      expect(b.ended).toEqual(["expired"]);
      expect(sb.kind === "ok" && sb.body.isClosed).toBe(true);
    });

    test("another account signing in switches every tab to it", async () => {
      const { a, b, server } = browser(scopeFor);
      await Promise.all([a.session.refresh(), b.session.refresh()]);
      const sa = await a.session.events({ cursor: "cur_1_30" });
      const sb = await b.session.events({ cursor: "cur_1_30" });
      const res = await a.session.exchange({ code: "sbh_bob", codeVerifier: "v".repeat(43), redirectUri: `${ORIGIN}/app/auth`, state: "s".repeat(22) });
      expect(res).toMatchObject({ kind: "ok", state: { status: "signed_in", user: { id: "bob" } } });
      expect(a.ended).toEqual(["switched"]);
      expect(sa.kind === "ok" && sa.body.isClosed).toBe(true);
      await flush();
      await flush();
      expect(b.ended).toEqual(["switched"]);
      expect(sb.kind === "ok" && sb.body.isClosed).toBe(true);
      expect(b.session.state).toMatchObject({ status: "signed_in", user: { id: "bob" } });
      expect((b.session as unknown as { csrf: string | null }).csrf).toBe(server.csrfFor(server.cookie!));
      const exchange = server.sent.find((s) => s.path === "/api/auth/session/exchange")!;
      expect(JSON.parse(exchange.init.body!)).toMatchObject({ client: "web", code: "sbh_bob" });
      expect(exchange.init.credentials).toBe("include");
    });

    test("a tab that was signed out picks up a sign-in in another tab", async () => {
      const server = new FakeServer();
      const a = track(tab(server, "a", scopeFor()));
      const b = track(tab(server, "b", scopeFor()));
      expect(await b.session.refresh()).toMatchObject({ status: "signed_out" });
      await a.session.exchange({ code: "sbh_ana", codeVerifier: "v".repeat(43), redirectUri: `${ORIGIN}/app/auth`, state: "s".repeat(22) });
      await flush();
      await flush();
      expect(b.session.state).toMatchObject({ status: "signed_in", user: { id: "ana" } });
    });
  });

  test("reading the session finds another account, even without a message", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, ended } = track(tab(server, "a"));
    await session.refresh();
    const s = await session.events({ cursor: "cur_1_30" });
    server.signIn("bob");
    expect(await session.refresh()).toMatchObject({ status: "signed_in", user: { id: "bob" } });
    expect(ended).toEqual(["switched"]);
    expect(s.kind === "ok" && s.body.isClosed).toBe(true);
  });

  test("a new session for the same account keeps the streams and takes the new token", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, ended } = track(tab(server, "a"));
    await session.refresh();
    const s = await session.events({ cursor: "cur_1_30" });
    server.rotate();
    await session.refresh();
    expect(ended).toEqual([]);
    expect(s.kind === "ok" && s.body.isClosed).toBe(false);
    expect((session as unknown as { csrf: string }).csrf).toBe(server.csrfFor(server.cookie!));
  });

  test("an old request's 401 can't end a newer session", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, ended } = track(tab(server, "a"));
    await session.refresh();
    let release: () => void = () => {};
    server.intercept = (s) => (s.path === "/api/v1/capabilities" ? new Promise((r) => (release = () => r(respond(401, { code: "unauthorized" })))) : undefined);
    const old = session.client.capabilities();
    await flush();
    server.intercept = null;
    server.signIn("bob");
    await session.refresh();
    release();
    expect((await old).kind).toBe("unauthorized");
    expect(session.state).toMatchObject({ status: "signed_in", user: { id: "bob" } });
    expect(ended).toEqual(["switched"]);
  });

  test("a write waiting for its first token isn't sent once that session ends", async () => {
    const server = new FakeServer();
    const hub = new ChannelHub();
    const scope: TabScope = { BroadcastChannel: hub.ctor() };
    server.signIn("ana");
    const { session, ended, sent } = track(tab(server, "a", scope));
    const other = new TabSync(scope, "other");
    let release: () => void = () => {};
    server.intercept = (s) => (s.path === "/api/auth/session" && s.init.method === "GET" && !s.init.signal?.aborted ? new Promise((r) => (release = () => r(undefined))) : undefined);
    const write = session.signOut();
    await flush();
    server.intercept = null;
    server.signIn("bob");
    other.post("switched");
    await flush();
    release();
    expect(await write).toBe(false);
    await flush();
    expect(sent().filter((s) => s.init.method === "DELETE")).toEqual([]);
    expect(server.cookie).not.toBeNull();
    expect(session.state).toMatchObject({ status: "signed_in", user: { id: "bob" } });
    expect(ended).toEqual(["switched"]);
    other.close();
  });

  test("an old request's 401 or 404 can't undo a new session of the same account", async () => {
    const server = new FakeServer();
    const hub = new ChannelHub();
    const scope: TabScope = { BroadcastChannel: hub.ctor() };
    server.signIn("ana");
    const { session, ended } = track(tab(server, "a", scope));
    const b = track(tab(server, "b", scope));
    await Promise.all([session.refresh(), b.session.refresh()]);
    const stream = await session.events({ cursor: "cur_1_30" });
    const late: (() => void)[] = [];
    server.intercept = (s) =>
      s.path === "/api/v1/capabilities"
        ? new Promise((r) => late.push(() => r(respond(401, { code: "unauthorized" }))))
        : s.path === "/api/auth/session" && s.init.method === "GET"
          ? new Promise((r) => late.push(() => r(respond(404, { code: "not_found" }))))
          : undefined;
    const oldRead = session.client.capabilities();
    const oldRefresh = session.refresh();
    await flush();
    server.intercept = null;
    server.expire();
    const res = await session.exchange({ code: "sbh_ana", codeVerifier: "v".repeat(43), redirectUri: `${ORIGIN}/app/auth`, state: "s".repeat(22) });
    expect(res.kind).toBe("ok");
    late.forEach((f) => f());
    expect((await oldRead).kind).toBe("unauthorized");
    await oldRefresh;
    await flush();
    expect(session.state).toMatchObject({ status: "signed_in", user: { id: "ana" } });
    expect((session as unknown as { csrf: string }).csrf).toBe(server.csrfFor(server.cookie!));
    expect(ended).toEqual([]);
    expect(stream.kind === "ok" && stream.body.isClosed).toBe(false);
    expect(b.ended).toEqual(["switched"]);
    expect(hub.posted.map((m) => (m as { kind: string }).kind)).toEqual(["switched"]);
  });

  test("an older exchange whose body finishes last can't replace the newer sign-in", async () => {
    const server = new FakeServer();
    const { session } = track(tab(server, "a"));
    const gates: (() => void)[] = [];
    const answer = (server as unknown as { answer(s: unknown): ReturnType<typeof respond> }).answer.bind(server);
    server.intercept = (s) => {
      if (s.path !== "/api/auth/session/exchange") return undefined;
      const res = answer(s);
      const open = new Promise<void>((r) => gates.push(r));
      return { ...res, json: async () => (await open, res.json()) };
    };
    const params = { code: "sbh_ana", codeVerifier: "v".repeat(43), redirectUri: `${ORIGIN}/app/auth`, state: "s".repeat(22) };
    const older = session.exchange(params);
    await flush();
    const newer = session.exchange(params);
    await flush();
    expect(gates).toHaveLength(2);
    gates[1]();
    const second = await newer;
    gates[0]();
    const first = await older;
    expect(second.kind).toBe("ok");
    expect(first).toMatchObject({ kind: "error", code: "superseded" });
    const current = server.sessions.get(server.cookie!)!;
    expect(session.state).toMatchObject({ status: "signed_in", sessionId: current.id });
    expect((session as unknown as { csrf: string }).csrf).toBe(server.csrfFor(server.cookie!));
    server.intercept = null;
    const writes = server.sent.length;
    expect((await session.client.command(COMMAND)).kind).toBe("ok");
    expect(server.sent.slice(writes).map((s) => `${s.init.method} ${s.path}`)).toEqual(["POST /api/v1/commands"]);
  });

  test("a session read that finishes during an exchange can't discard the exchange's newer sign-in", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, ended } = track(tab(server, "a"));
    await session.refresh();
    server.rotate();
    const answer = (server as unknown as { answer(s: unknown): ReturnType<typeof respond> }).answer.bind(server);
    let readDone: () => void = () => {};
    let bodyDone: () => void = () => {};
    server.intercept = (s) => {
      if (s.path === "/api/auth/session" && s.init.method === "GET") {
        const res = answer(s);
        return new Promise((r) => (readDone = () => r(res)));
      }
      if (s.path === "/api/auth/session/exchange") {
        const res = answer(s);
        const open = new Promise<void>((r) => (bodyDone = r));
        return { ...res, json: async () => (await open, res.json()) };
      }
      return undefined;
    };
    const read = session.refresh();
    await flush();
    const exchange = session.exchange({ code: "sbh_ana", codeVerifier: "v".repeat(43), redirectUri: `${ORIGIN}/app/auth`, state: "s".repeat(22) });
    await flush();
    readDone();
    await read;
    bodyDone();
    expect((await exchange).kind).toBe("ok");
    const current = server.sessions.get(server.cookie!)!;
    expect(session.state).toMatchObject({ status: "signed_in", sessionId: current.id });
    expect((session as unknown as { csrf: string }).csrf).toBe(server.csrfFor(server.cookie!));
    expect(ended).toEqual([]);
  });

  test("an exchange answered before a sign-out finishes doesn't sign back in", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session } = track(tab(server, "a"));
    await session.refresh();
    const answer = (server as unknown as { answer(s: unknown): ReturnType<typeof respond> }).answer.bind(server);
    let bodyDone: () => void = () => {};
    server.intercept = (s) => {
      if (s.path !== "/api/auth/session/exchange") return undefined;
      const res = answer(s);
      const open = new Promise<void>((r) => (bodyDone = r));
      return { ...res, json: async () => (await open, res.json()) };
    };
    const exchange = session.exchange({ code: "sbh_ana", codeVerifier: "v".repeat(43), redirectUri: `${ORIGIN}/app/auth`, state: "s".repeat(22) });
    await flush();
    await session.signOut();
    bodyDone();
    expect(await exchange).toMatchObject({ kind: "error", code: "superseded" });
    expect(session.state).toEqual({ status: "signed_out", reason: "signed_out" });
  });

  test("without AbortSignal.any, finished requests leave no listener on the session's signal", async () => {
    const any = Object.getOwnPropertyDescriptor(AbortSignal, "any");
    Object.defineProperty(AbortSignal, "any", { value: undefined, configurable: true });
    try {
      const server = new FakeServer();
      server.signIn("ana");
      const { session } = track(tab(server, "a"));
      await session.refresh();
      const sessionSignal = (session as unknown as { controller: AbortController }).controller.signal;
      const live = new Set<unknown>();
      const add = sessionSignal.addEventListener.bind(sessionSignal);
      const remove = sessionSignal.removeEventListener.bind(sessionSignal);
      sessionSignal.addEventListener = ((type: string, fn: EventListener, o?: AddEventListenerOptions) => (live.add(fn), add(type, fn, o))) as typeof add;
      sessionSignal.removeEventListener = ((type: string, fn: EventListener) => (live.delete(fn), remove(type, fn))) as typeof remove;
      const caller = new AbortController();
      for (let i = 0; i < 5; i++) expect((await session.client.capabilities(caller.signal)).kind).toBe("ok");
      server.intercept = () => {
        throw new TypeError("Failed to fetch");
      };
      await expect(session.client.capabilities(caller.signal)).rejects.toThrow("Failed to fetch");
      expect(live.size).toBe(0);
      server.intercept = (s) => new Promise((_, reject) => s.init.signal!.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" }))));
      const pending = session.client.capabilities(caller.signal);
      await flush();
      caller.abort();
      await pending.catch(() => {});
      expect(live.size).toBe(0);
      server.intercept = null;
      const open = await session.events({ cursor: "cur_1_30", signal: new AbortController().signal });
      expect(open.kind).toBe("ok");
      expect(live.size).toBe(1);
      if (open.kind === "ok") open.body.close();
      await flush();
      expect(live.size).toBe(0);
    } finally {
      if (any) Object.defineProperty(AbortSignal, "any", any);
      else delete (AbortSignal as unknown as { any?: unknown }).any;
    }
  });

  test("without AbortSignal.any, signing out still aborts a request whose body is being read", async () => {
    const any = Object.getOwnPropertyDescriptor(AbortSignal, "any");
    Object.defineProperty(AbortSignal, "any", { value: undefined, configurable: true });
    try {
      const server = new FakeServer();
      server.signIn("ana");
      const { session } = track(tab(server, "a"));
      await session.refresh();
      let signal: AbortSignal | undefined;
      server.intercept = (s) => {
        if (s.path !== "/api/v1/capabilities") return undefined;
        signal = s.init.signal;
        return {
          status: 200,
          body: null,
          json: () => new Promise((_, reject) => signal!.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })))),
        };
      };
      const read = session.client.capabilities(new AbortController().signal);
      await flush();
      expect(signal?.aborted).toBe(false);
      server.intercept = null;
      await session.signOut();
      expect(signal?.aborted).toBe(true);
      expect((await read).kind).not.toBe("ok");
    } finally {
      if (any) Object.defineProperty(AbortSignal, "any", any);
      else delete (AbortSignal as unknown as { any?: unknown }).any;
    }
  });

  test("sign-out still clears this tab when botd can't be reached", async () => {
    const server = new FakeServer();
    server.signIn("ana");
    const { session, ended } = track(tab(server, "a"));
    await session.refresh();
    server.intercept = (s) => {
      if (s.init.method === "DELETE") throw new TypeError("Failed to fetch");
      return undefined;
    };
    expect(await session.signOut()).toBe(false);
    expect(session.state).toEqual({ status: "signed_out", reason: "signed_out" });
    expect(ended).toEqual(["signed_out"]);
  });

  test("a closed session hears nothing more", async () => {
    const server = new FakeServer();
    const hub = new ChannelHub();
    const scope: TabScope = { BroadcastChannel: hub.ctor() };
    server.signIn("ana");
    const a = track(tab(server, "a", scope));
    const b = tab(server, "b", scope);
    await Promise.all([a.session.refresh(), b.session.refresh()]);
    b.session.close();
    await a.session.signOut();
    await flush();
    expect(b.ended).toEqual([]);
    await expect(b.session.client.capabilities()).rejects.toThrow(/closed/);
  });
});

describe("BrowserSession: its own TabSync", () => {
  test("closes the TabSync it made, and leaves one it was given open", () => {
    const made = new BrowserSession({ baseUrl: ORIGIN, pageOrigin: ORIGIN, fetch: async () => respond(404, {}) });
    const own = (made as unknown as { sync: TabSync }).sync;
    const close = jest.spyOn(own, "close");
    made.close();
    expect(close).toHaveBeenCalled();

    const given = new TabSync({ BroadcastChannel: new ChannelHub().ctor() }, "given");
    const spy = jest.spyOn(given, "close");
    new BrowserSession({ baseUrl: ORIGIN, pageOrigin: ORIGIN, fetch: async () => respond(404, {}), sync: given }).close();
    expect(spy).not.toHaveBeenCalled();
    given.close();
  });
});

describe("decodeSessionReply", () => {
  const good = { user: { id: "u1", name: "Ana" }, session: { id: 7, endsAt: 5 }, transport: "cookie", csrfToken: "A".repeat(43) };
  test("takes a cookie session's reply", () => {
    expect(decodeSessionReply(good)).toEqual({ user: { id: "u1", name: "Ana", email: null, role: null }, sessionId: "7", endsAt: 5, csrfToken: "A".repeat(43) });
    expect(decodeSessionReply({ ...good, transport: undefined })).not.toBeNull();
  });
  test.each([
    ["a bearer session", { ...good, transport: "bearer" }],
    ["no CSRF token", { ...good, csrfToken: undefined }],
    ["a short CSRF token", { ...good, csrfToken: "A".repeat(42) }],
    ["a CSRF token with padding", { ...good, csrfToken: `${"A".repeat(42)}=` }],
    ["no user id", { ...good, user: {} }],
    ["no session", { ...good, session: null }],
    ["not an object", "nope"],
  ])("refuses %s", (_name, body) => {
    expect(decodeSessionReply(body)).toBeNull();
  });
});
