// Test stand-ins for the desktop sign-in (ADR 0372): an OS credential store, a botd that
// speaks the R4 session exchange (ADR 0367), and a system browser. Not shipped.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { APP_SCHEME } from "./security.mjs";

const MAGIC = Buffer.from("FAKEOS1:");

/** safeStorage with a per-instance key, so ciphertext is opaque and another "user" can't read it. */
export function fakeSafeStorage({ available = true, backend = "gnome_libsecret", reencrypt = false } = {}) {
  const key = crypto.randomBytes(32);
  const xor = (buf) => Buffer.from(buf.map((b, i) => b ^ key[i % key.length]));
  return {
    calls: 0,
    isAsyncEncryptionAvailable: async () => available,
    getSelectedStorageBackend: () => backend,
    async encryptStringAsync(text) {
      this.calls++;
      return Buffer.concat([MAGIC, xor(Buffer.from(text, "utf8"))]);
    },
    async decryptStringAsync(blob) {
      this.calls++;
      if (!blob.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error("not ours");
      return { result: xor(blob.subarray(MAGIC.length)).toString("utf8"), shouldReEncrypt: reencrypt };
    },
  };
}

const sha256url = (s) => crypto.createHash("sha256").update(s, "ascii").digest("base64url");

/**
 * A botd with only the session exchange: `/api/auth/session/start` checks what a Windows
 * client must send and sends the browser to the redirect with a one-use `sbh_` code;
 * `/api/auth/session/exchange` trades it once, checking verifier, client, redirect and state;
 * `DELETE /api/auth/session` records the revoked token.
 */
export async function standInBotd({ user = { id: "u_alice", email: "alice@example.com", name: "Alice" }, tokenPrefix = "sbs_", tokens = [] } = {}) {
  const codes = new Map();
  const seen = { starts: [], exchanges: [], revoked: [], issued: [], requests: [], streams: [] };
  /**
   * Protocol v1 (ADR 0375's tests): `version` is what this botd speaks; `hold`, when set, is
   * awaited before any `/api/v1/` answer, so a test can act while a request is in flight.
   */
  const protocol = { version: "1.0", hold: null, users: new Map(tokens.map((t) => [t, user.id])) };
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://x");
    const send = (status, body, headers = {}) => {
      res.writeHead(status, { "Content-Type": "application/json", ...headers });
      res.end(body === undefined ? "" : JSON.stringify(body));
    };
    if (req.method === "GET" && u.pathname === "/api/auth/session/start") {
      const q = Object.fromEntries(u.searchParams);
      seen.starts.push(q);
      const okRedirect = /^http:\/\/127\.0\.0\.1:\d+\/superbot\/auth$/.test(q.redirect_uri ?? "");
      if (q.client !== "windows" || q.code_challenge_method !== "S256" || !okRedirect || !/^[A-Za-z0-9_-]{43}$/.test(q.code_challenge ?? "") || !/^[A-Za-z0-9_-]{22,128}$/.test(q.state ?? "")) {
        return send(400, { code: "invalid_request", error: "bad start" });
      }
      const code = `sbh_${crypto.randomBytes(32).toString("hex")}`;
      codes.set(code, { challenge: q.code_challenge, redirect: q.redirect_uri, state: q.state, client: q.client });
      const to = new URL(q.redirect_uri);
      to.searchParams.set("code", code);
      to.searchParams.set("state", q.state);
      return send(303, undefined, { Location: to.href });
    }
    if (req.method === "POST" && u.pathname === "/api/auth/session/exchange") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = JSON.parse(raw);
      seen.exchanges.push(body);
      const bound = codes.get(body.code);
      codes.delete(body.code);
      if (!bound || sha256url(body.codeVerifier) !== bound.challenge || body.redirectUri !== bound.redirect || body.state !== bound.state || body.client !== bound.client) {
        return send(401, { code: "unauthorized", error: "That sign-in expired or was already used. Sign in again." });
      }
      const token = `${tokenPrefix}${crypto.randomBytes(32).toString("hex")}`;
      seen.issued.push(token);
      protocol.users.set(token, user.id);
      const session = { id: `s_${seen.issued.length}`, userId: user.id, kind: "token", expiresAt: Date.now() + 3600_000, endsAt: Date.now() + 3600_000 };
      return send(200, { user, session, token, client: "windows" });
    }
    if (u.pathname === "/api/protocol" || u.pathname.startsWith("/api/v1/")) return serveProtocol(req, res, u, send);
    if (/^\/api\/(sources|briefing)(\/|$)/.test(u.pathname)) {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      seen.requests.push({ method: req.method, path: u.pathname, headers: { ...req.headers }, body: raw ? JSON.parse(raw) : undefined });
      const bearer = (req.headers.authorization ?? "").replace(/^Bearer /, "");
      if (!protocol.users.has(bearer) || seen.revoked.includes(bearer)) return send(401, { code: "unauthorized", error: "Sign in again." });
      return send(200, { ok: true });
    }
    if (req.method === "DELETE" && u.pathname === "/api/auth/session") {
      seen.revoked.push((req.headers.authorization ?? "").replace(/^Bearer /, ""));
      return send(200, { ok: true });
    }
    send(404, { error: "not found" });
  });

  async function serveProtocol(req, res, u, send) {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const bearer = (req.headers.authorization ?? "").replace(/^Bearer /, "");
    seen.requests.push({ method: req.method, path: u.pathname + u.search, headers: { ...req.headers }, body: raw ? JSON.parse(raw) : undefined });
    if (u.pathname === "/api/protocol") return send(200, { protocolVersion: protocol.version, server: { id: "srv_standin" }, readOnlyFormats: [] });
    if (protocol.hold) await protocol.hold;
    if (req.headers["superbot-protocol-version"] !== protocol.version) {
      return send(426, { code: "update_required", error: "Update SuperBot.", serverVersion: protocol.version, direction: "client_older", action: "update_client", readOnlyFormats: [] });
    }
    const who = protocol.users.get(bearer);
    if (!who || seen.revoked.includes(bearer)) return send(401, { code: "unauthorized", error: "Sign in again." });
    if (req.method === "GET" && u.pathname === "/api/v1/snapshot") return send(200, { protocolVersion: protocol.version, accountId: who, bearer: bearer.slice(0, 4) });
    if (req.method === "POST" && u.pathname === "/api/v1/commands") return send(200, { commandId: JSON.parse(raw).commandId, state: "committed" });
    if (req.method === "GET" && u.pathname === "/api/v1/events") {
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store" });
      res.flushHeaders();
      let closed;
      const stream = {
        who,
        lastEventId: req.headers["last-event-id"],
        closed: new Promise((r) => (closed = r)),
        isClosed: false,
        write: (text) => res.write(text),
        end: () => res.end(),
      };
      res.on("close", () => {
        stream.isClosed = true;
        closed();
      });
      seen.streams.push(stream);
      return;
    }
    send(404, { code: "not_found", error: "not found" });
  }

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { url, seen, codes, protocol, close: () =>
      new Promise((r) => {
        server.close(r);
        server.closeAllConnections();
      }),
  };
}

/**
 * The system browser: follows botd's redirect to the loopback callback. `before` may hit
 * the callback first (a forged or stray request); every answer is kept in `hits`.
 */
export function standInBrowser({ before } = {}) {
  const hits = [];
  const visit = async (url) => {
    const start = await fetch(url, { redirect: "manual" });
    const location = start.headers.get("location");
    hits.push({ url, status: start.status, location });
    if (!location) return;
    if (before) await before(location, hits);
    const cb = await fetch(location);
    hits.push({ url: location, status: cb.status, body: await cb.text(), headers: Object.fromEntries(cb.headers) });
  };
  let last = Promise.resolve();
  return {
    hits,
    open: (url) => {
      last = visit(url).catch((e) => hits.push({ url, error: String(e) }));
    },
    done: () => last,
  };
}

/** Just enough of Electron to watch what the app asks of it. */
export function fakeElectron({ fetch = async () => assert.fail("no network"), openExternal, primary = true } = {}) {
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

/**
 * C3's topology (ADR 0380), when `protocol/checkpoints/entra.sh` serves it: the descriptor
 * the Rust harness wrote to `SUPERBOT_CHECKPOINT_HARNESS`, or null to skip the suite.
 */
export function checkpointHarness() {
  const file = process.env.SUPERBOT_CHECKPOINT_HARNESS;
  return file ? JSON.parse(fs.readFileSync(file, "utf8")) : null;
}

/** Records that `surface` proved `invariants`, for C3's report and C4. */
export function proveCheckpoint(surface, invariants, suite, test) {
  const dir = process.env.SUPERBOT_CHECKPOINT_DIR;
  if (!dir) return;
  fs.mkdirSync(path.join(dir, surface), { recursive: true });
  for (const invariant of invariants) {
    const evidence = { surface, invariant, outcome: "proved", suite, test, runner: os.platform() };
    fs.writeFileSync(path.join(dir, surface, `${invariant}.json`), `${JSON.stringify(evidence, null, 2)}\n`);
  }
}

/**
 * One person's system browser, already signed in to the fake Entra tenant: it follows botd's
 * start to Entra and back, stops at the client's redirect and, for a loopback redirect,
 * delivers it the way a browser would.
 */
export function entraBrowser(harness, person) {
  const hits = [];
  const cookie = `${harness.entra.cookie}=${person}`;
  const visit = async (url) => {
    let next = url;
    for (let hop = 0; hop < 4; hop++) {
      const res = await fetch(next, { redirect: "manual", headers: next.startsWith(harness.entra.authority) ? { cookie } : {} });
      hits.push({ url: next, status: res.status });
      const location = res.headers.get("location");
      assert.ok(location, `${next} answered ${res.status}`);
      if (location.startsWith("http://127.0.0.1:") && new URL(location).pathname === "/superbot/auth") {
        const cb = await fetch(location);
        hits.push({ url: location, status: cb.status });
        return;
      }
      next = location;
    }
    assert.fail("the sign-in never came back to the app");
  };
  let last = Promise.resolve();
  return {
    hits,
    open: (url) => {
      last = visit(url).catch((e) => hits.push({ url, error: String(e) }));
    },
    done: () => last,
  };
}
