import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, it } from "node:test";
import { CALLBACK_PATH } from "./callback.mjs";
import { exchangeCode, newPkce, newState, readExchange, revokeSession, serverBase, serverId, signIn, SignInError, startUrl } from "./login.mjs";
import { standInBotd, standInBrowser } from "./testing.mjs";

const fixed = (bytes) => () => Buffer.from(bytes);

describe("PKCE and state", () => {
  it("derives the S256 challenge of RFC 7636's appendix B", () => {
    const verifierBytes = [116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121];
    const pkce = newPkce(fixed(verifierBytes));
    assert.equal(pkce.verifier, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    assert.equal(pkce.challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    assert.equal(pkce.method, "S256");
  });

  it("makes a fresh 43-character verifier and state from 256 random bits each time", () => {
    const seen = new Set();
    for (let i = 0; i < 50; i++) {
      const { verifier, challenge } = newPkce();
      const state = newState();
      for (const v of [verifier, challenge, state]) {
        assert.match(v, /^[A-Za-z0-9_-]{43}$/);
        assert.ok(!seen.has(v));
        seen.add(v);
      }
      assert.equal(crypto.createHash("sha256").update(verifier).digest("base64url"), challenge);
    }
  });
});

describe("server addresses", () => {
  it("takes https anywhere and plain http only to a loopback IP literal", () => {
    assert.equal(serverBase("https://bots.example.com/"), "https://bots.example.com");
    assert.equal(serverBase("https://bots.example.com/team//"), "https://bots.example.com/team");
    assert.equal(serverBase("http://127.0.0.1:3000"), "http://127.0.0.1:3000");
    assert.equal(serverBase("http://[::1]:3000/"), "http://[::1]:3000");
    for (const bad of ["http://bots.example.com", "http://localhost:3000", "https://u:p@bots.example.com", "https://bots.example.com/?a=1", "https://bots.example.com/#x", "ftp://bots.example.com", "javascript:alert(1)", "", 42, `https://a.test/${"a".repeat(2100)}`]) {
      assert.equal(serverBase(bad), null, String(bad));
    }
  });

  it("gives each Server a fixed-shape ID", () => {
    const a = serverId("https://a.example.com");
    assert.match(a, /^[0-9a-f]{32}$/);
    assert.notEqual(a, serverId("https://b.example.com"));
  });

  it("starts at botd's session start with every parameter R4 needs", () => {
    const u = new URL(startUrl("https://bots.example.com", { provider: "microsoft", redirectUri: `http://127.0.0.1:5000${CALLBACK_PATH}`, challenge: "c".repeat(43), state: "s".repeat(43), label: "My PC" }));
    assert.equal(u.origin + u.pathname, "https://bots.example.com/api/auth/session/start");
    assert.deepEqual(Object.fromEntries(u.searchParams), {
      provider: "microsoft",
      client: "windows",
      redirect_uri: "http://127.0.0.1:5000/superbot/auth",
      code_challenge: "c".repeat(43),
      code_challenge_method: "S256",
      state: "s".repeat(43),
      label: "My PC",
    });
  });
});

describe("the exchange", () => {
  const good = { client: "windows", token: `sbs_${"a".repeat(64)}`, user: { id: "u1", email: "a@example.com", name: "A" }, session: { id: "s1", userId: "u1", endsAt: 5 } };

  it("keeps only a Windows token session that belongs to its user", () => {
    assert.deepEqual(readExchange(good), { token: good.token, account: { id: "u1", name: "A", email: "a@example.com" }, session: { id: "s1", expiresAt: 5 } });
    for (const bad of [
      { ...good, client: "web" },
      { ...good, token: null },
      { ...good, token: "short" },
      { ...good, token: "sbs_\nInjected: header-value-xxxxxx" },
      { ...good, user: { id: "" } },
      { ...good, session: { ...good.session, userId: "u2" } },
      null,
      "x",
    ]) {
      assert.equal(readExchange(bad), null, JSON.stringify(bad));
    }
  });

  it("posts JSON once, refuses redirects, and never puts the code in an error", async () => {
    const code = `sbh_${"c".repeat(64)}`;
    const requests = [];
    const fetch = async (url, init) => {
      requests.push({ url, init });
      return new Response(JSON.stringify({ code: "unauthorized", error: "That sign-in expired or was already used. Sign in again." }), { status: 401 });
    };
    const err = await exchangeCode("https://bots.example.com", { code, verifier: "v".repeat(43), redirectUri: "http://127.0.0.1:1/superbot/auth", state: "s".repeat(43) }, { fetch }).catch((e) => e);
    assert.ok(err instanceof SignInError);
    assert.equal(err.code, "unauthorized");
    assert.ok(!err.message.includes(code) && !err.message.includes("v".repeat(43)));
    assert.equal(requests.length, 1);
    assert.equal(requests[0].url, "https://bots.example.com/api/auth/session/exchange");
    assert.equal(requests[0].init.method, "POST");
    assert.equal(requests[0].init.redirect, "error");
    assert.equal(requests[0].init.headers["Content-Type"], "application/json");
    assert.deepEqual(JSON.parse(requests[0].init.body), { code, codeVerifier: "v".repeat(43), redirectUri: "http://127.0.0.1:1/superbot/auth", state: "s".repeat(43), client: "windows" });
  });

  it("never passes botd's own error text on, which could echo what was sent", async () => {
    const code = `sbh_${"e".repeat(64)}`;
    for (const status of [400, 401, 403, 409, 500]) {
      const fetch = async () => new Response(JSON.stringify({ error: `bad code ${code}` }), { status });
      const err = await exchangeCode("https://b.test", { code, verifier: "v".repeat(43), redirectUri: "r", state: "s" }, { fetch }).catch((e) => e);
      assert.ok(err instanceof SignInError, String(status));
      assert.ok(!err.message.includes(code) && !err.message.includes("bad code"), String(status));
    }
  });

  it("names rate limits, network failures and answers that aren't a session", async () => {
    const args = { code: "sbh_x", verifier: "v", redirectUri: "r", state: "s" };
    const as = (status, body) => async () => new Response(JSON.stringify(body), { status });
    assert.equal((await exchangeCode("https://b.test", args, { fetch: as(429, {}) }).catch((e) => e)).code, "rate_limited");
    assert.equal((await exchangeCode("https://b.test", args, { fetch: async () => Promise.reject(new Error("ECONNREFUSED")) }).catch((e) => e)).code, "network");
    assert.equal((await exchangeCode("https://b.test", args, { fetch: as(200, { token: "x" }) }).catch((e) => e)).code, "bad_response");
  });

  it("revokes with the bearer token and swallows failures", async () => {
    const seen = [];
    await revokeSession("https://b.test", "sbs_tok", { fetch: async (url, init) => seen.push([url, init.method, init.headers.Authorization]) });
    assert.deepEqual(seen, [["https://b.test/api/auth/session", "DELETE", "Bearer sbs_tok"]]);
    await revokeSession("https://b.test", "sbs_tok", { fetch: async () => Promise.reject(new Error("offline")) });
  });
});

describe("a whole sign-in against a stand-in botd", () => {
  it("binds the code to our state, verifier and loopback redirect and trades it once", async () => {
    const botd = await standInBotd();
    const browser = standInBrowser();
    try {
      const result = await signIn({ server: botd.url, provider: "microsoft" }, { openExternal: browser.open, fetch });
      await browser.done();
      assert.equal(result.base, botd.url);
      assert.equal(result.account.id, "u_alice");
      assert.equal(result.token, botd.seen.issued[0]);
      assert.equal(botd.seen.exchanges.length, 1);
      assert.equal(botd.codes.size, 0, "botd spent the code");
    } finally {
      await botd.close();
    }
  });

  it("ignores a forged callback with the wrong state and still finishes with the real one", async () => {
    const botd = await standInBotd();
    const browser = standInBrowser({
      before: async (location, hits) => {
        const forged = new URL(location);
        forged.searchParams.set("state", "A".repeat(43));
        const r = await fetch(forged);
        hits.push({ forged: true, status: r.status });
      },
    });
    try {
      const result = await signIn({ server: botd.url, provider: "microsoft" }, { openExternal: browser.open, fetch });
      await browser.done();
      assert.equal(browser.hits.find((h) => h.forged).status, 400);
      assert.equal(result.account.id, "u_alice");
      assert.equal(botd.seen.exchanges.length, 1);
    } finally {
      await botd.close();
    }
  });

  it("refuses bad requests before listening or opening anything", async () => {
    const opened = [];
    const listen = () => assert.fail("no listener");
    for (const req of [{ server: "http://evil.test", provider: "microsoft" }, { server: "https://b.test", provider: "a b" }, { server: "https://b.test", provider: "m", label: "x\n" }]) {
      await assert.rejects(signIn(req, { openExternal: (u) => opened.push(u), fetch, listen }), SignInError);
    }
    assert.deepEqual(opened, []);
  });

  it("stops listening when cancelled", async () => {
    const controller = new AbortController();
    let redirectUri;
    const pending = signIn({ server: "https://b.test", provider: "microsoft" }, {
      openExternal: (url) => {
        redirectUri = new URL(url).searchParams.get("redirect_uri");
        controller.abort();
      },
      fetch: () => assert.fail("no exchange"),
      signal: controller.signal,
    });
    await assert.rejects(pending, (e) => e.code === "cancelled");
    assert.equal(await fetch(redirectUri).then(() => "answered", () => "refused"), "refused");
  });
});
