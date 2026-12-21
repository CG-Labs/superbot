import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { CredentialStoreUnavailable, memoryStore } from "./credentials.mjs";
import { serverId } from "./login.mjs";
import { accountPrefix, createVault, INDEX_KEY, parseAccount, parseSignIn, SessionError, sessionActions } from "./sessions.mjs";

const A = "https://a.example.com";
const B = "https://b.example.com";
const tok = (n) => `sbs_${String(n).repeat(64).slice(0, 64)}`;
const signed = (base, id, token, extra = {}) => ({ base, token, account: { id, name: id.toUpperCase(), email: `${id}@example.com` }, session: { id: extra.sessionId ?? `s_${token}`, expiresAt: extra.expiresAt ?? 10_000 } });

/** The tokens kept for one Account at one Server: one while signed in, none after. */
async function tokensOf(store, base, accountId) {
  const prefix = accountPrefix(serverId(base), accountId);
  const keys = (await store.keys()).filter((k) => k.startsWith(prefix));
  return Promise.all(keys.map((k) => store.get(k)));
}

function setup(now = () => 1000) {
  const store = memoryStore();
  const revoked = [];
  const fetch = async (url, init) => {
    revoked.push([url, init.headers.Authorization]);
    return new Response("{}");
  };
  return { store, revoked, vault: createVault({ store, fetch, now }) };
}

describe("the session vault", () => {
  it("keeps each Server and Account under its own key and switches between them", async () => {
    const { store, vault } = setup();
    await vault.add(signed(A, "alice", tok(1)));
    await vault.add(signed(A, "bob", tok(2)));
    const status = await vault.add(signed(B, "alice", tok(3)));
    assert.equal(status.accounts.length, 3);
    assert.deepEqual(status.active, { serverId: serverId(B), accountId: "alice" });
    assert.deepEqual(await tokensOf(store, A, "alice"), [tok(1)]);
    assert.deepEqual(await tokensOf(store, A, "bob"), [tok(2)]);
    assert.deepEqual(await tokensOf(store, B, "alice"), [tok(3)]);
    assert.deepEqual(await vault.tokenFor(serverId(B)), { server: B, token: tok(3) });
    assert.equal(await vault.tokenFor(serverId(A)), null, "only the active account's Server");

    await vault.switchTo({ serverId: serverId(A), accountId: "bob" });
    assert.deepEqual(await vault.tokenFor(), { server: A, token: tok(2) });
    await assert.rejects(vault.switchTo({ serverId: serverId(B), accountId: "bob" }), (e) => e.code === "not_found");
  });

  it("never puts a token in a status view", async () => {
    const { vault } = setup();
    await vault.add(signed(A, "alice", tok(1)));
    const status = await vault.status();
    assert.ok(!JSON.stringify(status).includes(tok(1)));
    assert.deepEqual(Object.keys(status.accounts[0]).sort(), ["accountId", "active", "email", "expiresAt", "name", "server", "serverId"]);
  });

  it("replaces a re-signed-in account's token and revokes the old one", async () => {
    const { store, revoked, vault } = setup();
    await vault.add(signed(A, "alice", tok(1)));
    await vault.add(signed(A, "alice", tok(2)));
    assert.equal((await vault.status()).accounts.length, 1);
    assert.deepEqual(await tokensOf(store, A, "alice"), [tok(2)]);
    assert.deepEqual(revoked, [[`${A}/api/auth/session`, `Bearer ${tok(1)}`]]);
  });

  it("locks: no token for the transport, no switching or signing in, until unlocked", async () => {
    const { vault } = setup();
    await vault.add(signed(A, "alice", tok(1)));
    assert.equal((await vault.lock()).locked, true);
    assert.equal(await vault.tokenFor(), null);
    await assert.rejects(vault.switchTo({ serverId: serverId(A), accountId: "alice" }), (e) => e.code === "locked");
    await assert.rejects(vault.add(signed(B, "bob", tok(2))), (e) => e.code === "locked");
    await vault.unlock();
    assert.deepEqual(await vault.tokenFor(), { server: A, token: tok(1) });
  });

  it("gives no token for an expired session", async () => {
    let now = 1000;
    const { vault } = setup(() => now);
    await vault.add(signed(A, "alice", tok(1), { expiresAt: 2000 }));
    assert.ok(await vault.tokenFor());
    now = 2000;
    assert.equal(await vault.tokenFor(), null);
  });

  it("signs one account out at its Server, keeps the rest and moves to another", async () => {
    const { store, revoked, vault } = setup();
    await vault.add(signed(A, "alice", tok(1)));
    await vault.add(signed(B, "bob", tok(2)));
    const status = await vault.signOut({ serverId: serverId(B), accountId: "bob" });
    assert.deepEqual(revoked, [[`${B}/api/auth/session`, `Bearer ${tok(2)}`]]);
    assert.deepEqual(await tokensOf(store, B, "bob"), []);
    assert.deepEqual(await tokensOf(store, A, "alice"), [tok(1)]);
    assert.deepEqual(status.active, { serverId: serverId(A), accountId: "alice" });
  });

  it("purges everything, revoking every session, and works while locked", async () => {
    const { store, revoked, vault } = setup();
    await vault.add(signed(A, "alice", tok(1)));
    await vault.add(signed(B, "bob", tok(2)));
    await store.set("superbot/session/orphan/x", "leftover");
    await vault.lock();
    const status = await vault.purge();
    assert.deepEqual(status, { available: true, locked: false, active: null, accounts: [] });
    assert.deepEqual(await store.keys(), []);
    assert.deepEqual(revoked.map(([, auth]) => auth).sort(), [`Bearer ${tok(1)}`, `Bearer ${tok(2)}`]);
  });

  it("puts an account back as it was when the index can't be saved", async () => {
    const { store, revoked, vault } = setup();
    await vault.add(signed(A, "alice", tok(1)));
    const set = store.set;
    store.set = async (key, value) => (key === INDEX_KEY ? Promise.reject(new Error("disk full")) : set(key, value));
    await assert.rejects(vault.add(signed(A, "alice", tok(2))), /disk full/);
    await assert.rejects(vault.add(signed(B, "bob", tok(3))), /disk full/);
    store.set = set;
    assert.deepEqual(await tokensOf(store, A, "alice"), [tok(1)]);
    assert.deepEqual(await tokensOf(store, B, "bob"), []);
    assert.deepEqual(await vault.tokenFor(), { server: A, token: tok(1) });
    assert.deepEqual(revoked, [], "the old session stays live and in use");
  });

  it("survives a full disk: a failed re-sign-in only deletes, never rewrites", async () => {
    const { store, revoked, vault } = setup();
    await vault.add(signed(A, "alice", tok(1)));
    const set = store.set;
    let writes = 0;
    store.set = async (key, value) => (writes++ === 0 ? set(key, value) : Promise.reject(new Error("ENOSPC")));
    await assert.rejects(vault.add(signed(A, "alice", tok(2))), /ENOSPC/);
    store.set = set;
    assert.deepEqual(await tokensOf(store, A, "alice"), [tok(1)]);
    assert.deepEqual(await vault.tokenFor(), { server: A, token: tok(1) });
    assert.deepEqual(revoked, []);
  });

  it("keeps the token and the account when signing out can't save the index", async () => {
    const { store, revoked, vault } = setup();
    await vault.add(signed(A, "alice", tok(1)));
    const set = store.set;
    store.set = async (key, value) => (key === INDEX_KEY ? Promise.reject(new Error("disk full")) : set(key, value));
    await assert.rejects(vault.signOut({ serverId: serverId(A), accountId: "alice" }), /disk full/);
    store.set = set;
    assert.deepEqual(await tokensOf(store, A, "alice"), [tok(1)]);
    assert.equal((await vault.status()).accounts.length, 1);
    assert.deepEqual(revoked, []);
    await vault.signOut({ serverId: serverId(A), accountId: "alice" });
    assert.deepEqual(revoked, [[`${A}/api/auth/session`, `Bearer ${tok(1)}`]]);
  });

  it("drops index entries that don't hold together", async () => {
    const { store, vault } = setup();
    await store.set(INDEX_KEY, JSON.stringify({ locked: false, active: { serverId: "f".repeat(32), accountId: "x" }, accounts: [{ serverId: "f".repeat(32), server: A, accountId: "x" }, { serverId: serverId(A), server: "http://evil.test", accountId: "y" }] }));
    assert.deepEqual(await vault.status(), { available: true, locked: false, active: null, accounts: [] });
    await store.set(INDEX_KEY, "{not json");
    assert.equal((await vault.status()).accounts.length, 0);
  });

  it("says so when there's no secure store", async () => {
    const store = { get: async () => Promise.reject(new CredentialStoreUnavailable("none")) };
    const vault = createVault({ store, fetch });
    assert.deepEqual(await vault.status(), { available: false, locked: false, active: null, accounts: [] });
  });
});

describe("the session actions behind the bridge", () => {
  it("checks the store before opening the browser, and shows only a safe error", async () => {
    const store = { get: async () => Promise.reject(new CredentialStoreUnavailable("No secure store.")) };
    const vault = createVault({ store, fetch });
    let started = false;
    const actions = sessionActions({ vault, openExternal: () => {}, fetch, signIn: async () => (started = true) });
    await assert.rejects(actions.signIn({ server: A, provider: "microsoft" }), (e) => e instanceof SessionError && e.code === "no_secure_store");
    assert.equal(started, false);
  });

  it("hides unexpected errors behind a fixed message", async () => {
    const { vault } = setup();
    const actions = sessionActions({ vault, openExternal: () => {}, fetch, signIn: async () => Promise.reject(new Error(`leaked ${tok(9)} at C:\\Users\\x`)) });
    const err = await actions.signIn({ server: A, provider: "microsoft" }).catch((e) => e);
    assert.equal(err.code, "failed");
    assert.ok(!err.message.includes(tok(9)) && !err.stack.includes(tok(9)));
  });

  it("cancels a sign-in still waiting when another starts, or on lock", async () => {
    const { vault } = setup();
    const signals = [];
    const signIn = (_req, { signal }) =>
      new Promise((_, reject) => {
        signals.push(signal);
        signal.addEventListener("abort", () => reject(Object.assign(new Error("cancelled"), { code: "cancelled" })));
      });
    const actions = sessionActions({ vault, openExternal: () => {}, fetch, signIn });
    const first = actions.signIn({ server: A, provider: "microsoft" }).catch((e) => e);
    await new Promise((r) => setTimeout(r, 5));
    const second = actions.signIn({ server: A, provider: "microsoft" }).catch((e) => e);
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(signals[0].aborted, true);
    await actions.lock();
    assert.equal(signals[1].aborted, true);
    await first;
    await second;
    await assert.rejects(actions.signIn({ server: A, provider: "microsoft" }), (e) => e.code === "locked");
  });

  it("revokes a new session when the app was locked meanwhile", async () => {
    const { vault, revoked } = setup();
    let actions;
    const signIn = async () => {
      await actions.lock();
      return signed(A, "alice", tok(4));
    };
    actions = sessionActions({ vault, openExternal: () => {}, fetch: async (url, init) => revoked.push([url, init.headers.Authorization]), signIn });
    await assert.rejects(actions.signIn({ server: A, provider: "microsoft" }), (e) => e.code === "cancelled");
    assert.deepEqual(revoked, [[`${A}/api/auth/session`, `Bearer ${tok(4)}`]]);
    assert.deepEqual((await vault.status()).accounts, []);
  });

  it("honours a cancel or purge that comes before the browser opens", async () => {
    for (const stop of ["cancelSignIn", "purge"]) {
      const { vault } = setup();
      let started = false;
      const actions = sessionActions({ vault, openExternal: () => {}, fetch, signIn: async () => ((started = true), signed(A, "alice", tok(1))) });
      const pending = actions.signIn({ server: A, provider: "microsoft" });
      await actions[stop]();
      await assert.rejects(pending, (e) => e.code === "cancelled", stop);
      assert.equal(started, false, stop);
      assert.deepEqual((await vault.status()).accounts, [], stop);
    }
  });

  it("revokes and drops a session that arrives after a cancel", async () => {
    const { vault, revoked } = setup();
    let actions;
    const signIn = async () => {
      await actions.cancelSignIn();
      return signed(A, "alice", tok(5));
    };
    actions = sessionActions({ vault, openExternal: () => {}, fetch: async (url, init) => revoked.push([url, init.headers.Authorization]), signIn });
    await assert.rejects(actions.signIn({ server: A, provider: "microsoft" }), (e) => e.code === "cancelled");
    assert.deepEqual(revoked, [[`${A}/api/auth/session`, `Bearer ${tok(5)}`]]);
    assert.deepEqual((await vault.status()).accounts, []);
  });

  it("returns the vault's view, never what signIn returned", async () => {
    const { vault } = setup();
    const actions = sessionActions({ vault, openExternal: () => {}, fetch, signIn: async () => signed(A, "alice", tok(1)) });
    const status = await actions.signIn({ server: A, provider: "microsoft" });
    assert.ok(!JSON.stringify(status).includes(tok(1)));
    assert.equal(status.active.accountId, "alice");
  });
});

describe("bridge argument checks", () => {
  it("takes only server, provider and label for a sign-in", () => {
    assert.deepEqual(parseSignIn({ server: `${A}/`, provider: "microsoft" }), { server: A, provider: "microsoft" });
    assert.deepEqual(parseSignIn({ server: A, provider: "entra", label: "PC" }), { server: A, provider: "entra", label: "PC" });
    for (const bad of [null, [], "x", { server: A }, { server: A, provider: "m", token: "x" }, { server: A, provider: "m", label: "" }, { server: "http://x.test", provider: "m" }]) {
      assert.equal(parseSignIn(bad), null, JSON.stringify(bad));
    }
  });

  it("takes exactly a server ID and account ID for switch and sign-out", () => {
    const ok = { serverId: "a".repeat(32), accountId: "u1" };
    assert.deepEqual(parseAccount(ok), ok);
    for (const bad of [null, { ...ok, extra: 1 }, { serverId: "A".repeat(32), accountId: "u" }, { serverId: "a".repeat(32), accountId: "" }, { serverId: "a".repeat(31), accountId: "u" }]) {
      assert.equal(parseAccount(bad), null, JSON.stringify(bad));
    }
  });
});
