import assert from "node:assert/strict";
import http from "node:http";
import { describe, it } from "node:test";
import { CALLBACK_PATH, checkCallback, listenForCallback } from "./callback.mjs";

const STATE = "S".repeat(43);
const CODE = `sbh_${"0f".repeat(32)}`;
const PORT = 5555;
const host = `127.0.0.1:${PORT}`;
const req = (url, extra = {}) => ({ method: "GET", url, host, ...extra });
const check = (r, used = false) => checkCallback(r, { state: STATE, port: PORT, used });

describe("checkCallback: the redirect allow-list", () => {
  it("takes the code from an exact GET to our path, host and state", () => {
    assert.deepEqual(check(req(`${CALLBACK_PATH}?code=${CODE}&state=${STATE}`)), { status: 200, outcome: "code", code: CODE });
  });

  it("settles on botd's error, keeping only a plain error code", () => {
    assert.deepEqual(check(req(`${CALLBACK_PATH}?error=access_denied&state=${STATE}`)), { status: 200, outcome: "error", error: "access_denied" });
    assert.equal(check(req(`${CALLBACK_PATH}?error=%3Cscript%3E&state=${STATE}`)).error, "access_denied");
  });

  it("rejects everything else and keeps waiting", () => {
    const q = `code=${CODE}&state=${STATE}`;
    const cases = [
      [{ ...req(`${CALLBACK_PATH}?${q}`), method: "POST" }, 405],
      [{ ...req(`${CALLBACK_PATH}?${q}`), method: "HEAD" }, 405],
      [req(`${CALLBACK_PATH}?${q}`, { host: `localhost:${PORT}` }), 400],
      [req(`${CALLBACK_PATH}?${q}`, { host: `evil.test` }), 400],
      [req(`${CALLBACK_PATH}?${q}`, { host: `127.0.0.1:${PORT + 1}` }), 400],
      [req(`${CALLBACK_PATH}?${q}`, { host: undefined }), 400],
      [req(`/other?${q}`), 404],
      [req(`${CALLBACK_PATH}/?${q}`), 404],
      [req(`${CALLBACK_PATH.toUpperCase()}?${q}`), 404],
      [req(`http://evil.test${CALLBACK_PATH}?${q}`), 400],
      [req(`${CALLBACK_PATH}?code=${CODE}`), 400],
      [req(`${CALLBACK_PATH}?code=${CODE}&state=${"T".repeat(43)}`), 400],
      [req(`${CALLBACK_PATH}?code=${CODE}&state=${STATE.slice(1)}`), 400],
      [req(`${CALLBACK_PATH}?${q}&state=${STATE}`), 400],
      [req(`${CALLBACK_PATH}?${q}&code=${CODE}`), 400],
      [req(`${CALLBACK_PATH}?${q}&extra=1`), 400],
      [req(`${CALLBACK_PATH}?code=nope&state=${STATE}`), 400],
      [req(`${CALLBACK_PATH}?code=${CODE}&error=x&state=${STATE}`), 400],
      [req(`${CALLBACK_PATH}?state=${STATE}`), 400],
      [req(`${CALLBACK_PATH}?${q}${"x".repeat(2100)}`), 400],
    ];
    for (const [r, status] of cases) {
      const v = check(r);
      assert.equal(v.outcome, "reject", JSON.stringify(r));
      assert.equal(v.status, status, JSON.stringify(r));
    }
  });

  it("refuses the code a second time", () => {
    assert.equal(check(req(`${CALLBACK_PATH}?code=${CODE}&state=${STATE}`), true).outcome, "reject");
  });
});

function get(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const r = http.get(url, { headers, agent: false }, (res) => {
      let body = "";
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    r.on("error", reject);
  });
}

describe("listenForCallback", () => {
  it("listens on 127.0.0.1 only, takes one code, then stops listening", async () => {
    const cb = await listenForCallback({ state: STATE, timeoutMs: 5000 });
    const u = new URL(cb.redirectUri);
    assert.equal(u.hostname, "127.0.0.1");
    assert.equal(u.pathname, CALLBACK_PATH);
    assert.ok(Number(u.port) > 0);
    assert.equal((await get(`${cb.redirectUri}?code=${CODE}&state=${"X".repeat(43)}`)).status, 400);
    assert.equal((await get(`${cb.redirectUri}?code=${CODE}&state=${STATE}`, { Host: "attacker.test" })).status, 400);
    const ok = await get(`${cb.redirectUri}?code=${CODE}&state=${STATE}`);
    assert.equal(ok.status, 200);
    assert.equal(ok.headers["content-security-policy"], "default-src 'none'; frame-ancestors 'none'");
    assert.equal(ok.headers["referrer-policy"], "no-referrer");
    assert.ok(!ok.body.includes(CODE));
    assert.equal(await cb.code, CODE);
    await assert.rejects(get(`${cb.redirectUri}?code=${CODE}&state=${STATE}`), /ECONNREFUSED|ECONNRESET/);
  });

  it("fails on botd's error, on time out and when cancelled", async () => {
    const refused = await listenForCallback({ state: STATE, timeoutMs: 5000 });
    await get(`${refused.redirectUri}?error=access_denied&state=${STATE}`);
    await assert.rejects(refused.code, (e) => e.code === "access_denied");

    const slow = await listenForCallback({ state: STATE, timeoutMs: 20 });
    await assert.rejects(slow.code, (e) => e.code === "timeout");

    const controller = new AbortController();
    const cancelled = await listenForCallback({ state: STATE, timeoutMs: 5000, signal: controller.signal });
    controller.abort();
    await assert.rejects(cancelled.code, (e) => e.code === "cancelled");

    const closed = await listenForCallback({ state: STATE, timeoutMs: 5000 });
    closed.close();
    await assert.rejects(closed.code, (e) => e.code === "cancelled");
    await assert.rejects(get(closed.redirectUri), /ECONNREFUSED|ECONNRESET/);
  });

  it("never starts when already cancelled", async () => {
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(listenForCallback({ state: STATE, timeoutMs: 5000, signal: controller.signal }), (e) => e.code === "cancelled");
  });
});
