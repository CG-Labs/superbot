// C3's web stand-ins (ADR 0380): one person's browser profile against the real botds the
// checkpoint harness serves. It keeps a cookie jar per origin (each Server is its own origin,
// as two Servers are in the field), sends cookies only with `credentials: "include"`, adds
// `Origin` to every write as a browser does, and signs in through the fake Entra tenant.
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import type { BrowserFetch, BrowserRequestInit } from "../protocol/browserSession";
import type { ResponseLike } from "../protocol/client";

export interface HarnessServer {
  key: string;
  url: string;
  provider: string;
  serverId: string;
  people: Record<string, { account: string; team: Record<string, Seeded>; private: Seeded }>;
}
export interface Seeded {
  thread: string;
  message: string;
  seq: string;
}
export interface Harness {
  protocolVersion: string;
  bot: string;
  entra: { authority: string; cookie: string };
  people: { key: string; email: string; name: string }[];
  redirects: Record<string, string>;
  servers: HarnessServer[];
}

/** The topology `protocol/checkpoints/entra.sh` serves, or null to skip. */
export function checkpointHarness(): Harness | null {
  const file = process.env.SUPERBOT_CHECKPOINT_HARNESS;
  return file ? (JSON.parse(fs.readFileSync(file, "utf8")) as Harness) : null;
}

/** Records that `surface` proved `invariants`, for C3's report and C4. */
export function proveCheckpoint(surface: string, invariants: string[], suite: string, test: string): void {
  const dir = process.env.SUPERBOT_CHECKPOINT_DIR;
  if (!dir) return;
  fs.mkdirSync(path.join(dir, surface), { recursive: true });
  for (const invariant of invariants) {
    const evidence = { surface, invariant, outcome: "proved", suite, test, runner: os.platform() };
    fs.writeFileSync(path.join(dir, surface, `${invariant}.json`), `${JSON.stringify(evidence, null, 2)}\n`);
  }
}

interface Raw {
  status: number;
  headers: http.IncomingHttpHeaders;
  res: http.IncomingMessage;
  req: http.ClientRequest;
}

function send(url: string, method: string, headers: Record<string, string>, body?: string, signal?: AbortSignal): Promise<Raw> {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers: body === undefined ? headers : { ...headers, "Content-Length": String(Buffer.byteLength(body)) } });
    const abort = () => {
      const e = new Error("aborted");
      e.name = "AbortError";
      req.destroy(e);
      reject(e);
    };
    if (signal?.aborted) return abort();
    signal?.addEventListener("abort", abort, { once: true });
    req.on("response", (res) => resolve({ status: res.statusCode ?? 0, headers: res.headers, res, req }));
    req.on("error", reject);
    req.end(body);
  });
}

function readAll(res: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    res.on("data", (c: Buffer) => chunks.push(c));
    res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    res.on("error", reject);
  });
}

/** The answer as `BrowserSession` reads it: JSON once, or the body chunk by chunk. */
function asResponse(raw: Raw, signal?: AbortSignal): ResponseLike {
  const queue: Buffer[] = [];
  let ended = false;
  let wake: (() => void) | null = null;
  const stir = () => {
    wake?.();
    wake = null;
  };
  raw.res.on("data", (c: Buffer) => {
    queue.push(c);
    stir();
  });
  const finish = () => {
    ended = true;
    stir();
  };
  raw.res.on("end", finish);
  raw.res.on("close", finish);
  raw.res.on("error", finish);
  signal?.addEventListener("abort", () => raw.req.destroy(), { once: true });
  return {
    status: raw.status,
    json: async () => {
      while (!ended) await new Promise<void>((r) => (wake = r));
      return JSON.parse(Buffer.concat(queue.splice(0)).toString("utf8"));
    },
    body: {
      getReader: () => ({
        async read() {
          while (queue.length === 0 && !ended) await new Promise<void>((r) => (wake = r));
          const value = queue.shift();
          return value ? { done: false, value: new Uint8Array(value) } : { done: true };
        },
        cancel() {
          raw.req.destroy();
          finish();
        },
      }),
    },
  };
}

export const SESSION_COOKIE = "__Host-superbot_session";

/** `{code, state}` for the person's browser, by way of botd's start, Entra and botd's callback. */
export interface Authorized {
  code: string;
  state: string;
  codeVerifier: string;
  redirectUri: string;
}

export const b64url = (b: Buffer) => b.toString("base64url");

/** One person's browser profile: their cookie jar for every origin and their Entra sign-in. */
export class BrowserProfile {
  /** origin → cookie name → value. Each Server is its own origin here, as in the field. */
  readonly jar = new Map<string, Map<string, string>>();
  /** Every `Set-Cookie` botd sent, as sent, to check its attributes. */
  readonly setCookies: { origin: string; header: string }[] = [];
  readonly navigations: { url: string; status: number }[] = [];

  constructor(
    readonly harness: Harness,
    readonly person: string,
  ) {}

  cookieFor(origin: string, name = SESSION_COOKIE): string | undefined {
    return this.jar.get(origin)?.get(name);
  }

  private store(origin: string, headers: http.IncomingHttpHeaders) {
    for (const line of headers["set-cookie"] ?? []) {
      this.setCookies.push({ origin, header: line });
      const [pair, ...attrs] = line.split(";").map((s) => s.trim());
      const eq = pair.indexOf("=");
      const name = pair.slice(0, eq);
      const value = pair.slice(eq + 1);
      const gone = value === "" || attrs.some((a) => /^max-age=0$/i.test(a) || (/^expires=/i.test(a) && Date.parse(a.slice(8)) < Date.now()));
      const jar = this.jar.get(origin) ?? new Map<string, string>();
      if (gone) jar.delete(name);
      else jar.set(name, value);
      this.jar.set(origin, jar);
    }
  }

  private cookieHeader(origin: string): Record<string, string> {
    const jar = this.jar.get(origin);
    return jar && jar.size > 0 ? { Cookie: [...jar].map(([k, v]) => `${k}=${v}`).join("; ") } : {};
  }

  /** `fetch` for a page on `pageOrigin`: what the page's `BrowserSession` uses. */
  fetchFor(pageOrigin: string): BrowserFetch & { sent: { url: string; init: BrowserRequestInit }[] } {
    const sent: { url: string; init: BrowserRequestInit }[] = [];
    const f = async (url: string, init: BrowserRequestInit) => {
      sent.push({ url, init });
      const origin = new URL(url).origin;
      if (init.mode === "same-origin" && origin !== pageOrigin) throw new TypeError("Failed to fetch");
      const headers: Record<string, string> = { ...init.headers };
      if (init.credentials === "include") Object.assign(headers, this.cookieHeader(origin));
      if (init.method !== "GET") headers.Origin = pageOrigin;
      const raw = await send(url, init.method, headers, init.body, init.signal);
      this.store(origin, raw.headers);
      return asResponse(raw, init.signal);
    };
    return Object.assign(f, { sent });
  }

  /** The web app's sign-in page: PKCE and state, then a top-level navigation through Entra. */
  async authorize(server: HarnessServer): Promise<Authorized> {
    const codeVerifier = b64url(crypto.randomBytes(32));
    const state = b64url(crypto.randomBytes(16));
    const redirectUri = `${server.url}${this.harness.redirects.web}`;
    const challenge = b64url(crypto.createHash("sha256").update(codeVerifier).digest());
    const start = new URL(`${server.url}/api/auth/session/start`);
    for (const [k, v] of Object.entries({ provider: server.provider, client: "web", redirect_uri: redirectUri, code_challenge: challenge, code_challenge_method: "S256", state })) {
      start.searchParams.set(k, v);
    }
    let next = start.href;
    for (let hop = 0; hop < 4; hop++) {
      const origin = new URL(next).origin;
      const headers = origin === this.harness.entra.authority ? { Cookie: `${this.harness.entra.cookie}=${this.person}` } : this.cookieHeader(origin);
      const raw = await send(next, "GET", headers);
      await readAll(raw.res);
      this.store(origin, raw.headers);
      this.navigations.push({ url: next, status: raw.status });
      const location = raw.headers.location;
      if (!location) throw new Error(`${next} answered ${raw.status}`);
      const to = new URL(location, next);
      if (`${to.origin}${to.pathname}` === redirectUri) {
        const code = to.searchParams.get("code");
        if (!code || to.searchParams.get("state") !== state) throw new Error(`sign-in failed: ${to.href}`);
        return { code, state, codeVerifier, redirectUri };
      }
      next = to.href;
    }
    throw new Error("the sign-in never came back to the web app");
  }
}

/** A raw request with a cookie and CSRF token of the test's choosing, to show what botd accepts. */
export async function rawRequest(
  url: string,
  init: { method: string; cookie?: string; csrf?: string; origin?: string; body?: unknown; version?: string },
): Promise<{ status: number; body: unknown }> {
  const headers: Record<string, string> = { Accept: "application/json", "SuperBot-Protocol-Version": init.version ?? "1.0" };
  if (init.cookie) headers.Cookie = `${SESSION_COOKIE}=${init.cookie}`;
  if (init.csrf) headers["SuperBot-CSRF-Token"] = init.csrf;
  if (init.origin) headers.Origin = init.origin;
  const body = init.body === undefined ? undefined : JSON.stringify(init.body);
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const raw = await send(url, init.method, headers, body);
  const text = await readAll(raw.res);
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = text;
  }
  return { status: raw.status, body: parsed };
}
