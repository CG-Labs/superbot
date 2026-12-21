// The web app's browser session (ADR 0373) over the protocol v1 client (ADR 0365) and R4's
// session exchange (ADR 0367). The session rides botd's HttpOnly `__Host-superbot_session`
// cookie, so no token is ever readable or stored here; the CSRF token R4 derives from it is
// kept in memory only and sent on every state-changing request. Requests go only to the
// page's own origin. Signing out, an expired session or another account signing in ends the
// session in every tab of this origin at once (`TabSync`).
import { ProtocolClient, type FetchLike, type ResponseLike, type Result } from "./client";
import type { Cursor } from "./schema";
import type { EventStream } from "./stream";
import { TabSync, type TabEvent } from "./tabSync";

/** R4's CSRF header (ADR 0367 decision 7). Exactly one copy goes on every write. */
export const CSRF_HEADER = "SuperBot-CSRF-Token";
/** base64url SHA-256, unpadded. */
const CSRF_TOKEN = /^[A-Za-z0-9_-]{43}$/;
const MUTATING = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const SESSION_PATH = "/api/auth/session";
const EXCHANGE_PATH = "/api/auth/session/exchange";
/**
 * The person's own routes outside `/api/v1/` this session may call (ADR 0390): the Daily
 * Briefing's Microsoft 365 source (ADR 0374) and Routine (ADR 0384).
 */
export const PERSONAL_PATH = /^\/api\/(sources(\/m365(\/connect|\/messages\/[A-Za-z0-9_.~-]{1,1024})?)?|briefing\/routine(\/pause|\/resume)?)$/;
/** `setTimeout` can't wait longer than this; a longer session is checked again then. */
const MAX_TIMER_MS = 2_147_483_647;
/** How soon, and at most how often, an expiry check botd couldn't answer is tried again. */
const EXPIRY_RETRY_MIN_MS = 15_000;
const EXPIRY_RETRY_MAX_MS = 300_000;

export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

/** What every request this session makes hands to `fetch`. */
export interface BrowserRequestInit {
  method: HttpMethod;
  headers: Record<string, string>;
  body?: string;
  signal?: AbortSignal;
  /** The HttpOnly cookie goes with every request; nothing else carries the session. */
  credentials: "include";
  /** The browser itself refuses any other origin. */
  mode: "same-origin";
  cache: "no-store";
}

export type BrowserFetch = (url: string, init: BrowserRequestInit) => Promise<ResponseLike>;

/** A request as the protocol client or this module builds it, before the session adds its parts. */
/** The generation a request's latest attempt was sent for, set before `fetch` so a throw keeps it. */
interface Attempt {
  sentFor?: number;
}

interface SendInit {
  method: HttpMethod;
  headers: Record<string, string>;
  body?: string;
  signal?: AbortSignal;
}

/** Why a session ended: `TabSync`'s events, which every tab acts on the same way. */
export type SessionEnd = TabEvent;

export interface SessionUser {
  id: string;
  name: string | null;
  email: string | null;
  role: string | null;
}

export type SessionState =
  | { status: "unknown" }
  | { status: "signed_out"; reason: SessionEnd | null }
  | { status: "signed_in"; user: SessionUser; sessionId: string; endsAt: number | null };

/** A session reply (`POST /api/auth/session/exchange` or `GET /api/auth/session`) for a cookie session. */
export interface SessionReply {
  user: SessionUser;
  sessionId: string;
  endsAt: number | null;
  csrfToken: string;
}

export class SessionError extends Error {}

/** The answer for a request that was never sent because its session ended while it waited. */
const STALE = new WeakSet<ResponseLike>();
function stale(): ResponseLike {
  const res: ResponseLike = { status: 401, body: null, json: async () => ({ code: "unauthorized", error: "The session ended before this request was sent." }) };
  STALE.add(res);
  return res;
}

function id(v: unknown): string | null {
  if (typeof v === "string" && v.length > 0 && v.length <= 256) return v;
  if (typeof v === "number" && Number.isSafeInteger(v)) return String(v);
  return null;
}

const optString = (v: unknown): string | null => (typeof v === "string" ? v : null);

/**
 * A cookie session's reply, or null. A reply naming any other transport, or without a
 * well-formed CSRF token, isn't a browser session this page can use.
 */
export function decodeSessionReply(body: unknown): SessionReply | null {
  if (typeof body !== "object" || body === null) return null;
  const o = body as Record<string, unknown>;
  if (o.transport !== undefined && o.transport !== "cookie") return null;
  if (typeof o.csrfToken !== "string" || !CSRF_TOKEN.test(o.csrfToken)) return null;
  const u = o.user as Record<string, unknown> | null;
  const s = o.session as Record<string, unknown> | null;
  if (typeof u !== "object" || u === null || typeof s !== "object" || s === null) return null;
  const userId = id(u.id);
  const sessionId = id(s.id);
  if (!userId || !sessionId) return null;
  const endsAt = typeof s.endsAt === "number" && Number.isFinite(s.endsAt) ? s.endsAt : null;
  return {
    user: { id: userId, name: optString(u.name), email: optString(u.email), role: optString(u.role) },
    sessionId,
    endsAt,
    csrfToken: o.csrfToken,
  };
}

function originOf(url: string): string | null {
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.origin : null;
  } catch {
    return null;
  }
}

/** Reads a body once and hands back a response whose `json()` replays it. */
async function settle(res: ResponseLike): Promise<{ res: ResponseLike; code: string | null }> {
  let value: unknown = null;
  let ok = true;
  try {
    value = await res.json();
  } catch {
    ok = false;
  }
  const o = ok && typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
  const replay: ResponseLike = {
    status: res.status,
    body: res.body,
    json: async () => {
      if (!ok) throw new SyntaxError("body is not JSON");
      return value;
    },
  };
  return { res: replay, code: typeof o.code === "string" ? o.code : null };
}

const noop = () => {};

/**
 * One signal that aborts when the caller's (`a`) or the session's (`b`) does. `release`
 * drops the listener on the session's long-lived signal once the request is finished, so it
 * doesn't keep one per finished request. The caller's stays and goes away with its signal.
 */
function linked(a: AbortSignal | undefined, b: AbortSignal): { signal: AbortSignal; release: () => void } {
  if (!a) return { signal: b, release: noop };
  const any = (AbortSignal as unknown as { any?: (s: AbortSignal[]) => AbortSignal }).any;
  if (typeof any === "function") return { signal: any([a, b]), release: noop };
  const c = new AbortController();
  const release = () => b.removeEventListener("abort", stop);
  const stop = () => {
    a.removeEventListener("abort", stop);
    release();
    c.abort();
  };
  if (a.aborted || b.aborted) c.abort();
  else {
    a.addEventListener("abort", stop, { once: true });
    b.addEventListener("abort", stop, { once: true });
  }
  return { signal: c.signal, release };
}

/**
 * The answer, calling `release` once its body has been read to the end, failed or been
 * cancelled: until then, ending the session must still abort the read.
 */
function releasedAfterBody(res: ResponseLike, release: () => void): ResponseLike {
  const body = res.body;
  return {
    status: res.status,
    json: () => res.json().finally(release),
    body: body
      ? {
          getReader: () => {
            const reader = body.getReader();
            return {
              read: () =>
                reader.read().then(
                  (r) => {
                    if (r.done) release();
                    return r;
                  },
                  (e) => {
                    release();
                    throw e;
                  },
                ),
              cancel: (reason?: unknown) => {
                release();
                return reader.cancel?.(reason);
              },
            };
          },
        }
      : body,
  };
}

function isAbort(e: unknown): boolean {
  return typeof e === "object" && e !== null && (e as { name?: unknown }).name === "AbortError";
}

export interface ExchangeParams {
  code: string;
  codeVerifier: string;
  redirectUri: string;
  state: string;
  label?: string;
}

export type ExchangeResult =
  | { kind: "ok"; state: Extract<SessionState, { status: "signed_in" }> }
  | { kind: "error"; status: number; code: string | null; message: string | null };

export interface BrowserSessionOptions {
  /** The Server's origin. It must be the page's own: the cookie is `__Host-` and `SameSite=Strict`. */
  baseUrl: string;
  /** The page's origin; `location.origin` by default. */
  pageOrigin?: string | null;
  fetch?: BrowserFetch;
  /** Cross-tab sync; one on `globalThis` by default. `null` turns it off (tests only). */
  sync?: TabSync | null;
  clientBuild?: string;
  protocolVersion?: string;
  now?: () => number;
}

export class BrowserSession {
  /** The protocol v1 client, on this session's cookie transport. */
  readonly client: ProtocolClient;
  readonly origin: string;
  private readonly fetchImpl: BrowserFetch;
  private readonly sync: TabSync | null;
  private readonly ownsSync: boolean;
  private readonly unsubscribeSync: () => void;
  private readonly now: () => number;
  private st: SessionState = { status: "unknown" };
  /** In memory only: never in `localStorage`, `sessionStorage` or a readable cookie. */
  private csrf: string | null = null;
  /**
   * Bumped whenever the session ends or another replaces it, so answers to requests sent for
   * an older session can't touch the current one.
   */
  private generation = 0;
  /** Counts exchange answers as their headers arrive; only the latest one's reply is taken. */
  private exchangeSeq = 0;
  /** Bumped only when the session ends; a session read that installs another doesn't count. */
  private ends = 0;
  private controller = new AbortController();
  private readonly streams = new Set<EventStream>();
  private readonly listeners = new Set<(s: SessionState) => void>();
  private readonly endListeners = new Set<(reason: SessionEnd) => void>();
  private refreshing: Promise<SessionState> | null = null;
  private expiryTimer: ReturnType<typeof setTimeout> | null = null;
  private expiryRetryMs = EXPIRY_RETRY_MIN_MS;
  private closed = false;

  constructor(opts: BrowserSessionOptions) {
    const origin = originOf(opts.baseUrl.trim());
    if (!origin || opts.baseUrl.trim().replace(/\/+$/, "") !== origin) throw new TypeError("baseUrl must be an http(s) origin");
    const page = opts.pageOrigin === undefined ? (globalThis as { location?: { origin?: string } }).location?.origin : opts.pageOrigin;
    if (!page || originOf(page) !== origin) throw new TypeError("a browser session only talks to the page's own origin");
    this.origin = origin;
    this.now = opts.now ?? Date.now;
    this.fetchImpl = opts.fetch ?? ((url, init) => fetch(url, init) as unknown as Promise<ResponseLike>);
    const fetchLike: FetchLike = (url, init) => this.send(url, init);
    this.client = new ProtocolClient({ baseUrl: origin, fetch: fetchLike, clientBuild: opts.clientBuild, protocolVersion: opts.protocolVersion });
    this.ownsSync = opts.sync === undefined;
    this.sync = this.ownsSync ? new TabSync() : (opts.sync ?? null);
    this.unsubscribeSync = this.sync?.subscribe((kind) => this.heard(kind)) ?? (() => {});
  }

  get state(): Readonly<SessionState> {
    return this.st;
  }

  /** Called on every change of state, including sign-out in another tab. */
  subscribe(listener: (s: SessionState) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /**
   * Called once each time the session ends, here or in another tab, after its streams are
   * closed and its in-flight requests aborted. The mirror clears itself here and each
   * `StreamCursor` calls `signOut()`.
   */
  onEnd(listener: (reason: SessionEnd) => void): () => void {
    this.endListeners.add(listener);
    return () => this.endListeners.delete(listener);
  }

  /** `GET /api/auth/session`: who this cookie belongs to, and its CSRF token. One at a time. */
  refresh(): Promise<SessionState> {
    if (this.closed) return Promise.resolve(this.st);
    if (!this.refreshing) {
      const p = this.readSession(this.generation).finally(() => {
        if (this.refreshing === p) this.refreshing = null;
      });
      this.refreshing = p;
    }
    return this.refreshing;
  }

  /**
   * `POST /api/auth/session/exchange` for the web client: botd sets the cookie and answers
   * with the CSRF token. Other tabs hear of the new session and read it for themselves.
   */
  async exchange(params: ExchangeParams): Promise<ExchangeResult> {
    const body = JSON.stringify({ ...params, client: "web" });
    const head = await this.raw(this.url(EXCHANGE_PATH), { method: "POST", headers: { Accept: "application/json", "Content-Type": "application/json" }, body }, null);
    // The browser stores each answer's cookie as its headers arrive, so the last 200 to arrive
    // holds the cookie; bodies can finish in any order.
    const seq = head.status === 200 ? ++this.exchangeSeq : 0;
    const ends = this.ends;
    const res = await settle(head);
    const json = await res.res.json().catch(() => null);
    if (res.res.status === 200) {
      const reply = decodeSessionReply(json);
      if (!reply) return { kind: "error", status: 200, code: "invalid_response", message: "The Server's answer wasn't a browser session." };
      // A session read that installed another session meanwhile doesn't count: it read an older cookie.
      if (seq !== this.exchangeSeq || ends !== this.ends || this.closed) {
        return { kind: "error", status: 200, code: "superseded", message: "A newer sign-in or sign-out replaced this one." };
      }
      return { kind: "ok", state: this.adopt(reply) };
    }
    const o = typeof json === "object" && json !== null ? (json as Record<string, unknown>) : {};
    return { kind: "error", status: res.res.status, code: res.code, message: typeof o.error === "string" ? o.error : null };
  }

  /** Takes a session reply this page already holds, such as the exchange's. */
  adopt(reply: SessionReply): Extract<SessionState, { status: "signed_in" }> {
    return this.take(reply, true);
  }

  /**
   * `DELETE /api/auth/session` with the CSRF token, then ends the session in every tab. It
   * ends locally even when botd can't be reached; the result says whether botd confirmed.
   */
  async signOut(): Promise<boolean> {
    // The session the DELETE was last sent for, even if that attempt failed: a CSRF retry may
    // have moved it on to a newer session of the same account. A newer, unrelated one is kept.
    const attempt: Attempt = {};
    let confirmed = false;
    try {
      const res = await this.send(this.url(SESSION_PATH), { method: "DELETE", headers: { Accept: "application/json" } }, attempt);
      confirmed = !STALE.has(res) && ((res.status >= 200 && res.status < 300) || res.status === 401 || res.status === 404);
    } catch {
      confirmed = false;
    }
    if (attempt.sentFor !== undefined && attempt.sentFor === this.generation) this.end("signed_out", true);
    return confirmed;
  }

  /**
   * `GET /api/v1/events` on this session. The stream is closed when the session ends, here
   * or in any other tab.
   */
  async events(opts: { cursor: Cursor; via?: "header" | "query"; signal?: AbortSignal }): Promise<Result<EventStream>> {
    const gen = this.generation;
    const res = await this.client.events(opts);
    if (res.kind !== "ok") return res;
    if (gen !== this.generation || this.closed) {
      res.body.close();
      return { kind: "unauthorized", status: 401 };
    }
    for (const s of this.streams) if (s.isClosed) this.streams.delete(s);
    this.streams.add(res.body);
    return res;
  }

  /**
   * One request to the person's own routes (`PERSONAL_PATH`), with the same rules as the
   * protocol client's: same origin, the cookie, the CSRF token on writes, and a `401` ends the
   * session everywhere. Answers with the status and the JSON body, or null for none.
   */
  async personal(method: HttpMethod, path: string, body?: unknown): Promise<{ status: number; body: unknown }> {
    if (!PERSONAL_PATH.test(path)) throw new TypeError("not one of the person's own routes");
    const headers: Record<string, string> = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const res = await this.send(this.url(path), { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
    let json: unknown = null;
    try {
      json = await res.json();
    } catch {
      json = null;
    }
    return { status: res.status, body: json };
  }

  /** Stops listening to other tabs and closes this tab's streams, without ending the session. */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.unsubscribeSync();
    if (this.ownsSync) this.sync?.close();
    this.clearTimer();
    this.controller.abort();
    for (const s of this.streams) s.close();
    this.streams.clear();
    this.listeners.clear();
    this.endListeners.clear();
  }

  private url(path: string): string {
    return `${this.origin}${path}`;
  }

  private checkOrigin(url: string): void {
    if (originOf(url) !== this.origin) throw new TypeError("a browser session only talks to the page's own origin");
  }

  private guarded(url: string): boolean {
    const path = new URL(url).pathname;
    return path.startsWith("/api/v1/") || path === SESSION_PATH || PERSONAL_PATH.test(path);
  }

  /**
   * Every request of this session. Writes get the CSRF token; a `403` that a newer token
   * would fix is retried once with it (botd refuses a bad token before the handler runs, so
   * nothing was applied); a `401` on the session's routes ends the session everywhere.
   */
  private async send(url: string, init: SendInit, attempt: Attempt = {}): Promise<ResponseLike> {
    this.checkOrigin(url);
    const gen = this.generation;
    const mutating = MUTATING.has(init.method);
    let token = mutating ? this.csrf : null;
    if (mutating && !token) {
      token = await this.tokenAfterRefresh();
      // The session it was going to write for ended while it waited: don't send it for another.
      if (gen !== this.generation) return stale();
    }
    let sentFor = this.generation;
    const account = this.st.status === "signed_in" ? this.st.user.id : null;
    attempt.sentFor = sentFor;
    let res = await this.raw(url, init, token);
    if (mutating && res.status === 403 && sentFor === this.generation) {
      const settled = await settle(res);
      res = settled.res;
      if (settled.code === "forbidden") {
        const fresh = await this.tokenAfterRefresh(true);
        // A newer session of the same account: botd refused the old token before the handler.
        const same = this.st.status === "signed_in" && this.st.user.id === account;
        if (fresh && fresh !== token && same) {
          token = fresh;
          sentFor = this.generation;
          attempt.sentFor = sentFor;
          res = await this.raw(url, init, token);
        }
      }
    }
    // Only a tab that held the session tells the others, so a stray old request can't end a newer one.
    if (res.status === 401 && sentFor === this.generation && this.guarded(url)) this.end("expired", this.st.status === "signed_in");
    return res;
  }

  private async tokenAfterRefresh(force = false): Promise<string | null> {
    if (!force && this.csrf) return this.csrf;
    try {
      await this.refresh();
    } catch {
      // botd couldn't say: send what we have and let its answer decide.
    }
    return this.csrf;
  }

  /** The one place `fetch` is called. */
  private raw(url: string, init: SendInit, token: string | null): Promise<ResponseLike> {
    this.checkOrigin(url);
    if (this.closed) throw new SessionError("this browser session is closed");
    const headers: Record<string, string> = {};
    const csrf = CSRF_HEADER.toLowerCase();
    for (const [k, v] of Object.entries(init.headers)) if (k.toLowerCase() !== csrf) headers[k] = v;
    if (token) headers[CSRF_HEADER] = token;
    const { signal, release } = linked(init.signal, this.controller.signal);
    const out: BrowserRequestInit = {
      method: init.method,
      headers,
      signal,
      credentials: "include",
      mode: "same-origin",
      cache: "no-store",
    };
    if (init.body !== undefined) out.body = init.body;
    if (release === noop) return this.fetchImpl(url, out);
    let sent: Promise<ResponseLike>;
    try {
      sent = this.fetchImpl(url, out);
    } catch (e) {
      release();
      throw e;
    }
    return sent.then(
      (res) => releasedAfterBody(res, release),
      (e) => {
        release();
        throw e;
      },
    );
  }

  private async readSession(gen: number): Promise<SessionState> {
    let res: ResponseLike;
    try {
      res = await this.raw(this.url(SESSION_PATH), { method: "GET", headers: { Accept: "application/json" } }, null);
    } catch (e) {
      if (isAbort(e) || gen !== this.generation) return this.st;
      throw e;
    }
    if (gen !== this.generation) return this.st;
    if (res.status === 200) {
      let json: unknown = null;
      try {
        json = await res.json();
      } catch {
        throw new SessionError("the Server's session answer isn't JSON");
      }
      if (gen !== this.generation) return this.st;
      const reply = decodeSessionReply(json);
      if (!reply) throw new SessionError("the Server's answer isn't a browser session");
      return this.take(reply, false);
    }
    if (res.status === 401 || res.status === 404) {
      if (this.st.status === "signed_in") this.end("expired", true);
      else this.setState({ status: "signed_out", reason: this.st.status === "signed_out" ? this.st.reason : null });
      return this.st;
    }
    throw new SessionError(`the Server answered ${res.status} for the session`);
  }

  /** A reply for this cookie: the same account keeps its streams; another account is a switch. */
  private take(reply: SessionReply, announce: boolean): Extract<SessionState, { status: "signed_in" }> {
    const prev = this.st;
    const replaced = prev.status === "signed_in" && prev.sessionId !== reply.sessionId;
    if (prev.status === "signed_in" && prev.user.id !== reply.user.id) this.end("switched", true);
    else {
      // Same account, new session: its streams go on, but older requests' answers no longer count.
      if (replaced) {
        this.generation++;
        this.refreshing = null;
      }
      if (announce && !(prev.status === "signed_in" && prev.sessionId === reply.sessionId)) this.sync?.post("switched");
    }
    this.csrf = reply.csrfToken;
    const next = { status: "signed_in" as const, user: reply.user, sessionId: reply.sessionId, endsAt: reply.endsAt };
    this.setState(next);
    this.schedule(reply.endsAt);
    return next;
  }

  private heard(kind: TabEvent): void {
    if (this.closed) return;
    this.end(kind, false);
    if (kind === "switched") void this.refresh().catch(() => {});
  }

  private end(reason: SessionEnd, broadcast: boolean): void {
    this.generation++;
    this.ends++;
    this.csrf = null;
    this.refreshing = null;
    this.clearTimer();
    this.controller.abort();
    this.controller = new AbortController();
    for (const s of this.streams) s.close();
    this.streams.clear();
    this.setState({ status: "signed_out", reason });
    if (broadcast) this.sync?.post(reason);
    for (const l of [...this.endListeners]) l(reason);
  }

  private setState(s: SessionState): void {
    this.st = s;
    for (const l of [...this.listeners]) l(s);
  }

  /** When the session's end time passes, botd is asked; it answers 404 once it's gone. */
  private schedule(endsAt: number | null): void {
    this.clearTimer();
    if (endsAt === null || this.closed) return;
    this.expiryRetryMs = EXPIRY_RETRY_MIN_MS;
    this.checkExpiryIn(Math.min(Math.max(endsAt - this.now(), 0) + 1000, MAX_TIMER_MS));
  }

  /** If botd can't answer, asks again later, backing off, until it says either way. */
  private checkExpiryIn(wait: number): void {
    const gen = this.generation;
    this.expiryTimer = setTimeout(() => {
      this.expiryTimer = null;
      this.refresh().catch(() => {
        if (this.closed || gen !== this.generation || this.st.status !== "signed_in" || this.expiryTimer !== null) return;
        const next = this.expiryRetryMs;
        this.expiryRetryMs = Math.min(next * 2, EXPIRY_RETRY_MAX_MS);
        this.checkExpiryIn(next);
      });
    }, wait);
  }

  private clearTimer(): void {
    if (this.expiryTimer !== null) clearTimeout(this.expiryTimer);
    this.expiryTimer = null;
  }
}
