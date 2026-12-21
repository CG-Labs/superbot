// A stand-in browser and botd for the browser session tests (ADR 0373): one cookie jar shared
// by every tab, a `BroadcastChannel` hub, a shared `localStorage` that fires `storage` events
// in the other tabs, and a Server that applies R4's rules (ADR 0367): the cookie only with
// `credentials: "include"`, the exact version header on `/api/v1/`, and exactly one CSRF
// header equal to the cookie's token on every write.
import type { BrowserFetch, BrowserRequestInit } from "../protocol/browserSession";
import type { ResponseLike } from "../protocol/client";
import type { BodyReader } from "../protocol/stream";
import type { TabScope } from "../protocol/tabSync";

export const ORIGIN = "https://superbot.example.test";

export const flush = () => new Promise<void>((r) => setTimeout(r, 0));

export function header(h: Record<string, string>, name: string): string[] {
  return Object.entries(h)
    .filter(([k]) => k.toLowerCase() === name.toLowerCase())
    .map(([, v]) => v);
}

export function respond(status: number, body?: unknown, stream?: BodyReader): ResponseLike {
  return {
    status,
    json: async () => {
      if (body === undefined) throw new SyntaxError("empty");
      return JSON.parse(JSON.stringify(body));
    },
    body: stream ? { getReader: () => stream } : null,
  };
}

/** An event stream that stays open until it is cancelled. */
export function openStream(): BodyReader & { cancelled: boolean } {
  let wake: ((v: { done: boolean; value?: Uint8Array }) => void) | null = null;
  let first = true;
  const r = {
    cancelled: false,
    read(): Promise<{ done: boolean; value?: Uint8Array }> {
      if (r.cancelled) return Promise.resolve({ done: true });
      if (first) {
        first = false;
        return Promise.resolve({ done: false, value: new TextEncoder().encode(": hello\n\n") });
      }
      return new Promise((res) => (wake = res));
    },
    cancel() {
      r.cancelled = true;
      wake?.({ done: true });
    },
  };
  return r;
}

export const OLDER = {
  code: "update_required",
  error: "This Server speaks protocol 1.1. This app speaks 1.0.",
  serverVersion: "1.1",
  clientVersion: "1.0",
  direction: "client_older",
  action: "update_client",
  readOnlyFormats: [],
};

export type Sent = { tab: string; url: string; path: string; init: BrowserRequestInit };

export class FakeServer {
  /** The browser's cookie jar, which every tab shares. */
  cookie: string | null = null;
  readonly sessions = new Map<string, { user: string; id: string; endsAt: number | null }>();
  readonly sent: Sent[] = [];
  readonly streams: ReturnType<typeof openStream>[] = [];
  serverVersion = "1.0";
  endsAt: number | null = null;
  /** Answers a request before the rules do, when it returns something. */
  intercept: ((s: Sent) => ResponseLike | Promise<ResponseLike | undefined> | undefined) | null = null;
  private n = 0;

  csrfFor(cookie: string): string {
    return `csrf_${cookie}`.padEnd(43, "x").slice(0, 43);
  }

  signIn(user: string): string {
    const token = `sbs_${user}_${++this.n}`;
    this.sessions.set(token, { user, id: `ses_${this.n}`, endsAt: this.endsAt });
    this.cookie = token;
    return token;
  }

  /** A new session for the same person, as a fresh sign-in would give: a new CSRF token. */
  rotate(): void {
    const s = this.cookie && this.sessions.get(this.cookie);
    if (s) this.signIn(s.user);
  }

  expire(): void {
    if (this.cookie) this.sessions.delete(this.cookie);
  }

  reply(token: string) {
    const s = this.sessions.get(token)!;
    return {
      user: { id: s.user, name: s.user, email: `${s.user}@example.test`, role: "member" },
      session: { id: s.id, userId: s.user, kind: "cookie", endsAt: s.endsAt },
      transport: "cookie",
      csrfToken: this.csrfFor(token),
    };
  }

  fetchFor(tab: string): BrowserFetch {
    return async (url, init) => {
      const path = new URL(url).pathname;
      const s: Sent = { tab, url, path, init };
      this.sent.push(s);
      if (init.signal?.aborted) throw Object.assign(new Error("aborted"), { name: "AbortError" });
      const custom = await this.intercept?.(s);
      if (custom) return custom;
      return this.answer(s);
    };
  }

  private answer({ path, init }: Sent): ResponseLike {
    // The browser sends the cookie only when asked to.
    const cookie = init.credentials === "include" ? this.cookie : null;
    const live = cookie !== null && this.sessions.has(cookie);
    const csrf = header(init.headers, "SuperBot-CSRF-Token");
    const csrfOk = live && csrf.length === 1 && csrf[0] === this.csrfFor(cookie!);
    if (path === "/api/auth/session/exchange") {
      const body = JSON.parse(init.body ?? "{}");
      if (body.client !== "web" || !String(body.code).startsWith("sbh_")) return respond(401, { code: "unauthorized", error: "That sign-in expired" });
      const token = this.signIn(String(body.code).slice(4));
      const r = this.reply(token);
      return respond(200, { user: r.user, session: r.session, token: null, client: "web", csrfToken: r.csrfToken });
    }
    if (path === "/api/auth/session") {
      if (init.method === "GET") return live ? respond(200, this.reply(cookie!)) : respond(404, { code: "not_found", error: "This request has no session." });
      if (init.method === "DELETE") {
        if (cookie !== null && !csrfOk) return respond(403, { code: "forbidden", error: "Missing or wrong CSRF token." });
        if (!live) return respond(404, { code: "not_found", error: "This request has no session." });
        this.sessions.delete(cookie!);
        this.cookie = null;
        return respond(200, { ok: true });
      }
    }
    if (path.startsWith("/api/v1/")) {
      const version = header(init.headers, "SuperBot-Protocol-Version");
      if (version.length !== 1 || version[0] !== this.serverVersion) return respond(426, OLDER);
      if (!live) return respond(401, { code: "unauthorized", error: "Sign in again." });
      if (init.method !== "GET" && !csrfOk) return respond(403, { code: "forbidden", error: "Missing or wrong CSRF token." });
      if (path === "/api/v1/capabilities") return respond(200, {});
      if (path === "/api/v1/commands") return respond(202, { commandId: JSON.parse(init.body!).commandId, kind: "read.advance", state: "pending" });
      if (path === "/api/v1/events") {
        const stream = openStream();
        this.streams.push(stream);
        return respond(200, undefined, stream);
      }
    }
    return respond(404, { code: "not_found", error: "no route" });
  }
}

/** `BroadcastChannel` for tabs of one origin: delivers to every other instance, later, as a copy. */
export class ChannelHub {
  private readonly open = new Map<string, Set<{ onmessage: ((ev: { data: unknown }) => void) | null }>>();
  readonly posted: unknown[] = [];

  ctor(): NonNullable<TabScope["BroadcastChannel"]> {
    const hub = this;
    return class {
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      private readonly peers: Set<{ onmessage: ((ev: { data: unknown }) => void) | null }>;
      constructor(name: string) {
        if (!hub.open.has(name)) hub.open.set(name, new Set());
        this.peers = hub.open.get(name)!;
        this.peers.add(this);
      }
      postMessage(m: unknown) {
        const data = JSON.parse(JSON.stringify(m));
        hub.posted.push(data);
        for (const p of this.peers) if (p !== this) setTimeout(() => p.onmessage?.({ data }), 0);
      }
      close() {
        this.peers.delete(this);
      }
    };
  }
}

/** One `localStorage` shared by every tab; a write fires `storage` in the other tabs only. */
export class SharedStorage {
  readonly data = new Map<string, string>();
  readonly writes: { key: string; value: string }[] = [];
  private readonly tabs = new Set<{ fire: (ev: { key: string | null; newValue: string | null }) => void }>();

  tab(): TabScope {
    const listeners = new Set<(ev: { key: string | null; newValue: string | null }) => void>();
    const self = { fire: (ev: { key: string | null; newValue: string | null }) => listeners.forEach((l) => l(ev)) };
    this.tabs.add(self);
    const shared = this;
    const notify = (key: string, newValue: string | null) => {
      for (const t of shared.tabs) if (t !== self) setTimeout(() => t.fire({ key, newValue }), 0);
    };
    return {
      localStorage: {
        setItem(key, value) {
          shared.data.set(key, value);
          shared.writes.push({ key, value });
          notify(key, value);
        },
        removeItem(key) {
          shared.data.delete(key);
          notify(key, null);
        },
      },
      addEventListener: (_type, l) => listeners.add(l as never),
      removeEventListener: (_type, l) => listeners.delete(l as never),
    };
  }

  /** Something else on the page writing its own key. */
  fireOther(key: string, newValue: string | null) {
    for (const t of this.tabs) t.fire({ key, newValue });
  }
}
