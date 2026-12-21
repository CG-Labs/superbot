// One window's mirror on either platform transport, for the mirror tests (ADR 0383): Windows
// through a stand-in main process behind `DesktopProtocol` (W4), and the web through a
// `BrowserSession` on a stand-in botd (W5). The test answers every protocol request the same
// way in both, so each test runs the same mirror code over both transports.
import { BRIEFING_ROUTES, browserBriefingTransport, desktopBriefingTransport, type BriefingTransport } from "../protocol/briefing";
import { BrowserSession, type BrowserFetch } from "../protocol/browserSession";
import type { ProtocolClient, ResponseLike, Result } from "../protocol/client";
import { DesktopProtocol, type DesktopProtocolBridge, type ProtocolActive, type ProtocolEvent, type ProtocolLifecycle, type TransportAnswer } from "../protocol/desktop";
import { browserMirrorTransport, desktopMirrorTransport, MirrorSync, type MirrorSyncOptions } from "../protocol/mirrorSync";
import { LAST_EVENT_ID_HEADER, type Cursor } from "../protocol/schema";
import type { BodyReader, EventStream } from "../protocol/stream";
import type { TabSync } from "../protocol/tabSync";
import { ORIGIN } from "./browserFakes";

export type Mode = "electron" | "browser";
export const MODES: Mode[] = ["electron", "browser"];

/** A protocol request as botd sees it; `path` keeps its query. */
export interface Req {
  method: string;
  path: string;
  /** The cursor an events request resumes from, by header or query. */
  cursor?: string;
  via?: "header" | "query";
  /** What a POST carried, as botd reads it (the main process adds `protocolVersion` on Windows). */
  body?: unknown;
  /** The web only: every request header, as sent. */
  headers?: Record<string, string>;
  /** The web only: what `fetch` was told about cookies and origins. */
  credentials?: string;
  mode?: string;
}

/** Thrown by a handler: the request never reached botd, or its answer never came back. */
export class NetworkDown extends Error {
  constructor() {
    super("connection refused");
  }
}

export type Answer = { status: number; body?: unknown } | "stream";
export type Handler = (req: Req) => Answer | Promise<Answer>;

/** An open event stream the test writes into. */
export class Line {
  closed = false;
  private chunks: Uint8Array[] = [];
  private waiting: ((r: { done: boolean; value?: Uint8Array }) => void) | null = null;
  private failWaiting: ((e: Error) => void) | null = null;
  private ended: "end" | "fail" | null = null;

  constructor(
    readonly req: Req,
    private readonly sink: { push(c: Uint8Array): void; end(kind: "end" | "fail"): void } | null = null,
  ) {}

  push(chunk: Uint8Array): void {
    if (this.sink) return this.sink.push(chunk);
    if (this.ended || this.closed) return;
    if (this.waiting) {
      const w = this.waiting;
      this.waiting = this.failWaiting = null;
      w({ done: false, value: chunk });
    } else this.chunks.push(chunk);
  }

  /** botd ends the body (`end`) or the connection drops (`fail`). */
  end(kind: "end" | "fail" = "end"): void {
    if (this.sink) return this.sink.end(kind);
    if (this.ended) return;
    this.ended = kind;
    if (kind === "fail" && this.failWaiting) this.failWaiting(new Error("connection dropped"));
    else this.waiting?.({ done: true });
    this.waiting = this.failWaiting = null;
  }

  reader(): BodyReader {
    return {
      read: () => {
        const next = this.chunks.shift();
        if (next) return Promise.resolve({ done: false, value: next });
        if (this.ended === "fail") return Promise.reject(new Error("connection dropped"));
        if (this.ended || this.closed) return Promise.resolve({ done: true });
        return new Promise((resolve, reject) => {
          this.waiting = resolve;
          this.failWaiting = reject;
        });
      },
      cancel: () => {
        this.closed = true;
        this.waiting?.({ done: true });
        this.waiting = this.failWaiting = null;
      },
    };
  }
}

export interface Rig {
  readonly mode: Mode;
  readonly sync: MirrorSync;
  readonly requests: Req[];
  /** Every stream botd opened, latest last. */
  readonly lines: Line[];
  /** Windows only: every call the page made across the bridge, with its payload, in order. */
  readonly ipc?: [string, unknown][];
  handle(fn: Handler): void;
  /** The session's client, for requests the mirror doesn't make itself. */
  client(): ProtocolClient | null;
  events(cursor: Cursor, via?: "header" | "query"): Promise<Result<EventStream>>;
  signOut(): Promise<void>;
  /** Another account takes over this window. */
  switchAccount(accountId: string): Promise<void>;
  lock(): void;
  unlock(): void;
  /** The web only: the CSRF token of the cookie session botd holds now. */
  csrfToken?(): string | null;
  /** Windows only: a lifecycle update from the main process, generation unchanged unless given. */
  lifecycle?(next: Partial<ProtocolLifecycle>): void;
  /** The Daily Briefing's calls on this window's session (ADR 0390). */
  readonly briefing: BriefingTransport;
  /** Every link that reached the system browser (Windows) or a tab (the web). */
  readonly opened: { url: string }[];
  /** The web only: every tab the window took, in order. */
  readonly tabs: FakeTab[];
  /** Pop-ups are blocked (the web: `window.open` gives null) or the shell is missing (Windows). */
  popups: "allowed" | "blocked";
  dispose(): void;
}

/** A tab `window.open("", "_blank")` gave: it records where it went, and how. */
export class FakeTab {
  opener: unknown;
  closed = false;
  url = "about:blank";
  /** The `rel` of the link it followed. */
  rel: string | null = null;
  readonly document = {
    body: { appendChild: (_node: unknown) => undefined } as { appendChild(node: never): unknown } | null,
    createElement: (_tag: "a") => {
      const a = {
        href: "",
        rel: "",
        click: () => {
          if (this.closed) return;
          this.url = a.href;
          this.rel = a.rel;
          this.went(a.href);
        },
      };
      return a;
    },
  };

  constructor(
    readonly target: string | undefined,
    opener: unknown,
    private readonly went: (url: string) => void,
  ) {
    this.opener = opener;
  }

  close(): void {
    this.closed = true;
  }
}

export interface RigOptions {
  sync?: MirrorSyncOptions;
  accountId?: string;
  /** Browser only: the tab channel shared with other tabs, for cross-tab sign-out. */
  tabSync?: TabSync | null;
  /** Browser only: starts signed out. */
  signedOut?: boolean;
  /** Browser only: the cookie jar, shared by tabs of one browser. */
  jar?: Jar;
}

/** Whose session the browser's cookie holds. */
export interface Jar {
  account: string;
  signedIn: boolean;
  sessions: number;
}

const noAnswer: Handler = (req) => {
  throw new Error(`unexpected ${req.method} ${req.path}`);
};

function eventsReq(method: string, path: string, headers: Record<string, string>): Req {
  const u = new URL(path, ORIGIN);
  const header = Object.entries(headers).find(([k]) => k.toLowerCase() === LAST_EVENT_ID_HEADER.toLowerCase())?.[1];
  const query = u.searchParams.get("cursor");
  return { method, path, cursor: header ?? query ?? undefined, via: header ? "header" : "query" };
}

function respond(status: number, body: unknown, reader?: BodyReader): ResponseLike {
  return {
    status,
    json: async () => {
      if (body === undefined) throw new SyntaxError("empty");
      return JSON.parse(JSON.stringify(body));
    },
    body: reader ? { getReader: () => reader } : null,
  };
}

export async function makeRig(mode: Mode, opts: RigOptions = {}): Promise<Rig> {
  return mode === "electron" ? electronRig(opts) : browserRig(opts);
}

async function electronRig(opts: RigOptions): Promise<Rig> {
  const active = (accountId: string): ProtocolActive => ({ serverId: "srv_rig", server: "https://superbot.example.test", accountId });
  let lifecycle: ProtocolLifecycle = { generation: 1, available: true, locked: false, active: active(opts.accountId ?? "acct_ana"), updateRequired: false, update: null };
  const eventFns = new Set<(e: ProtocolEvent) => void>();
  const lifecycleFns = new Set<(s: ProtocolLifecycle) => void>();
  const requests: Req[] = [];
  const lines: Line[] = [];
  const subscribed = new Map<string, Line>();
  let handler: Handler = noAnswer;
  let n = 0;

  const ipc: [string, unknown][] = [];
  const answer = async (generation: number, req: Req, subscriptionId?: string): Promise<TransportAnswer> => {
    requests.push(req);
    let a: Answer;
    try {
      a = await handler(req);
    } catch (e) {
      // The main process names a failure with a fixed code, never botd's or the network's words.
      if (e instanceof NetworkDown) return { kind: "error", generation, code: "network", message: "Couldn't reach the Server." };
      throw e;
    }
    if (a === "stream") {
      if (!subscriptionId) throw new Error(`a stream for ${req.path}`);
      const sink = {
        push: (chunk: Uint8Array) => eventFns.forEach((fn) => fn({ subscriptionId, generation, type: "data", chunk })),
        end: (kind: "end" | "fail") => eventFns.forEach((fn) => fn({ subscriptionId, generation, type: kind === "fail" ? "failed" : "end" })),
      };
      const line = new Line(req, sink);
      lines.push(line);
      subscribed.set(subscriptionId, line);
      return { kind: "stream", generation, subscriptionId, status: 200 };
    }
    return { kind: "response", generation, status: a.status, json: a.body !== undefined, body: a.body ?? null };
  };
  const paths: Record<string, (id?: string) => string> = {
    capabilities: () => "/api/v1/capabilities",
    snapshot: () => "/api/v1/snapshot",
    history: (id) => `/api/v1/history?token=${id}`,
    reply: (id) => `/api/v1/replies/${id}`,
    command: (id) => `/api/v1/commands/${id}`,
  };
  // Each call is recorded as the main process would receive it: a structured-clone copy.
  const sent = <T>(name: string, r: T): T => {
    const copy = JSON.parse(JSON.stringify(r)) as T;
    ipc.push([name, copy]);
    return copy;
  };
  const bridge: DesktopProtocolBridge = {
    protocolState: async () => lifecycle,
    protocolDiscover: (r) => answer(sent("protocolDiscover", r).generation, { method: "GET", path: "/api/protocol" }),
    protocolGet: (raw) => {
      const r = sent("protocolGet", raw);
      return answer(r.generation, { method: "GET", path: paths[r.resource](r.id) });
    },
    protocolCommand: (raw) => {
      const r = sent("protocolCommand", raw);
      return answer(r.generation, { method: "POST", path: "/api/v1/commands", body: { protocolVersion: "1.0", ...r.command } });
    },
    protocolChallenge: (raw) => {
      const r = sent("protocolChallenge", raw);
      return answer(r.generation, { method: "POST", path: `/api/v1/cards/${r.cardId}/challenges`, body: { protocolVersion: "1.0", ...r.request } });
    },
    protocolSubscribe: (raw) => {
      const r = sent("protocolSubscribe", raw);
      return answer(r.generation, { method: "GET", path: "/api/v1/events", cursor: r.cursor }, r.subscriptionId);
    },
    protocolUnsubscribe: async (raw) => {
      const { subscriptionId } = sent("protocolUnsubscribe", raw);
      const line = subscribed.get(subscriptionId);
      if (line) line.closed = true;
    },
    protocolBriefing: (r) => {
      const route = BRIEFING_ROUTES[r.call];
      const body = r.call === "setRoutine" ? { time: r.time, timezone: r.timezone } : undefined;
      return answer(r.generation, { method: route.method, path: route.path.replace("{ref}", r.ref ?? ""), ...(body ? { body } : {}) });
    },
    onProtocolEvent: (fn) => {
      eventFns.add(fn);
      return () => eventFns.delete(fn);
    },
    onProtocolLifecycle: (fn) => {
      lifecycleFns.add(fn);
      return () => lifecycleFns.delete(fn);
    },
  };
  const set = (next: Partial<ProtocolLifecycle>) => {
    lifecycle = { ...lifecycle, ...next };
    lifecycleFns.forEach((fn) => fn(lifecycle));
  };
  const dp = new DesktopProtocol(bridge, { newId: () => `sub_${String(++n).padStart(8, "0")}` });
  await dp.start();
  const sync = new MirrorSync(desktopMirrorTransport(dp), opts.sync);
  const opened: Rig["opened"] = [];
  const shell = { openExternal: async (url: string) => void opened.push({ url }) };
  const transport = desktopBriefingTransport(dp, shell);
  const bare = desktopBriefingTransport(dp, null);
  const rig: Rig = {
    mode: "electron",
    sync,
    briefing: { send: transport.send, reserve: () => (rig.popups === "blocked" ? bare : transport).reserve() },
    opened,
    tabs: [],
    popups: "allowed",
    requests,
    lines,
    ipc,
    handle: (fn) => (handler = fn),
    client: () => dp.client(),
    events: async (cursor, via) => {
      const c = dp.client();
      if (!c) return { kind: "unauthorized", status: 401 };
      return c.events({ cursor, via });
    },
    signOut: async () => set({ generation: lifecycle.generation + 1, active: null }),
    switchAccount: async (accountId) => set({ generation: lifecycle.generation + 1, active: active(accountId) }),
    lock: () => set({ generation: lifecycle.generation + 1, locked: true }),
    unlock: () => set({ generation: lifecycle.generation + 1, locked: false }),
    lifecycle: set,
    dispose: () => {
      sync.dispose();
      dp.stop();
    },
  };
  return rig;
}

async function browserRig(opts: RigOptions): Promise<Rig> {
  const requests: Req[] = [];
  const lines: Line[] = [];
  let handler: Handler = noAnswer;
  const shared = !!opts.jar;
  const jar: Jar = opts.jar ?? { account: opts.accountId ?? "acct_ana", signedIn: false, sessions: 0 };
  const reply = () => ({
    user: { id: jar.account, name: null, email: null, role: "member" },
    session: { id: `ses_${jar.sessions}`, userId: jar.account, kind: "cookie", endsAt: null },
    transport: "cookie",
    csrfToken: `csrf_${jar.account}_${jar.sessions}`.padEnd(43, "x").slice(0, 43),
  });
  const fetchImpl: BrowserFetch = async (url, init) => {
    const u = new URL(url);
    const path = u.pathname + u.search;
    if (init.signal?.aborted) throw Object.assign(new Error("aborted"), { name: "AbortError" });
    if (u.pathname === "/api/auth/session") {
      if (init.method === "DELETE") {
        jar.signedIn = false;
        return respond(200, { ok: true });
      }
      return jar.signedIn ? respond(200, reply()) : respond(404, { code: "not_found", error: "This request has no session." });
    }
    const req: Req = u.pathname === "/api/v1/events" ? eventsReq(init.method, path, init.headers) : { method: init.method, path };
    req.headers = { ...init.headers };
    req.credentials = init.credentials;
    req.mode = init.mode;
    if (typeof init.body === "string") req.body = JSON.parse(init.body);
    requests.push(req);
    let a: Answer;
    try {
      a = await handler(req);
    } catch (e) {
      if (e instanceof NetworkDown) throw new TypeError("Failed to fetch");
      throw e;
    }
    if (a === "stream") {
      const line = new Line(req);
      lines.push(line);
      return respond(200, undefined, line.reader());
    }
    return respond(a.status, a.body);
  };
  const session = new BrowserSession({ baseUrl: ORIGIN, pageOrigin: ORIGIN, fetch: fetchImpl, sync: opts.tabSync ?? null });
  const sync = new MirrorSync(browserMirrorTransport(session), opts.sync);
  const opened: Rig["opened"] = [];
  const tabs: FakeTab[] = [];
  const win = {
    open: (url: string, target?: string) => {
      if (rig.popups === "blocked") return null;
      if (url !== "") throw new Error(`opened ${url} directly`);
      const tab = new FakeTab(target, win, (to) => opened.push({ url: to }));
      tabs.push(tab);
      return tab;
    },
  };
  const signIn = async () => {
    jar.sessions++;
    jar.signedIn = true;
    await session.refresh();
  };
  if (shared ? jar.signedIn : !opts.signedOut) {
    if (shared) await session.refresh();
    else await signIn();
  }
  const rig: Rig = {
    mode: "browser",
    sync,
    briefing: browserBriefingTransport(session, win),
    opened,
    tabs,
    popups: "allowed",
    requests,
    lines,
    handle: (fn) => (handler = fn),
    client: () => (session.state.status === "signed_in" ? session.client : null),
    csrfToken: () => (jar.signedIn ? reply().csrfToken : null),
    events: (cursor, via) => session.events({ cursor, via }),
    signOut: async () => {
      await session.signOut();
    },
    switchAccount: async (accountId) => {
      jar.account = accountId;
      await signIn();
    },
    lock: () => sync.lock(),
    unlock: () => sync.unlock(),
    dispose: () => {
      sync.dispose();
      session.close();
    },
  };
  return rig;
}

/** Lets pushed bytes, answers and timers of zero settle. */
export async function settle(rounds = 8): Promise<void> {
  for (let i = 0; i < rounds; i++) await new Promise<void>((r) => setTimeout(r, 0));
}
