// The desktop app's protocol v1 transport as the page sees it (ADR 0375). Requests and event
// streams run in Electron's main process with the active session's token; the page drives
// W1's `ProtocolClient` through `window.superbotDesktop` and never holds a token. Every call
// and stream belongs to one session generation: when the main process starts a new one (lock,
// switch, sign-out, purge, sign-in), this drops every stream, cursor and answer of the old one.
import { ProtocolClient, type FetchLike, type RequestInitLike, type ResponseLike } from "./client";
import { LAST_EVENT_ID_HEADER, type UpdateRequired } from "./schema";
import type { BodyReader, StreamCursor } from "./stream";

export interface ProtocolActive {
  serverId: string;
  server: string;
  accountId: string;
}

/** The main process's transport state, pushed to every window on each change. */
export interface ProtocolLifecycle {
  generation: number;
  available: boolean;
  locked: boolean;
  active: ProtocolActive | null;
  /** Q21: the main process holds commands and challenges until versions match again. */
  updateRequired: boolean;
  update: UpdateRequired | null;
  reason?: string;
}

export type TransportErrorCode = "session_changed" | "locked" | "no_session" | "network" | "timeout" | "too_large" | "busy" | "invalid";

export type TransportAnswer =
  | { kind: "response"; generation: number; status: number; json: boolean; body: unknown; local?: boolean }
  | { kind: "stream"; generation: number; subscriptionId: string; status: 200 }
  | { kind: "error"; generation: number; code: TransportErrorCode; message: string };

export type ProtocolEvent =
  | { subscriptionId: string; generation: number; type: "data"; chunk: Uint8Array }
  | { subscriptionId: string; generation: number; type: "end" | "failed" | "closed"; reason?: string };

export type ProtocolResource = "capabilities" | "snapshot" | "history" | "reply" | "command";

/** The Daily Briefing's calls (ADR 0390); the main process maps each to one method and path. */
export type BriefingCall = "sources" | "connect" | "disconnect" | "message" | "routine" | "setRoutine" | "pause" | "resume" | "removeRoutine";

export interface BriefingRequest {
  call: BriefingCall;
  /** `message` only: the citation's `ref`. */
  ref?: string;
  /** `setRoutine` only. */
  time?: string;
  timezone?: string;
}

/** The protocol calls of `window.superbotDesktop`, as `electron/preload.cjs` exposes them. */
export interface DesktopProtocolBridge {
  protocolState(): Promise<ProtocolLifecycle>;
  protocolDiscover(request: { generation: number; server?: string }): Promise<TransportAnswer>;
  protocolGet(request: { generation: number; resource: ProtocolResource; id?: string }): Promise<TransportAnswer>;
  protocolCommand(request: { generation: number; command: object }): Promise<TransportAnswer>;
  protocolChallenge(request: { generation: number; cardId: string; request: { rev: string; digest: string } }): Promise<TransportAnswer>;
  protocolSubscribe(request: { generation: number; subscriptionId: string; cursor: string }): Promise<TransportAnswer>;
  protocolUnsubscribe(request: { subscriptionId: string }): Promise<void>;
  protocolBriefing(request: { generation: number } & BriefingRequest): Promise<TransportAnswer>;
  onProtocolEvent(fn: (event: ProtocolEvent) => void): () => void;
  onProtocolLifecycle(fn: (state: ProtocolLifecycle) => void): () => void;
}

export const PROTOCOL_CALLS: (keyof DesktopProtocolBridge)[] = [
  "protocolState",
  "protocolDiscover",
  "protocolGet",
  "protocolCommand",
  "protocolChallenge",
  "protocolSubscribe",
  "protocolUnsubscribe",
  "protocolBriefing",
  "onProtocolEvent",
  "onProtocolLifecycle",
];

/** The desktop protocol bridge when this page runs in the desktop app, else null. */
export function desktopProtocolBridge(scope: unknown = globalThis): DesktopProtocolBridge | null {
  const api = (scope as { superbotDesktop?: unknown } | null)?.superbotDesktop as Partial<DesktopProtocolBridge> | undefined;
  if (!api || typeof api !== "object" || PROTOCOL_CALLS.some((k) => typeof api[k] !== "function")) return null;
  return api as DesktopProtocolBridge;
}

export class DesktopTransportError extends Error {
  constructor(
    readonly code: TransportErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "DesktopTransportError";
  }
}

const sessionChanged = () => new DesktopTransportError("session_changed", "The session changed. Start again.");

/** Stream bytes queued in the page but not yet read; past this the stream is closed as failed. */
export const MAX_QUEUED_BYTES = 16 * 1024 * 1024;

const dropped = () => new DesktopTransportError("network", "The event stream dropped.");

/**
 * A stream body fed by pushed events. Dropping it discards anything not yet read, even bytes
 * that arrived while a read was waiting or after the stream ended: a read only takes a chunk
 * once it runs again. `onSettled` runs once the body is drained, failed, dropped or canceled.
 */
class PushedBody implements BodyReader {
  private chunks: Uint8Array[] = [];
  private queued = 0;
  private state: "open" | "done" | "failed" = "open";
  private settled = false;
  private wake: (() => void) | null = null;

  constructor(
    private readonly onCancel: () => void,
    private readonly onSettled: () => void = () => {},
    private readonly maxQueued = MAX_QUEUED_BYTES,
  ) {}

  /** False when the page isn't reading fast enough: the queue is dropped and the body fails. */
  push(chunk: Uint8Array): boolean {
    if (this.state !== "open") return true;
    if (this.queued + chunk.byteLength > this.maxQueued) {
      this.chunks = [];
      this.queued = 0;
      this.fail();
      return false;
    }
    this.chunks.push(chunk);
    this.queued += chunk.byteLength;
    this.signal();
    return true;
  }

  /** Ends the body after what's queued. */
  finish(): void {
    if (this.state !== "open") return;
    this.state = "done";
    this.signal();
  }

  fail(): void {
    if (this.state !== "open") return;
    this.state = "failed";
    this.chunks = [];
    this.queued = 0;
    this.signal();
  }

  /** Ends the body at once and discards its queue, even if it had already ended. */
  drop(): void {
    if (this.state === "open") this.state = "done";
    this.chunks = [];
    this.queued = 0;
    this.signal();
    this.settle();
  }

  private settle(): void {
    if (this.settled) return;
    this.settled = true;
    this.onSettled();
  }

  private signal(): void {
    const wake = this.wake;
    this.wake = null;
    wake?.();
  }

  async read(): Promise<{ done: boolean; value?: Uint8Array }> {
    for (;;) {
      const value = this.chunks.shift();
      if (value) {
        this.queued -= value.byteLength;
        return { done: false, value };
      }
      if (this.state === "done") {
        this.settle();
        return { done: true };
      }
      if (this.state === "failed") {
        this.settle();
        throw dropped();
      }
      await new Promise<void>((resolve) => (this.wake = resolve));
    }
  }

  cancel(): void {
    this.drop();
    this.onCancel();
  }
}

const ID = /^[A-Za-z0-9_-]{8,64}$/;
const isEvent = (e: unknown): e is ProtocolEvent => {
  const o = e as Record<string, unknown> | null;
  if (!o || typeof o !== "object" || typeof o.subscriptionId !== "string" || !Number.isSafeInteger(o.generation)) return false;
  if (o.type === "data") return o.chunk instanceof Uint8Array || ArrayBuffer.isView(o.chunk);
  return o.type === "end" || o.type === "failed" || o.type === "closed";
};
const isLifecycle = (s: unknown): s is ProtocolLifecycle => {
  const o = s as Record<string, unknown> | null;
  return !!o && typeof o === "object" && Number.isSafeInteger(o.generation) && typeof o.locked === "boolean";
};

function randomId(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function respond(a: Extract<TransportAnswer, { kind: "response" }>): ResponseLike {
  return {
    status: a.status,
    json: async () => {
      if (!a.json) throw new SyntaxError("body is not JSON");
      return a.body;
    },
    body: null,
  };
}

export interface DesktopProtocolOptions {
  /** Stream subscription IDs; random by default. */
  newId?: () => string;
  /** Unread stream bytes a window may queue; `MAX_QUEUED_BYTES` by default. */
  maxQueuedBytes?: number;
}

/**
 * One window's view of the main-process transport. `client()` gives a `ProtocolClient` bound
 * to the current generation; anything it gets back from an older one is refused with
 * `session_changed`, and every pushed byte or end of an older stream is dropped.
 */
export class DesktopProtocol {
  private current: ProtocolLifecycle | null = null;
  private readonly streams = new Map<string, { generation: number; body: PushedBody }>();
  /** Every body not yet drained or dropped, ended streams included, so a new generation can discard their queues. */
  private readonly bodies = new Set<PushedBody>();
  private readonly resetListeners = new Set<(state: ProtocolLifecycle) => void>();
  private readonly changeListeners = new Set<(state: ProtocolLifecycle) => void>();
  private readonly cursors = new Set<StreamCursor>();
  private offs: (() => void)[] = [];
  /** Pushed events dropped as stale or unknown; for tests and diagnostics. */
  dropped = 0;

  constructor(
    private readonly bridge: DesktopProtocolBridge,
    private readonly opts: DesktopProtocolOptions = {},
  ) {}

  /** Listens before asking, so no change between the two is missed. */
  async start(): Promise<ProtocolLifecycle> {
    if (!this.offs.length) {
      this.offs = [this.bridge.onProtocolEvent((e) => this.onEvent(e)), this.bridge.onProtocolLifecycle((s) => this.apply(s))];
    }
    this.apply(await this.bridge.protocolState());
    return this.current as ProtocolLifecycle;
  }

  /** Stops listening and closes this window's streams in the main process too. */
  stop(): void {
    for (const off of this.offs) off();
    this.offs = [];
    this.teardown(true);
  }

  get state(): Readonly<ProtocolLifecycle> | null {
    return this.current;
  }

  get generation(): number {
    return this.current?.generation ?? 0;
  }

  /** Called on every new generation, after streams and tracked cursors are cleared: drop what the page shows of the old session. */
  onReset(fn: (state: ProtocolLifecycle) => void): () => void {
    this.resetListeners.add(fn);
    return () => this.resetListeners.delete(fn);
  }

  /** Called on every lifecycle update, the version gate opening or closing included. */
  onChange(fn: (state: ProtocolLifecycle) => void): () => void {
    this.changeListeners.add(fn);
    return () => this.changeListeners.delete(fn);
  }

  /** A cursor that's signed out (emptied) whenever the session changes. */
  track(cursor: StreamCursor): () => void {
    this.cursors.add(cursor);
    return () => this.cursors.delete(cursor);
  }

  /**
   * A client for the active session, or null when locked or signed out. Its `baseUrl` is only
   * the Server's origin: the main process sends each request to the saved Server URL, path
   * prefix included.
   */
  client(): ProtocolClient | null {
    const s = this.current;
    if (!s || s.locked || !s.active) return null;
    const origin = originOf(s.active.server);
    return origin ? new ProtocolClient({ baseUrl: origin, fetch: this.fetchFor(s.generation) }) : null;
  }

  /**
   * One Daily Briefing call (ADR 0390) on the active session. Throws `DesktopTransportError`
   * when it can't be sent or the session changed before it answered.
   */
  async briefing(request: BriefingRequest): Promise<{ status: number; body: unknown }> {
    const s = this.current;
    if (!s || s.locked || !s.active) throw new DesktopTransportError(s?.locked ? "locked" : "no_session", s?.locked ? "SuperBot is locked." : "Sign in first.");
    const gen = s.generation;
    const ok = this.check(gen, await this.bridge.protocolBriefing({ generation: gen, ...request }));
    if (ok.kind !== "response") throw new DesktopTransportError("invalid", "That request isn't allowed.");
    return { status: ok.status, body: ok.json ? ok.body : null };
  }

  /** Discovery for a Server before signing in to it: public, so no session is used. `server` may have a path prefix. */
  async discover(server: string): Promise<ProtocolClient> {
    const gen = this.generation;
    const origin = originOf(server);
    if (!origin) throw new DesktopTransportError("invalid", "That isn't a Server address.");
    const fetch: FetchLike = async (url, init) => {
      if (new URL(url).pathname !== "/api/protocol" || init.method !== "GET") throw new DesktopTransportError("invalid", "That request isn't allowed.");
      return this.response(gen, await abortable(() => this.bridge.protocolDiscover({ generation: gen, server }), init.signal));
    };
    return new ProtocolClient({ baseUrl: origin, fetch });
  }

  private apply(next: unknown): void {
    if (!isLifecycle(next)) return;
    const prev = this.current;
    if (prev && next.generation < prev.generation) return;
    this.current = next;
    if (prev && next.generation !== prev.generation) {
      this.teardown();
      for (const fn of this.resetListeners) fn(next);
    }
    for (const fn of this.changeListeners) fn(next);
  }

  /**
   * Drops every stream body and its unread bytes. On a new generation the main process has
   * already closed the streams; `unsubscribe` closes them there too, for `stop`.
   */
  private teardown(unsubscribe = false): void {
    if (unsubscribe) for (const subscriptionId of this.streams.keys()) this.unsubscribe(subscriptionId);
    this.streams.clear();
    for (const body of [...this.bodies]) body.drop();
    this.bodies.clear();
    for (const c of this.cursors) c.signOut();
  }

  private unsubscribe(subscriptionId: string): void {
    void Promise.resolve()
      .then(() => this.bridge.protocolUnsubscribe({ subscriptionId }))
      .catch(() => {});
  }

  private onEvent(e: unknown): void {
    if (!isEvent(e)) return;
    const s = this.streams.get(e.subscriptionId);
    if (!s || s.generation !== e.generation || e.generation !== this.generation) {
      this.dropped++;
      return;
    }
    if (e.type === "data") {
      const view = e.chunk as ArrayBufferView;
      const chunk = e.chunk instanceof Uint8Array ? e.chunk : new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
      if (s.body.push(chunk)) return;
      // The page fell too far behind: the stream failed, so stop it in the main process.
      this.streams.delete(e.subscriptionId);
      this.unsubscribe(e.subscriptionId);
      return;
    }
    // Ended streams leave routing, but their bodies stay in `bodies` until drained.
    this.streams.delete(e.subscriptionId);
    if (e.type === "failed") s.body.fail();
    else s.body.finish();
  }

  /** An answer of the generation `gen` this window is still on, else `session_changed`. */
  private check<A extends TransportAnswer>(gen: number, a: A): Exclude<A, { kind: "error" }> {
    if (a.generation !== gen || this.generation !== gen) throw sessionChanged();
    if (a.kind === "error") throw new DesktopTransportError(a.code, a.message);
    return a as Exclude<A, { kind: "error" }>;
  }

  private response(gen: number, a: TransportAnswer): ResponseLike {
    const ok = this.check(gen, a);
    if (ok.kind !== "response") throw new DesktopTransportError("invalid", "That request isn't allowed.");
    return respond(ok);
  }

  private fetchFor(gen: number): FetchLike {
    return async (url, init) => {
      if (this.generation !== gen) throw sessionChanged();
      const u = new URL(url);
      const answer = (a: TransportAnswer) => this.response(gen, a);
      const route = `${init.method} ${u.pathname}`;
      const get = (resource: ProtocolResource, id?: string) =>
        abortable(() => this.bridge.protocolGet(id === undefined ? { generation: gen, resource } : { generation: gen, resource, id }), init.signal).then(answer);
      let m: RegExpMatchArray | null;
      if (route === "GET /api/protocol") return abortable(() => this.bridge.protocolDiscover({ generation: gen }), init.signal).then(answer);
      if (route === "GET /api/v1/capabilities") return get("capabilities");
      if (route === "GET /api/v1/snapshot") return get("snapshot");
      if (route === "GET /api/v1/history") return get("history", u.searchParams.get("token") ?? "");
      if ((m = route.match(/^GET \/api\/v1\/replies\/([^/]+)$/))) return get("reply", m[1]);
      if ((m = route.match(/^GET \/api\/v1\/commands\/([^/]+)$/))) return get("command", m[1]);
      if (route === "POST /api/v1/commands") {
        return abortable(() => this.bridge.protocolCommand({ generation: gen, command: JSON.parse(init.body ?? "null") }), init.signal).then(answer);
      }
      if ((m = route.match(/^POST \/api\/v1\/cards\/([^/]+)\/challenges$/))) {
        const { rev, digest } = JSON.parse(init.body ?? "{}") as { rev: string; digest: string };
        const cardId = m[1];
        return abortable(() => this.bridge.protocolChallenge({ generation: gen, cardId, request: { rev, digest } }), init.signal).then(answer);
      }
      if (route === "GET /api/v1/events") return this.subscribe(gen, init, u.searchParams.get("cursor"));
      throw new DesktopTransportError("invalid", "That request isn't allowed.");
    };
  }

  private async subscribe(gen: number, init: RequestInitLike, queryCursor: string | null): Promise<ResponseLike> {
    const cursor = Object.entries(init.headers).find(([k]) => k.toLowerCase() === LAST_EVENT_ID_HEADER.toLowerCase())?.[1] ?? queryCursor ?? "";
    const subscriptionId = (this.opts.newId ?? randomId)();
    if (!ID.test(subscriptionId)) throw new DesktopTransportError("invalid", "That request isn't allowed.");
    if (init.signal?.aborted) throw aborted();
    const close = () => {
      if (this.streams.get(subscriptionId)?.body !== body) return;
      this.streams.delete(subscriptionId);
      this.unsubscribe(subscriptionId);
    };
    const body: PushedBody = new PushedBody(close, () => this.bodies.delete(body), this.opts.maxQueuedBytes);
    this.bodies.add(body);
    // Registered before asking, so bytes pushed ahead of the answer aren't lost.
    this.streams.set(subscriptionId, { generation: gen, body });
    init.signal?.addEventListener("abort", () => body.cancel(), { once: true });
    let a: TransportAnswer;
    try {
      a = await this.bridge.protocolSubscribe({ generation: gen, subscriptionId, cursor });
      const ok = this.check(gen, a);
      if (ok.kind === "stream" && ok.subscriptionId === subscriptionId) {
        if (init.signal?.aborted) body.cancel();
        return { status: 200, json: async () => Promise.reject(new SyntaxError("an event stream")), body: { getReader: () => body } };
      }
      if (this.streams.get(subscriptionId)?.body === body) this.streams.delete(subscriptionId);
      body.drop();
      if (ok.kind !== "response") throw new DesktopTransportError("invalid", "That request isn't allowed.");
      return respond(ok);
    } catch (e) {
      if (this.streams.get(subscriptionId)?.body === body) {
        this.streams.delete(subscriptionId);
        this.unsubscribe(subscriptionId);
      }
      body.drop();
      throw e;
    }
  }
}

/** The http(s) origin of a Server URL, whose path prefix stays with the main process. */
function originOf(server: string): string | null {
  try {
    const u = new URL(server);
    return u.protocol === "https:" || u.protocol === "http:" ? u.origin : null;
  } catch {
    return null;
  }
}

function aborted(): Error {
  const e = new Error("Aborted");
  e.name = "AbortError";
  return e;
}

/**
 * Starts `start` only if the caller hasn't aborted yet, so a cancelled command never reaches
 * the main process; once started, gives up waiting on abort (the main process finishes or drops it).
 */
function abortable<T>(start: () => Promise<T>, signal?: AbortSignal): Promise<T> {
  if (signal?.aborted) return Promise.reject(aborted());
  const p = start();
  if (!signal) return p;
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(aborted());
    signal.addEventListener("abort", onAbort, { once: true });
    p.then(
      (v) => {
        signal.removeEventListener("abort", onAbort);
        resolve(v);
      },
      (e) => {
        signal.removeEventListener("abort", onAbort);
        reject(e);
      },
    );
  });
}
