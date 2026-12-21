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

/** The protocol calls of `window.superbotDesktop`, as `electron/preload.cjs` exposes them. */
export interface DesktopProtocolBridge {
  protocolState(): Promise<ProtocolLifecycle>;
  protocolDiscover(request: { generation: number; server?: string }): Promise<TransportAnswer>;
  protocolGet(request: { generation: number; resource: ProtocolResource; id?: string }): Promise<TransportAnswer>;
  protocolCommand(request: { generation: number; command: object }): Promise<TransportAnswer>;
  protocolChallenge(request: { generation: number; cardId: string; request: { rev: string; digest: string } }): Promise<TransportAnswer>;
  protocolSubscribe(request: { generation: number; subscriptionId: string; cursor: string }): Promise<TransportAnswer>;
  protocolUnsubscribe(request: { subscriptionId: string }): Promise<void>;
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

/**
 * A stream body fed by pushed events. Dropping it discards anything not yet read, even bytes
 * that arrived while a read was waiting: a read only takes a chunk once it runs again.
 */
class PushedBody implements BodyReader {
  private chunks: Uint8Array[] = [];
  private state: "open" | "done" | "failed" = "open";
  private wake: (() => void) | null = null;

  constructor(private readonly onCancel: () => void) {}

  push(chunk: Uint8Array): void {
    if (this.state !== "open") return;
    this.chunks.push(chunk);
    this.signal();
  }

  /** Ends the body: after what's queued, or at once with `drop`. */
  finish(drop = false): void {
    if (this.state !== "open") return;
    this.state = "done";
    if (drop) this.chunks = [];
    this.signal();
  }

  fail(): void {
    if (this.state !== "open") return;
    this.state = "failed";
    this.signal();
  }

  private signal(): void {
    const wake = this.wake;
    this.wake = null;
    wake?.();
  }

  async read(): Promise<{ done: boolean; value?: Uint8Array }> {
    for (;;) {
      const value = this.chunks.shift();
      if (value) return { done: false, value };
      if (this.state === "done") return { done: true };
      if (this.state === "failed") throw new DesktopTransportError("network", "The event stream dropped.");
      await new Promise<void>((resolve) => (this.wake = resolve));
    }
  }

  cancel(): void {
    this.finish(true);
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
}

/**
 * One window's view of the main-process transport. `client()` gives a `ProtocolClient` bound
 * to the current generation; anything it gets back from an older one is refused with
 * `session_changed`, and every pushed byte or end of an older stream is dropped.
 */
export class DesktopProtocol {
  private current: ProtocolLifecycle | null = null;
  private readonly streams = new Map<string, { generation: number; body: PushedBody }>();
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

  stop(): void {
    for (const off of this.offs) off();
    this.offs = [];
    this.teardown();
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

  /** A client for the active session, or null when locked or signed out. */
  client(): ProtocolClient | null {
    const s = this.current;
    if (!s || s.locked || !s.active) return null;
    return new ProtocolClient({ baseUrl: s.active.server, fetch: this.fetchFor(s.generation) });
  }

  /** Discovery for a Server before signing in to it: public, so no session is used. */
  async discover(server: string): Promise<ProtocolClient> {
    const gen = this.generation;
    const fetch: FetchLike = async (url, init) => {
      if (new URL(url).pathname !== "/api/protocol" || init.method !== "GET") throw new DesktopTransportError("invalid", "That request isn't allowed.");
      return this.response(gen, await this.bridge.protocolDiscover({ generation: gen, server }));
    };
    return new ProtocolClient({ baseUrl: server, fetch });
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

  private teardown(): void {
    for (const s of this.streams.values()) s.body.finish(true);
    this.streams.clear();
    for (const c of this.cursors) c.signOut();
  }

  private onEvent(e: unknown): void {
    if (!isEvent(e)) return;
    const s = this.streams.get(e.subscriptionId);
    if (!s || s.generation !== e.generation || e.generation !== this.generation) {
      this.dropped++;
      return;
    }
    if (e.type === "data") return s.body.push(e.chunk instanceof Uint8Array ? e.chunk : new Uint8Array((e.chunk as ArrayBufferView).buffer, (e.chunk as ArrayBufferView).byteOffset, (e.chunk as ArrayBufferView).byteLength));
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
        abortable(this.bridge.protocolGet(id === undefined ? { generation: gen, resource } : { generation: gen, resource, id }), init.signal).then(answer);
      let m: RegExpMatchArray | null;
      if (route === "GET /api/protocol") return abortable(this.bridge.protocolDiscover({ generation: gen }), init.signal).then(answer);
      if (route === "GET /api/v1/capabilities") return get("capabilities");
      if (route === "GET /api/v1/snapshot") return get("snapshot");
      if (route === "GET /api/v1/history") return get("history", u.searchParams.get("token") ?? "");
      if ((m = route.match(/^GET \/api\/v1\/replies\/([^/]+)$/))) return get("reply", m[1]);
      if ((m = route.match(/^GET \/api\/v1\/commands\/([^/]+)$/))) return get("command", m[1]);
      if (route === "POST /api/v1/commands") {
        return abortable(this.bridge.protocolCommand({ generation: gen, command: JSON.parse(init.body ?? "null") }), init.signal).then(answer);
      }
      if ((m = route.match(/^POST \/api\/v1\/cards\/([^/]+)\/challenges$/))) {
        const { rev, digest } = JSON.parse(init.body ?? "{}") as { rev: string; digest: string };
        return abortable(this.bridge.protocolChallenge({ generation: gen, cardId: m[1], request: { rev, digest } }), init.signal).then(answer);
      }
      if (route === "GET /api/v1/events") return this.subscribe(gen, init, u.searchParams.get("cursor"));
      throw new DesktopTransportError("invalid", "That request isn't allowed.");
    };
  }

  private async subscribe(gen: number, init: RequestInitLike, queryCursor: string | null): Promise<ResponseLike> {
    const cursor = Object.entries(init.headers).find(([k]) => k.toLowerCase() === LAST_EVENT_ID_HEADER.toLowerCase())?.[1] ?? queryCursor ?? "";
    const subscriptionId = (this.opts.newId ?? randomId)();
    if (!ID.test(subscriptionId)) throw new DesktopTransportError("invalid", "That request isn't allowed.");
    const close = () => {
      if (this.streams.get(subscriptionId)?.body !== body) return;
      this.streams.delete(subscriptionId);
      void this.bridge.protocolUnsubscribe({ subscriptionId }).catch(() => {});
    };
    const body = new PushedBody(close);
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
      if (ok.kind !== "response") throw new DesktopTransportError("invalid", "That request isn't allowed.");
      return respond(ok);
    } catch (e) {
      if (this.streams.get(subscriptionId)?.body === body) {
        this.streams.delete(subscriptionId);
        void this.bridge.protocolUnsubscribe({ subscriptionId }).catch(() => {});
      }
      body.finish(true);
      throw e;
    }
  }
}

function aborted(): Error {
  const e = new Error("Aborted");
  e.name = "AbortError";
  return e;
}

/** Gives up waiting when the caller aborts; the main process still finishes or drops the call. */
function abortable<T>(p: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return p;
  if (signal.aborted) return Promise.reject(aborted());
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
