// Keeps one window's mirror in step with botd (ADR 0383): snapshot, then the event stream from
// the snapshot's cursor, resuming from the last applied commit after a drop and rebuilding from
// a fresh snapshot after a gap, a reset or a refused cursor. The same loop runs on Windows,
// over the main-process transport (W4), and on the web, over the browser session (W5); each
// tells it when its session changes, and the mirror is emptied before anything else happens.
import type { BrowserSession } from "./browserSession";
import type { ProtocolClient, Result } from "./client";
import type { DesktopProtocol } from "./desktop";
import { applyCapabilities, applyCommit, applyDelta, applyReplyState, emptyMirror, markStale, mergeHistory, MirrorError, mirrorFromSnapshot, type MirrorState } from "./mirror";
import type { Cursor, Envelope, SseRecord, UpdateRequired } from "./schema";
import { type EventStream, follow, StreamCursor, type StreamEnd, type Verdict } from "./stream";

/** What the sync layer needs from a platform: a client for the current session, and word when that session changes. */
export interface MirrorTransport {
  /** A client for the active session, or null when locked or signed out. */
  client(): ProtocolClient | null;
  events(client: ProtocolClient, opts: { cursor: Cursor; via?: "header" | "query"; signal?: AbortSignal }): Promise<Result<EventStream>>;
  /** Called after the session ends, locks, switches account or begins: the mirror must not outlive it. */
  onSessionChange(fn: () => void): () => void;
  /** Lets the platform sign the cursor out as part of its own teardown. */
  track?(cursor: StreamCursor): () => void;
  /** The platform's own lock (Windows Hello), as opposed to being signed out. */
  locked?(): boolean;
}

/** Windows: the main process owns the session; every new generation is a new session. */
export function desktopMirrorTransport(dp: DesktopProtocol): MirrorTransport {
  return {
    client: () => dp.client(),
    events: (client, opts) => client.events(opts),
    onSessionChange(fn) {
      let seen = dp.client() !== null;
      const offReset = dp.onReset(() => {
        seen = dp.client() !== null;
        fn();
      });
      // A lifecycle that withdraws the session without a new generation still ends it here.
      const offChange = dp.onChange(() => {
        const now = dp.client() !== null;
        if (now === seen) return;
        seen = now;
        fn();
      });
      return () => {
        offReset();
        offChange();
      };
    },
    track: (cursor) => dp.track(cursor),
    locked: () => dp.state?.locked ?? false,
  };
}

/** The web: the cookie session, whose end in any tab (sign-out, expiry, switch) ends it here. */
export function browserMirrorTransport(session: BrowserSession): MirrorTransport {
  return {
    client: () => (session.state.status === "signed_in" ? session.client : null),
    events: (_client, opts) => session.events(opts),
    onSessionChange(fn) {
      let account = session.state.status === "signed_in" ? session.state.user.id : null;
      const offEnd = session.onEnd(() => {
        account = null;
        fn();
      });
      const offState = session.subscribe((s) => {
        if (s.status !== "signed_in") return;
        if (s.user.id === account) return;
        account = s.user.id;
        fn();
      });
      return () => {
        offEnd();
        offState();
      };
    },
  };
}

export type MirrorStatus = "signed_out" | "locked" | "idle" | "snapshotting" | "replaying" | "live" | "reconnecting" | "stale" | "update_required";

export interface MirrorView {
  status: MirrorStatus;
  /** Live actions (decisions, sends that need a fresh view) may run. */
  canAct: boolean;
  updateRequired: boolean;
  update: UpdateRequired | null;
  /** Why the last step failed, for diagnostics; never shown as the Server's words. */
  error: string | null;
}

export type SnapshotOutcome = "ok" | "update_required" | "unauthorized" | "no_session" | "foreign" | "error" | "superseded";
export type OpenFailure = "resnapshot" | "update_required" | "unauthorized" | "no_session" | "error" | "superseded";
export type Opened = { opened: true; done: Promise<StreamEnd | "superseded"> } | { opened: false; reason: OpenFailure };
export type FetchOutcome = "applied" | "ignored" | "none" | "expired" | "update_required" | "unauthorized" | "no_session" | "error" | "superseded";

/** Automatic refetches of a broken reply after a dropped request or a busy Server, before waiting for the next reconnect. */
const REFETCH_RETRIES = 4;

export interface MirrorSyncOptions {
  /** Refetch a reply as soon as its preview breaks. Tests that check the broken state turn it off. */
  autoRefetch?: boolean;
  via?: "header" | "query";
  /** Reconnect delays: doubling from `min` to `max`, with jitter. */
  backoff?: { min: number; max: number };
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
  random?: () => number;
}

function abortableSleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) return resolve();
    const done = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal.addEventListener("abort", done);
  });
}

function why(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

type Phase = "idle" | "snapshotting" | "streaming" | "reconnecting";

export class MirrorSync {
  private mirror: MirrorState = emptyMirror();
  private readonly cursor = new StreamCursor();
  /**
   * Bumped on every session change and every stop, so neither an answer nor a loop from before
   * it lands: each run of the loop lives only as long as the value it started with.
   */
  private session = 0;
  /**
   * Bumped whenever the mirror is rebuilt from a snapshot or emptied. A reply fetched across a
   * rebuild may describe a reply the new snapshot already saw closed, and its fence went with
   * the old mirror, so its answer is dropped.
   */
  private rebuilt = 0;
  private phase: Phase = "idle";
  private error: string | null = null;
  private running = false;
  private locked = false;
  private disposed = false;
  private controller = new AbortController();
  private stream: EventStream | null = null;
  /** The open stream reached `caught_up`: the next drop reconnects without a long wait. */
  private wentLive = false;
  /** The open stream applied a commit or reached `caught_up`: the next rebuild needn't wait. */
  private progressed = false;
  private loop: Promise<void> | null = null;
  private readonly refetching = new Set<string>();
  private readonly listeners = new Set<(state: MirrorState, view: MirrorView) => void>();
  private readonly commitListeners = new Set<(commit: Envelope, state: MirrorState) => void>();
  private readonly clearListeners = new Set<() => void>();
  private readonly offs: (() => void)[];
  private readonly autoRefetch: boolean;
  private readonly via?: "header" | "query";
  private readonly backoff: { min: number; max: number };
  private readonly sleep: (ms: number, signal: AbortSignal) => Promise<void>;
  private readonly random: () => number;

  constructor(
    private readonly transport: MirrorTransport,
    opts: MirrorSyncOptions = {},
  ) {
    this.autoRefetch = opts.autoRefetch ?? true;
    this.via = opts.via;
    this.backoff = opts.backoff ?? { min: 500, max: 30_000 };
    this.sleep = opts.sleep ?? abortableSleep;
    this.random = opts.random ?? Math.random;
    this.offs = [transport.onSessionChange(() => this.reset()), transport.track?.(this.cursor) ?? (() => {})];
  }

  get state(): MirrorState {
    return this.mirror;
  }

  /** Changes on every session change, lock and stop: anything a window holds for the old value (a challenge, a decision in flight) is void. */
  get generation(): number {
    return this.session;
  }

  /** The session's client for live actions (decisions), only while the view may act. */
  actionClient(): ProtocolClient | null {
    return this.view.canAct ? this.client() : null;
  }

  /** A `426` on a request made beside the mirror (a challenge or a command) shuts the gate here too. */
  shutVersionGate(body: UpdateRequired | null): void {
    this.shutGate(body);
  }

  get view(): MirrorView {
    const c = this.cursor.state;
    const base = { updateRequired: c.updateRequired, update: c.update, error: this.error };
    if (this.locked || this.transport.locked?.()) return { ...base, status: "locked", canAct: false };
    if (!this.transport.client()) return { ...base, status: "signed_out", canAct: false };
    const status: MirrorStatus = c.updateRequired
      ? "update_required"
      : this.phase === "snapshotting"
        ? "snapshotting"
        : c.stale || this.mirror.stale
          ? "stale"
          : this.phase === "streaming"
            ? c.live
              ? "live"
              : "replaying"
            : this.phase;
    return { ...base, status, canAct: status === "live" && this.cursor.canAct() };
  }

  /** Called with the new state on every change, and once when the mirror is emptied. */
  subscribe(fn: (state: MirrorState, view: MirrorView) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  /**
   * Called with each commit the mirror applied, after the swap and before `subscribe`'s
   * listeners, so a window can match the commit's `commandId` with a command it sent (W7).
   */
  onCommit(fn: (commit: Envelope, state: MirrorState) => void): () => void {
    this.commitListeners.add(fn);
    return () => this.commitListeners.delete(fn);
  }

  /**
   * Called whenever the mirror is emptied (lock, sign-out, switch, a foreign snapshot,
   * dispose), before any `subscribe` listener hears of it: what a window keeps beside the
   * mirror (unsent text, pending commands) must go with it.
   */
  onClear(fn: () => void): () => void {
    this.clearListeners.add(fn);
    return () => this.clearListeners.delete(fn);
  }

  /** The session's client for commands and lookups, or null while locked, signed out or disposed. */
  commandClient(): ProtocolClient | null {
    return this.client();
  }

  /** A command or lookup answered `426`: the same gate (Q21) as any request of the mirror's own. */
  commandUpdateRequired(body: UpdateRequired | null): void {
    if (this.disposed || !this.client()) return;
    this.shutGate(body);
  }

  /** Runs the loop: snapshot, stream, reconnect, resnapshot; restarted on every new session. */
  start(): void {
    if (this.disposed) return;
    this.running = true;
    this.kick();
  }

  /** Stops the loop and closes the stream; the mirror stays, read-only. */
  stop(): void {
    this.running = false;
    this.retire();
    this.phase = "idle";
    this.emit();
  }

  dispose(): void {
    if (this.disposed) return;
    this.stop();
    this.disposed = true;
    for (const off of this.offs) off();
    this.clear();
    this.listeners.clear();
    this.commitListeners.clear();
    this.clearListeners.clear();
  }

  /** The app locked (Windows Hello, an idle timeout): nothing of the session stays on screen. */
  lock(): void {
    if (this.locked) return;
    this.locked = true;
    this.reset();
  }

  unlock(): void {
    if (!this.locked) return;
    this.locked = false;
    this.emit();
    this.kick();
  }

  /** `GET /api/v1/snapshot`, replacing the mirror and the cursor together. */
  async takeSnapshot(): Promise<SnapshotOutcome> {
    const client = this.client();
    if (!client) return "no_session";
    const session = this.session;
    this.closeStream();
    this.phase = "snapshotting";
    this.emit();
    let res: Awaited<ReturnType<ProtocolClient["snapshot"]>>;
    try {
      res = await client.snapshot(this.controller.signal);
    } catch (e) {
      return this.failed(session, why(e));
    }
    if (session !== this.session) return "superseded";
    this.phase = "idle";
    switch (res.kind) {
      case "ok": {
        let next: MirrorState;
        try {
          next = mirrorFromSnapshot(res.body, this.mirror.scope);
        } catch (e) {
          if (!(e instanceof MirrorError)) throw e;
          if (this.mirror.scope && res.body.scope && (res.body.scope.serverId !== this.mirror.scope.serverId || res.body.scope.accountId !== this.mirror.scope.accountId)) {
            // Another partition without a session change: trust neither.
            this.clear();
            this.error = e.message;
            this.emit();
            return "foreign";
          }
          return this.failed(session, e.message);
        }
        this.cursor.snapshot(res.body);
        this.mirror = next;
        this.rebuilt++;
        this.error = null;
        this.emit();
        return "ok";
      }
      case "update_required":
        this.shutGate(res.body);
        return "update_required";
      case "unauthorized":
        this.clear();
        this.emit();
        return "unauthorized";
      default:
        return this.failed(session, res.kind === "error" ? `snapshot answered ${res.status}` : `snapshot: ${res.kind}`);
    }
  }

  /** Opens the stream after the mirror's cursor. Only a mirror the cursor agrees with may resume. */
  async openStream(opts: { via?: "header" | "query" } = {}): Promise<Opened> {
    const client = this.client();
    if (!client) return { opened: false, reason: "no_session" };
    const from = this.cursor.resumeFrom();
    if (from === null || this.mirror.stale || from !== this.mirror.cursor) return { opened: false, reason: this.cursor.state.updateRequired ? "update_required" : "resnapshot" };
    const session = this.session;
    this.closeStream();
    let res: Result<EventStream>;
    try {
      res = await this.transport.events(client, { cursor: from, via: opts.via ?? this.via, signal: this.controller.signal });
    } catch (e) {
      if (session !== this.session) return { opened: false, reason: "superseded" };
      this.error = why(e);
      this.emit();
      return { opened: false, reason: "error" };
    }
    if (session !== this.session) {
      if (res.kind === "ok") res.body.close();
      return { opened: false, reason: "superseded" };
    }
    if (res.kind !== "ok") {
      switch (res.kind) {
        case "resnapshot_required":
          this.invalidate();
          return { opened: false, reason: "resnapshot" };
        case "update_required":
          this.shutGate(res.body);
          return { opened: false, reason: "update_required" };
        case "unauthorized":
          return { opened: false, reason: "unauthorized" };
        default:
          this.error = res.kind === "error" ? `events answered ${res.status}` : `events: ${res.kind}`;
          this.emit();
          return { opened: false, reason: "error" };
      }
    }
    this.stream = res.body;
    this.wentLive = false;
    this.progressed = false;
    this.phase = "streaming";
    this.error = null;
    const done = this.follow(res.body, session);
    this.emit();
    if (this.autoRefetch) for (const p of this.mirror.previews.values()) if (p.broken) void this.healReply(p.replyId);
    return { opened: true, done };
  }

  closeStream(): void {
    const s = this.stream;
    this.stream = null;
    s?.close();
  }

  /** `GET /api/v1/replies/{id}`: the whole prefix, after a hole in its deltas. */
  async refetchReply(replyId: string): Promise<FetchOutcome> {
    if (this.refetching.has(replyId)) return "ignored";
    const session = this.session;
    this.refetching.add(replyId);
    let outcome: FetchOutcome = "error";
    try {
      outcome = (await this.fetchReply(replyId, session))[0];
      return outcome;
    } finally {
      if (session === this.session) {
        this.refetching.delete(replyId);
        // A hole on the rebuilt mirror couldn't start its own refetch while this one was out.
        if (outcome === "superseded" && this.autoRefetch && this.mirror.previews.get(replyId)?.broken) void this.healReply(replyId);
      }
    }
  }

  /**
   * The next page of older messages for a thread, from the token the mirror holds for it. A
   * `410 page_expired` freezes the mirror, so the loop's fresh snapshot restarts paging.
   */
  async loadOlder(threadId: string): Promise<FetchOutcome> {
    const client = this.client();
    if (!client) return "no_session";
    const token = this.mirror.history.get(threadId);
    if (token === undefined) return "none";
    const session = this.session;
    try {
      const res = await client.history(token, this.controller.signal);
      if (session !== this.session) return "superseded";
      if (res.kind === "update_required") return this.shutGate(res.body);
      if (res.kind === "resnapshot_required" || (res.kind === "error" && res.status === 410)) {
        // The token's cut expired: only a fresh snapshot's token pages again.
        if (this.mirror.history.get(threadId) === token) this.invalidate();
        return "expired";
      }
      if (res.kind === "unauthorized") return "unauthorized";
      if (res.kind !== "ok") return "error";
      const [next, outcome] = mergeHistory(this.mirror, token, res.body);
      this.mirror = next;
      if (outcome === "merged") this.emit();
      return outcome === "merged" ? "applied" : "ignored";
    } catch (e) {
      if (session !== this.session) return "superseded";
      this.error = why(e);
      return "error";
    }
  }

  /** `GET /api/v1/capabilities`; an answer older than what's held is ignored (Q20). */
  async refreshCapabilities(): Promise<FetchOutcome> {
    const client = this.client();
    if (!client) return "no_session";
    const session = this.session;
    try {
      const res = await client.capabilities(this.controller.signal);
      if (session !== this.session) return "superseded";
      if (res.kind === "update_required") return this.shutGate(res.body);
      if (res.kind === "unauthorized") return "unauthorized";
      if (res.kind !== "ok") return "error";
      const next = applyCapabilities(this.mirror, res.body);
      if (next === this.mirror) return "ignored";
      this.mirror = next;
      this.emit();
      return "applied";
    } catch (e) {
      if (session !== this.session) return "superseded";
      this.error = why(e);
      return "error";
    }
  }

  /** The cursor can't resume (a `410`, a refused page): freeze until a fresh snapshot. */
  invalidate(): void {
    this.cursor.resnapshot();
    this.mirror = markStale(this.mirror);
    this.closeStream();
    this.emit();
  }

  private client(): ProtocolClient | null {
    return this.locked || this.disposed ? null : this.transport.client();
  }

  /** `transient` is a dropped request or a busy Server (`502` to `504`), worth asking again. */
  private async fetchReply(replyId: string, session: number): Promise<[FetchOutcome, transient: boolean]> {
    const client = this.client();
    if (!client) return ["no_session", false];
    const rebuilt = this.rebuilt;
    try {
      const res = await client.reply(replyId, this.controller.signal);
      if (session !== this.session || rebuilt !== this.rebuilt) return ["superseded", false];
      if (res.kind === "update_required") return [this.shutGate(res.body), false];
      if (res.kind === "unauthorized") return ["unauthorized", false];
      if (res.kind !== "ok") {
        this.error = `reply answered ${res.status}`;
        return ["error", res.kind === "error" && res.status >= 502 && res.status <= 504];
      }
      const next = applyReplyState(this.mirror, res.body);
      if (next === this.mirror) return ["ignored", false];
      this.mirror = next;
      this.emit();
      return ["applied", false];
    } catch (e) {
      if (session !== this.session) return ["superseded", false];
      this.error = why(e);
      return ["error", true];
    }
  }

  /**
   * The automatic refetch: asks again after a transient failure, or when deltas held during the
   * fetch still leave a hole past the prefix it got, while the reply stays broken. An answer
   * dropped because a snapshot rebuilt the mirror mid-fetch is asked again at once if the rebuilt
   * mirror's preview has broken meanwhile: its own hole couldn't start a refetch while this was out.
   */
  private async healReply(replyId: string): Promise<void> {
    if (this.refetching.has(replyId)) return;
    const session = this.session;
    this.refetching.add(replyId);
    try {
      for (let attempt = 0; ; attempt++) {
        const [outcome, transient] = await this.fetchReply(replyId, session);
        if (outcome === "superseded") {
          if (session !== this.session || !this.mirror.previews.get(replyId)?.broken) return;
          attempt--;
          continue;
        }
        const again = transient || (outcome === "applied" && this.mirror.previews.get(replyId)?.broken === true);
        if (!again || attempt >= REFETCH_RETRIES) return;
        await this.sleep(this.delay(attempt), this.controller.signal);
        if (session !== this.session || !this.mirror.previews.get(replyId)?.broken) return;
      }
    } finally {
      if (session === this.session) this.refetching.delete(replyId);
    }
  }

  /** Q21: what's held stays readable, and nothing applies, here or on the stream, until the versions match. */
  private shutGate(body: UpdateRequired | null): "update_required" {
    this.cursor.updateRequired(body);
    this.mirror = markStale(this.mirror);
    this.closeStream();
    this.emit();
    return "update_required";
  }

  /** Ends everything in flight: requests, the stream, refetches and the loop that started them. */
  private retire(): void {
    this.session++;
    this.controller.abort();
    this.controller = new AbortController();
    this.closeStream();
    this.refetching.clear();
    this.loop = null;
  }

  private failed(session: number, error: string): "error" | "superseded" {
    if (session !== this.session) return "superseded";
    this.phase = "idle";
    this.error = error;
    this.emit();
    return "error";
  }

  private async follow(stream: EventStream, session: number): Promise<StreamEnd | "superseded"> {
    let end: StreamEnd;
    try {
      end = await follow(stream, this.cursor, {
        onRecord: (record, verdict) => this.onRecord(record, verdict, session),
        onMalformed: (reason) => {
          if (session === this.session) this.error = reason;
        },
      });
    } catch (e) {
      if (session !== this.session) return "superseded";
      this.error = why(e);
      end = "resnapshot";
    }
    if (this.stream === stream) this.stream = null;
    if (session !== this.session) return "superseded";
    if (end === "resnapshot" || end === "update_required") this.mirror = markStale(this.mirror);
    this.phase = "idle";
    this.emit();
    return end;
  }

  private onRecord(record: SseRecord, verdict: Verdict, session: number): void {
    if (session !== this.session) return;
    switch (record.event) {
      case "commit":
        if (verdict === "apply") {
          const [next, outcome] = applyCommit(this.mirror, record);
          // The cursor moved; a mirror that didn't is out of step and must be rebuilt.
          if (outcome !== "applied") throw new MirrorError(`commit ${record.data.seq} didn't follow the mirror`);
          this.mirror = next;
          this.progressed = true;
          for (const fn of [...this.commitListeners]) fn(record.data, next);
        }
        break;
      case "delta":
        if (verdict === "apply") {
          const [next, outcome] = applyDelta(this.mirror, record.data);
          this.mirror = next;
          if (outcome === "broken" && this.autoRefetch) void this.healReply(record.data.replyId);
        }
        break;
      case "caught_up":
        if (verdict === "apply") this.wentLive = this.progressed = true;
        break;
      case "reset":
      case "update_required":
        this.mirror = markStale(this.mirror);
        break;
    }
    if (verdict === "resnapshot") this.mirror = markStale(this.mirror);
    this.emit();
  }

  private kick(): void {
    if (!this.running || this.locked || this.disposed || this.loop) return;
    const session = this.session;
    const p: Promise<void> = this.run(session).finally(() => {
      if (this.loop === p) this.loop = null;
    });
    this.loop = p;
  }

  private delay(failures: number): number {
    const { min, max } = this.backoff;
    const base = Math.min(max, min * 2 ** Math.min(failures, 16));
    return Math.round(base / 2 + (base / 2) * this.random());
  }

  private async pause(failures: number, session: number): Promise<boolean> {
    this.phase = "reconnecting";
    this.emit();
    await this.sleep(this.delay(failures), this.controller.signal);
    return this.running && !this.locked && session === this.session;
  }

  private async run(session: number): Promise<void> {
    let failures = 0;
    // Rebuilds in a row with no stream progress between them: the first is immediate, the rest back off.
    let rebuilds = 0;
    const current = () => this.running && !this.locked && !this.disposed && session === this.session;
    const rebuild = async () => rebuilds++ === 0 || (await this.pause(rebuilds - 2, session));
    while (current()) {
      if (this.cursor.state.updateRequired) return;
      if (this.cursor.resumeFrom() === null || this.mirror.stale) {
        const s = await this.takeSnapshot();
        if (!current()) return;
        if (s === "ok") failures = 0;
        else if (s === "error") {
          if (!(await this.pause(failures++, session))) return;
          continue;
        } else return;
      }
      const o = await this.openStream();
      if (!current()) return;
      if (!o.opened) {
        if (o.reason === "resnapshot") {
          if (!(await rebuild())) return;
          continue;
        }
        if (o.reason !== "error") return;
        if (!(await this.pause(failures++, session))) return;
        continue;
      }
      const end = await o.done;
      if (end === "superseded" || !current()) return;
      // A side request can shut the gate or expire the cursor and close the stream under it.
      if (end === "update_required" || this.cursor.state.updateRequired) return;
      if (this.progressed) rebuilds = 0;
      if (end === "resnapshot" || this.mirror.stale) {
        if (!(await rebuild())) return;
        continue;
      }
      if (this.wentLive) failures = 0;
      if (!(await this.pause(failures++, session))) return;
    }
  }

  private reset(): void {
    this.retire();
    this.clear();
    this.emit();
    this.kick();
  }

  private clear(): void {
    this.cursor.signOut();
    this.mirror = emptyMirror();
    this.rebuilt++;
    this.phase = "idle";
    this.error = null;
    this.refetching.clear();
    for (const fn of [...this.clearListeners]) fn();
  }

  private emit(): void {
    const state = this.mirror;
    const view = this.view;
    for (const l of [...this.listeners]) l(state, view);
  }
}
