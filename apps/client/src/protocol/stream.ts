// Typed records of `GET /api/v1/events`, the loop that reads them, and the cursor that decides
// whether each can be applied (ADR 0360 decision 3, ADR 0365).
import {
  compareCounters,
  decodeCaughtUp,
  decodeEnvelope,
  decodeReplyDelta,
  decodeResnapshotRequired,
  decodeUpdateRequired,
  PATTERNS,
  type Decoded,
} from "./decode";
import type { Cursor, Snapshot, SseRecord, UpdateRequired } from "./schema";
import { SseError, SseParser, type SseMessage } from "./sse";

function parseJson(data: string): Decoded<unknown> {
  try {
    return { ok: true, value: JSON.parse(data) };
  } catch {
    return { ok: false, reason: "data is not JSON" };
  }
}

/** One SSE message as a contract record, or why it isn't one. Only `commit` may carry an `id`. */
export function decodeRecord(m: SseMessage): Decoded<SseRecord> {
  const json = parseJson(m.data);
  if (!json.ok) return { ok: false, reason: `${m.event}: ${json.reason}` };
  const fail = (reason: string): Decoded<SseRecord> => ({ ok: false, reason: `${m.event}: ${reason}` });
  if (m.event !== "commit" && m.id !== undefined) return fail("only commit records carry an id");
  switch (m.event) {
    case "commit": {
      if (m.id === undefined || !PATTERNS.Cursor.test(m.id)) return fail("a commit needs a cursor id");
      const d = decodeEnvelope(json.value);
      return d.ok ? { ok: true, value: { event: "commit", id: m.id, data: d.value } } : fail(d.reason);
    }
    case "delta": {
      const d = decodeReplyDelta(json.value);
      return d.ok ? { ok: true, value: { event: "delta", data: d.value } } : fail(d.reason);
    }
    case "caught_up": {
      const d = decodeCaughtUp(json.value);
      return d.ok ? { ok: true, value: { event: "caught_up", data: d.value } } : fail(d.reason);
    }
    case "reset": {
      const d = decodeResnapshotRequired(json.value);
      return d.ok ? { ok: true, value: { event: "reset", data: d.value } } : fail(d.reason);
    }
    case "update_required": {
      const d = decodeUpdateRequired(json.value);
      return d.ok ? { ok: true, value: { event: "update_required", data: d.value } } : fail(d.reason);
    }
    default:
      return fail("not a protocol v1 record");
  }
}

export type StreamItem =
  | { kind: "record"; record: SseRecord }
  /** `message` is absent when the bytes didn't even make a message, such as an over-long line. */
  | { kind: "malformed"; reason: string; message?: SseMessage }
  | { kind: "heartbeat" };

export interface BodyReader {
  read(): Promise<{ done: boolean; value?: Uint8Array }>;
  cancel?(reason?: unknown): Promise<void> | void;
}

/**
 * An open event stream. `run` reads it to the end, or until `close`, and resolves "failed"
 * when a read throws (a dropped connection). Errors thrown by `onItem` propagate.
 */
export class EventStream {
  private closed = false;
  private readonly parser: SseParser;

  constructor(
    private readonly reader: BodyReader,
    resumedFrom: Cursor | null,
  ) {
    this.parser = new SseParser(resumedFrom ?? "");
  }

  async run(onItem: (item: StreamItem) => void): Promise<"ended" | "failed"> {
    try {
      while (!this.closed) {
        let next: { done: boolean; value?: Uint8Array };
        try {
          next = await this.reader.read();
        } catch {
          if (this.closed) return "ended";
          this.close();
          return "failed";
        }
        const { done, value } = next;
        if (done || this.closed) break;
        if (!value) continue;
        let items;
        try {
          items = this.parser.push(value);
        } catch (e) {
          if (!(e instanceof SseError)) throw e;
          onItem({ kind: "malformed", reason: e.message });
          this.close();
          return "ended";
        }
        for (const item of items) {
          if (this.closed) return "ended";
          if (item.kind === "comment") {
            onItem({ kind: "heartbeat" });
            continue;
          }
          const decoded = decodeRecord(item.message);
          onItem(decoded.ok ? { kind: "record", record: decoded.value } : { kind: "malformed", reason: decoded.reason, message: item.message });
          if (decoded.ok && (decoded.value.event === "reset" || decoded.value.event === "update_required")) {
            this.close();
            return "ended";
          }
        }
      }
    } finally {
      this.parser.end();
    }
    return "ended";
  }

  get isClosed(): boolean {
    return this.closed;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    void Promise.resolve(this.reader.cancel?.()).catch(() => {});
  }
}

/** What the window does with a record: apply it to the mirror, drop it, or stop and resnapshot. */
export type Verdict = "apply" | "ignore" | "resnapshot" | "update_required";

export interface CursorState {
  epoch: string | null;
  /** The applied sequence; null before a snapshot and after sign-out. */
  seq: string | null;
  /** The SSE id of the last applied commit, or the snapshot's cursor: what to resume from. */
  cursor: Cursor | null;
  /** A gap, a reset or a refused cursor: nothing applies until a fresh snapshot. */
  stale: boolean;
  /** The Protocol Versions differ (Q21): interaction is off until they match and a snapshot is taken. */
  updateRequired: boolean;
  /** What botd said about the mismatch, when it said it in a form this build can read. */
  update: UpdateRequired | null;
  connected: boolean;
  /** `caught_up` arrived on the open stream, so live actions such as decisions may run. */
  live: boolean;
}

const EMPTY: CursorState = { epoch: null, seq: null, cursor: null, stale: false, updateRequired: false, update: null, connected: false, live: false };

/**
 * One window's position in one (Server, Account) stream. It applies the contract's ordering
 * rules; the mirror (W6) applies the changes of each commit it lets through.
 */
export class StreamCursor {
  private s: CursorState = { ...EMPTY };

  get state(): Readonly<CursorState> {
    return this.s;
  }

  /** A snapshot replaces the position and clears staleness and the version flag together. */
  snapshot(snap: Snapshot): void {
    this.s = { ...EMPTY, epoch: snap.epoch, seq: snap.head, cursor: snap.cursor };
  }

  /** The cursor to resume from, or null when only a fresh snapshot will do. */
  resumeFrom(): Cursor | null {
    return this.s.stale || this.s.updateRequired ? null : this.s.cursor;
  }

  opened(): void {
    this.s = { ...this.s, connected: true, live: false };
  }

  disconnected(): void {
    this.s = { ...this.s, connected: false, live: false };
  }

  /** `410 resnapshot_required`, a `reset` record or a record the client can't read. */
  resnapshot(): void {
    this.s = { ...this.s, stale: true, connected: false, live: false };
  }

  updateRequired(body: UpdateRequired | null): void {
    this.s = { ...this.s, updateRequired: true, update: body ?? this.s.update, connected: false, live: false };
  }

  signOut(): void {
    this.s = { ...EMPTY };
  }

  canAct(): boolean {
    const s = this.s;
    return s.live && s.connected && !s.stale && !s.updateRequired;
  }

  record(r: SseRecord): Verdict {
    const s = this.s;
    switch (r.event) {
      case "commit": {
        if (s.stale) return "ignore";
        if (s.seq === null || s.epoch === null) return this.stop();
        const env = r.data;
        if (env.epoch !== s.epoch) return this.stop();
        if (compareCounters(env.seq, s.seq) <= 0) return "ignore";
        if (env.prev !== s.seq) return this.stop();
        this.s = { ...s, seq: env.seq, cursor: r.id };
        return "apply";
      }
      case "delta":
        return s.stale ? "ignore" : "apply";
      case "caught_up":
        if (s.stale) return "ignore";
        if (r.data.epoch !== s.epoch || r.data.seq !== s.seq) return this.stop();
        this.s = { ...s, live: true };
        return "apply";
      case "reset":
        return this.stop();
      case "update_required":
        this.s = { ...s, stale: true, updateRequired: true, update: r.data, connected: false, live: false };
        return "update_required";
    }
  }

  private stop(): Verdict {
    this.resnapshot();
    return "resnapshot";
  }
}

export interface FollowHandlers {
  /**
   * Every decoded record, with the cursor's verdict. Only "apply" may change the mirror. If a
   * handler throws, the stream closes, the cursor goes stale and `follow` rethrows.
   */
  onRecord?(record: SseRecord, verdict: Verdict): void;
  /** A record the client couldn't read. The stream stops and the window resnapshots. */
  onMalformed?(reason: string, message?: SseMessage): void;
  onHeartbeat?(): void;
}

/** "ended" is the Server ending the body; "failed" a read that threw, such as a dropped connection. */
export type StreamEnd = "ended" | "closed" | "failed" | "resnapshot" | "update_required";

/**
 * Reads an open stream into `cursor` until it ends. A gap, a `reset` or a record this build
 * can't read stops it and leaves the cursor stale; `update_required` shuts the version gate.
 */
export async function follow(stream: EventStream, cursor: StreamCursor, handlers: FollowHandlers = {}): Promise<StreamEnd> {
  cursor.opened();
  let end: StreamEnd = "ended";
  let thrown: { error: unknown } | null = null;
  const read = await stream.run((item) => {
    if (end !== "ended") return;
    try {
      if (item.kind === "heartbeat") return handlers.onHeartbeat?.();
      if (item.kind === "malformed") {
        cursor.resnapshot();
        end = "resnapshot";
        stream.close();
        return handlers.onMalformed?.(item.reason, item.message);
      }
      const verdict = cursor.record(item.record);
      if (verdict === "resnapshot" || verdict === "update_required") {
        end = verdict;
        stream.close();
      }
      handlers.onRecord?.(item.record, verdict);
    } catch (error) {
      // The cursor may already be past a commit the mirror never applied: only a snapshot is safe.
      thrown = { error };
      cursor.resnapshot();
      if (end === "ended") end = "resnapshot";
      stream.close();
    }
  });
  if (thrown) throw (thrown as { error: unknown }).error;
  if (read === "failed" && end === "ended") end = "failed";
  if (end === "ended" && stream.isClosed) end = "closed";
  if (end === "ended" || end === "closed" || end === "failed") cursor.disconnected();
  return end;
}
