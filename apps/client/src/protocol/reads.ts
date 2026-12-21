// Read Markers from a window (ADR 0386): when a thread is on screen in the foreground, the
// window reads through the furthest committed message it shows (R9). It never asks for a
// marker the mirror, or a read botd already took, covers, so nothing it sends can look like a
// move back; botd takes the maximum anyway. Unread counts are never guessed here: they arrive
// as `unread.updated` in the same ordered stream, so every tab and device shows the same.
import type { ComposerContext } from "./composer";
import { backoffDelay, submitCommand } from "./commands";
import { compareCounters } from "./decode";
import { threadMessages, type MirrorState } from "./mirror";

interface Target {
  messageId: string;
  seq: string;
}

interface ThreadReads {
  /** The furthest message viewed and not yet sent. */
  want?: Target;
  /** The read out (or waiting to go out again, with the same ID and body, after failing in transit). */
  out?: Target & { commandId: string };
  busy: boolean;
  /** The furthest read botd took (or answered as covered), before the stream shows it. */
  acked?: string;
}

export interface ReadContext extends ComposerContext {
  /** Whether the window is in the foreground: a read only counts when the person could see it. */
  foreground(): boolean;
}

export class ReadTracker {
  private readonly threads = new Map<string, ThreadReads>();
  private readonly listeners = new Set<() => void>();
  /** The mirror swaps these on every change, so a new one means `marker()` or `unread()` may answer otherwise. */
  private seenMarkers: MirrorState["readMarkers"];
  private seenUnread: MirrorState["unread"];

  constructor(private readonly ctx: ReadContext) {
    this.seenMarkers = ctx.sync.state.readMarkers;
    this.seenUnread = ctx.sync.state.unread;
  }

  /**
   * The thread is on screen through `messageId` (by default its newest committed message).
   * Returns true when that moves the marker on and a read is under way.
   */
  viewed(threadId: string, messageId?: string): boolean {
    const state = this.ctx.sync.state;
    if (!state.scope || state.stale || !this.ctx.foreground()) return false;
    const list = threadMessages(state, threadId);
    const m = messageId === undefined ? list.at(-1) : list.find((x) => x.id === messageId);
    if (!m) return false;
    const t = this.thread(threadId);
    if (this.covered(state, threadId, t, m.seq)) return false;
    if (t.want && compareCounters(t.want.seq, m.seq) >= 0) return false;
    t.want = { messageId: m.id, seq: m.seq };
    void this.pump(threadId);
    return true;
  }

  /** The furthest sequence read in the thread: the mirror's marker, or a read botd took that the stream hasn't shown yet. */
  marker(threadId: string): string | null {
    const held = this.ctx.sync.state.readMarkers.get(threadId)?.seq ?? null;
    const acked = this.threads.get(threadId)?.acked ?? null;
    if (held === null) return acked;
    if (acked === null) return held;
    return compareCounters(acked, held) > 0 ? acked : held;
  }

  /** The Server's unread count for a thread, or the Account's total. */
  unread(threadId?: string): number {
    const u = this.ctx.sync.state.unread;
    if (threadId === undefined) return u.total;
    return u.threads.find((t) => t.threadId === threadId)?.count ?? 0;
  }

  /** Whether a read is waiting or out for the thread. */
  pending(threadId: string): boolean {
    const t = this.threads.get(threadId);
    return !!t && (t.want !== undefined || t.out !== undefined);
  }

  subscribe(fn: () => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  /** Every mirror change: drop what the stream now shows, and tell listeners when a marker, a count or a pending read changed. */
  reconcile(state: MirrorState): void {
    let changed = state.readMarkers !== this.seenMarkers || state.unread !== this.seenUnread;
    this.seenMarkers = state.readMarkers;
    this.seenUnread = state.unread;
    if (state.scope) {
      for (const [threadId, t] of this.threads) {
        const held = state.readMarkers.get(threadId)?.seq;
        if (held !== undefined && t.acked !== undefined && compareCounters(held, t.acked) >= 0) t.acked = undefined;
        if (t.want && this.covered(state, threadId, t, t.want.seq)) {
          t.want = undefined;
          changed = true;
        }
      }
    }
    if (changed) this.emit();
  }

  /** Connected again: send what waited, the same command for a read that failed in transit. */
  resume(): void {
    for (const threadId of this.threads.keys()) void this.pump(threadId);
  }

  reset(): void {
    this.threads.clear();
    this.emit();
  }

  private thread(threadId: string): ThreadReads {
    let t = this.threads.get(threadId);
    if (!t) this.threads.set(threadId, (t = { busy: false }));
    return t;
  }

  private covered(state: MirrorState, threadId: string, t: ThreadReads, seq: string): boolean {
    const held = state.readMarkers.get(threadId)?.seq;
    if (held !== undefined && compareCounters(held, seq) >= 0) return true;
    if (t.acked !== undefined && compareCounters(t.acked, seq) >= 0) return true;
    return t.out !== undefined && compareCounters(t.out.seq, seq) >= 0;
  }

  private async pump(threadId: string): Promise<void> {
    const t = this.threads.get(threadId);
    if (!t || t.busy) return;
    const state = this.ctx.sync.state;
    if (t.want && t.out && compareCounters(t.want.seq, t.out.seq) > 0) t.out = undefined;
    if (!t.out && t.want) {
      const want = t.want;
      t.want = undefined;
      if (this.covered(state, threadId, t, want.seq)) return;
      t.out = { ...want, commandId: this.ctx.newCommandId() };
    }
    const out = t.out;
    if (!out) return;
    const client = this.ctx.sync.commandClient();
    if (!client || this.ctx.sync.view.updateRequired) return;
    const gen = this.ctx.generation();
    t.busy = true;
    this.emit();
    const res = await submitCommand(client, { commandId: out.commandId, kind: "read.advance", threadId, messageId: out.messageId, seq: out.seq }, this.ctx.signal(), this.ctx.policy);
    if (gen !== this.ctx.generation() || this.threads.get(threadId) !== t) return;
    t.busy = false;
    if (res.kind === "unreachable") {
      // Kept as it is: sent again with the same ID on reconnect, or after a backoff.
      this.ctx.timers.set(() => {
        if (gen === this.ctx.generation()) void this.pump(threadId);
      }, backoffDelay(this.ctx.policy, this.ctx.policy.retries));
      this.emit();
      return;
    }
    t.out = undefined;
    if (res.kind === "update_required") this.ctx.sync.commandUpdateRequired(res.body);
    if (res.kind === "committed" || res.kind === "pending") {
      if (t.acked === undefined || compareCounters(out.seq, t.acked) > 0) t.acked = out.seq;
    }
    // A refusal (422: no such message at that sequence any more) or another outcome: nothing to retry.
    this.emit();
    if (t.want) void this.pump(threadId);
  }

  private emit(): void {
    for (const fn of [...this.listeners]) fn();
  }
}
