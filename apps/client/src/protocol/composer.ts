// One thread's composer on Windows and the web (ADR 0386): the text being typed, kept in step
// with the Account's server-side Draft (R8) through the mirror (W6), and the messages sent from
// it (R7). Saves are debounced and name the revision the text is based on; a newer revision
// from another tab or device is followed while this window has nothing unsaved, and becomes an
// explicit conflict when it has: neither text is ever overwritten silently. A send carries a
// command ID kept before the first request; it shows as outgoing until the mirror holds its
// message, so a retry or a reconnect never shows or sends it twice.
import type { RetryPolicy } from "./commands";
import { lookupCommand, submitCommand, backoffDelay, type CommandOutcome, type LookupOutcome } from "./commands";
import { compareCounters } from "./decode";
import type { MirrorState } from "./mirror";
import type { MirrorSync, MirrorView } from "./mirrorSync";
import type { CommandRejection, Draft, Envelope } from "./schema";

/** The contract's `maxLength` for a Draft or a message, counted in code points. */
export const MAX_TEXT = 100_000;

export interface Timers {
  set(fn: () => void, ms: number): unknown;
  clear(handle: unknown): void;
  now(): number;
}

/** What every composer of one window shares: the mirror, its session's generation and signal, and the knobs. */
export interface ComposerContext {
  readonly sync: MirrorSync;
  generation(): number;
  signal(): AbortSignal;
  readonly policy: RetryPolicy;
  newCommandId(): string;
  readonly timers: Timers;
  readonly debounceMs: number;
  readonly maxWaitMs: number;
}

export interface DraftConflict {
  /** The Server's newest revision, written by another tab or device, or consumed by its send. */
  theirs: Draft;
}

export type SendState =
  /** Sent, no answer yet. */
  | "sending"
  /** Committed (`200`) or accepted (`202`); shown until the mirror holds the message. */
  | "accepted"
  /** Every attempt failed in transit (or a 426 cut it off); looked up by its ID after a backoff and on reconnect. */
  | "unknown"
  /** Not sent: its text is back in the composer, or kept here to restore. */
  | "failed";

export type SendFailure = "conflict" | "refused" | "offline" | "update_required" | "signed_out";

export interface OutgoingMessage {
  readonly commandId: string;
  readonly threadId: string;
  readonly draftRev: string;
  readonly text: string;
  readonly state: SendState;
  readonly messageId?: string;
  readonly failure?: SendFailure;
}

interface Outgoing {
  commandId: string;
  threadId: string;
  draftRev: string;
  text: string;
  state: SendState;
  messageId?: string;
  failure?: SendFailure;
  /** The base text before the send cleared the composer, for a send that never landed. */
  baseText: string;
  resolving: boolean;
  lookups: number;
  /** The next lookup, armed after a `202`, a send lost in transit or a lookup that failed. */
  timer: unknown;
}

export type ComposerStatus =
  /** No snapshot yet: the Server's revision isn't known. */
  | "loading"
  /** The text is the Server's revision. */
  | "synced"
  /** Typed, waiting for the debounce. */
  | "unsaved"
  | "saving"
  /** A save failed in transit and waits to be sent again with the same ID. */
  | "offline"
  | "conflict"
  /** Q21: versions differ; the text stays here and nothing is sent. */
  | "frozen"
  /** botd refused the save; it is tried again after the next edit. */
  | "error";

export interface ComposerView {
  readonly threadId: string;
  readonly text: string;
  /** The Server revision this text is based on; null before the first snapshot. */
  readonly rev: string | null;
  readonly status: ComposerStatus;
  readonly conflict: DraftConflict | null;
  /** Sends whose message the mirror doesn't hold yet, oldest first. */
  readonly outgoing: readonly OutgoingMessage[];
  readonly canSend: boolean;
  readonly tooLong: boolean;
}

export type SendResult =
  | { ok: true; message: OutgoingMessage }
  | { ok: false; reason: "empty" | "too_long" | "not_connected" | "conflict" | "busy" | "frozen" | "loading" };

interface SaveIntent {
  commandId: string;
  baseRev: string;
  text: string;
  inFlight: boolean;
  failures: number;
}

function codePoints(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) i++;
    }
    n++;
  }
  return n;
}

const EMPTY_DRAFT = (threadId: string): Draft => ({ threadId, rev: "0", text: "" });

export class DraftComposer {
  private text = "";
  private base: { rev: string; text: string } | null = null;
  private save: SaveIntent | null = null;
  private saveDone: Promise<void> | null = null;
  private timer: unknown = null;
  private retryTimer: unknown = null;
  private dirtySince: number | null = null;
  private conflict: DraftConflict | null = null;
  private refused = false;
  private outbox: Outgoing[] = [];
  /** The `draftRev` of a send whose consumption the mirror hasn't shown yet: no save may race it. */
  private consuming: string | null = null;
  /** Sends that looked lost and whose text went back into the composer, by command ID. */
  private readonly restored = new Map<string, string>();
  private cached: ComposerView | null = null;
  private readonly listeners = new Set<(view: ComposerView) => void>();

  constructor(
    readonly threadId: string,
    private readonly ctx: ComposerContext,
  ) {
    this.reconcile(ctx.sync.state);
  }

  get view(): ComposerView {
    if (this.cached) return this.cached;
    const tooLong = codePoints(this.text) > MAX_TEXT;
    this.cached = {
      threadId: this.threadId,
      text: this.text,
      rev: this.base?.rev ?? null,
      status: this.status(),
      conflict: this.conflict,
      outgoing: this.outbox.map((o) => this.publicOf(o)),
      canSend: this.blocked(this.ctx.sync.view) === null && this.text.trim() !== "" && !tooLong,
      tooLong,
    };
    return this.cached;
  }

  subscribe(fn: (view: ComposerView) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  /** The person typed. Saved after a pause in typing, or at the latest after `maxWaitMs`. */
  setText(text: string): void {
    if (text === this.text) return;
    this.text = text;
    this.refused = false;
    this.schedule(true);
    this.emit();
  }

  /** Saves now what is typed, after any save already out. */
  async flush(): Promise<void> {
    this.cancelTimer();
    while (this.saveDone) await this.saveDone;
    if (!this.canSave() || this.text === this.base!.text) return;
    this.startSave();
    await this.saveDone;
  }

  /**
   * Sends what is typed as a message over the revision it is based on (R8 consumes that
   * revision in the same commit). Only while the stream is connected: an offline send stays
   * editable text that needs a fresh Send (ADR 0354). Resolves once botd answered or every
   * attempt failed; the message itself arrives through the mirror.
   */
  async send(): Promise<SendResult> {
    this.cancelTimer();
    while (this.saveDone) await this.saveDone;
    const gen = this.ctx.generation();
    const why = this.blocked(this.ctx.sync.view);
    if (why) return { ok: false, reason: why };
    const text = this.text;
    if (text.trim() === "") return { ok: false, reason: "empty" };
    if (codePoints(text) > MAX_TEXT) return { ok: false, reason: "too_long" };
    const client = this.ctx.sync.commandClient();
    if (!client) return { ok: false, reason: "not_connected" };
    const base = this.base!;
    const o: Outgoing = {
      commandId: this.ctx.newCommandId(),
      threadId: this.threadId,
      draftRev: base.rev,
      text,
      state: "sending",
      baseText: base.text,
      resolving: false,
      lookups: 0,
      timer: null,
    };
    // The ID is kept before the first request, and the composer is clean at empty: what is
    // typed from here on is a new Draft, saved once the send's revision is consumed.
    this.outbox.push(o);
    this.consuming = base.rev;
    this.base = { rev: base.rev, text: "" };
    this.text = "";
    this.dirtySince = null;
    this.emit();
    const out = await submitCommand(client, { commandId: o.commandId, kind: "message.send", threadId: this.threadId, draftRev: o.draftRev, text }, this.ctx.signal(), this.ctx.policy);
    if (gen !== this.ctx.generation()) return { ok: false, reason: "not_connected" };
    this.settleSend(o, out);
    this.reconcile(this.ctx.sync.state);
    this.schedule();
    this.emit();
    return { ok: true, message: this.publicOf(o) };
  }

  /** Keeps this window's text over the conflicting revision: saved over it, never merged by guess. */
  async keepMine(): Promise<void> {
    const c = this.conflict;
    if (!c) return;
    this.base = { rev: c.theirs.rev, text: c.theirs.text };
    this.conflict = null;
    this.emit();
    await this.flush();
  }

  /** Takes the other revision and drops this window's text. */
  takeTheirs(): void {
    const c = this.conflict;
    if (!c) return;
    this.base = { rev: c.theirs.rev, text: c.theirs.text };
    this.text = c.theirs.text;
    this.conflict = null;
    this.cancelTimer();
    this.emit();
  }

  /** Clears the Draft here and on the Server, over the newest revision this window knows. */
  async discard(): Promise<void> {
    if (this.conflict) this.base = { rev: this.conflict.theirs.rev, text: this.conflict.theirs.text };
    this.conflict = null;
    this.text = "";
    this.refused = false;
    this.emit();
    await this.flush();
  }

  /** Puts a failed send's text back into the composer, after anything typed since. */
  restore(commandId: string): void {
    const i = this.outbox.findIndex((o) => o.commandId === commandId && o.state === "failed");
    if (i < 0) return;
    const [o] = this.outbox.splice(i, 1);
    this.text = this.text === "" ? o.text : `${this.text}\n\n${o.text}`;
    this.schedule();
    this.emit();
  }

  /** Forgets a failed send. */
  dismiss(commandId: string): void {
    const i = this.outbox.findIndex((o) => o.commandId === commandId && o.state === "failed");
    if (i < 0) return;
    this.outbox.splice(i, 1);
    this.emit();
  }

  // ---- Called by the window's chat (chat.ts) ----

  /** Every mirror change: follow, adopt or flag the Server's revision, and drop sends the mirror now holds. */
  reconcile(state: MirrorState): void {
    if (!state.scope) return;
    const before = this.cached;
    const server = state.drafts.get(this.threadId) ?? EMPTY_DRAFT(this.threadId);
    if (this.consuming !== null && compareCounters(server.rev, this.consuming) > 0) this.consuming = null;
    if (!this.base) {
      // First sight of the Server's Draft. Text typed before it is kept only where it can't clobber.
      if (this.text === "" || this.text === server.text || server.text === "") {
        this.base = { rev: server.rev, text: server.text };
        if (this.text === "") this.text = server.text;
      } else {
        this.base = { rev: server.rev, text: server.text };
        this.conflict = { theirs: server };
      }
    } else if (this.conflict) {
      if (compareCounters(server.rev, this.conflict.theirs.rev) > 0) this.conflict = { theirs: server };
      if (this.conflict.theirs.text === this.text) {
        this.base = { rev: this.conflict.theirs.rev, text: this.conflict.theirs.text };
        this.conflict = null;
      }
    } else if (compareCounters(server.rev, this.base.rev) > 0) {
      const ours =
        server.text === this.text ||
        (this.save !== null && server.text === this.save.text) ||
        (server.sent !== undefined && this.outbox.some((o) => o.draftRev === server.sent!.rev && o.state !== "failed"));
      if (ours) {
        this.base = { rev: server.rev, text: server.text };
      } else if (this.text === this.base.text) {
        // Nothing unsaved here: follow the other tab or device.
        this.base = { rev: server.rev, text: server.text };
        this.text = server.text;
        this.cancelTimer();
      } else {
        this.conflict = { theirs: server };
        this.cancelTimer();
      }
    }
    // Only now: a send's entry tells its own consumed revision apart from another window's.
    this.deliver(state);
    this.cached = null;
    this.schedule();
    if (!before || !sameView(before, this.view)) this.emit();
  }

  /** A commit the mirror applied: one of this composer's sends, by its command ID. */
  noteCommit(commit: Envelope): void {
    if (!commit.commandId) return;
    const restored = this.restored.get(commit.commandId);
    if (restored !== undefined) {
      // A send botd had no record of when looked up, committed after all: its text, put back
      // into the composer, was sent, so it leaves again rather than be sent twice.
      this.restored.delete(commit.commandId);
      if (this.text === restored) {
        this.text = "";
        this.cancelTimer();
      }
      return;
    }
    const o = this.outbox.find((x) => x.commandId === commit.commandId);
    if (!o) return;
    for (const ch of commit.changes) {
      if (ch.kind === "message.created" && ch.message.threadId === this.threadId && ch.message.role === "user") {
        this.landed(o, ch.message.id);
        return;
      }
    }
  }

  /** The stream is connected again: send a save that failed in transit, and resolve sends whose answer was lost. */
  resume(): void {
    if (this.save && !this.save.inFlight && !this.saveDone) this.retrySave();
    for (const o of this.outbox) if ((o.state === "unknown" || (o.state === "accepted" && !o.messageId)) && !o.resolving) void this.resolve(o);
    this.schedule();
  }

  /** The session ended, locked or switched: nothing typed or pending outlives it. */
  reset(): void {
    this.cancelTimer();
    if (this.retryTimer !== null) this.ctx.timers.clear(this.retryTimer);
    this.retryTimer = null;
    this.text = "";
    this.base = null;
    this.save = null;
    this.saveDone = null;
    this.conflict = null;
    this.refused = false;
    for (const o of this.outbox) if (o.timer !== null) this.ctx.timers.clear(o.timer);
    this.outbox = [];
    this.restored.clear();
    this.consuming = null;
    this.dirtySince = null;
    this.emit();
  }

  dispose(): void {
    this.reset();
    this.listeners.clear();
  }

  // ---- Saves ----

  private frozen(): boolean {
    return this.ctx.sync.view.updateRequired;
  }

  private canSave(): boolean {
    return (
      this.base !== null &&
      this.conflict === null &&
      this.save === null &&
      this.consuming === null &&
      !this.refused &&
      !this.frozen() &&
      codePoints(this.text) <= MAX_TEXT &&
      this.ctx.sync.commandClient() !== null
    );
  }

  private cancelTimer(): void {
    if (this.timer !== null) this.ctx.timers.clear(this.timer);
    this.timer = null;
  }

  /** Arms the save timer; only typing (`restart`) pushes a waiting save back. */
  private schedule(restart = false): void {
    if (!this.canSave() || this.saveDone || this.text === this.base!.text) {
      this.cancelTimer();
      if (this.base && this.text === this.base.text) this.dirtySince = null;
      return;
    }
    if (this.timer !== null && !restart) return;
    const now = this.ctx.timers.now();
    this.dirtySince ??= now;
    const wait = Math.max(0, Math.min(this.ctx.debounceMs, this.dirtySince + this.ctx.maxWaitMs - now));
    this.cancelTimer();
    this.timer = this.ctx.timers.set(() => {
      this.timer = null;
      void this.flush();
    }, wait);
  }

  private startSave(): void {
    this.save = { commandId: this.ctx.newCommandId(), baseRev: this.base!.rev, text: this.text, inFlight: false, failures: 0 };
    this.dirtySince = null;
    this.runSaveNow();
  }

  private retrySave(): void {
    if (this.retryTimer !== null) this.ctx.timers.clear(this.retryTimer);
    this.retryTimer = null;
    if (!this.save || this.saveDone || !this.ctx.sync.commandClient() || this.frozen()) return;
    this.runSaveNow();
  }

  private runSaveNow(): void {
    const p = this.runSave().finally(() => {
      if (this.saveDone === p) this.saveDone = null;
      this.schedule();
      this.emit();
    });
    this.saveDone = p;
  }

  private async runSave(): Promise<void> {
    const s = this.save!;
    const gen = this.ctx.generation();
    const client = this.ctx.sync.commandClient();
    if (!client) return;
    s.inFlight = true;
    this.emit();
    const out = await submitCommand(client, { commandId: s.commandId, kind: "draft.save", threadId: this.threadId, baseRev: s.baseRev, text: s.text }, this.ctx.signal(), this.ctx.policy);
    if (gen !== this.ctx.generation() || this.save !== s) return;
    s.inFlight = false;
    switch (out.kind) {
      case "committed": {
        const e = out.receipt.entity;
        if (e?.kind === "draft" && e.id === this.threadId && this.base && compareCounters(e.rev, this.base.rev) > 0 && !this.conflict) this.base = { rev: e.rev, text: s.text };
        this.save = null;
        break;
      }
      case "rejected":
        this.save = null;
        this.saveRejected(out.rejection, s.text);
        break;
      case "unreachable":
        // Kept with its ID and body: sent again on reconnect, or after a backoff.
        s.failures++;
        this.retryTimer = this.ctx.timers.set(() => this.retrySave(), backoffDelay(this.ctx.policy, s.failures + this.ctx.policy.retries));
        return;
      case "refused":
        this.save = null;
        this.refused = true;
        break;
      case "update_required":
        // Q21: the text stays here, and nothing more is sent until the versions match.
        this.save = null;
        this.ctx.sync.commandUpdateRequired(out.body);
        break;
      default:
        // pending (the stream shows the outcome), unauthorized, superseded.
        this.save = null;
    }
    this.reconcile(this.ctx.sync.state);
  }

  private saveRejected(r: CommandRejection, saved: string): void {
    if (r.code !== "revision_conflict") {
      this.refused = true;
      return;
    }
    let theirs = r.draft ?? this.ctx.sync.state.drafts.get(this.threadId);
    const held = this.ctx.sync.state.drafts.get(this.threadId);
    if (held && (!theirs || compareCounters(held.rev, theirs.rev) > 0)) theirs = held;
    if (!theirs || !this.base || compareCounters(theirs.rev, this.base.rev) <= 0) return;
    if (theirs.text === this.text || theirs.text === saved) {
      this.base = { rev: theirs.rev, text: theirs.text };
      return;
    }
    this.conflict = { theirs };
    this.cancelTimer();
  }

  // ---- Sends ----

  private blocked(view: MirrorView): Extract<SendResult, { ok: false }>["reason"] | null {
    if (!this.base) return "loading";
    if (view.updateRequired) return "frozen";
    if (this.conflict) return "conflict";
    if (this.consuming !== null || this.save !== null || this.outbox.some((o) => o.state === "sending" || o.state === "unknown")) return "busy";
    if (!((view.status === "live" || view.status === "replaying") && this.ctx.sync.commandClient())) return "not_connected";
    return null;
  }

  private settleSend(o: Outgoing, out: CommandOutcome | LookupOutcome): void {
    switch (out.kind) {
      case "committed": {
        const e = out.receipt.entity;
        if (e?.kind === "message") this.landed(o, e.id);
        else if (o.state !== "failed") o.state = "accepted";
        return;
      }
      case "pending":
        if (o.state !== "failed") o.state = "accepted";
        if (!o.messageId) this.later(o);
        return;
      case "rejected":
        if (out.rejection.code === "revision_conflict") return this.failSend(o, "conflict", out.rejection.draft);
        return this.failSend(o, "refused");
      case "unreachable":
        // It may have landed: looked up by its ID after a backoff, whether or not the stream drops.
        if (o.messageId) return;
        o.state = "unknown";
        this.later(o);
        return;
      case "unknown":
        return this.failSend(o, "offline");
      case "refused":
        return this.failSend(o, "refused");
      case "update_required":
        this.ctx.sync.commandUpdateRequired(out.body);
        return this.failSend(o, "update_required");
      case "unauthorized":
        return this.failSend(o, "signed_out");
      case "superseded":
        // Cut off by a 426 (a new session never gets here): it may have landed, so its text stays out here.
        if (o.state === "sending") o.state = "unknown";
        return;
    }
  }

  /** A send is known to have made `messageId`: shown as outgoing until the mirror holds it. */
  private landed(o: Outgoing, messageId: string): void {
    o.failure = undefined;
    o.state = "accepted";
    o.messageId = messageId;
    this.cached = null;
  }

  /** Not sent: the text goes back into an empty composer, or stays here to restore. Never resent by itself. */
  private failSend(o: Outgoing, failure: SendFailure, theirs?: Draft): void {
    if (this.consuming === o.draftRev) this.consuming = null;
    o.state = "failed";
    o.failure = failure;
    const server = this.ctx.sync.state.drafts.get(this.threadId) ?? EMPTY_DRAFT(this.threadId);
    let newest = theirs && compareCounters(theirs.rev, server.rev) > 0 ? theirs : server;
    if (compareCounters(newest.rev, o.draftRev) < 0) newest = { threadId: this.threadId, rev: o.draftRev, text: o.baseText };
    const followed = this.base !== null && this.text === this.base.text && this.text === newest.text;
    if (this.text === "" || followed) {
      this.outbox.splice(this.outbox.indexOf(o), 1);
      if (failure === "offline") this.restored.set(o.commandId, o.text);
      this.text = o.text;
      // A newer Draft from elsewhere (seen by a rejection, or followed while the send was lost)
      // is never saved over by the restored text: it is a conflict over the send's own base.
      if (newest.text !== o.text && compareCounters(newest.rev, o.draftRev) > 0) {
        this.base = { rev: o.draftRev, text: o.baseText };
        this.conflict = { theirs: newest };
      } else {
        this.base = { rev: newest.rev, text: newest.text };
      }
    } else if (this.base && compareCounters(newest.rev, this.base.rev) <= 0) {
      this.base = { rev: newest.rev, text: newest.text };
    }
    this.cached = null;
  }

  /** Looked up again after a backoff until it commits, is refused or is known never to have arrived. */
  private later(o: Outgoing): void {
    if (o.timer !== null) return;
    const gen = this.ctx.generation();
    o.timer = this.ctx.timers.set(() => {
      o.timer = null;
      if (gen === this.ctx.generation() && this.outbox.includes(o) && !o.messageId && !o.resolving && o.state !== "failed") void this.resolve(o);
    }, backoffDelay(this.ctx.policy, o.lookups));
  }

  private async resolve(o: Outgoing): Promise<void> {
    const client = this.ctx.sync.commandClient();
    if (!client || this.frozen()) return;
    if (o.timer !== null) this.ctx.timers.clear(o.timer);
    o.timer = null;
    const gen = this.ctx.generation();
    o.resolving = true;
    o.lookups++;
    let out: LookupOutcome;
    try {
      out = await lookupCommand(client, o.commandId, "message.send", this.ctx.signal());
    } finally {
      o.resolving = false;
    }
    if (gen !== this.ctx.generation() || !this.outbox.includes(o) || o.messageId) return;
    if (out.kind === "unreachable") {
      // Still unsure: ask again after a backoff, or at once on a reconnect.
      this.later(o);
      return;
    }
    this.settleSend(o, out);
    this.reconcile(this.ctx.sync.state);
    this.emit();
  }

  /** Drops sends the mirror now holds (or deleted): the mirror shows them from here on. */
  private deliver(state: MirrorState): void {
    const held = state.messages.get(this.threadId) ?? [];
    const before = this.outbox.length;
    this.outbox = this.outbox.filter((o) => !(o.messageId && (held.some((m) => m.id === o.messageId) || state.deleted.has(o.messageId))));
    if (this.outbox.length !== before) this.cached = null;
  }

  private status(): ComposerStatus {
    if (!this.base) return "loading";
    if (this.frozen()) return "frozen";
    if (this.conflict) return "conflict";
    if (this.refused) return "error";
    if (this.save?.inFlight) return "saving";
    if (this.save) return "offline";
    if (this.text !== this.base.text) return "unsaved";
    return "synced";
  }

  private publicOf(o: Outgoing): OutgoingMessage {
    return { commandId: o.commandId, threadId: o.threadId, draftRev: o.draftRev, text: o.text, state: o.state, messageId: o.messageId, failure: o.failure };
  }

  private emit(): void {
    this.cached = null;
    const view = this.view;
    for (const fn of [...this.listeners]) fn(view);
  }
}

function sameView(a: ComposerView, b: ComposerView): boolean {
  return (
    a.text === b.text &&
    a.rev === b.rev &&
    a.status === b.status &&
    a.conflict === b.conflict &&
    a.canSend === b.canSend &&
    a.outgoing.length === b.outgoing.length &&
    a.outgoing.every((o, i) => o.state === b.outgoing[i].state && o.messageId === b.outgoing[i].messageId)
  );
}
