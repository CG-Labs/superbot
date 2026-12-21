// A stand-in botd for one Account, serving any number of windows (ADR 0386): each window is a
// `Rig` (mirrorRigs.ts) on the Windows transport or the web session, and botd keeps the R7–R9
// rules the composer relies on. Drafts move by revision and a stale base is a stored
// `revision_conflict`; a send consumes the revision it names; a Read Marker only moves
// forward; every command's answer is stored under its ID, so a retry gets the same; and every
// commit reaches every open stream of the Account in order. Tests break it on purpose: a
// request lost before or after botd handled it, a Server that is down, a held stream.
import type { Timers } from "../protocol/composer";
import { type Answer, type Line, NetworkDown, type Req, type Rig } from "./mirrorRigs";

type Json = Record<string, unknown>;

const T0 = 1797724800000;
const VERSION = "1.0";

export interface Fault {
  /** Only a command of this kind; any request to `/api/v1/commands` by default. */
  kind?: string;
  /** `before`: botd never saw it. `after`: botd kept it and the answer was lost. */
  when: "before" | "after";
  /** Instead of dropping it: answer this status before handling it. */
  status?: number;
  /** After this one, every request fails until `up()`. */
  thenDown?: boolean;
}

interface Stored {
  fingerprint: string;
  kind: string;
  status: number;
  body: Json;
}

interface Window {
  rig: Rig;
  /** Each stream botd serves this window, and the sequence it has sent on it. */
  sent: Map<Line, number>;
  failed: Set<Line>;
}

export interface CsrfProblem {
  path: string;
  method: string;
  problem: string;
}

export class FakeBotd {
  readonly epoch = "ep_1";
  seq = 0;
  readonly account: string;
  private readonly log: Json[] = [];
  readonly drafts = new Map<string, Json>();
  readonly messages = new Map<string, Json[]>();
  readonly markers = new Map<string, Json>();
  private readonly receipts = new Map<string, Stored>();
  private readonly pending = new Map<string, () => void>();
  private readonly windows: Window[] = [];
  private faults: Fault[] = [];
  private stalls: { kind: string; gate: Promise<void> }[] = [];
  private nextMessage = 1;
  private waiters: (() => void)[] = [];
  private pumping = false;
  /** Every command botd got, as it parsed it, with the window that sent it (null for another device). */
  readonly commands: { from: Rig | null; body: Json }[] = [];
  /** Browser writes without exactly one valid CSRF header, or reads with one. */
  readonly csrf: CsrfProblem[] = [];
  down = false;
  /** Commits wait here, unsent, until `release()`. */
  holdStream = false;
  /** Sends answer `202` and commit on `commitPending()`. */
  sendsPending = false;
  /** This many lookups (`GET /api/v1/commands/{id}`) are lost in transit, while everything else goes through. */
  lostLookups = 0;

  constructor(opts: { account?: string; threads?: Record<string, string[]>; head?: number } = {}) {
    this.account = opts.account ?? "acct_ana";
    this.seq = opts.head ?? 0;
    for (const [threadId, texts] of Object.entries(opts.threads ?? { th_1: [] })) {
      this.messages.set(threadId, []);
      for (const text of texts) this.messages.get(threadId)!.push(this.message(threadId, String(++this.seq), "bot", text));
    }
  }

  /** Lets `rig` talk to this botd. */
  attach(rig: Rig): Rig {
    const w: Window = { rig, sent: new Map(), failed: new Set() };
    this.windows.push(w);
    rig.handle((req) => this.serve(w, req));
    return rig;
  }

  /** The sync loop's sleep: back at once while botd is up, else when it comes back. */
  readonly sleep = (_ms: number, signal: AbortSignal): Promise<void> =>
    new Promise((resolve) => {
      if (!this.down || signal.aborted) return resolve();
      this.waiters.push(resolve);
      signal.addEventListener("abort", () => resolve(), { once: true });
    });

  fail(...faults: Fault[]): void {
    this.faults.push(...faults);
  }

  /** The next command of `kind` waits, unhandled, until the returned function is called. */
  stall(kind: string): () => void {
    let go!: () => void;
    this.stalls.push({ kind, gate: new Promise<void>((r) => (go = r)) });
    return go;
  }

  /** The Server goes away: every open stream drops, every request fails. */
  goDown(): void {
    this.down = true;
    for (const w of this.windows) this.dropLines(w);
  }

  up(): void {
    this.down = false;
    const waiting = this.waiters.splice(0);
    for (const fn of waiting) fn();
  }

  /** One window's connection drops (the others keep theirs). */
  drop(rig: Rig): void {
    this.dropLines(this.windowOf(rig));
  }

  release(): void {
    this.holdStream = false;
    this.pump();
  }

  commitPending(): void {
    const all = [...this.pending.values()];
    this.pending.clear();
    for (const fn of all) fn();
  }

  // ---- What other devices, and the bots, do ----

  /** A command from another device of the Account (an iPhone): handled, never sent to it. */
  exec(body: Json): { status: number; body?: unknown } {
    return this.command(null, { protocolVersion: VERSION, ...body });
  }

  /** A bot's final message: one more unread for the Account. */
  say(threadId: string, text: string): Json {
    const m = this.message(threadId, String(this.seq + 1), "bot", text);
    this.thread(threadId).push(m);
    this.commit([{ kind: "message.created", message: m }, { kind: "unread.updated", unread: this.unread() }]);
    return m;
  }

  draft(threadId: string): Json {
    return this.drafts.get(threadId) ?? { threadId, rev: "0", text: "" };
  }

  unread(): Json {
    const threads: Json[] = [];
    let total = 0;
    for (const [threadId, list] of this.messages) {
      const marker = Number(this.markers.get(threadId)?.seq ?? -1);
      const count = list.filter((m) => m.role === "bot" && Number(m.seq) > marker).length;
      if (count) threads.push({ threadId, count });
      total += count;
    }
    return { total, threads, bots: [] };
  }

  snapshot(): Json {
    return {
      protocolVersion: VERSION,
      scope: { serverId: "srv_rig", accountId: this.account },
      epoch: this.epoch,
      head: String(this.seq),
      cursor: this.cursor(this.seq),
      generatedAt: T0 + this.seq,
      capabilities: { revision: "1", workflows: [] },
      bots: [{ id: "bot_1", name: "Planner", rev: "1" }],
      arrangement: { rev: "1", order: ["bot_1"], pins: [] },
      threads: [...this.messages.keys()].map((id) => ({ id, botId: "bot_1", title: id, rev: "1", shared: false, createdAt: T0 })),
      messages: [...this.messages.values()].flat().sort((a, b) => Number(a.seq) - Number(b.seq)),
      history: [],
      drafts: [...this.drafts.values()],
      readMarkers: [...this.markers.values()],
      unread: this.unread(),
      runs: [],
      steps: [],
      replies: [],
      cards: [],
    };
  }

  // ---- The routes ----

  private async serve(w: Window, req: Req): Promise<Answer> {
    if (this.down) throw new NetworkDown();
    if (w.rig.mode === "browser") this.checkBrowser(w.rig, req);
    const u = new URL(req.path, "https://superbot.example.test");
    if (req.method === "GET" && u.pathname === "/api/v1/snapshot") return { status: 200, body: this.snapshot() };
    if (req.method === "GET" && u.pathname === "/api/v1/events") {
      setTimeout(() => this.pump(), 0);
      return "stream";
    }
    if (req.method === "POST" && u.pathname === "/api/v1/commands") {
      const body = req.body as Json;
      const i = this.stalls.findIndex((x) => x.kind === body.kind);
      if (i >= 0) await this.stalls.splice(i, 1)[0].gate;
      return this.post(w.rig, body);
    }
    const m = u.pathname.match(/^\/api\/v1\/commands\/([^/]+)$/);
    if (req.method === "GET" && m) {
      if (this.lostLookups > 0) {
        this.lostLookups--;
        throw new NetworkDown();
      }
      return this.lookup(m[1]);
    }
    throw new Error(`botd has no ${req.method} ${req.path}`);
  }

  private checkBrowser(rig: Rig, req: Req): void {
    const tokens = Object.entries(req.headers ?? {}).filter(([k]) => k.toLowerCase() === "superbot-csrf-token");
    const note = (problem: string) => this.csrf.push({ path: req.path, method: req.method, problem });
    if (req.credentials !== "include" || req.mode !== "same-origin") note("not a same-origin cookie request");
    if (req.method === "GET") {
      if (tokens.length) note("a read carried the CSRF token");
      return;
    }
    if (tokens.length !== 1) note(`${tokens.length} CSRF headers`);
    else if (tokens[0][1] !== rig.csrfToken?.()) note("a stale CSRF token");
  }

  private post(rig: Rig, body: Json): Answer {
    const i = this.faults.findIndex((f) => f.kind === undefined || f.kind === body.kind);
    const fault = i >= 0 ? this.faults.splice(i, 1)[0] : null;
    if (fault?.when === "before") {
      if (fault.thenDown) this.goDown();
      if (fault.status !== undefined) return { status: fault.status, body: { code: "unavailable", error: "Try again." } };
      throw new NetworkDown();
    }
    const answer = this.command(rig, body);
    if (fault?.when === "after") {
      if (fault.thenDown) this.goDown();
      throw new NetworkDown();
    }
    return answer as Answer;
  }

  private lookup(commandId: string): Answer {
    const s = this.receipts.get(commandId);
    if (!s) return { status: 404, body: { code: "not_found", error: "No such command." } };
    if (s.status === 409) return { status: 200, body: { commandId, kind: s.kind, state: "rejected", rejection: s.body } };
    return { status: 200, body: s.body };
  }

  // ---- Commands (R7–R9) ----

  private command(from: Rig | null, body: Json): { status: number; body?: unknown } {
    this.commands.push({ from, body });
    if (body.protocolVersion !== VERSION) return { status: 400, body: { code: "invalid", error: "Wrong version." } };
    const id = String(body.commandId);
    const fingerprint = JSON.stringify(body);
    const stored = this.receipts.get(id);
    if (stored) {
      if (stored.fingerprint !== fingerprint) return { status: 409, body: { code: "command_id_reused", error: "That ID names another request.", commandId: id } };
      return { status: stored.status, body: stored.body };
    }
    switch (body.kind) {
      case "draft.save":
        return this.save(id, fingerprint, body);
      case "message.send":
        return this.send(id, fingerprint, body);
      case "read.advance":
        return this.read(id, fingerprint, body);
      default:
        return { status: 422, body: { code: "invalid", error: "Not a command this botd handles." } };
    }
  }

  private store(id: string, kind: string, fingerprint: string, status: number, body: Json): { status: number; body: Json } {
    this.receipts.set(id, { fingerprint, kind, status, body });
    return { status, body };
  }

  private conflict(id: string, kind: string, fingerprint: string, threadId: string) {
    const draft = this.draft(threadId);
    return this.store(id, kind, fingerprint, 409, { code: "revision_conflict", error: "The Draft changed on another device.", commandId: id, entity: { kind: "draft", id: threadId, rev: draft.rev }, draft });
  }

  private save(id: string, fingerprint: string, b: Json) {
    const threadId = String(b.threadId);
    if (typeof b.text !== "string" || [...b.text].length > 100_000) return { status: 422, body: { code: "invalid", error: "Too long." } };
    const cur = this.draft(threadId);
    if (b.baseRev !== cur.rev) return this.conflict(id, "draft.save", fingerprint, threadId);
    if (b.text === cur.text) {
      return this.store(id, "draft.save", fingerprint, 200, { commandId: id, kind: "draft.save", state: "committed", epoch: this.epoch, seq: String(this.seq), noop: true, entity: { kind: "draft", id: threadId, rev: cur.rev } });
    }
    const next = { threadId, rev: String(Number(cur.rev) + 1), text: b.text, updatedAt: T0 + this.seq + 1 };
    this.drafts.set(threadId, next);
    const seq = this.commit([{ kind: "draft.updated", draft: next }], id);
    return this.store(id, "draft.save", fingerprint, 200, { commandId: id, kind: "draft.save", state: "committed", epoch: this.epoch, seq: String(seq), entity: { kind: "draft", id: threadId, rev: next.rev } });
  }

  private send(id: string, fingerprint: string, b: Json) {
    const threadId = String(b.threadId);
    if (typeof b.text !== "string" || b.text === "" || [...b.text].length > 100_000) return { status: 422, body: { code: "invalid", error: "Not a message." } };
    const apply = () => {
      const cur = this.draft(threadId);
      if (b.draftRev !== cur.rev) return this.conflict(id, "message.send", fingerprint, threadId);
      const m = this.message(threadId, String(this.seq + 1), "user", String(b.text));
      this.thread(threadId).push(m);
      const next = { threadId, rev: String(Number(cur.rev) + 1), text: "", sent: { rev: cur.rev, messageId: m.id }, updatedAt: T0 + this.seq + 1 };
      this.drafts.set(threadId, next);
      const seq = this.commit([{ kind: "message.created", message: m }, { kind: "draft.updated", draft: next }], id);
      return this.store(id, "message.send", fingerprint, 200, { commandId: id, kind: "message.send", state: "committed", epoch: this.epoch, seq: String(seq), entity: { kind: "message", id: m.id, rev: "1" } });
    };
    if (!this.sendsPending) return apply();
    this.pending.set(id, apply);
    return this.store(id, "message.send", fingerprint, 202, { commandId: id, kind: "message.send", state: "pending" });
  }

  private read(id: string, fingerprint: string, b: Json) {
    const threadId = String(b.threadId);
    const m = this.thread(threadId).find((x) => x.id === b.messageId);
    if (!m || m.seq !== b.seq) return { status: 422, body: { code: "invalid_target", error: "No such message at that sequence." } };
    const cur = this.markers.get(threadId);
    if (cur && Number(cur.seq) >= Number(b.seq)) {
      return this.store(id, "read.advance", fingerprint, 200, { commandId: id, kind: "read.advance", state: "committed", epoch: this.epoch, seq: String(this.seq), noop: true });
    }
    const marker = { threadId, seq: b.seq, messageId: b.messageId };
    this.markers.set(threadId, marker);
    const seq = this.commit([{ kind: "read.advanced", marker }, { kind: "unread.updated", unread: this.unread() }], id);
    return this.store(id, "read.advance", fingerprint, 200, { commandId: id, kind: "read.advance", state: "committed", epoch: this.epoch, seq: String(seq) });
  }

  // ---- The log and the streams ----

  private thread(threadId: string): Json[] {
    let list = this.messages.get(threadId);
    if (!list) this.messages.set(threadId, (list = []));
    return list;
  }

  private message(threadId: string, seq: string, role: "user" | "bot", text: string): Json {
    const m: Json = { id: `msg_${this.nextMessage++}`, threadId, botId: "bot_1", seq, rev: "1", role, state: "final", text, createdAt: T0 + Number(seq) };
    if (role === "user") m.authorId = this.account;
    return m;
  }

  private cursor(seq: number): string {
    return `c_${this.epoch}_${seq}`;
  }

  private commit(changes: Json[], commandId?: string): number {
    const seq = ++this.seq;
    const data: Json = { epoch: this.epoch, seq: String(seq), prev: String(seq - 1), at: T0 + seq, changes };
    if (commandId) data.commandId = commandId;
    this.log.push(data);
    setTimeout(() => this.pump(), 0);
    return seq;
  }

  private windowOf(rig: Rig): Window {
    const w = this.windows.find((x) => x.rig === rig);
    if (!w) throw new Error("not a window of this botd");
    return w;
  }

  private dropLines(w: Window): void {
    for (const line of w.rig.lines) {
      if (line.closed || w.failed.has(line)) continue;
      w.failed.add(line);
      line.end("fail");
    }
  }

  /** Sends every open stream what it hasn't had: the backlog after its cursor and `caught_up`, then each commit. */
  private pump(): void {
    if (this.pumping || this.down) return;
    this.pumping = true;
    try {
      for (const w of this.windows) {
        for (const line of w.rig.lines) {
          if (line.closed || w.failed.has(line)) continue;
          let at = w.sent.get(line);
          const first = at === undefined;
          if (first) {
            const m = (line.req.cursor ?? "").match(/^c_(.+)_(\d+)$/);
            if (!m || m[1] !== this.epoch || Number(m[2]) > this.seq) {
              w.failed.add(line);
              line.end("fail");
              continue;
            }
            at = Number(m[2]);
          }
          const until = this.holdStream && !first ? at! : this.seq;
          const records = this.log.filter((d) => Number(d.seq) > at! && Number(d.seq) <= until).map((d) => ({ event: "commit", id: this.cursor(Number(d.seq)), data: d }));
          if (first) records.push({ event: "caught_up", id: "", data: { epoch: this.epoch, seq: String(until) } });
          w.sent.set(line, until);
          if (records.length) line.push(wire(records));
        }
      }
    } finally {
      this.pumping = false;
    }
  }
}

function wire(records: { event: string; id: string; data: unknown }[]): Uint8Array {
  return new TextEncoder().encode(records.map((r) => `event: ${r.event}\n${r.id ? `id: ${r.id}\n` : ""}data: ${JSON.stringify(r.data)}\n\n`).join(""));
}

/** Timers the test moves by hand, so a debounce or a backoff fires exactly when the test says. */
export class ManualTimers implements Timers {
  private t = 0;
  private n = 0;
  private queue: { id: number; at: number; fn: () => void }[] = [];

  set(fn: () => void, ms: number): unknown {
    const id = ++this.n;
    this.queue.push({ id, at: this.t + Math.max(0, ms), fn });
    return id;
  }

  clear(handle: unknown): void {
    this.queue = this.queue.filter((x) => x.id !== handle);
  }

  now(): number {
    return this.t;
  }

  /** Moves time on by `ms`, running each timer that falls due, in order. */
  advance(ms: number): void {
    const end = this.t + ms;
    for (;;) {
      const due = this.queue.filter((x) => x.at <= end).sort((a, b) => a.at - b.at || a.id - b.id)[0];
      if (!due) break;
      this.queue = this.queue.filter((x) => x !== due);
      this.t = due.at;
      due.fn();
    }
    this.t = end;
  }

  get waiting(): number {
    return this.queue.length;
  }
}
