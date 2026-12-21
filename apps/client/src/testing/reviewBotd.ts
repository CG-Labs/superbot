// A stand-in botd for the review tests (ADR 0387): one Q8 card store shared by several windows
// on either transport, following R10's rules (ADR 0378). It hands out one-use challenges bound to
// a window, revision and digest, lets the first valid `card.decide` win, stores every `409` and
// receipt under its command ID, and streams each commit to every window. A window's stream can be
// held back, to play a window that hasn't heard yet, and single answers can be lost or fail.
import { cardDigest } from "../protocol/review";
import type { Card } from "../protocol/schema";
import { settle, type Answer, type Line, type Req, type Rig } from "./mirrorRigs";

type Json = Record<string, unknown>;
type Resolution = NonNullable<Card["resolution"]>;

export const T0 = 1797724900000;
export const EPOCH = "ep_1";
export const cursorAt = (seq: number) => `c_${EPOCH}_${seq}`;

export function wire(records: Json[]): Uint8Array {
  return new TextEncoder().encode(records.map((r) => `event: ${r.event}\n${r.id ? `id: ${r.id}\n` : ""}data: ${JSON.stringify(r.data)}\n\n`).join(""));
}

/** An approval card with a correct digest. */
export async function approval(id: string, over: Partial<Card> = {}): Promise<Card> {
  const card: Card = {
    id,
    kind: "approval",
    threadId: "th_4",
    botId: "bot_ops",
    rev: "1",
    state: "open",
    title: "Send the Q4 expense report",
    terms: [
      { label: "To", value: "finance@example.com" },
      { label: "Total", value: "€1,240.00" },
    ],
    options: [
      { id: "approve", label: "Approve", effect: "approve" },
      { id: "deny", label: "Deny", effect: "deny" },
    ],
    digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    expiresAt: T0 + 3_600_000,
    createdAt: T0 - 60_000,
    ...over,
  };
  return { ...card, digest: over.digest ?? (await cardDigest(card)) };
}

interface Window {
  rig: Rig;
  line: Line | null;
  held: boolean;
  backlog: Json[];
}

interface Held {
  window: string;
  cardId: string;
  rev: string;
  digest: string;
  expiresAt: number;
  used: boolean;
}

type Stored = { status: number; body: Json; fingerprint: string };

/** One fault for the next matching request of one window. */
export type Fault =
  /** botd applies the request, then the answer never arrives. */
  | "lose"
  /** botd answers 500 without applying it. */
  | "fail"
  /** botd never answers. */
  | "hang";

export class ReviewBotd {
  seq = 100;
  now = T0;
  readonly cards = new Map<string, Card>();
  readonly log: Json[] = [];
  readonly windows = new Map<string, Window>();
  private readonly stored = new Map<string, Stored>();
  private readonly challenges = new Map<string, Held>();
  private readonly faults: { window: string; match: (r: Req) => boolean; fault: Fault }[] = [];
  private n = 0;
  decisions = 0;
  /** Answers a protocol request before the store does, when it returns one. */
  override: ((window: string, req: Req) => Answer | Promise<Answer> | undefined) | null = null;

  constructor(cards: Card[] = []) {
    for (const c of cards) this.cards.set(c.id, c);
  }

  /** Serves a window's requests. */
  attach(name: string, rig: Rig): Rig {
    this.windows.set(name, { rig, line: null, held: false, backlog: [] });
    rig.handle((req) => this.answer(name, req));
    return rig;
  }

  /** The window stops hearing commits until `release`. */
  hold(name: string): void {
    this.windows.get(name)!.held = true;
  }

  async release(name: string): Promise<void> {
    const w = this.windows.get(name)!;
    w.held = false;
    const backlog = w.backlog.splice(0);
    if (backlog.length && w.line && !w.line.closed) w.line.push(wire(backlog));
    await settle();
  }

  /** The next request of `name` that matches meets `fault`. */
  fault(name: string, match: (r: Req) => boolean, fault: Fault): void {
    this.faults.push({ window: name, match, fault });
  }

  /** A change made on botd (a new card, a revision), streamed to every window. */
  async commit(changes: Json[], commandId?: string): Promise<void> {
    this.seq++;
    const record = {
      event: "commit",
      id: cursorAt(this.seq),
      data: { epoch: EPOCH, seq: String(this.seq), prev: String(this.seq - 1), at: this.now, ...(commandId ? { commandId } : {}), changes },
    };
    this.log.push(record);
    for (const w of this.windows.values()) {
      if (w.held) w.backlog.push(record);
      else if (w.line && !w.line.closed) w.line.push(wire([record]));
    }
    await settle();
  }

  async open(card: Card): Promise<void> {
    this.cards.set(card.id, card);
    await this.commit([{ kind: "card.upserted", card }]);
  }

  /** The bot revises a card: a new revision and digest. */
  async revise(cardId: string, over: Partial<Card>): Promise<Card> {
    const old = this.cards.get(cardId)!;
    const rev = String(Number(old.rev) + 1);
    const next = await approval(cardId, { ...old, ...over, rev, digest: undefined });
    this.cards.set(cardId, next);
    await this.commit([{ kind: "card.upserted", card: next }]);
    return next;
  }

  /** botd closes a card itself: it timed out or was cancelled. */
  async close(cardId: string, outcome: "expired" | "cancelled"): Promise<void> {
    const old = this.cards.get(cardId)!;
    const resolution: Resolution = { outcome, decisionId: `dec_${++this.n}`, decidedAt: this.now, by: outcome === "expired" ? "timeout" : "server" };
    const rev = String(Number(old.rev) + 1);
    this.cards.set(cardId, { ...old, rev, state: "closed", resolution });
    await this.commit([{ kind: "card.closed", cardId, rev, resolution }]);
  }

  snapshot(): Json {
    return {
      protocolVersion: "1.0",
      scope: { serverId: "srv_rig", accountId: "acct_ana" },
      epoch: EPOCH,
      head: String(this.seq),
      cursor: cursorAt(this.seq),
      generatedAt: this.now,
      capabilities: { revision: "1", workflows: [] },
      bots: [{ id: "bot_ops", name: "Ops", rev: "1" }],
      arrangement: { rev: "1", order: ["bot_ops"], pins: [] },
      threads: [{ id: "th_4", botId: "bot_ops", title: "Expenses", rev: "1", shared: false, createdAt: T0 - 100_000 }],
      messages: [],
      history: [],
      drafts: [],
      readMarkers: [],
      unread: { total: 0, threads: [], bots: [] },
      runs: [],
      steps: [],
      replies: [],
      cards: [...this.cards.values()].filter((c) => c.state === "open"),
    };
  }

  private async answer(name: string, req: Req): Promise<Answer> {
    const custom = await this.override?.(name, req);
    if (custom) return custom;
    const i = this.faults.findIndex((f) => f.window === name && f.match(req));
    const fault = i >= 0 ? this.faults.splice(i, 1)[0].fault : null;
    if (fault === "fail") return { status: 500, body: { code: "internal", error: "Something went wrong. Try again with the same command ID." } };
    if (fault === "hang") return new Promise<Answer>(() => {});
    const a = this.route(name, req);
    if (fault === "lose") throw new Error("the connection dropped");
    return a;
  }

  private route(name: string, req: Req): Answer {
    const u = new URL(req.path, "https://botd.example.test");
    if (req.method === "GET" && u.pathname === "/api/v1/snapshot") return { status: 200, body: this.snapshot() };
    if (req.method === "GET" && u.pathname === "/api/v1/events") {
      const from = Number(req.cursor?.split("_").at(-1) ?? this.seq);
      setTimeout(() => {
        const w = this.windows.get(name)!;
        w.line = w.rig.lines.at(-1) ?? null;
        const replay = this.log.filter((r) => Number((r.data as Json).seq) > from);
        const records = [...replay, { event: "caught_up", data: { epoch: EPOCH, seq: String(this.seq) } }];
        if (w.held) w.backlog.push(...records);
        else w.line?.push(wire(records));
      }, 0);
      return "stream";
    }
    let m: RegExpMatchArray | null;
    if (req.method === "POST" && (m = u.pathname.match(/^\/api\/v1\/cards\/([^/]+)\/challenges$/))) return this.challenge(name, m[1], req.body as Json);
    if (req.method === "POST" && u.pathname === "/api/v1/commands") return this.decide(name, req.body as Json);
    if (req.method === "GET" && (m = u.pathname.match(/^\/api\/v1\/commands\/([^/]+)$/))) {
      const s = this.stored.get(m[1]);
      if (!s) return { status: 404, body: { code: "not_found", error: "No command with that ID." } };
      if (s.status === 200) return { status: 200, body: s.body };
      return { status: 200, body: { commandId: m[1], kind: "card.decide", state: "rejected", rejection: s.body } };
    }
    throw new Error(`unexpected ${req.method} ${req.path}`);
  }

  private challenge(name: string, cardId: string, body: Json): Answer {
    const card = this.cards.get(cardId);
    if (!card) return { status: 404, body: { code: "not_found", error: "No card with that ID." } };
    if (card.state !== "open") return { status: 409, body: this.resolved(card) };
    if (body.rev !== card.rev || body.digest !== card.digest) return { status: 409, body: this.stale(card) };
    const token = `chl_${name}_${++this.n}`;
    const expiresAt = Math.min(this.now + 60_000, card.expiresAt);
    this.challenges.set(token, { window: name, cardId, rev: card.rev, digest: card.digest, expiresAt, used: false });
    return { status: 201, body: { challenge: token, cardId, rev: card.rev, digest: card.digest, expiresAt } };
  }

  private decide(name: string, body: Json): Answer {
    const commandId = String(body.commandId);
    const fingerprint = JSON.stringify(body);
    const prior = this.stored.get(commandId);
    if (prior) {
      if (prior.fingerprint !== fingerprint) return { status: 409, body: { code: "command_id_reused", error: "That command ID was used for something else.", commandId } };
      return { status: prior.status, body: prior.body };
    }
    const keys = Object.keys(body).sort().join(",");
    if (keys !== "cardId,challenge,commandId,digest,kind,optionId,protocolVersion,rev" || body.kind !== "card.decide") return { status: 400, body: { code: "invalid_request", error: "That request isn't valid." } };
    const card = this.cards.get(String(body.cardId));
    if (!card) return { status: 422, body: { code: "invalid_target", error: "No card with that ID.", commandId } };
    const store = (status: number, out: Json): Answer => {
      this.stored.set(commandId, { status, body: out, fingerprint });
      return { status, body: out };
    };
    if (card.state !== "open") return store(409, { ...this.resolved(card), commandId });
    if (body.rev !== card.rev || body.digest !== card.digest) return store(409, { ...this.stale(card), commandId });
    const option = card.options.find((o) => o.id === body.optionId);
    if (!option || (option.effect !== "approve" && option.effect !== "deny")) return { status: 422, body: { code: "invalid_option", error: "That option isn't on this card.", commandId } };
    const held = this.challenges.get(String(body.challenge));
    if (!held || held.used || held.window !== name || held.cardId !== card.id || held.rev !== card.rev || held.digest !== card.digest || held.expiresAt <= this.now) {
      return store(409, { code: "challenge_invalid", error: "This review expired. Unlock and review the card again.", commandId });
    }
    held.used = true;
    this.decisions++;
    const rev = String(Number(card.rev) + 1);
    const resolution: Resolution = {
      outcome: option.effect === "approve" ? "approved" : "denied",
      optionId: option.id,
      decisionId: `dec_${this.decisions}`,
      decidedAt: this.now,
      by: "account",
    };
    this.cards.set(card.id, { ...card, rev, state: "closed", resolution });
    void this.commit([{ kind: "card.closed", cardId: card.id, rev, resolution }], commandId);
    return store(200, {
      commandId,
      kind: "card.decide",
      state: "committed",
      epoch: EPOCH,
      seq: String(this.seq),
      entity: { kind: "card", id: card.id, rev },
      decisionId: resolution.decisionId,
    });
  }

  private resolved(card: Card): Json {
    const r = card.resolution!;
    const error =
      r.outcome === "approved"
        ? "Approved on another device."
        : r.outcome === "denied"
          ? "Denied on another device."
          : r.outcome === "expired"
            ? "This approval expired."
            : "This approval was cancelled.";
    return { code: "already_resolved", error, cardId: card.id, rev: card.rev, resolution: r };
  }

  private stale(card: Card): Json {
    return { code: "stale_review", error: "The card changed. Review it again.", cardId: card.id, rev: card.rev, digest: card.digest };
  }
}
