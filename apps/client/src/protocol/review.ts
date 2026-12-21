// Review of approval cards on Windows and the web (ADR 0387): full cards read from the mirror
// (W6), an unlock gate before any decision, and Q8's first valid decision wins (R10, ADR 0378).
// A window holds only what it needs to decide: one challenge per reviewed revision, in memory,
// dropped on lock, expiry or a new revision; and one command ID per intent, reused for every
// retry of it. Nothing here moves the mirror: closures arrive as commits. What botd answers
// first (a receipt, `already_resolved`, `stale_review`) only takes the actions away sooner.
import type { ProtocolClient, Rejected, Result } from "./client";
import { compareCounters, nextCounter, PATTERNS } from "./decode";
import { checkAlreadyResolved, checkChallenge, checkStaleReview } from "./entities";
import type { ClosedCard, MirrorState } from "./mirror";
import type { MirrorSync, MirrorView } from "./mirrorSync";
import type { Card, CardDecideCommand, CommandRejection, Receipt } from "./schema";

export type Resolution = NonNullable<Card["resolution"]>;
export type Outcome = Resolution["outcome"];
export type CardStatus = "pending" | Outcome;

/**
 * `locked`: needs a review (unlock) first. `unlocking`: asking for a challenge. `ready`: holds a
 * live challenge for the revision on screen. `submitting`: `card.decide` in flight. `confirming`:
 * botd took the decision; the stream's closure is on its way. `unknown`: the answer was lost and
 * is being looked up. `done`: the card is closed.
 */
export type ReviewPhase = "locked" | "unlocking" | "ready" | "submitting" | "confirming" | "unknown" | "done";

/** Why a pending card can't be reviewed or decided in this window right now. */
export type Blocked = "signed_out" | "locked" | "update_required" | "connecting" | "not_decidable" | "verifying" | "unverified" | "changing";

export type Notice =
  | { kind: "decided_elsewhere"; outcome: Outcome }
  | { kind: "changed" }
  | { kind: "review_expired" }
  | { kind: "pending" }
  | { kind: "unconfirmed" }
  | { kind: "forbidden" }
  | { kind: "unavailable" }
  | { kind: "signed_out" }
  | { kind: "update_required" }
  | { kind: "failed" };

export type ReviewOption = Card["options"][number];

export interface ReviewCardView {
  id: string;
  kind: Card["kind"];
  title: string;
  terms: Card["terms"];
  options: readonly ReviewOption[];
  botName: string | null;
  threadTitle: string | null;
  rev: string;
  createdAt: number;
  expiresAt: number;
  status: CardStatus;
  resolution: Resolution | null;
  /** This window's decision won; null when that can't be known (its answer was lost). */
  decidedHere: boolean | null;
  phase: ReviewPhase;
  /** The option this window sent, while it is in flight or after it won. */
  chosen: string | null;
  /** The digest matches exactly what is shown; null while it's being checked. */
  verified: boolean | null;
  blocked: Blocked | null;
  canUnlock: boolean;
  canDecide: boolean;
  /** Until when the held review lets this window decide (a little before botd's expiry). */
  reviewExpiresAt: number | null;
  notice: Notice | null;
}

export interface ReviewSnapshot {
  view: MirrorView;
  cards: readonly ReviewCardView[];
}

export type UnlockResult =
  | "ready"
  | "refused"
  | "already_resolved"
  | "stale_review"
  | "changed"
  | "locked"
  | "update_required"
  | "signed_out"
  | "forbidden"
  | "unavailable"
  | "error"
  | "superseded";

export type DecideResult =
  | "committed"
  | "pending"
  | "refused"
  | "already_resolved"
  | "stale_review"
  | "challenge_invalid"
  | "unknown"
  | "update_required"
  | "signed_out"
  | "forbidden"
  | "unavailable"
  | "error"
  | "superseded";

/** A held review stops counting this long before botd's expiry, so a slow clock or request can't spend a dead challenge. */
export const REVIEW_MARGIN_MS = 5_000;

type DecideBody = Omit<CardDecideCommand, "protocolVersion">;

interface Held {
  token: string;
  rev: string;
  digest: string;
  expiresAt: number;
}

interface Entry {
  /** The card as last seen whole, so it stays readable once the mirror holds only its outcome. */
  shown: Card | null;
  phase: ReviewPhase;
  challenge: Held | null;
  /** The decision being sent, resent unchanged after a lost answer while its review still holds. */
  intent: { body: DecideBody; effect: "approve" | "deny"; locks: number } | null;
  /** Bumped by each unlock and each relock of this card, so only the latest unlock's answer lands. */
  ticket: number;
  /** botd said the card closed before this window's stream did. */
  resolved: { rev: string; resolution: Resolution } | null;
  /** botd said the card moved to this revision before the stream brought it. */
  staleAt: string | null;
  ours: boolean;
  decisionId: string | null;
  notice: Notice | null;
}

const isWhole = (c: Card | ClosedCard | undefined): c is Card => !!c && "title" in c;
const decisive = (o: ReviewOption) => o.effect === "approve" || o.effect === "deny";

/** RFC 8785 JSON of a card's reviewed fields, which hold only strings, lists and objects. */
export function canonicalJson(v: unknown): string {
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`)
      .join(",")}}`;
  }
  throw new TypeError("a card's digest covers only strings, lists and objects");
}

/** Exactly what a reviewer sees, as botd digests it (ADR 0378). */
export function reviewedFields(card: Card): Record<string, unknown> {
  return {
    card: card.id,
    kind: card.kind,
    options: card.options.map((o) => ({ id: o.id, label: o.label, effect: o.effect })),
    rev: card.rev,
    terms: card.terms.map((t) => ({ label: t.label, value: t.value })),
    title: card.title,
  };
}

export async function webSha256Hex(text: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error("SHA-256 isn't available here");
  const hash = await subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function cardDigest(card: Card, sha256Hex: (text: string) => Promise<string> = webSha256Hex): Promise<string> {
  return `sha256:${await sha256Hex(canonicalJson(reviewedFields(card)))}`;
}

function randomCommandId(): string {
  const bytes = new Uint8Array(16);
  const c = globalThis.crypto;
  if (c?.getRandomValues) c.getRandomValues(bytes);
  else for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  return `cmd_${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

export interface CardReviewOptions {
  now?: () => number;
  /** A fresh ID per decision intent; random by default. */
  newCommandId?: () => string;
  sha256Hex?: (text: string) => Promise<string>;
}

const outcomeOf = (effect: "approve" | "deny"): Outcome => (effect === "approve" ? "approved" : "denied");

export class CardReview {
  private readonly entries = new Map<string, Entry>();
  /** Digest checks by what was checked: the card's reviewed fields and the digest it claims. */
  private readonly digests = new Map<string, boolean | null>();
  private readonly checkKeys = new WeakMap<Card, string>();
  private readonly dismissed = new Set<string>();
  private readonly checking = new Set<string>();
  private readonly listeners = new Set<(s: ReviewSnapshot) => void>();
  private readonly now: () => number;
  private readonly newCommandId: () => string;
  private readonly sha256Hex: (text: string) => Promise<string>;
  private readonly off: () => void;
  private generation: number;
  /** Bumped by `lock()`, so a challenge that answers after a lock is never kept. */
  private locks = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private disposed = false;
  private snap: ReviewSnapshot;

  constructor(
    private readonly sync: MirrorSync,
    opts: CardReviewOptions = {},
  ) {
    this.now = opts.now ?? Date.now;
    this.newCommandId = opts.newCommandId ?? randomCommandId;
    this.sha256Hex = opts.sha256Hex ?? webSha256Hex;
    this.generation = sync.generation;
    this.snap = { view: sync.view, cards: [] };
    this.off = sync.subscribe(() => this.refresh());
    this.refresh();
  }

  get snapshot(): ReviewSnapshot {
    return this.snap;
  }

  card(cardId: string): ReviewCardView | undefined {
    return this.snap.cards.find((c) => c.id === cardId);
  }

  subscribe = (fn: (s: ReviewSnapshot) => void): (() => void) => {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  };

  /** Rechecks every card against the mirror and the clock; a timer calls it at each expiry. */
  refresh(): void {
    if (this.disposed) return;
    this.reconcile();
    this.emit();
  }

  /**
   * The unlock gate: asks botd for a challenge for exactly the revision and digest on screen,
   * which says this device is unlocked and has shown the card (Q14). Only while live.
   */
  async unlock(cardId: string): Promise<UnlockResult> {
    this.reconcile();
    const view = this.build().cards.find((c) => c.id === cardId);
    const card = this.sync.state.cards.get(cardId);
    const client = this.sync.actionClient();
    if (!view?.canUnlock || !isWhole(card) || !client) return "refused";
    const e = this.entry(cardId, card);
    const gen = this.generation;
    const locks = this.locks;
    const ticket = ++e.ticket;
    const mine = () => this.current(gen, cardId, e) && e.ticket === ticket;
    e.phase = "unlocking";
    e.challenge = null;
    e.notice = null;
    this.emit();
    let res: Awaited<ReturnType<ProtocolClient["challenge"]>>;
    try {
      res = await client.challenge(card.id, { rev: card.rev, digest: card.digest });
    } catch {
      if (!mine()) return "superseded";
      return this.relock(e, { kind: "failed" }, "error");
    }
    if (!mine()) return "superseded";
    if (locks !== this.locks) return this.relock(e, null, "locked");
    switch (res.kind) {
      case "ok": {
        let held: Held;
        try {
          const c = checkChallenge(res.body);
          if (c.cardId !== cardId || c.rev !== card.rev || c.digest !== card.digest) return this.relock(e, { kind: "failed" }, "error");
          held = { token: c.challenge, rev: c.rev, digest: c.digest, expiresAt: c.expiresAt };
        } catch {
          return this.relock(e, { kind: "failed" }, "error");
        }
        const now = this.sync.state.cards.get(cardId);
        if (!isWhole(now) || now.state !== "open" || now.rev !== held.rev || now.digest !== held.digest) return this.relock(e, { kind: "changed" }, "changed");
        e.challenge = held;
        e.phase = "ready";
        this.refresh();
        return e.phase === "ready" ? "ready" : "refused";
      }
      case "rejected":
        return this.rejected(e, res.body) as UnlockResult;
      default:
        return this.failure(e, res) as UnlockResult;
    }
  }

  /** Sends `card.decide` for the held review. One command ID per intent; the challenge is spent. */
  async decide(cardId: string, optionId: string): Promise<DecideResult> {
    this.reconcile();
    const view = this.build().cards.find((c) => c.id === cardId);
    const card = this.sync.state.cards.get(cardId);
    const e = this.entries.get(cardId);
    const option = isWhole(card) ? card.options.find((o) => o.id === optionId) : undefined;
    const client = this.sync.actionClient();
    if (!view?.canDecide || !isWhole(card) || !e?.challenge || !option || !decisive(option) || !client) return "refused";
    const commandId = this.newCommandId();
    if (!PATTERNS.CommandId.test(commandId)) throw new TypeError("not a command ID");
    e.intent = {
      body: { commandId, kind: "card.decide", cardId, rev: card.rev, digest: card.digest, optionId, challenge: e.challenge.token },
      effect: option.effect as "approve" | "deny",
      locks: this.locks,
    };
    e.challenge = null;
    e.phase = "submitting";
    e.notice = null;
    this.emit();
    return this.send(e, cardId, client, true);
  }

  /**
   * After a lost answer: looks the command up, and only if botd never recorded it sends the
   * same body under the same ID again. Never after a session change, and never from a queue.
   */
  async recover(cardId: string): Promise<DecideResult> {
    const e = this.entries.get(cardId);
    const client = this.sync.actionClient();
    if (!e?.intent || e.ours || e.phase === "submitting" || (e.phase === "confirming" && e.notice?.kind !== "pending") || !client || this.checking.has(cardId)) return "refused";
    const gen = this.generation;
    this.checking.add(cardId);
    let res: Awaited<ReturnType<ProtocolClient["lookup"]>>;
    try {
      res = await client.lookup(e.intent.body.commandId);
    } catch {
      if (!this.current(gen, cardId, e)) return "superseded";
      return "unknown";
    } finally {
      if (gen === this.generation) this.checking.delete(cardId);
    }
    if (!this.current(gen, cardId, e)) return "superseded";
    if (res.kind === "ok") return this.receipt(e, res.body);
    if (res.kind === "error" && res.status === 404) {
      if (e.intent.locks !== this.locks) {
        // botd never took it, and the review it carried ended with a lock: it may not be sent now.
        e.intent = null;
        return this.relock(e, { kind: "review_expired" }, "challenge_invalid");
      }
      const live = this.sync.actionClient();
      if (!live) return "unknown";
      const card = this.sync.state.cards.get(cardId);
      if (!isWhole(card) || card.state !== "open" || e.resolved) {
        // botd never took it, and the card closed meanwhile: someone else's decision won.
        e.intent = null;
        this.refresh();
        return "already_resolved";
      }
      e.phase = "submitting";
      this.emit();
      return this.send(e, cardId, live, false);
    }
    if (res.kind === "update_required" || res.kind === "unauthorized") return this.failure(e, res);
    return "unknown";
  }

  /** The review lock: every held challenge is discarded, and each card needs a fresh review. */
  lock(): void {
    this.locks++;
    for (const e of this.entries.values()) {
      e.challenge = null;
      if (e.phase === "ready" || e.phase === "unlocking") e.phase = "locked";
    }
    this.refresh();
  }

  /** Puts one card back behind the gate, discarding its challenge. */
  relockCard(cardId: string): void {
    const e = this.entries.get(cardId);
    if (!e || (e.phase !== "ready" && e.phase !== "unlocking")) return;
    e.ticket++;
    e.challenge = null;
    e.phase = "locked";
    this.refresh();
  }

  /** Hides a closed card from the list. */
  dismiss(cardId: string): void {
    if (this.card(cardId)?.status === "pending") return;
    this.dismissed.add(cardId);
    this.entries.delete(cardId);
    this.refresh();
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.off();
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.entries.clear();
    this.listeners.clear();
  }

  private entry(cardId: string, card: Card): Entry {
    let e = this.entries.get(cardId);
    if (!e) {
      e = { shown: card, phase: "locked", challenge: null, intent: null, ticket: 0, resolved: null, staleAt: null, ours: false, decisionId: null, notice: null };
      this.entries.set(cardId, e);
    }
    return e;
  }

  private current(gen: number, cardId: string, e: Entry): boolean {
    return !this.disposed && gen === this.generation && this.entries.get(cardId) === e;
  }

  private async send(e: Entry, cardId: string, client: ProtocolClient, retry: boolean): Promise<DecideResult> {
    const gen = this.generation;
    let res: Result<Receipt> | Rejected<CommandRejection>;
    try {
      res = await client.command(e.intent!.body);
    } catch {
      if (!this.current(gen, cardId, e)) return "superseded";
      return this.lost(e, cardId, retry);
    }
    if (!this.current(gen, cardId, e)) return "superseded";
    switch (res.kind) {
      case "ok":
        return this.receipt(e, res.body);
      case "rejected":
        return this.rejected(e, res.body);
      case "invalid_response":
        return this.lost(e, cardId, retry);
      case "error":
        if (res.status >= 500) return this.lost(e, cardId, retry);
        return this.failure(e, res);
      default:
        return this.failure(e, res);
    }
  }

  /** The answer didn't arrive, or couldn't be read: botd may have taken it. Look it up once at once. */
  private lost(e: Entry, cardId: string, retry: boolean): DecideResult {
    if (e.phase !== "done") e.phase = "unknown";
    e.notice = { kind: "unconfirmed" };
    this.refresh();
    if (retry) void this.recover(cardId);
    return "unknown";
  }

  private receipt(e: Entry, r: Receipt): DecideResult {
    const intent = e.intent;
    if (!intent || r.commandId !== intent.body.commandId || r.kind !== "card.decide") {
      e.phase = "unknown";
      e.notice = { kind: "unconfirmed" };
      this.refresh();
      return "unknown";
    }
    if (r.state === "rejected") return r.rejection ? this.rejected(e, r.rejection) : this.relock(e, { kind: "failed" }, "error");
    if (r.state === "pending") {
      if (e.phase !== "done") e.phase = "confirming";
      e.notice = { kind: "pending" };
      this.refresh();
      return "pending";
    }
    e.ours = true;
    e.decisionId = r.decisionId ?? null;
    e.notice = null;
    const closed = this.sync.state.cards.get(intent.body.cardId)?.state === "closed";
    e.phase = closed ? "done" : "confirming";
    if (!closed) {
      const resolution: Resolution = {
        outcome: outcomeOf(intent.effect),
        optionId: intent.body.optionId,
        decisionId: r.decisionId ?? intent.body.commandId,
        decidedAt: this.now(),
        by: "account",
      };
      e.resolved = { rev: r.entity?.rev ?? nextCounter(intent.body.rev), resolution };
    }
    this.refresh();
    return "committed";
  }

  private rejected(e: Entry, body: CommandRejection | { code: string }): DecideResult {
    try {
      switch (body.code) {
        case "already_resolved": {
          const r = checkAlreadyResolved(body);
          e.intent = null;
          e.challenge = null;
          if (this.sync.state.cards.get(r.cardId)?.state !== "closed") e.resolved = { rev: r.rev, resolution: r.resolution };
          e.phase = "done";
          e.notice = { kind: "decided_elsewhere", outcome: r.resolution.outcome };
          this.refresh();
          return "already_resolved";
        }
        case "stale_review": {
          const r = checkStaleReview(body);
          const held = this.sync.state.cards.get(r.cardId);
          if (!held || compareCounters(held.rev, r.rev) < 0) e.staleAt = r.rev;
          return this.relock(e, { kind: "changed" }, "stale_review");
        }
        case "challenge_invalid":
          return this.relock(e, { kind: "review_expired" }, "challenge_invalid");
      }
    } catch {
      // An unreadable rejection still means this decision didn't win.
    }
    return this.relock(e, { kind: "failed" }, "error");
  }

  private failure(e: Entry, res: Exclude<Result<unknown>, { kind: "ok" }>): DecideResult {
    switch (res.kind) {
      case "update_required":
        this.sync.shutVersionGate(res.body);
        return this.relock(e, { kind: "update_required" }, "update_required");
      case "unauthorized":
        return this.relock(e, { kind: "signed_out" }, "signed_out");
      case "error":
        if (res.status === 403) return this.relock(e, { kind: "forbidden" }, "forbidden");
        if (res.status === 404 || res.status === 422) return this.relock(e, { kind: "unavailable" }, "unavailable");
        return this.relock(e, { kind: "failed" }, "error");
      default:
        return this.relock(e, { kind: "failed" }, "error");
    }
  }

  private relock<R extends DecideResult | UnlockResult>(e: Entry, notice: Notice | null, result: R): R {
    e.intent = null;
    e.challenge = null;
    e.phase = "locked";
    e.notice = notice;
    this.refresh();
    return result;
  }

  private reconcile(): void {
    if (this.sync.generation !== this.generation) {
      this.generation = this.sync.generation;
      this.entries.clear();
      this.dismissed.clear();
      this.checking.clear();
      this.digests.clear();
    }
    const now = this.now();
    const cards = this.sync.state.cards;
    for (const [id, e] of this.entries) {
      const held = cards.get(id);
      if (isWhole(held)) e.shown = held;
      if (held?.state === "closed") {
        // The intent stays until its answer says whether this window's decision was the one that won.
        e.phase = "done";
        e.challenge = null;
        e.resolved = null;
        e.staleAt = null;
        if (e.notice?.kind !== "decided_elsewhere") e.notice = null;
        continue;
      }
      if (!held) {
        // A fresh snapshot lists only open cards: one closed meanwhile is known only from botd's answers.
        if (!e.resolved && !e.intent) this.entries.delete(id);
        else e.challenge = null;
        continue;
      }
      const card = held as Card;
      if (e.resolved) {
        e.challenge = null;
        if (e.phase !== "confirming") e.phase = "done";
        continue;
      }
      if (e.staleAt && compareCounters(card.rev, e.staleAt) >= 0) e.staleAt = null;
      if (e.challenge && (e.challenge.rev !== card.rev || e.challenge.digest !== card.digest)) {
        e.challenge = null;
        if (e.phase === "ready") {
          e.phase = "locked";
          e.notice = { kind: "changed" };
        }
      }
      if (e.challenge && (e.challenge.expiresAt - REVIEW_MARGIN_MS <= now || card.expiresAt <= now)) {
        e.challenge = null;
        if (e.phase === "ready") {
          e.phase = "locked";
          e.notice = card.expiresAt <= now ? null : { kind: "review_expired" };
        }
      }
    }
    for (const c of cards.values()) if (isWhole(c) && c.state === "open") this.verify(c);
    this.schedule(now);
  }

  private checkKey(card: Card): string {
    let key = this.checkKeys.get(card);
    if (key === undefined) {
      key = `${card.digest}\n${canonicalJson(reviewedFields(card))}`;
      this.checkKeys.set(card, key);
    }
    return key;
  }

  private verify(card: Card): void {
    const key = this.checkKey(card);
    if (this.digests.has(key)) return;
    this.digests.set(key, null);
    const gen = this.generation;
    cardDigest(card, this.sha256Hex)
      .then(
        (d) => d === card.digest,
        () => false,
      )
      .then((ok) => {
        if (gen !== this.generation) return;
        this.digests.set(key, ok);
        this.refresh();
      });
  }

  private schedule(now: number): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    let next = Infinity;
    for (const c of this.sync.state.cards.values()) if (isWhole(c) && c.state === "open" && c.expiresAt > now) next = Math.min(next, c.expiresAt);
    for (const e of this.entries.values()) if (e.challenge) next = Math.min(next, e.challenge.expiresAt - REVIEW_MARGIN_MS);
    if (next === Infinity) return;
    this.timer = setTimeout(() => this.refresh(), Math.min(Math.max(0, next - now), 2 ** 31 - 1));
  }

  private emit(): void {
    this.snap = this.build();
    for (const fn of [...this.listeners]) fn(this.snap);
  }

  private build(): ReviewSnapshot {
    const state = this.sync.state;
    const view = this.sync.view;
    const now = this.now();
    const ids = new Set<string>();
    for (const [id, c] of state.cards) if (isWhole(c)) ids.add(id);
    for (const [id, e] of this.entries) if (e.shown) ids.add(id);
    const cards: ReviewCardView[] = [];
    for (const id of ids) if (!this.dismissed.has(id)) cards.push(this.viewOf(id, state, view, now));
    cards.sort((a, b) => {
      const ap = a.status === "pending";
      const bp = b.status === "pending";
      if (ap !== bp) return ap ? -1 : 1;
      if (ap) return a.expiresAt - b.expiresAt || (a.id < b.id ? -1 : 1);
      return (b.resolution?.decidedAt ?? 0) - (a.resolution?.decidedAt ?? 0) || (a.id < b.id ? -1 : 1);
    });
    return { view, cards };
  }

  private viewOf(id: string, state: MirrorState, view: MirrorView, now: number): ReviewCardView {
    const held = state.cards.get(id);
    const e = this.entries.get(id);
    const card = isWhole(held) ? held : e!.shown!;
    let resolution: Resolution | null = null;
    if (held?.state === "closed") resolution = held.resolution ?? e?.resolved?.resolution ?? null;
    else if (e?.resolved) resolution = e.resolved.resolution;
    const status: CardStatus = resolution ? resolution.outcome : now >= card.expiresAt ? "expired" : "pending";
    const verified = this.digests.get(this.checkKey(card)) ?? null;
    let blocked: Blocked | null = null;
    if (status === "pending") {
      if (view.status === "signed_out") blocked = "signed_out";
      else if (view.status === "locked") blocked = "locked";
      else if (view.updateRequired) blocked = "update_required";
      else if (!view.canAct || held?.state !== "open") blocked = "connecting";
      else if (card.kind !== "approval" || !card.options.some(decisive)) blocked = "not_decidable";
      else if (verified === null) blocked = "verifying";
      else if (!verified) blocked = "unverified";
      else if (e?.staleAt && compareCounters(card.rev, e.staleAt) < 0) blocked = "changing";
    }
    const phase: ReviewPhase = status !== "pending" && e?.phase !== "confirming" ? "done" : (e?.phase ?? "locked");
    const ch = e?.challenge;
    const live = !!ch && ch.rev === card.rev && ch.digest === card.digest && ch.expiresAt - REVIEW_MARGIN_MS > now;
    let decidedHere: boolean | null = null;
    if (resolution) {
      if (e?.ours) decidedHere = e.decisionId === null || resolution.decisionId === e.decisionId;
      else if (!e?.intent) decidedHere = false;
    }
    return {
      id,
      kind: card.kind,
      title: card.title,
      terms: card.terms,
      options: card.options,
      botName: state.bots.get(card.botId)?.name ?? null,
      threadTitle: state.threads.get(card.threadId)?.title ?? null,
      rev: isWhole(held) ? held.rev : (held?.rev ?? card.rev),
      createdAt: card.createdAt,
      expiresAt: card.expiresAt,
      status,
      resolution,
      decidedHere,
      phase,
      chosen: e?.intent?.body.optionId ?? (e?.ours && resolution?.optionId ? resolution.optionId : null),
      verified,
      blocked,
      canUnlock: status === "pending" && !blocked && phase === "locked",
      canDecide: status === "pending" && !blocked && phase === "ready" && live,
      reviewExpiresAt: live ? ch.expiresAt - REVIEW_MARGIN_MS : null,
      notice: e?.notice ?? null,
    };
  }
}

/**
 * Locks the review whenever the page is hidden (another tab, a minimised window): a card is
 * decided only while someone is looking at it. Works in the browser and Electron's renderer.
 */
export function lockReviewWhenHidden(review: Pick<CardReview, "lock">, doc: Pick<Document, "addEventListener" | "removeEventListener" | "visibilityState"> | undefined = globalThis.document): () => void {
  if (!doc?.addEventListener) return () => {};
  const onChange = () => {
    if (doc.visibilityState === "hidden") review.lock();
  };
  doc.addEventListener("visibilitychange", onChange);
  return () => doc.removeEventListener("visibilitychange", onChange);
}
