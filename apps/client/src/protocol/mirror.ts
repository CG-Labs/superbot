// The Windows and web mirror of one (Server, Account) partition (ADR 0383): a pure reducer
// over snapshots, commits, provisional reply deltas, reply refetches and history pages. Every
// function returns a new state and leaves its input untouched, so a commit's changes and the
// cursor that names it are swapped in together, and a commit that fails part-way changes
// nothing. The rules are the contract's (openapi.yaml, ADR 0360) and match the Rust reference
// mirror in server/tests/protocol_v1.rs, so every runtime converges on the same state.
import { compareCounters } from "./decode";
import { checkCapabilities, checkChange, checkHistoryPage, checkReplyState, checkSnapshot, MirrorError } from "./entities";
import type {
  BotArrangement,
  BotSummary,
  Capabilities,
  Card,
  Change,
  CommitRecord,
  Cursor,
  Draft,
  Message,
  ReadMarker,
  ReplyDelta,
  Run,
  Scope,
  Step,
  Thread,
  UnreadCounts,
} from "./schema";

export { MirrorError };

/** A reply still streaming: provisional text, never shown as a sent message. */
export interface Preview {
  replyId: string;
  runId: string;
  threadId: string;
  generation: number;
  text: string;
  /** The UTF-8 byte length of `text`: the offset the next delta must name. */
  bytes: number;
  /** A hole or a disagreeing overlap: deltas wait in `pending` until a refetch replaces the prefix. */
  broken: boolean;
  /** Deltas that arrived while broken, replayed over the refetched prefix: text past its cut isn't lost. */
  pending: readonly PendingDelta[];
}

export interface PendingDelta {
  offset: number;
  text: string;
}

/** What a broken preview holds back for a refetch; past this, a later refetch's prefix covers it. */
const PENDING_BYTES = 400_000;

export interface MirrorState {
  /** The partition of the snapshot this mirror holds; null when empty. */
  readonly scope: Scope | null;
  readonly epoch: string | null;
  /** The applied sequence. Moves only together with `cursor` and the changes it names. */
  readonly seq: string | null;
  /** Where the stream resumes: the snapshot's cursor or the id of the last applied commit. */
  readonly cursor: Cursor | null;
  /** A gap, a reset or a record this build can't read: frozen, read-only, until a fresh snapshot. */
  readonly stale: boolean;
  readonly capabilities: Capabilities | null;
  readonly bots: ReadonlyMap<string, BotSummary>;
  readonly arrangement: BotArrangement | null;
  readonly threads: ReadonlyMap<string, Thread>;
  /** Each thread's committed messages, in sequence order. */
  readonly messages: ReadonlyMap<string, readonly Message[]>;
  /** The highest revision each message was deleted at: an older copy never comes back. */
  readonly deleted: ReadonlyMap<string, string>;
  /** Each thread's token for older messages; absent once the oldest page is merged. */
  readonly history: ReadonlyMap<string, string>;
  readonly drafts: ReadonlyMap<string, Draft>;
  readonly readMarkers: ReadonlyMap<string, ReadMarker>;
  readonly unread: UnreadCounts;
  readonly runs: ReadonlyMap<string, Run>;
  readonly steps: ReadonlyMap<string, Step>;
  readonly previews: ReadonlyMap<string, Preview>;
  /** Each closed reply, with the generation it closed at: nothing of it streams again. */
  readonly fenced: ReadonlyMap<string, number>;
  /** Every card seen, open or closed. */
  readonly cards: ReadonlyMap<string, Card | ClosedCard>;
}

/** A card that closed before this mirror held it: only its outcome is known, and older copies stay out. */
export interface ClosedCard {
  id: string;
  state: "closed";
  rev: string;
  resolution: NonNullable<Card["resolution"]>;
}

const NO_UNREAD: UnreadCounts = { total: 0, threads: [], bots: [] };

const EMPTY: MirrorState = {
  scope: null,
  epoch: null,
  seq: null,
  cursor: null,
  stale: false,
  capabilities: null,
  bots: new Map(),
  arrangement: null,
  threads: new Map(),
  messages: new Map(),
  deleted: new Map(),
  history: new Map(),
  drafts: new Map(),
  readMarkers: new Map(),
  unread: NO_UNREAD,
  runs: new Map(),
  steps: new Map(),
  previews: new Map(),
  fenced: new Map(),
  cards: new Map(),
};

/** The mirror of no partition: before a snapshot, and after lock, a switch or sign-out. */
export function emptyMirror(): MirrorState {
  return EMPTY;
}

const textEncoder = typeof TextEncoder === "function" ? new TextEncoder() : null;

/** UTF-8 bytes, with lone surrogates as U+FFFD, as `TextEncoder` writes them. */
export function utf8(s: string): Uint8Array {
  if (textEncoder) return textEncoder.encode(s);
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    let cp = s.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < s.length) {
      const lo = s.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
        i++;
      }
    }
    if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
    if (cp < 0x80) out.push(cp);
    else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  }
  return Uint8Array.from(out);
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

type MapKey = { [K in keyof MirrorState]: MirrorState[K] extends ReadonlyMap<string, unknown> ? K : never }[keyof MirrorState];
type Writable<K extends MapKey> = MirrorState[K] extends ReadonlyMap<string, infer V> ? Map<string, V> : never;

/** A copy-on-write edit of a state: each collection is copied the first time it changes. */
class Edit {
  private readonly next: { -readonly [K in keyof MirrorState]: MirrorState[K] };
  private readonly copied = new Set<MapKey>();

  constructor(base: MirrorState) {
    this.next = { ...base };
  }

  get<K extends keyof MirrorState>(key: K): MirrorState[K] {
    return this.next[key];
  }

  set<K extends keyof MirrorState>(key: K, value: MirrorState[K]): void {
    this.next[key] = value;
  }

  map<K extends MapKey>(key: K): Writable<K> {
    if (!this.copied.has(key)) {
      (this.next as Record<MapKey, unknown>)[key] = new Map(this.next[key] as ReadonlyMap<string, unknown>);
      this.copied.add(key);
    }
    return this.next[key] as unknown as Writable<K>;
  }

  done(): MirrorState {
    return this.next;
  }
}

/** True when `rev` is newer than what `map` holds for `id`. */
function newer<V extends { rev: string }>(map: ReadonlyMap<string, V>, id: string, rev: string): boolean {
  const have = map.get(id);
  return !have || compareCounters(rev, have.rev) > 0;
}

function byPosition(a: Message, b: Message): number {
  return compareCounters(a.seq, b.seq) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}

/** Merge by ID and revision: a newer revision or a deletion already held wins. */
function upsertMessage(e: Edit, m: Message): void {
  const gone = e.get("deleted").get(m.id);
  if (gone !== undefined && compareCounters(gone, m.rev) >= 0) return;
  const list = e.get("messages").get(m.threadId) ?? [];
  const at = list.findIndex((x) => x.id === m.id);
  if (at >= 0 && compareCounters(m.rev, list[at].rev) <= 0) return;
  const next = at >= 0 ? [...list.slice(0, at), ...list.slice(at + 1)] : [...list];
  let i = next.length;
  while (i > 0 && byPosition(next[i - 1], m) > 0) i--;
  next.splice(i, 0, m);
  e.map("messages").set(m.threadId, next);
}

function openReply(e: Edit, p: Omit<Preview, "bytes" | "broken" | "pending"> & { bytes?: number }): void {
  if (e.get("fenced").has(p.replyId)) return;
  const held = e.get("previews").get(p.replyId);
  if (held && held.generation >= p.generation) return;
  e.map("previews").set(p.replyId, { ...p, bytes: p.bytes ?? utf8(p.text).length, broken: false, pending: [] });
}

/** A closed reply is fenced for good, whatever generation a later record names. */
function closeReply(e: Edit, replyId: string, generation: number): void {
  if (e.get("previews").has(replyId)) e.map("previews").delete(replyId);
  if ((e.get("fenced").get(replyId) ?? 0) < generation) e.map("fenced").set(replyId, generation);
}

function setCapabilities(e: Edit, caps: Capabilities): void {
  const have = e.get("capabilities");
  if (!have || compareCounters(caps.revision, have.revision) > 0) e.set("capabilities", caps);
}

function applyChange(e: Edit, ch: Change): void {
  switch (ch.kind) {
    case "bots.arranged": {
      const have = e.get("arrangement");
      if (!have || compareCounters(ch.arrangement.rev, have.rev) > 0) e.set("arrangement", ch.arrangement);
      return;
    }
    case "thread.upserted":
      if (newer(e.get("threads"), ch.thread.id, ch.thread.rev)) e.map("threads").set(ch.thread.id, ch.thread);
      return;
    case "message.created":
    case "message.updated":
      return upsertMessage(e, ch.message);
    case "message.deleted": {
      const list = e.get("messages").get(ch.threadId);
      const at = list?.findIndex((m) => m.id === ch.id) ?? -1;
      if (list && at >= 0 && compareCounters(list[at].rev, ch.rev) < 0) e.map("messages").set(ch.threadId, [...list.slice(0, at), ...list.slice(at + 1)]);
      const gone = e.get("deleted").get(ch.id);
      if (gone === undefined || compareCounters(ch.rev, gone) > 0) e.map("deleted").set(ch.id, ch.rev);
      return;
    }
    case "run.updated":
      if (newer(e.get("runs"), ch.run.id, ch.run.rev)) e.map("runs").set(ch.run.id, ch.run);
      return;
    case "step.updated":
      if (newer(e.get("steps"), ch.step.id, ch.step.rev)) e.map("steps").set(ch.step.id, ch.step);
      return;
    case "reply.opened":
      return openReply(e, { replyId: ch.replyId, runId: ch.runId, threadId: ch.threadId, generation: ch.generation, text: "", bytes: 0 });
    case "reply.closed":
      return closeReply(e, ch.replyId, ch.generation);
    case "draft.updated":
      if (newer(e.get("drafts"), ch.draft.threadId, ch.draft.rev)) e.map("drafts").set(ch.draft.threadId, ch.draft);
      return;
    case "read.advanced": {
      const have = e.get("readMarkers").get(ch.marker.threadId);
      if (!have || compareCounters(ch.marker.seq, have.seq) > 0) e.map("readMarkers").set(ch.marker.threadId, ch.marker);
      return;
    }
    case "unread.updated":
      e.set("unread", ch.unread);
      return;
    case "card.upserted":
      if (newer(e.get("cards"), ch.card.id, ch.card.rev)) e.map("cards").set(ch.card.id, ch.card);
      return;
    case "card.closed": {
      const have = e.get("cards").get(ch.cardId);
      if (have && compareCounters(ch.rev, have.rev) <= 0) return;
      e.map("cards").set(ch.cardId, have ? { ...have, state: "closed", rev: ch.rev, resolution: ch.resolution } : { id: ch.cardId, state: "closed", rev: ch.rev, resolution: ch.resolution });
      return;
    }
    case "capabilities.changed":
      return setCapabilities(e, ch.capabilities);
  }
}

/**
 * A fresh mirror from a snapshot, checked in full. `pinned` is the partition this window
 * belongs to, when it already knows it: a snapshot of any other is refused.
 */
export function mirrorFromSnapshot(raw: unknown, pinned: Scope | null = null): MirrorState {
  const snap = checkSnapshot(raw);
  if (pinned && (pinned.serverId !== snap.scope.serverId || pinned.accountId !== snap.scope.accountId)) {
    throw new MirrorError("snapshot.scope is another partition's");
  }
  const e = new Edit({
    ...EMPTY,
    scope: snap.scope,
    epoch: snap.epoch,
    seq: snap.head,
    cursor: snap.cursor,
    capabilities: snap.capabilities,
    arrangement: snap.arrangement,
    unread: snap.unread,
  });
  for (const b of snap.bots) e.map("bots").set(b.id, b);
  for (const t of snap.threads) e.map("threads").set(t.id, t);
  for (const m of snap.messages) {
    if (compareCounters(m.seq, snap.head) > 0) throw new MirrorError(`snapshot message ${m.id} is from after the snapshot's head`);
    upsertMessage(e, m);
  }
  for (const h of snap.history) e.map("history").set(h.threadId, h.token);
  for (const d of snap.drafts) if (newer(e.get("drafts"), d.threadId, d.rev)) e.map("drafts").set(d.threadId, d);
  for (const r of snap.readMarkers) {
    const have = e.get("readMarkers").get(r.threadId);
    if (!have || compareCounters(r.seq, have.seq) > 0) e.map("readMarkers").set(r.threadId, r);
  }
  for (const r of snap.runs) if (newer(e.get("runs"), r.id, r.rev)) e.map("runs").set(r.id, r);
  for (const s of snap.steps) if (newer(e.get("steps"), s.id, s.rev)) e.map("steps").set(s.id, s);
  for (const r of snap.replies) {
    const bytes = utf8(r.text).length;
    if (bytes !== r.nextOffset) throw new MirrorError(`snapshot reply ${r.id}: nextOffset isn't the prefix's byte length`);
    if (r.state === "streaming") openReply(e, { replyId: r.id, runId: r.runId, threadId: r.threadId, generation: r.generation, text: r.text, bytes });
    else closeReply(e, r.id, r.generation);
  }
  for (const c of snap.cards) if (newer(e.get("cards"), c.id, c.rev)) e.map("cards").set(c.id, c);
  return e.done();
}

export function markStale(state: MirrorState): MirrorState {
  return state.stale ? state : { ...state, stale: true };
}

/**
 * `applied`: the changes and the cursor moved together. `duplicate`: at or below the applied
 * sequence. `stale`: a gap, another epoch, or no snapshot yet. `ignored`: already stale.
 */
export type CommitOutcome = "applied" | "duplicate" | "stale" | "ignored";

/**
 * One `commit` record. Ordering follows the contract (and `StreamCursor`); every change is
 * checked before any is applied, and an unreadable one throws `MirrorError` with the state
 * unchanged.
 */
export function applyCommit(state: MirrorState, record: CommitRecord): [MirrorState, CommitOutcome] {
  if (state.stale) return [state, "ignored"];
  const env = record.data;
  if (state.seq === null || state.epoch === null || env.epoch !== state.epoch) return [markStale(state), "stale"];
  if (compareCounters(env.seq, state.seq) <= 0) return [state, "duplicate"];
  if (env.prev !== state.seq) return [markStale(state), "stale"];
  const changes = env.changes.map((c, i) => checkChange(c, `commit ${env.seq} changes[${i}]`));
  const e = new Edit(state);
  for (const ch of changes) applyChange(e, ch);
  e.set("seq", env.seq);
  e.set("cursor", record.id);
  return [e.done(), "applied"];
}

/**
 * `appended` at the preview's end; `duplicate`, an exact repeat of bytes it holds; `broken`,
 * a hole or a disagreeing overlap, so the reply must be refetched; `held`, kept for the refetch
 * of a broken preview; `ignored`, a reply this mirror doesn't stream (unknown, closed, another
 * generation).
 */
export type DeltaOutcome = "appended" | "duplicate" | "broken" | "held" | "ignored";

export function applyDelta(state: MirrorState, d: ReplyDelta): [MirrorState, DeltaOutcome] {
  if (state.stale) return [state, "ignored"];
  const p = state.previews.get(d.replyId);
  if (!p || d.generation !== p.generation || state.fenced.has(d.replyId)) return [state, "ignored"];
  const ours = d.threadId === p.threadId && d.runId === p.runId;
  const bytes = utf8(d.text);
  const previews = new Map(state.previews);
  if (p.broken) {
    if (!ours || p.pending.reduce((n, w) => n + utf8(w.text).length, bytes.length) > PENDING_BYTES) return [state, "ignored"];
    previews.set(p.replyId, { ...p, pending: [...p.pending, { offset: d.offset, text: d.text }] });
    return [{ ...state, previews }, "held"];
  }
  if (ours) {
    if (d.offset === p.bytes) {
      previews.set(p.replyId, { ...p, text: p.text + d.text, bytes: p.bytes + bytes.length });
      return [{ ...state, previews }, "appended"];
    }
    if (d.offset + bytes.length <= p.bytes && sameBytes(utf8(p.text).subarray(d.offset, d.offset + bytes.length), bytes)) return [state, "duplicate"];
  }
  previews.set(p.replyId, { ...p, broken: true, pending: ours ? [{ offset: d.offset, text: d.text }] : [] });
  return [{ ...state, previews }, "broken"];
}

// A leading U+FEFF in a tail is text, not a byte order mark to strip.
const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * Replays what a broken preview held over a refetched prefix: bytes past the prefix's end are
 * appended where they agree with it, and a delta past a hole that remains keeps it broken.
 */
function replayPending(p: Preview, pending: readonly PendingDelta[]): Preview {
  let { text, bytes } = p;
  const sorted = [...pending].sort((a, b) => a.offset - b.offset);
  for (let i = 0; i < sorted.length; i++) {
    const w = sorted[i];
    if (w.offset > bytes) return { ...p, text, bytes, broken: true, pending: sorted.slice(i) };
    const wb = utf8(w.text);
    if (w.offset + wb.length <= bytes) continue;
    const held = utf8(text);
    if (!sameBytes(held.subarray(w.offset), wb.subarray(0, bytes - w.offset))) continue;
    let tail: string;
    try {
      tail = strictUtf8.decode(wb.subarray(bytes - w.offset));
    } catch {
      continue;
    }
    text += tail;
    bytes = w.offset + wb.length;
  }
  return { ...p, text, bytes, broken: false, pending: [] };
}

/**
 * `GET /api/v1/replies/{id}`: the whole prefix replaces the preview, unless it is older than
 * what this mirror holds. A closed reply drops the preview and fences the reply.
 */
export function applyReplyState(state: MirrorState, raw: unknown): MirrorState {
  const r = checkReplyState(raw);
  const bytes = utf8(r.text).length;
  if (bytes !== r.nextOffset) throw new MirrorError(`reply ${r.id}: nextOffset isn't the prefix's byte length`);
  if (state.stale) return state;
  const e = new Edit(state);
  if (r.state === "closed") {
    closeReply(e, r.id, r.generation);
    return e.done();
  }
  if (state.fenced.has(r.id)) return state;
  const held = state.previews.get(r.id);
  if (held && (r.generation < held.generation || (r.generation === held.generation && !held.broken && bytes < held.bytes))) return state;
  const fresh: Preview = { replyId: r.id, runId: r.runId, threadId: r.threadId, generation: r.generation, text: r.text, bytes, broken: false, pending: [] };
  e.map("previews").set(r.id, held?.broken && held.generation === r.generation ? replayPending(fresh, held.pending) : fresh);
  return e.done();
}

/**
 * One page of `GET /api/v1/history`, for the token this mirror holds for its thread. A page
 * for any other token (another cut, another partition, one already used) is ignored.
 */
export function mergeHistory(state: MirrorState, token: string, raw: unknown): [MirrorState, "merged" | "ignored"] {
  const page = checkHistoryPage(raw);
  if (state.stale || state.seq === null || state.history.get(page.threadId) !== token) return [state, "ignored"];
  const e = new Edit(state);
  for (const m of page.messages) {
    if (m.threadId !== page.threadId) throw new MirrorError(`history page of ${page.threadId} holds a message of ${m.threadId}`);
    if (compareCounters(m.seq, state.seq) > 0) throw new MirrorError(`history page holds ${m.id}, from after this mirror's cut`);
    upsertMessage(e, m);
  }
  if (page.next !== undefined) e.map("history").set(page.threadId, page.next);
  else e.map("history").delete(page.threadId);
  return [e.done(), "merged"];
}

/** `GET /api/v1/capabilities`: kept only when newer, so a slow answer can't turn a flag back. */
export function applyCapabilities(state: MirrorState, raw: unknown): MirrorState {
  const caps = checkCapabilities(raw);
  if (state.seq === null) return state;
  const e = new Edit(state);
  setCapabilities(e, caps);
  return e.get("capabilities") === state.capabilities ? state : e.done();
}

export function threadMessages(state: MirrorState, threadId: string): readonly Message[] {
  return state.messages.get(threadId) ?? [];
}

/** The replies streaming in a thread, oldest generation first. */
export function threadPreviews(state: MirrorState, threadId: string): Preview[] {
  return [...state.previews.values()].filter((p) => p.threadId === threadId).sort((a, b) => a.generation - b.generation || (a.replyId < b.replyId ? -1 : 1));
}

export function workflowEnabled(state: MirrorState, id: string): boolean {
  return state.capabilities?.workflows.some((w) => w.id === id && w.enabled) ?? false;
}
