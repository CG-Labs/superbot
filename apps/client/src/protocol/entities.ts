// Runtime checks on every entity the mirror applies (ADR 0383): snapshot sections, the changes
// of each commit, reply prefixes and history pages. W1's decoders check only what the cursor
// needs; these check the rest against openapi.yaml's schemas and copy only the fields the
// contract names, so nothing botd didn't promise reaches a screen.
import { PATTERNS } from "./decode";
import type { AlreadyResolved, Capabilities, Challenge, Change, HistoryPage, Message, ReplyState, Snapshot, StaleReview } from "./schema";

export class MirrorError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MirrorError";
  }
}

type Spec =
  | "id"
  | "counter"
  | "string"
  | "token"
  | "digest"
  | "timestamp"
  | "bool"
  | { int: number }
  | { str: number }
  | { re: RegExp }
  | { oneOf: readonly string[] }
  | { list: Spec; min?: number }
  | { obj: Fields }
  | { opt: Spec };
type Fields = Record<string, Spec>;

const opt = (s: Spec): Spec => ({ opt: s });
const list = (s: Spec, min = 0): Spec => ({ list: s, min });
const oneOf = (...values: string[]): Spec => ({ oneOf: values });

function fail(what: string, why: string): never {
  throw new MirrorError(`${what} ${why}`);
}

/** JSON Schema's `maxLength` counts code points, so an emoji is one character, not two UTF-16 units. */
function longerThan(s: string, max: number): boolean {
  if (s.length <= max) return false;
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) i++;
    if (++n > max) return true;
  }
  return false;
}

function check(x: unknown, spec: Spec, what: string): unknown {
  if (typeof spec === "string") {
    switch (spec) {
      case "id":
      case "counter":
      case "token":
      case "digest": {
        const re = spec === "id" ? PATTERNS.Id : spec === "counter" ? PATTERNS.Counter : spec === "token" ? PATTERNS.OpaqueToken : PATTERNS.Digest;
        if (typeof x !== "string" || !re.test(x)) fail(what, `is not a well-formed ${spec}`);
        return x;
      }
      case "string":
        if (typeof x !== "string") fail(what, "is not a string");
        return x;
      case "timestamp":
        if (typeof x !== "number" || !Number.isSafeInteger(x) || x < 0) fail(what, "is not a timestamp");
        return x;
      case "bool":
        if (typeof x !== "boolean") fail(what, "is not a boolean");
        return x;
    }
  }
  if ("int" in spec) {
    if (typeof x !== "number" || !Number.isSafeInteger(x) || x < spec.int) fail(what, `is not an integer of at least ${spec.int}`);
    return x;
  }
  if ("str" in spec) {
    if (typeof x !== "string" || longerThan(x, spec.str)) fail(what, `is not a string of at most ${spec.str} characters`);
    return x;
  }
  if ("re" in spec) {
    if (typeof x !== "string" || !spec.re.test(x)) fail(what, "is malformed");
    return x;
  }
  if ("oneOf" in spec) {
    if (typeof x !== "string" || !spec.oneOf.includes(x)) fail(what, `is not one of ${spec.oneOf.join(", ")}`);
    return x;
  }
  if ("list" in spec) {
    if (!Array.isArray(x)) fail(what, "is not a list");
    if (x.length < (spec.min ?? 0)) fail(what, `has fewer than ${spec.min} items`);
    return x.map((v, i) => check(v, spec.list, `${what}[${i}]`));
  }
  if ("obj" in spec) return fields(x, spec.obj, what);
  return check(x, spec.opt, what);
}

/** A copy holding only the named fields; absent optional ones stay absent. */
function fields(x: unknown, spec: Fields, what: string): Record<string, unknown> {
  if (typeof x !== "object" || x === null || Array.isArray(x)) fail(what, "is not an object");
  const o = x as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, s] of Object.entries(spec)) {
    const v = Object.prototype.hasOwnProperty.call(o, key) ? o[key] : undefined;
    if (v === undefined) {
      if (typeof s === "object" && "opt" in s) continue;
      fail(`${what}.${key}`, "is missing");
    }
    out[key] = check(v, s, `${what}.${key}`);
  }
  return out;
}

const BOT: Fields = { id: "id", name: { str: 200 }, rev: "counter" };
const ARRANGEMENT: Fields = { rev: "counter", order: list("id"), pins: list("id") };
const THREAD: Fields = { id: "id", botId: "id", title: { str: 500 }, rev: "counter", shared: "bool", createdAt: "timestamp" };
const CITATION: Fields = { id: "id", label: { str: 500 }, ref: "token", state: oneOf("available", "unavailable") };
const MESSAGE: Fields = {
  id: "id",
  threadId: "id",
  botId: "id",
  seq: "counter",
  rev: "counter",
  role: oneOf("user", "bot"),
  authorId: opt("id"),
  state: oneOf("final", "cancelled", "failed", "interrupted"),
  text: "string",
  runId: opt("id"),
  replyId: opt("id"),
  citations: opt(list({ obj: CITATION })),
  createdAt: "timestamp",
};
const RUN: Fields = {
  id: "id",
  jobId: "id",
  threadId: "id",
  botId: "id",
  attempt: { int: 1 },
  rev: "counter",
  state: oneOf("queued", "running", "waiting", "succeeded", "failed", "cancelled", "interrupted"),
  waitingReason: opt({ str: 500 }),
  startedAt: opt("timestamp"),
  endedAt: opt("timestamp"),
};
const STEP: Fields = {
  id: "id",
  runId: "id",
  parentId: opt("id"),
  tool: { str: 128 },
  title: { str: 500 },
  rev: "counter",
  state: oneOf("running", "waiting", "succeeded", "failed", "cancelled"),
  detail: opt({ str: 2000 }),
};
const OUTCOME = oneOf("final", "cancelled", "failed", "interrupted");
const REPLY: Fields = {
  id: "id",
  runId: "id",
  threadId: "id",
  generation: { int: 1 },
  state: oneOf("streaming", "closed"),
  text: "string",
  nextOffset: { int: 0 },
  outcome: opt(OUTCOME),
  messageId: opt("id"),
};
const DRAFT: Fields = {
  threadId: "id",
  rev: "counter",
  text: { str: 100000 },
  sent: opt({ obj: { rev: "counter", messageId: "id" } }),
  updatedAt: opt("timestamp"),
};
const MARKER: Fields = { threadId: "id", seq: "counter", messageId: "id" };
const UNREAD: Fields = {
  total: { int: 0 },
  threads: list({ obj: { threadId: "id", count: { int: 0 } } }),
  bots: list({ obj: { botId: "id", count: { int: 0 } } }),
};
const RESOLUTION: Fields = {
  outcome: oneOf("approved", "denied", "chosen", "claimed", "expired", "cancelled"),
  optionId: opt("id"),
  decisionId: "id",
  decidedAt: "timestamp",
  by: oneOf("account", "timeout", "server"),
};
const CARD: Fields = {
  id: "id",
  kind: oneOf("approval", "choice", "handoff"),
  threadId: "id",
  botId: "id",
  runId: opt("id"),
  rev: "counter",
  state: oneOf("open", "closed"),
  title: { str: 500 },
  terms: list({ obj: { label: { str: 200 }, value: { str: 10000 } } }, 1),
  options: list({ obj: { id: "id", label: { str: 200 }, effect: oneOf("approve", "deny", "choose", "claim") } }, 1),
  digest: "digest",
  expiresAt: "timestamp",
  createdAt: "timestamp",
  resolution: opt({ obj: RESOLUTION }),
};
const CAPABILITIES: Fields = {
  revision: "counter",
  workflows: list({ obj: { id: { re: /^[a-z][a-z0-9_]{0,63}$/ }, revision: "counter", cohort: "id", enabled: "bool" } }),
};
const HISTORY_CURSOR: Fields = { threadId: "id", token: "token" };
const HISTORY_PAGE: Fields = { threadId: "id", messages: list({ obj: MESSAGE }), next: opt("token") };

const SNAPSHOT: Fields = {
  protocolVersion: { re: PATTERNS.ProtocolVersion },
  scope: { obj: { serverId: "id", accountId: "id" } },
  epoch: "id",
  head: "counter",
  cursor: { re: PATTERNS.Cursor },
  generatedAt: "timestamp",
  capabilities: { obj: CAPABILITIES },
  bots: list({ obj: BOT }),
  arrangement: { obj: ARRANGEMENT },
  threads: list({ obj: THREAD }),
  messages: list({ obj: MESSAGE }),
  history: list({ obj: HISTORY_CURSOR }),
  drafts: list({ obj: DRAFT }),
  readMarkers: list({ obj: MARKER }),
  unread: { obj: UNREAD },
  runs: list({ obj: RUN }),
  steps: list({ obj: STEP }),
  replies: list({ obj: REPLY }),
  cards: list({ obj: CARD }),
};

const CHANGES: Record<Change["kind"], Fields> = {
  "bots.arranged": { kind: "string", arrangement: { obj: ARRANGEMENT } },
  "thread.upserted": { kind: "string", thread: { obj: THREAD } },
  "message.created": { kind: "string", message: { obj: MESSAGE } },
  "message.updated": { kind: "string", message: { obj: MESSAGE } },
  "message.deleted": { kind: "string", id: "id", threadId: "id", rev: "counter" },
  "run.updated": { kind: "string", run: { obj: RUN } },
  "step.updated": { kind: "string", step: { obj: STEP } },
  "reply.opened": { kind: "string", replyId: "id", runId: "id", threadId: "id", generation: { int: 1 } },
  "reply.closed": { kind: "string", replyId: "id", generation: { int: 1 }, outcome: OUTCOME, messageId: opt("id") },
  "draft.updated": { kind: "string", draft: { obj: DRAFT } },
  "read.advanced": { kind: "string", marker: { obj: MARKER } },
  "unread.updated": { kind: "string", unread: { obj: UNREAD } },
  "card.upserted": { kind: "string", card: { obj: CARD } },
  "card.closed": { kind: "string", cardId: "id", rev: "counter", resolution: { obj: RESOLUTION } },
  "capabilities.changed": { kind: "string", capabilities: { obj: CAPABILITIES } },
};

const entity =
  <T>(spec: Fields, what: string) =>
  (x: unknown): T =>
    fields(x, spec, what) as T;

export const checkSnapshot = entity<Snapshot>(SNAPSHOT, "snapshot");
export const checkMessage = entity<Message>(MESSAGE, "message");
export const checkReplyState = entity<ReplyState>(REPLY, "reply");
export const checkHistoryPage = entity<HistoryPage>(HISTORY_PAGE, "history");
export const checkCapabilities = entity<Capabilities>(CAPABILITIES, "capabilities");

const CHALLENGE: Fields = { challenge: "token", cardId: "id", rev: "counter", digest: "digest", expiresAt: "timestamp" };
const ALREADY_RESOLVED: Fields = { code: oneOf("already_resolved"), error: "string", commandId: opt("id"), cardId: "id", rev: "counter", resolution: { obj: RESOLUTION } };
const STALE_REVIEW: Fields = { code: oneOf("stale_review"), error: "string", commandId: opt("id"), cardId: "id", rev: "counter", digest: "digest" };

export const checkChallenge = entity<Challenge>(CHALLENGE, "challenge");
export const checkAlreadyResolved = entity<AlreadyResolved>(ALREADY_RESOLVED, "already_resolved");
export const checkStaleReview = entity<StaleReview>(STALE_REVIEW, "stale_review");

export function checkChange(x: unknown, what: string): Change {
  const kind = (x as { kind?: unknown } | null)?.kind;
  if (typeof kind !== "string" || !Object.prototype.hasOwnProperty.call(CHANGES, kind)) fail(`${what}.kind`, "is not a change this build knows");
  return fields(x, CHANGES[kind as Change["kind"]], what) as Change;
}