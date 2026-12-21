// The pure mirror reducer (ADR 0383): snapshots, ordered commits, reply deltas and refetches,
// history pages and capabilities, against the contract's rules and the Rust reference mirror.
import {
  applyCapabilities,
  applyCommit,
  applyDelta,
  applyReplyState,
  emptyMirror,
  markStale,
  mergeHistory,
  MirrorError,
  mirrorFromSnapshot,
  threadMessages,
  threadPreviews,
  utf8,
  workflowEnabled,
  type MirrorState,
} from "../protocol/mirror";
import type { CommitRecord, ReplyDelta } from "../protocol/schema";

type Json = Record<string, unknown>;

const SCOPE = { serverId: "srv_home", accountId: "acct_ana" };
const DIGEST = `sha256:${"a".repeat(64)}`;

const msg = (id: string, seq: number, text: string, extra: Json = {}): Json => ({
  id,
  threadId: "th_1",
  botId: "bot_1",
  seq: String(seq),
  rev: "1",
  role: "bot",
  state: "final",
  text,
  createdAt: 1797724800000 + seq,
  ...extra,
});

const card = (id: string, rev: number, extra: Json = {}): Json => ({
  id,
  kind: "approval",
  threadId: "th_1",
  botId: "bot_1",
  rev: String(rev),
  state: "open",
  title: "Send the report?",
  terms: [{ label: "To", value: "the team" }],
  options: [
    { id: "opt_yes", label: "Send", effect: "approve" },
    { id: "opt_no", label: "Don't", effect: "deny" },
  ],
  digest: DIGEST,
  expiresAt: 1797728400000,
  createdAt: 1797724800000,
  ...extra,
});

function snapshot(over: Json = {}): Json {
  return {
    protocolVersion: "1.0",
    scope: SCOPE,
    epoch: "ep_1",
    head: "40",
    cursor: "cur_1_40",
    generatedAt: 1797724840000,
    capabilities: { revision: "2", workflows: [{ id: "daily_briefing_v1", revision: "2", cohort: "beta", enabled: true }] },
    bots: [{ id: "bot_1", name: "Ada", rev: "1" }],
    arrangement: { rev: "1", order: ["bot_1"], pins: [] },
    threads: [{ id: "th_1", botId: "bot_1", title: "Today", rev: "1", shared: false, createdAt: 1797724800000 }],
    messages: [msg("msg_1", 38, "Morning."), msg("msg_2", 40, "What's on?", { role: "user", authorId: "acct_ana" })],
    history: [{ threadId: "th_1", token: "hist_th_1_40" }],
    drafts: [{ threadId: "th_1", rev: "2", text: "Remind me" }],
    readMarkers: [{ threadId: "th_1", seq: "38", messageId: "msg_1" }],
    unread: { total: 1, threads: [{ threadId: "th_1", count: 1 }], bots: [{ botId: "bot_1", count: 1 }] },
    runs: [{ id: "run_1", jobId: "job_1", threadId: "th_1", botId: "bot_1", attempt: 1, rev: "1", state: "running" }],
    steps: [{ id: "stp_1", runId: "run_1", tool: "calendar", title: "Reading your calendar", rev: "1", state: "running" }],
    replies: [{ id: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, state: "streaming", text: "You’ve got", nextOffset: 12 }],
    cards: [card("card_1", 1)],
    ...over,
  };
}

let seq = 40;
function commit(changes: Json[], at = seq + 1, opts: { epoch?: string; prev?: number } = {}): CommitRecord {
  seq = Math.max(seq, at);
  return {
    event: "commit",
    id: `cur_1_${at}`,
    data: { epoch: opts.epoch ?? "ep_1", seq: String(at), prev: String(opts.prev ?? at - 1), at: 1797724800000 + at, changes },
  } as unknown as CommitRecord;
}

const delta = (offset: number, text: string, extra: Partial<ReplyDelta> = {}): ReplyDelta => ({ replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, offset, text, ...extra });

function apply(state: MirrorState, ...records: CommitRecord[]): MirrorState {
  for (const r of records) {
    const [next, outcome] = applyCommit(state, r);
    expect(outcome).toBe("applied");
    state = next;
  }
  return state;
}

const texts = (s: MirrorState) => threadMessages(s, "th_1").map((m) => `${m.id}:${m.text}`);

beforeEach(() => {
  seq = 40;
});

describe("a mirror from a snapshot", () => {
  it("holds every section, and the cursor that names its head", () => {
    const s = mirrorFromSnapshot(snapshot());
    expect(s).toMatchObject({ scope: SCOPE, epoch: "ep_1", seq: "40", cursor: "cur_1_40", stale: false });
    expect(texts(s)).toEqual(["msg_1:Morning.", "msg_2:What's on?"]);
    expect(s.history.get("th_1")).toBe("hist_th_1_40");
    expect(s.drafts.get("th_1")?.text).toBe("Remind me");
    expect(s.readMarkers.get("th_1")?.seq).toBe("38");
    expect(s.unread.total).toBe(1);
    expect(s.runs.get("run_1")?.state).toBe("running");
    expect(s.steps.get("stp_1")?.tool).toBe("calendar");
    expect(s.previews.get("rpl_1")).toEqual({ replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, text: "You’ve got", bytes: 12, broken: false, pending: [] });
    expect(threadPreviews(s, "th_1").map((p) => p.replyId)).toEqual(["rpl_1"]);
    expect(s.cards.get("card_1")?.state).toBe("open");
    expect(workflowEnabled(s, "daily_briefing_v1")).toBe(true);
    expect(workflowEnabled(s, "other_v1")).toBe(false);
  });

  it("keeps only the fields the contract names", () => {
    const s = mirrorFromSnapshot(snapshot({ messages: [msg("msg_1", 38, "Hi", { html: "<b>x</b>" })], extra: true }));
    expect(Object.keys(threadMessages(s, "th_1")[0])).not.toContain("html");
  });

  it("refuses a malformed section instead of showing part of it", () => {
    expect(() => mirrorFromSnapshot(snapshot({ messages: [msg("msg_1", 38, "Hi", { role: "admin" })] }))).toThrow(MirrorError);
    expect(() => mirrorFromSnapshot(snapshot({ threads: [{ id: "th 1" }] }))).toThrow(/threads\[0\]/);
    expect(() => mirrorFromSnapshot(snapshot({ cards: [card("card_1", 1, { options: [] })] }))).toThrow(/options/);
    expect(() => mirrorFromSnapshot(snapshot({ steps: [{ id: "stp_1", runId: "run_1", tool: "x", title: "t".repeat(501), rev: "1", state: "running" }] }))).toThrow(/title/);
    expect(() => mirrorFromSnapshot({ ...snapshot(), unread: undefined })).toThrow(/unread is missing/);
  });

  it("counts a length limit in code points, so emoji up to the limit load", () => {
    const named = (name: string) => snapshot({ bots: [{ id: "bot_1", name, rev: "1" }] });
    expect(mirrorFromSnapshot(named("🤖".repeat(200))).bots.get("bot_1")?.name).toHaveLength(400);
    expect(mirrorFromSnapshot(named(`${"é".repeat(199)}🤖`)).bots.size).toBe(1);
    expect(() => mirrorFromSnapshot(named("🤖".repeat(201)))).toThrow(/bots\[0\]\.name/);
    expect(() => mirrorFromSnapshot(named("a".repeat(201)))).toThrow(/at most 200/);
    // A lone surrogate is still one code point.
    expect(() => mirrorFromSnapshot(named("\ud83e".repeat(201)))).toThrow(/at most 200/);
  });

  it("refuses a message past the snapshot's head, and a prefix whose offset isn't its byte length", () => {
    expect(() => mirrorFromSnapshot(snapshot({ messages: [msg("msg_9", 41, "From the future")] }))).toThrow(/after the snapshot's head/);
    const replies = [{ id: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, state: "streaming", text: "You’ve got", nextOffset: 10 }];
    expect(() => mirrorFromSnapshot(snapshot({ replies }))).toThrow(/byte length/);
  });

  it("refuses another partition's snapshot once it knows its own", () => {
    expect(() => mirrorFromSnapshot(snapshot(), { serverId: "srv_home", accountId: "acct_bob" })).toThrow(/another partition/);
    expect(mirrorFromSnapshot(snapshot(), SCOPE).seq).toBe("40");
  });

  it("fences a reply the snapshot holds as closed", () => {
    const replies = [{ id: "rpl_1", runId: "run_1", threadId: "th_1", generation: 2, state: "closed", text: "Done.", nextOffset: 5, outcome: "final", messageId: "msg_3" }];
    const s = mirrorFromSnapshot(snapshot({ replies }));
    expect(s.previews.size).toBe(0);
    expect(s.fenced.get("rpl_1")).toBe(2);
  });

  it("takes ids that collide with object keys", () => {
    const s = mirrorFromSnapshot(snapshot({ drafts: [{ threadId: "constructor", rev: "1", text: "x" }, { threadId: "toString", rev: "1", text: "y" }] }));
    expect(s.drafts.get("constructor")?.text).toBe("x");
    expect(s.drafts.get("toString")?.text).toBe("y");
  });
});

describe("commits", () => {
  it("move the changes, the sequence and the cursor together", () => {
    const s0 = mirrorFromSnapshot(snapshot());
    const [s1, outcome] = applyCommit(s0, commit([{ kind: "message.created", message: msg("msg_3", 41, "Two meetings.") }]));
    expect(outcome).toBe("applied");
    expect(s1).toMatchObject({ seq: "41", cursor: "cur_1_41" });
    expect(texts(s1)).toContain("msg_3:Two meetings.");
  });

  it("never change the state they were applied to", () => {
    const s0 = mirrorFromSnapshot(snapshot());
    const before = JSON.stringify([...s0.messages], null, 0);
    apply(s0, commit([{ kind: "message.created", message: msg("msg_3", 41, "x") }, { kind: "draft.updated", draft: { threadId: "th_1", rev: "3", text: "" } }]));
    expect(s0.seq).toBe("40");
    expect(JSON.stringify([...s0.messages], null, 0)).toBe(before);
    expect(s0.drafts.get("th_1")?.rev).toBe("2");
  });

  it("ignore a repeat at or below the applied sequence", () => {
    const s1 = apply(mirrorFromSnapshot(snapshot()), commit([{ kind: "unread.updated", unread: { total: 0, threads: [], bots: [] } }]));
    const [s2, outcome] = applyCommit(s1, commit([{ kind: "unread.updated", unread: { total: 5, threads: [], bots: [] } }], 41));
    expect(outcome).toBe("duplicate");
    expect(s2).toBe(s1);
    expect(applyCommit(s1, commit([], 39, { prev: 38 }))[1]).toBe("duplicate");
  });

  it("go stale at a gap, another epoch, or before any snapshot; then nothing applies", () => {
    const s0 = mirrorFromSnapshot(snapshot());
    const [gap, g] = applyCommit(s0, commit([], 42));
    expect(g).toBe("stale");
    expect(gap).toMatchObject({ stale: true, seq: "40", cursor: "cur_1_40" });
    expect(applyCommit(gap, commit([], 41))).toEqual([gap, "ignored"]);
    expect(applyCommit(s0, commit([], 41, { epoch: "ep_2" }))[0].stale).toBe(true);
    expect(applyCommit(emptyMirror(), commit([], 1))[1]).toBe("stale");
  });

  it("are all or nothing: a malformed change throws and the state stays as it was", () => {
    const s0 = mirrorFromSnapshot(snapshot());
    const bad = commit([{ kind: "message.created", message: msg("msg_3", 41, "ok") }, { kind: "draft.updated", draft: { threadId: "th_1" } }]);
    expect(() => applyCommit(s0, bad)).toThrow(MirrorError);
    expect(() => applyCommit(s0, commit([{ kind: "bot.renamed" }], 41))).toThrow(/not a change this build knows/);
    expect(s0.seq).toBe("40");
    expect(texts(s0)).not.toContain("msg_3:ok");
  });

  it("keep the newest revision of each entity", () => {
    const s0 = mirrorFromSnapshot(snapshot());
    const s1 = apply(
      s0,
      commit([
        { kind: "thread.upserted", thread: { id: "th_1", botId: "bot_1", title: "Renamed", rev: "2", shared: false, createdAt: 1 } },
        { kind: "run.updated", run: { id: "run_1", jobId: "job_1", threadId: "th_1", botId: "bot_1", attempt: 1, rev: "3", state: "succeeded" } },
        { kind: "step.updated", step: { id: "stp_1", runId: "run_1", tool: "calendar", title: "Read", rev: "2", state: "succeeded" } },
        { kind: "bots.arranged", arrangement: { rev: "2", order: ["bot_1"], pins: ["bot_1"] } },
      ]),
      commit([
        { kind: "thread.upserted", thread: { id: "th_1", botId: "bot_1", title: "Old", rev: "1", shared: false, createdAt: 1 } },
        { kind: "run.updated", run: { id: "run_1", jobId: "job_1", threadId: "th_1", botId: "bot_1", attempt: 1, rev: "2", state: "running" } },
        { kind: "draft.updated", draft: { threadId: "th_1", rev: "1", text: "older" } },
        { kind: "bots.arranged", arrangement: { rev: "1", order: [], pins: [] } },
      ]),
    );
    expect(s1.threads.get("th_1")?.title).toBe("Renamed");
    expect(s1.runs.get("run_1")?.state).toBe("succeeded");
    expect(s1.steps.get("stp_1")?.state).toBe("succeeded");
    expect(s1.drafts.get("th_1")?.text).toBe("Remind me");
    expect(s1.arrangement?.pins).toEqual(["bot_1"]);
  });

  it("move read markers forward only, and take unread counts as sent", () => {
    const s1 = apply(
      mirrorFromSnapshot(snapshot()),
      commit([{ kind: "read.advanced", marker: { threadId: "th_1", seq: "40", messageId: "msg_2" } }]),
      commit([
        { kind: "read.advanced", marker: { threadId: "th_1", seq: "38", messageId: "msg_1" } },
        { kind: "unread.updated", unread: { total: 0, threads: [], bots: [] } },
      ]),
    );
    expect(s1.readMarkers.get("th_1")?.seq).toBe("40");
    expect(s1.unread.total).toBe(0);
  });

  it("place messages in sequence order and merge them by id and revision", () => {
    const s1 = apply(
      mirrorFromSnapshot(snapshot()),
      commit([{ kind: "message.created", message: msg("msg_4", 41, "Later") }]),
      commit([{ kind: "message.updated", message: msg("msg_1", 38, "Morning!", { rev: "2" }) }]),
      commit([{ kind: "message.updated", message: msg("msg_1", 38, "stale copy", { rev: "1" }) }]),
    );
    expect(texts(s1)).toEqual(["msg_1:Morning!", "msg_2:What's on?", "msg_4:Later"]);
  });

  it("keep deletions: an older copy never comes back", () => {
    const s1 = apply(
      mirrorFromSnapshot(snapshot()),
      commit([{ kind: "message.deleted", id: "msg_1", threadId: "th_1", rev: "2" }]),
      commit([{ kind: "message.updated", message: msg("msg_1", 38, "resurrected", { rev: "2" }) }]),
    );
    expect(texts(s1)).toEqual(["msg_2:What's on?"]);
    expect(s1.deleted.get("msg_1")).toBe("2");
  });

  it("close cards, even ones never held, and keep the newest capabilities", () => {
    const resolution = { outcome: "approved", optionId: "opt_yes", decisionId: "dec_1", decidedAt: 1797724900000, by: "account" };
    const s1 = apply(
      mirrorFromSnapshot(snapshot()),
      commit([
        { kind: "card.closed", cardId: "card_1", rev: "2", resolution },
        { kind: "card.closed", cardId: "card_unknown", rev: "2", resolution },
        { kind: "capabilities.changed", capabilities: { revision: "1", workflows: [] } },
      ]),
      commit([
        { kind: "card.upserted", card: card("card_1", 1) },
        { kind: "card.upserted", card: card("card_unknown", 1) },
      ]),
    );
    expect(s1.cards.get("card_1")).toMatchObject({ state: "closed", rev: "2", title: "Send the report?", resolution: { outcome: "approved" } });
    expect(s1.cards.get("card_unknown")).toEqual({ id: "card_unknown", state: "closed", rev: "2", resolution });
    expect(workflowEnabled(s1, "daily_briefing_v1")).toBe(true);
  });

  it("swap a preview for the final message in one step, and fence the reply", () => {
    const s1 = apply(
      mirrorFromSnapshot(snapshot()),
      commit([
        { kind: "message.created", message: msg("msg_3", 41, "You’ve got two meetings.", { replyId: "rpl_1", runId: "run_1" }) },
        { kind: "reply.closed", replyId: "rpl_1", generation: 1, outcome: "final", messageId: "msg_3" },
      ]),
    );
    expect(s1.previews.size).toBe(0);
    expect(texts(s1)).toContain("msg_3:You’ve got two meetings.");
    expect(applyDelta(s1, delta(12, " two"))).toEqual([s1, "ignored"]);
  });

  it("open a newer generation over an older one, and never reopen a closed reply", () => {
    const s0 = mirrorFromSnapshot(snapshot());
    const s1 = apply(s0, commit([{ kind: "reply.opened", replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 2 }]));
    expect(s1.previews.get("rpl_1")).toMatchObject({ generation: 2, text: "", bytes: 0 });
    const s2 = apply(
      s1,
      commit([{ kind: "reply.closed", replyId: "rpl_1", generation: 2, outcome: "cancelled" }]),
      commit([{ kind: "reply.opened", replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 3 }]),
    );
    expect(s2.previews.has("rpl_1")).toBe(false);
    expect(applyDelta(s2, delta(0, "x", { generation: 3 }))).toEqual([s2, "ignored"]);
    expect(applyReplyState(s2, { id: "rpl_1", runId: "run_1", threadId: "th_1", generation: 3, state: "streaming", text: "x", nextOffset: 1 })).toBe(s2);
  });
});

describe("reply deltas", () => {
  const s0 = () => mirrorFromSnapshot(snapshot());

  it("append at the preview's end, counting UTF-8 bytes", () => {
    const [s1, a] = applyDelta(s0(), delta(12, " two 🗓 meetings"));
    expect(a).toBe("appended");
    expect(s1.previews.get("rpl_1")).toMatchObject({ text: "You’ve got two 🗓 meetings", bytes: utf8("You’ve got two 🗓 meetings").length });
    expect(applyDelta(s1, delta(utf8("You’ve got two 🗓 meetings").length, "."))[1]).toBe("appended");
  });

  it("ignore exact repeats of bytes already held", () => {
    const s = s0();
    expect(applyDelta(s, delta(0, "You’ve got"))).toEqual([s, "duplicate"]);
    expect(applyDelta(s, delta(3, "’ve"))).toEqual([s, "duplicate"]);
  });

  it("break at a hole or a disagreeing overlap, then hold deltas for the refetch", () => {
    const [hole, h] = applyDelta(s0(), delta(20, "later"));
    expect(h).toBe("broken");
    expect(hole.previews.get("rpl_1")).toMatchObject({ text: "You’ve got", broken: true, pending: [{ offset: 20, text: "later" }] });
    const [held, w] = applyDelta(hole, delta(12, " two"));
    expect(w).toBe("held");
    expect(held.previews.get("rpl_1")).toMatchObject({ text: "You’ve got", bytes: 12, broken: true, pending: [{ offset: 20, text: "later" }, { offset: 12, text: " two" }] });
    expect(hole.previews.get("rpl_1")?.pending).toHaveLength(1);
    expect(applyDelta(hole, delta(12, " x", { threadId: "th_2" }))).toEqual([hole, "ignored"]);
    expect(applyDelta(hole, delta(12, " x", { generation: 2 }))).toEqual([hole, "ignored"]);
    expect(applyDelta(s0(), delta(0, "You have"))[1]).toBe("broken");
    expect(applyDelta(s0(), delta(12, " x", { threadId: "th_2" }))[1]).toBe("broken");
  });

  it("ignore other generations, unknown replies, and a stale mirror", () => {
    const s = s0();
    expect(applyDelta(s, delta(12, " x", { generation: 2 }))).toEqual([s, "ignored"]);
    expect(applyDelta(s, delta(0, "x", { replyId: "rpl_9" }))).toEqual([s, "ignored"]);
    const stale = markStale(s);
    expect(applyDelta(stale, delta(12, " x"))).toEqual([stale, "ignored"]);
  });
});

describe("reply refetches", () => {
  const reply = (over: Json = {}) => ({ id: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, state: "streaming", text: "You’ve got two meetings", nextOffset: 25, ...over });

  it("replace a broken preview with the whole prefix", () => {
    const [broken] = applyDelta(mirrorFromSnapshot(snapshot()), delta(17, "meetings"));
    const s = applyReplyState(broken, reply());
    expect(s.previews.get("rpl_1")).toEqual({ replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, text: "You’ve got two meetings", bytes: 25, broken: false, pending: [] });
    expect(applyDelta(s, delta(25, " and a call."))[1]).toBe("appended");
  });

  it("keep text held during the fetch that runs past the prefix's end", () => {
    const hold = (...ds: [number, string][]) => ds.reduce((s, [o, t]) => applyDelta(s, delta(o, t))[0], mirrorFromSnapshot(snapshot()));
    const healed = (s: MirrorState) => applyReplyState(s, reply()).previews.get("rpl_1");
    // Out of order, a repeat of what the prefix covers, and one that starts inside it.
    expect(healed(hold([17, "meetings"], [29, " a call."], [22, "ngs and"]))).toMatchObject({ text: "You’ve got two meetings and a call.", bytes: 37, broken: false, pending: [] });
    // An overlap that disagrees with the prefix is dropped; the prefix is botd's word.
    expect(healed(hold([17, "meetings"], [22, "XYZ and"]))).toMatchObject({ text: "You’ve got two meetings", bytes: 25, broken: false });
    // A hole past the prefix stays broken and keeps what lies beyond it for the next refetch.
    expect(healed(hold([17, "meetings"], [30, "a call."]))).toMatchObject({ text: "You’ve got two meetings", bytes: 25, broken: true, pending: [{ offset: 30, text: "a call." }] });
    // A tail that starts with U+FEFF keeps it, so text and byte count stay in step.
    const bom = healed(hold([17, "meetings"], [22, "ngs\uFEFF and"]));
    expect(bom).toMatchObject({ text: "You’ve got two meetings\uFEFF and", bytes: utf8("You’ve got two meetings\uFEFF and").length, broken: false });
    // A newer generation's prefix owes nothing to the old one's deltas.
    const s2 = applyReplyState(hold([17, "meetings"], [25, " and"]), reply({ generation: 2, text: "Sorry,", nextOffset: 6 }));
    expect(s2.previews.get("rpl_1")).toMatchObject({ generation: 2, text: "Sorry,", broken: false, pending: [] });
  });

  it("never take an older prefix, an older generation or a fenced reply", () => {
    const [longer] = applyDelta(mirrorFromSnapshot(snapshot()), delta(12, " two meetings and"));
    expect(applyReplyState(longer, reply())).toBe(longer);
    const s2 = apply(longer, commit([{ kind: "reply.opened", replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 2 }]));
    expect(applyReplyState(s2, reply())).toBe(s2);
    const closed = apply(s2, commit([{ kind: "reply.closed", replyId: "rpl_1", generation: 2, outcome: "final", messageId: "msg_1" }]));
    expect(applyReplyState(closed, reply({ generation: 2 }))).toBe(closed);
  });

  it("drop the preview when the reply has closed", () => {
    const s = applyReplyState(mirrorFromSnapshot(snapshot()), reply({ state: "closed", outcome: "final", messageId: "msg_9" }));
    expect(s.previews.size).toBe(0);
    expect(s.fenced.get("rpl_1")).toBe(1);
  });

  it("refuse a prefix whose offset isn't its byte length", () => {
    expect(() => applyReplyState(mirrorFromSnapshot(snapshot()), reply({ nextOffset: 23 }))).toThrow(/byte length/);
  });
});

describe("history pages", () => {
  const page = (messages: Json[], next?: string) => ({ threadId: "th_1", messages, ...(next ? { next } : {}) });

  it("merge older messages for the token this mirror holds, then move to the next token", () => {
    const [s1, o1] = mergeHistory(mirrorFromSnapshot(snapshot()), "hist_th_1_40", page([msg("msg_0", 12, "Welcome.")], "hist_th_1_40_p2"));
    expect(o1).toBe("merged");
    expect(texts(s1)[0]).toBe("msg_0:Welcome.");
    expect(s1.history.get("th_1")).toBe("hist_th_1_40_p2");
    const [s2] = mergeHistory(s1, "hist_th_1_40_p2", page([]));
    expect(s2.history.has("th_1")).toBe(false);
  });

  it("ignore a page for any other token", () => {
    const s = mirrorFromSnapshot(snapshot());
    expect(mergeHistory(s, "hist_th_1_30", page([msg("msg_0", 12, "x")]))).toEqual([s, "ignored"]);
  });

  it("lose to deletions and edits the stream already applied", () => {
    const s1 = apply(
      mirrorFromSnapshot(snapshot()),
      commit([
        { kind: "message.updated", message: msg("msg_h2", 20, "Lunch at one.", { rev: "2" }) },
        { kind: "message.deleted", id: "msg_h1", threadId: "th_1", rev: "2" },
      ]),
    );
    const [s2] = mergeHistory(s1, "hist_th_1_40", page([msg("msg_h1", 10, "Old"), msg("msg_h2", 20, "Lunch at noon.")]));
    expect(texts(s2)).toEqual(["msg_h2:Lunch at one.", "msg_1:Morning.", "msg_2:What's on?"]);
  });

  it("refuse a page holding another thread's message or one past the mirror's cut", () => {
    const s = mirrorFromSnapshot(snapshot());
    expect(() => mergeHistory(s, "hist_th_1_40", page([msg("msg_x", 5, "x", { threadId: "th_2" })]))).toThrow(/holds a message of th_2/);
    expect(() => mergeHistory(s, "hist_th_1_40", page([msg("msg_x", 41, "x")]))).toThrow(/after this mirror's cut/);
  });
});

describe("capabilities", () => {
  it("keep only a newer revision, so a slow answer can't turn a flag back", () => {
    const s0 = mirrorFromSnapshot(snapshot());
    expect(applyCapabilities(s0, { revision: "1", workflows: [] })).toBe(s0);
    const s1 = applyCapabilities(s0, { revision: "3", workflows: [{ id: "daily_briefing_v1", revision: "3", cohort: "beta", enabled: false }] });
    expect(workflowEnabled(s1, "daily_briefing_v1")).toBe(false);
    expect(applyCapabilities(emptyMirror(), { revision: "9", workflows: [] })).toBe(emptyMirror());
    expect(() => applyCapabilities(s0, { revision: "4", workflows: [{ id: "Bad-Id", revision: "1", cohort: "c", enabled: true }] })).toThrow(MirrorError);
  });
});

describe("utf8", () => {
  it("counts bytes as the wire does", () => {
    expect(utf8("a’🗓").length).toBe(1 + 3 + 4);
  });
});
