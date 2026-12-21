// The mirror's sync loop (ADR 0383) over both platform transports: snapshot then stream, resume
// from the last applied commit after a drop, rebuild from a snapshot after a gap, and an empty
// mirror the moment the session locks, switches account or signs out, here or in another tab.
import type { MirrorState } from "../protocol/mirror";
import type { MirrorView } from "../protocol/mirrorSync";
import { TabSync } from "../protocol/tabSync";
import { ChannelHub, OLDER } from "../testing/browserFakes";
import { makeRig, MODES, settle, type Answer, type Jar, type Req, type Rig, type RigOptions } from "../testing/mirrorRigs";

type Json = Record<string, unknown>;

const immediately = { sleep: async () => {}, random: () => 0.5 };

const cursorOf = (epoch: string, seq: number) => `c_${epoch}_${seq}`;

const message = (id: string, seq: number, text: string, threadId = "th_1"): Json => ({
  id,
  threadId,
  botId: "bot_1",
  seq: String(seq),
  rev: "1",
  role: "bot",
  state: "final",
  text,
  createdAt: 1797724800000 + seq,
});

function snap(head: number, opts: { epoch?: string; account?: string; messages?: Json[]; replies?: Json[]; history?: string } = {}): Json {
  const epoch = opts.epoch ?? "ep_1";
  return {
    protocolVersion: "1.0",
    scope: { serverId: "srv_rig", accountId: opts.account ?? "acct_ana" },
    epoch,
    head: String(head),
    cursor: cursorOf(epoch, head),
    generatedAt: 1797724800000 + head,
    capabilities: { revision: "1", workflows: [] },
    bots: [],
    arrangement: { rev: "1", order: [], pins: [] },
    threads: [],
    messages: opts.messages ?? [message("msg_1", head, `${opts.account ?? "acct_ana"} at ${head}`)],
    history: opts.history ? [{ threadId: "th_1", token: opts.history }] : [],
    drafts: [],
    readMarkers: [],
    unread: { total: 0, threads: [], bots: [] },
    runs: [],
    steps: [],
    replies: opts.replies ?? [],
    cards: [],
  };
}

const commit = (seq: number, changes: Json[] = [], epoch = "ep_1"): Json => ({
  event: "commit",
  id: cursorOf(epoch, seq),
  data: { epoch, seq: String(seq), prev: String(seq - 1), at: 1797724800000 + seq, changes },
});
const created = (seq: number, text: string) => commit(seq, [{ kind: "message.created", message: message(`msg_${seq}`, seq, text) }]);
const caughtUp = (seq: number, epoch = "ep_1"): Json => ({ event: "caught_up", data: { epoch, seq: String(seq) } });

function wire(records: Json[]): Uint8Array {
  return new TextEncoder().encode(records.map((r) => `event: ${r.event}\n${r.id ? `id: ${r.id}\n` : ""}data: ${JSON.stringify(r.data)}\n\n`).join(""));
}

async function push(rig: Rig, ...records: Json[]) {
  const line = rig.lines.at(-1)!;
  expect(line.closed).toBe(false);
  line.push(wire(records));
  await settle();
}

/** A botd whose snapshot is whatever the test last set, and which opens every stream. */
function serve(rig: Rig, first: Json, extra: (req: Req) => Answer | undefined | Promise<Answer | undefined> = () => undefined) {
  const botd = { snapshot: first };
  rig.handle(async (req) => {
    const custom = await extra(req);
    if (custom) return custom;
    if (req.path === "/api/v1/snapshot") return { status: 200, body: botd.snapshot };
    if (req.path.startsWith("/api/v1/events")) return "stream";
    throw new Error(`unexpected ${req.method} ${req.path}`);
  });
  return botd;
}

const routes = (rig: Rig) => rig.requests.map((r) => (r.cursor ? `events ${r.cursor}` : `${r.method} ${r.path}`));
const texts = (s: MirrorState) => [...s.messages.values()].flat().map((m) => m.text);

async function live(mode: (typeof MODES)[number], opts: RigOptions = {}) {
  const rig = await makeRig(mode, { ...opts, sync: { ...immediately, ...opts.sync } });
  const botd = serve(rig, snap(40));
  rig.sync.start();
  await settle();
  await push(rig, created(41, "Two meetings."), caughtUp(41));
  return { rig, botd };
}

const rigs: Rig[] = [];
afterEach(() => {
  for (const r of rigs.splice(0)) r.dispose();
});
const track = <T extends { rig: Rig }>(x: T) => {
  rigs.push(x.rig);
  return x;
};

for (const mode of MODES) {
  describe(`the mirror sync loop, ${mode} (ADR 0383)`, () => {
    it("takes a snapshot, streams from its cursor and goes live", async () => {
      const { rig } = track(await live(mode));
      expect(routes(rig)).toEqual(["GET /api/v1/snapshot", "events c_ep_1_40"]);
      expect(rig.sync.state).toMatchObject({ seq: "41", cursor: "c_ep_1_41", stale: false });
      expect(texts(rig.sync.state)).toEqual(["acct_ana at 40", "Two meetings."]);
      expect(rig.sync.view).toMatchObject({ status: "live", canAct: true });
    });

    it("resumes from the last applied commit after a drop, keeping what it holds", async () => {
      const { rig } = track(await live(mode));
      rig.lines.at(-1)!.end("fail");
      await settle();
      expect(routes(rig)).toEqual(["GET /api/v1/snapshot", "events c_ep_1_40", "events c_ep_1_41"]);
      expect(rig.sync.view.status).toBe("replaying");
      expect(texts(rig.sync.state)).toContain("Two meetings.");
      await push(rig, created(42, "And a call."), caughtUp(42));
      expect(rig.sync.state.seq).toBe("42");
      expect(rig.sync.view.status).toBe("live");
    });

    it("ignores repeats and rebuilds from a fresh snapshot at a gap", async () => {
      const { rig, botd } = track(await live(mode));
      await push(rig, created(41, "Two meetings."));
      expect(rig.sync.state.seq).toBe("41");
      botd.snapshot = snap(43);
      await push(rig, created(43, "Out of order."));
      expect(routes(rig).slice(2)).toEqual(["GET /api/v1/snapshot", "events c_ep_1_43"]);
      expect(rig.sync.state).toMatchObject({ seq: "43", stale: false });
      expect(texts(rig.sync.state)).toEqual(["acct_ana at 43"]);
    });

    it("rebuilds when botd refuses the cursor, or resets the log", async () => {
      const { rig, botd } = track(await live(mode));
      let refused = false;
      rig.handle(async (req) => {
        if (req.cursor === "c_ep_1_41" && !refused) {
          refused = true;
          return { status: 410, body: { code: "resnapshot_required", error: "Start again.", reason: "too_old" } };
        }
        if (req.path === "/api/v1/snapshot") return { status: 200, body: botd.snapshot };
        return "stream";
      });
      botd.snapshot = snap(45);
      rig.lines.at(-1)!.end("end");
      await settle();
      expect(routes(rig).slice(2)).toEqual(["events c_ep_1_41", "GET /api/v1/snapshot", "events c_ep_1_45"]);
      botd.snapshot = snap(1, { epoch: "ep_2" });
      await push(rig, { event: "reset", data: { epoch: "ep_2", reason: "restored" } });
      expect(rig.sync.state).toMatchObject({ epoch: "ep_2", seq: "1", cursor: "c_ep_2_1" });
    });

    it("refetches a reply whose deltas left a hole, while streaming", async () => {
      const rig = (await makeRig(mode, { sync: immediately })) as Rig;
      rigs.push(rig);
      const replies = [{ id: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, state: "streaming", text: "You’ve got", nextOffset: 12 }];
      serve(rig, snap(40, { replies }), (req) =>
        req.path === "/api/v1/replies/rpl_1" ? { status: 200, body: { ...replies[0], text: "You’ve got two meetings", nextOffset: 25 } } : undefined,
      );
      rig.sync.start();
      await settle();
      await push(rig, { event: "delta", data: { replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, offset: 20, text: "meetings" } });
      expect(routes(rig)).toContain("GET /api/v1/replies/rpl_1");
      expect(rig.sync.state.previews.get("rpl_1")).toMatchObject({ text: "You’ve got two meetings", broken: false });
      await push(rig, { event: "delta", data: { replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, offset: 25, text: "." } });
      expect(rig.sync.state.previews.get("rpl_1")?.text).toBe("You’ve got two meetings.");
    });

    it("keeps text that streams in while a refetch is in flight", async () => {
      const rig = await makeRig(mode, { sync: immediately });
      rigs.push(rig);
      const replies = [{ id: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, state: "streaming", text: "You’ve got", nextOffset: 12 }];
      let release!: () => void;
      const answered = new Promise<void>((r) => (release = r));
      serve(rig, snap(40, { replies }), async (req) => {
        if (req.path !== "/api/v1/replies/rpl_1") return undefined;
        // botd read the prefix before " and a call." streamed; the answer lands after it.
        await answered;
        return { status: 200, body: { ...replies[0], text: "You’ve got two meetings", nextOffset: 25 } };
      });
      const d = (offset: number, text: string) => ({ event: "delta", data: { replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, offset, text } });
      rig.sync.start();
      await settle();
      await push(rig, d(17, "meetings"));
      await push(rig, d(25, " and a call."));
      expect(rig.sync.state.previews.get("rpl_1")).toMatchObject({ text: "You’ve got", broken: true });
      release();
      await settle();
      expect(routes(rig).filter((r) => r === "GET /api/v1/replies/rpl_1")).toHaveLength(1);
      expect(rig.sync.state.previews.get("rpl_1")).toMatchObject({ text: "You’ve got two meetings and a call.", bytes: 37, broken: false, pending: [] });
      await push(rig, d(37, " Bring notes."));
      expect(rig.sync.state.previews.get("rpl_1")?.text).toBe("You’ve got two meetings and a call. Bring notes.");
    });

    it("refetches again when what it held still leaves a hole past the prefix", async () => {
      const rig = await makeRig(mode, { sync: immediately });
      rigs.push(rig);
      const replies = [{ id: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, state: "streaming", text: "You’ve got", nextOffset: 12 }];
      const prefixes = ["You’ve got two meetings", "You’ve got two meetings and a call."];
      serve(rig, snap(40, { replies }), (req) => {
        if (req.path !== "/api/v1/replies/rpl_1") return undefined;
        const text = prefixes.shift()!;
        return { status: 200, body: { ...replies[0], text, nextOffset: new TextEncoder().encode(text).length } };
      });
      rig.sync.start();
      await settle();
      await push(rig, { event: "delta", data: { replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, offset: 30, text: "a call." } });
      await settle(16);
      expect(routes(rig).filter((r) => r === "GET /api/v1/replies/rpl_1")).toHaveLength(2);
      expect(rig.sync.state.previews.get("rpl_1")).toMatchObject({ text: "You’ve got two meetings and a call.", broken: false });
    });

    it("retries a refetch that failed on a dropped request or a busy Server, a bounded number of times", async () => {
      const replies = [{ id: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, state: "streaming", text: "You’ve got", nextOffset: 12 }];
      const healed = { status: 200, body: { ...replies[0], text: "You’ve got two meetings", nextOffset: 25 } };
      const hole = { event: "delta", data: { replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, offset: 20, text: "meetings" } };
      const fetches = (rig: Rig) => routes(rig).filter((r) => r === "GET /api/v1/replies/rpl_1").length;
      const busy = { status: 503, body: { code: "unavailable", error: "Busy." } };

      const flaky = await makeRig(mode, { sync: immediately });
      rigs.push(flaky);
      const answers: (Answer | "drop")[] = ["drop", busy, healed];
      serve(flaky, snap(40, { replies }), (req) => {
        if (req.path !== "/api/v1/replies/rpl_1") return undefined;
        const a = answers.shift()!;
        if (a === "drop") throw new TypeError("network down");
        return a;
      });
      flaky.sync.start();
      await settle();
      await push(flaky, hole);
      await settle(32);
      expect(fetches(flaky)).toBe(3);
      expect(flaky.sync.state.previews.get("rpl_1")).toMatchObject({ text: "You’ve got two meetings", broken: false });

      const down = await makeRig(mode, { sync: immediately });
      rigs.push(down);
      serve(down, snap(40, { replies }), (req) => (req.path === "/api/v1/replies/rpl_1" ? busy : undefined));
      down.sync.start();
      await settle();
      await push(down, hole);
      await settle(64);
      expect(fetches(down)).toBe(5);
      expect(down.sync.state.previews.get("rpl_1")?.broken).toBe(true);
      expect(down.sync.view.status).toBe("replaying");

      const gone = await makeRig(mode, { sync: immediately });
      rigs.push(gone);
      serve(gone, snap(40, { replies }), (req) => (req.path === "/api/v1/replies/rpl_1" ? { status: 404, body: { code: "not_found", error: "No such reply." } } : undefined));
      gone.sync.start();
      await settle();
      await push(gone, hole);
      await settle(32);
      expect(fetches(gone)).toBe(1);
    });

    it("drops a reply fetched before a fresh snapshot, so a finished preview doesn't come back", async () => {
      const rig = await makeRig(mode, { sync: immediately });
      rigs.push(rig);
      const replies = [{ id: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, state: "streaming", text: "You’ve got", nextOffset: 12 }];
      let release!: () => void;
      const answered = new Promise<void>((r) => (release = r));
      const botd = serve(rig, snap(40, { replies }), async (req) => {
        if (req.path !== "/api/v1/replies/rpl_1") return undefined;
        // botd read the prefix while the reply streamed; the answer lands after the rebuild.
        await answered;
        return { status: 200, body: { ...replies[0], text: "You’ve got two meetings", nextOffset: 25 } };
      });
      rig.sync.start();
      await settle();
      await push(rig, { event: "delta", data: { replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, offset: 20, text: "meetings" } });
      expect(rig.sync.state.previews.get("rpl_1")?.broken).toBe(true);
      expect(routes(rig)).toContain("GET /api/v1/replies/rpl_1");

      const final = message("msg_41", 41, "You’ve got two meetings and a call.");
      await push(
        rig,
        commit(41, [
          { kind: "message.created", message: final },
          { kind: "reply.closed", replyId: "rpl_1", generation: 1, outcome: "final", messageId: "msg_41" },
        ]),
      );
      expect(rig.sync.state.previews.has("rpl_1")).toBe(false);

      // A gap: the fresh snapshot holds the final message, and neither the closed reply nor its fence.
      botd.snapshot = snap(43, { messages: [final] });
      await push(rig, created(43, "Out of order."));
      expect(rig.sync.state).toMatchObject({ seq: "43", stale: false });
      expect(rig.sync.state.fenced.has("rpl_1")).toBe(false);

      release();
      await settle();
      expect(rig.sync.state.previews.has("rpl_1")).toBe(false);
      expect(texts(rig.sync.state)).toEqual(["You’ve got two meetings and a call."]);
      expect(rig.sync.view.status).toBe("replaying");
    });

    it("heals a hole on the rebuilt mirror once a fetch from before the rebuild is dropped", async () => {
      const rig = await makeRig(mode, { sync: immediately });
      rigs.push(rig);
      const reply = (text: string) => ({ id: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, state: "streaming", text, nextOffset: new TextEncoder().encode(text).length });
      let release!: () => void;
      const answered = new Promise<void>((r) => (release = r));
      let fetched = 0;
      const botd = serve(rig, snap(40, { replies: [reply("You’ve got")] }), async (req) => {
        if (req.path !== "/api/v1/replies/rpl_1") return undefined;
        if (++fetched === 1) {
          await answered;
          return { status: 200, body: reply("You’ve got two meetings") };
        }
        return { status: 200, body: reply("You’ve got two meetings and a call.") };
      });
      const d = (offset: number, text: string) => ({ event: "delta", data: { replyId: "rpl_1", runId: "run_1", threadId: "th_1", generation: 1, offset, text } });
      rig.sync.start();
      await settle();
      await push(rig, d(17, "meetings"));
      expect(fetched).toBe(1);

      // A gap rebuilds the mirror mid-fetch, and the rebuilt preview breaks while that fetch is out.
      botd.snapshot = snap(43, { replies: [reply("You’ve got two meetings")] });
      await push(rig, created(43, "Out of order."));
      expect(rig.sync.state).toMatchObject({ seq: "43", stale: false });
      await push(rig, d(30, "a call."));
      expect(rig.sync.state.previews.get("rpl_1")?.broken).toBe(true);
      expect(fetched).toBe(1);

      release();
      await settle();
      expect(fetched).toBe(2);
      expect(rig.sync.state.previews.get("rpl_1")).toMatchObject({ text: "You’ve got two meetings and a call.", broken: false });
    });

    it("restarts paging from a fresh snapshot when a history token expires", async () => {
      const rig = await makeRig(mode, { sync: immediately });
      rigs.push(rig);
      const botd = serve(rig, snap(40, { history: "hist_th_1_40" }), (req) => {
        if (req.path === "/api/v1/history?token=hist_th_1_40") return { status: 410, body: { code: "page_expired", error: "This page has expired." } };
        if (req.path === "/api/v1/history?token=hist_th_1_42") return { status: 200, body: { threadId: "th_1", messages: [message("msg_0", 5, "Older.")] } };
        return undefined;
      });
      rig.sync.start();
      await settle();
      await push(rig, caughtUp(40));
      botd.snapshot = snap(42, { history: "hist_th_1_42" });
      expect(await rig.sync.loadOlder("th_1")).toBe("expired");
      await settle();
      expect(routes(rig)).toEqual(["GET /api/v1/snapshot", "events c_ep_1_40", "GET /api/v1/history?token=hist_th_1_40", "GET /api/v1/snapshot", "events c_ep_1_42"]);
      expect(rig.sync.state).toMatchObject({ seq: "42", stale: false });
      expect(rig.sync.state.history.get("th_1")).toBe("hist_th_1_42");
      expect(await rig.sync.loadOlder("th_1")).toBe("applied");
      expect(texts(rig.sync.state)).toEqual(["Older.", "acct_ana at 42"]);
    });

    for (const step of ["refreshCapabilities", "refetchReply", "loadOlder"] as const) {
      it(`goes read-only with the update banner when ${step} gets 426`, async () => {
        const rig = await makeRig(mode, { sync: immediately });
        rigs.push(rig);
        serve(rig, snap(40, { history: "hist_th_1_40" }), (req) =>
          /^\/api\/v1\/(capabilities|replies|history)/.test(req.path) ? { status: 426, body: OLDER } : undefined,
        );
        rig.sync.start();
        await settle();
        await push(rig, created(41, "Two meetings."), caughtUp(41));
        expect(rig.sync.view.canAct).toBe(true);
        const outcome = step === "refreshCapabilities" ? rig.sync.refreshCapabilities() : step === "refetchReply" ? rig.sync.refetchReply("rpl_1") : rig.sync.loadOlder("th_1");
        expect(await outcome).toBe("update_required");
        const before = rig.requests.length;
        await settle();
        expect(rig.requests.length).toBe(before);
        expect(rig.sync.state).toMatchObject({ seq: "41", stale: true });
        expect(texts(rig.sync.state)).toContain("Two meetings.");
        expect(rig.sync.view).toMatchObject({ status: "update_required", updateRequired: true, canAct: false, update: { serverVersion: "1.1" } });
      });
    }

    it("runs one loop after a stop and an immediate start", async () => {
      // Two loops would close each other's streams without end; a bounded nap budget turns that into a failure, not a hang.
      let naps = 20;
      const sleep = () => (naps-- > 0 ? Promise.resolve() : new Promise<void>(() => {}));
      const { rig } = track(await live(mode, { sync: { sleep } }));
      const before = rig.requests.length;
      rig.sync.stop();
      rig.sync.start();
      await settle(16);
      expect(routes(rig).slice(before)).toEqual(["events c_ep_1_41"]);
      await push(rig, created(42, "And a call."), caughtUp(42));
      await settle(16);
      expect(routes(rig).slice(before)).toEqual(["events c_ep_1_41"]);
      expect(rig.sync.state.seq).toBe("42");
      expect(rig.sync.view.status).toBe("live");
    });

    it("stops at update_required and keeps the mirror read-only", async () => {
      const { rig } = track(await live(mode));
      await push(rig, { event: "update_required", data: OLDER });
      const before = rig.requests.length;
      await settle();
      expect(rig.requests.length).toBe(before);
      expect(rig.sync.state).toMatchObject({ seq: "41", stale: true });
      expect(texts(rig.sync.state)).toContain("Two meetings.");
      expect(rig.sync.view).toMatchObject({ status: "update_required", updateRequired: true, canAct: false, update: { serverVersion: "1.1" } });
    });

    it("rebuilds from a snapshot after a record it can't read, or a change it can't apply", async () => {
      const { rig, botd } = track(await live(mode));
      botd.snapshot = snap(44);
      await push(rig, { event: "update_required", data: { serverVersion: "1.1" } });
      expect(rig.sync.state).toMatchObject({ seq: "44", stale: false });
      expect(rig.sync.view.updateRequired).toBe(false);
      botd.snapshot = snap(46);
      await push(rig, commit(45, [{ kind: "draft.updated", draft: { threadId: "th_1" } }]));
      expect(routes(rig).slice(-2)).toEqual(["GET /api/v1/snapshot", "events c_ep_1_46"]);
      expect(rig.sync.state).toMatchObject({ seq: "46", cursor: "c_ep_1_46", stale: false });
    });

    it("empties the mirror on lock and starts again on unlock", async () => {
      const { rig } = track(await live(mode));
      const seen: [MirrorState, MirrorView][] = [];
      rig.sync.subscribe((s, v) => seen.push([s, v]));
      rig.lock();
      await settle();
      expect(rig.sync.state.seq).toBeNull();
      expect(rig.sync.state.messages.size).toBe(0);
      expect(rig.sync.view).toMatchObject({ status: "locked", canAct: false });
      expect(rig.lines.at(-1)!.closed || mode === "electron").toBe(true);
      expect(seen[0][0].seq).toBeNull();
      const before = rig.requests.length;
      rig.unlock();
      await settle();
      expect(routes(rig).slice(before)).toEqual(["GET /api/v1/snapshot", "events c_ep_1_40"]);
      expect(rig.sync.state.seq).toBe("40");
    });

    it("empties the mirror on sign-out and stays empty", async () => {
      const { rig } = track(await live(mode));
      const before = rig.requests.length;
      await rig.signOut();
      await settle();
      expect(rig.sync.state).toMatchObject({ seq: null, cursor: null, scope: null });
      expect(rig.sync.state.messages.size + rig.sync.state.drafts.size + rig.sync.state.previews.size).toBe(0);
      expect(rig.sync.view.status).toBe("signed_out");
      expect(rig.requests.length).toBe(before);
      expect(await rig.sync.takeSnapshot()).toBe("no_session");
    });

    it("empties the mirror before another account's snapshot arrives", async () => {
      const { rig, botd } = track(await live(mode));
      const seen: (string | null)[] = [];
      rig.sync.subscribe((s) => seen.push(s.scope?.accountId ?? null));
      botd.snapshot = snap(7, { account: "acct_bob" });
      await rig.switchAccount("acct_bob");
      await settle();
      expect(seen[0]).toBeNull();
      expect(seen.filter((a) => a === "acct_ana")).toEqual([]);
      expect(rig.sync.state).toMatchObject({ seq: "7", scope: { accountId: "acct_bob" } });
      expect(texts(rig.sync.state)).toEqual(["acct_bob at 7"]);
    });

    it("drops an answer that arrives after its session ended", async () => {
      const rig = await makeRig(mode, { sync: immediately });
      rigs.push(rig);
      let release!: () => void;
      const held = new Promise<void>((r) => (release = r));
      let first = true;
      rig.handle(async (req) => {
        if (req.path === "/api/v1/snapshot" && first) {
          first = false;
          await held;
          return { status: 200, body: snap(40) };
        }
        if (req.path === "/api/v1/snapshot") return { status: 200, body: snap(3, { account: "acct_bob" }) };
        return "stream";
      });
      rig.sync.start();
      await settle();
      await rig.switchAccount("acct_bob");
      await settle();
      release();
      await settle();
      expect(rig.sync.state).toMatchObject({ seq: "3", scope: { accountId: "acct_bob" } });
      expect(texts(rig.sync.state)).toEqual(["acct_bob at 3"]);
    });

    it("refuses another account's snapshot without a session change, and keeps nothing", async () => {
      const { rig, botd } = track(await live(mode));
      botd.snapshot = snap(50, { account: "acct_bob" });
      await push(rig, created(43, "gap"));
      expect(rig.sync.state.seq).toBeNull();
      expect(rig.sync.state.messages.size).toBe(0);
      expect(rig.sync.view.error).toMatch(/another partition/);
    });

    it("backs off between failed attempts, and recovers", async () => {
      const delays: number[] = [];
      let wake: () => void = () => {};
      const rig = await makeRig(mode, { sync: { backoff: { min: 100, max: 1000 }, random: () => 1, sleep: (ms) => (delays.push(ms), new Promise<void>((r) => (wake = r))) } });
      rigs.push(rig);
      let failures = 4;
      rig.handle((req) => {
        if (req.path === "/api/v1/snapshot") return failures-- > 0 ? { status: 503, body: { code: "unavailable", error: "Busy." } } : { status: 200, body: snap(40) };
        return "stream";
      });
      rig.sync.start();
      for (let i = 0; i < 4; i++) {
        await settle();
        expect(rig.sync.view.status).toBe("reconnecting");
        wake();
      }
      await settle();
      expect(delays).toEqual([100, 200, 400, 800]);
      expect(rig.sync.view.status).toBe("replaying");
      expect(rig.sync.state.seq).toBe("40");
    });

    it("backs off rebuilds that make no progress, and rebuilds at once after progress", async () => {
      const delays: number[] = [];
      let wake: () => void = () => {};
      const rig = await makeRig(mode, { sync: { backoff: { min: 100, max: 1000 }, random: () => 1, sleep: (ms) => (delays.push(ms), new Promise<void>((r) => (wake = r))) } });
      rigs.push(rig);
      serve(rig, snap(40));
      rig.sync.start();
      await settle();
      const unreadable = { event: "update_required", data: { serverVersion: "1.1" } };
      const snapshots = () => routes(rig).filter((r) => r === "GET /api/v1/snapshot").length;
      await push(rig, unreadable);
      expect(delays).toEqual([]);
      expect(snapshots()).toBe(2);
      for (const ms of [100, 200, 400]) {
        await push(rig, unreadable);
        expect(rig.sync.view).toMatchObject({ status: "stale", canAct: false });
        expect(delays.at(-1)).toBe(ms);
        const before = snapshots();
        wake();
        await settle();
        expect(snapshots()).toBe(before + 1);
      }
      // A stream that reached caught_up made progress: its rebuild is immediate and the backoff starts over.
      await push(rig, caughtUp(40), unreadable);
      expect(delays).toEqual([100, 200, 400]);
      expect(snapshots()).toBe(6);
      await push(rig, unreadable);
      expect(delays).toEqual([100, 200, 400, 100]);
    });

    it("stops touching the transport once disposed", async () => {
      const { rig } = track(await live(mode));
      rig.sync.dispose();
      const before = rig.requests.length;
      await rig.switchAccount("acct_bob");
      await settle();
      expect(rig.requests.length).toBe(before);
      expect(rig.sync.state.seq).toBeNull();
    });
  });
}

describe("the mirror across browser tabs (ADR 0383)", () => {
  async function tabs() {
    const hub = new ChannelHub();
    const jar: Jar = { account: "acct_ana", signedIn: true, sessions: 1 };
    const tab = (name: string) => new TabSync({ BroadcastChannel: hub.ctor() }, name);
    const a = track(await live("browser", { jar, tabSync: tab("a") }));
    const b = await makeRig("browser", { jar, tabSync: tab("b"), sync: immediately });
    rigs.push(b);
    return { a: a.rig, botd: a.botd, b };
  }

  it("empties every tab's mirror when one tab signs out", async () => {
    const { a, b } = await tabs();
    expect(a.sync.state.seq).toBe("41");
    await b.signOut();
    await settle();
    expect(a.sync.state).toMatchObject({ seq: null, scope: null });
    expect(a.sync.view.status).toBe("signed_out");
    expect(a.lines.at(-1)!.closed).toBe(true);
  });

  it("moves every tab to the account another tab switched to, emptying it first", async () => {
    const { a, b, botd } = await tabs();
    const seen: (string | null)[] = [];
    a.sync.subscribe((s) => seen.push(s.scope?.accountId ?? null));
    botd.snapshot = snap(9, { account: "acct_bob" });
    await b.switchAccount("acct_bob");
    await settle(16);
    expect(seen[0]).toBeNull();
    expect(seen).not.toContain("acct_ana");
    expect(a.sync.state).toMatchObject({ seq: "9", scope: { accountId: "acct_bob" } });
  });
});

describe("the Windows lifecycle (ADR 0383)", () => {
  it("empties the mirror when the main process withdraws the session without a new generation", async () => {
    const { rig } = track(await live("electron"));
    rig.lifecycle!({ active: null });
    await settle();
    expect(rig.sync.state.seq).toBeNull();
    expect(rig.sync.view.status).toBe("signed_out");
  });

  it("keeps the mirror through a lifecycle update that changes nothing it depends on", async () => {
    const { rig } = track(await live("electron"));
    rig.lifecycle!({ reason: "refreshed" });
    await settle();
    expect(rig.sync.state.seq).toBe("41");
    expect(rig.sync.view.status).toBe("live");
  });
});
