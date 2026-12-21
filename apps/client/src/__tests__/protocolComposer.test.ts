// The Windows and web composer (ADR 0386): Drafts saved after a pause and followed by every
// other window (M2), sends that go out once however often they are retried, Read Markers
// that only move forward and unread counts that agree everywhere (M3). Each test runs two
// windows of one Account against one stand-in botd: two web tabs, two Windows windows, and
// Windows beside the web. Every browser write must carry exactly one CSRF header, and nothing
// the Windows page hands the main process may carry a credential.
import { MirrorChat } from "../protocol/chat";
import { MAX_TEXT, type DraftComposer } from "../protocol/composer";
import { threadMessages } from "../protocol/mirror";
import { TabSync } from "../protocol/tabSync";
import { ChannelHub } from "../testing/browserFakes";
import { FakeBotd, ManualTimers } from "../testing/fakeBotd";
import { makeRig, MODES, settle, type Jar, type Mode, type Req, type Rig } from "../testing/mirrorRigs";

type Json = Record<string, unknown>;

const PAIRS: [string, Mode, Mode][] = [
  ["two web tabs", "browser", "browser"],
  ["two Windows windows", "electron", "electron"],
  ["Windows and the web", "electron", "browser"],
];

const DEBOUNCE = 500;
const MAX_WAIT = 2000;
const RETRY = { retries: 2, backoff: { min: 100, max: 1000 }, sleep: async () => {}, random: () => 0.5 };

interface Win {
  name: string;
  rig: Rig;
  chat: MirrorChat;
  visible: boolean;
  c(threadId?: string): DraftComposer;
}

class World {
  readonly botd: FakeBotd;
  readonly timers = new ManualTimers();
  readonly wins: Win[] = [];
  private readonly hub = new ChannelHub();
  readonly jar: Jar = { account: "acct_ana", signedIn: true, sessions: 1 };

  constructor(threads?: Record<string, string[]>) {
    this.botd = new FakeBotd({ threads });
  }

  async open(mode: Mode, name: string): Promise<Win> {
    const shared = mode === "browser" ? { jar: this.jar, tabSync: new TabSync({ BroadcastChannel: this.hub.ctor() }, name) } : {};
    const rig = this.botd.attach(await makeRig(mode, { ...shared, sync: { sleep: this.botd.sleep, random: () => 0.5 } }));
    let n = 0;
    const win = { name, rig, visible: true } as Win;
    win.chat = new MirrorChat(rig.sync, {
      timers: this.timers,
      retry: RETRY,
      debounceMs: DEBOUNCE,
      maxWaitMs: MAX_WAIT,
      newCommandId: () => `cmd_${name}_${String(++n).padStart(4, "0")}`,
      foreground: () => win.visible,
    });
    win.c = (threadId = "th_1") => win.chat.composer(threadId);
    rig.sync.start();
    this.wins.push(win);
    return win;
  }

  async pair(a: Mode, b: Mode): Promise<[Win, Win]> {
    const pair: [Win, Win] = [await this.open(a, "a"), await this.open(b, "b")];
    await this.idle();
    expect(pair.map((w) => w.rig.sync.view.status)).toEqual(["live", "live"]);
    return pair;
  }

  idle(): Promise<void> {
    return settle(30);
  }

  /** Every command botd handled, by kind, as it parsed them. */
  got(kind: string, from?: Win): Json[] {
    return this.botd.commands.filter((c) => c.body.kind === kind && (!from || c.from === from.rig)).map((c) => c.body);
  }

  texts(w: Win, threadId = "th_1"): string[] {
    return threadMessages(w.rig.sync.state, threadId).map((m) => m.text);
  }

  dispose(): void {
    for (const w of this.wins) {
      w.chat.dispose();
      w.rig.dispose();
    }
  }
}

/** The POSTs a window made for one command ID, by body. */
const posted = (w: Win, commandId: string): unknown[] => w.rig.requests.filter((r: Req) => r.method === "POST" && (r.body as Json | undefined)?.commandId === commandId).map((r) => r.body);

let world: World;
afterEach(() => {
  // The web: every write carried exactly the session's CSRF token, every read none, all same-origin.
  expect(world.botd.csrf).toEqual([]);
  // Windows: what crossed the bridge names generations, resources and commands, never a credential.
  for (const w of world.wins) {
    if (!w.rig.ipc) continue;
    const crossed = JSON.stringify(w.rig.ipc);
    expect(crossed).not.toMatch(/authorization|bearer|cookie|csrf|password|"token"|secret/i);
    for (const [name, payload] of w.rig.ipc.filter(([n]) => n === "protocolCommand")) {
      expect([name, Object.keys(payload as Json).sort()]).toEqual([name, ["command", "generation"]]);
    }
  }
  world.dispose();
});

for (const [label, A, B] of PAIRS) {
  describe(`the composer, ${label} (ADR 0386, M2)`, () => {
    beforeEach(() => {
      world = new World();
    });

    it("saves after a pause in typing, over the revision it is based on, and the other window follows", async () => {
      const [a, b] = await world.pair(A, B);
      const [ca, cb] = [a.c(), b.c()];
      expect(ca.view).toMatchObject({ text: "", rev: "0", status: "synced" });
      ca.setText("Book");
      world.timers.advance(200);
      ca.setText("Book the venue");
      world.timers.advance(DEBOUNCE - 1);
      await world.idle();
      expect(world.got("draft.save")).toEqual([]);
      expect(ca.view.status).toBe("unsaved");
      world.timers.advance(1);
      await world.idle();
      expect(world.got("draft.save")).toEqual([{ protocolVersion: "1.0", commandId: "cmd_a_0001", kind: "draft.save", threadId: "th_1", baseRev: "0", text: "Book the venue" }]);
      expect(ca.view).toMatchObject({ text: "Book the venue", rev: "1", status: "synced" });
      expect(cb.view).toMatchObject({ text: "Book the venue", rev: "1", status: "synced", conflict: null });
      // A window opened later starts from the Server's revision.
      const c = await world.open(A, "c");
      await world.idle();
      expect(c.c().view).toMatchObject({ text: "Book the venue", rev: "1", status: "synced" });
    });

    it("saves at least every maxWait while typing goes on, one save at a time", async () => {
      const [a, b] = await world.pair(A, B);
      const ca = a.c();
      for (let i = 1; i <= 5; i++) {
        ca.setText("x".repeat(i));
        world.timers.advance(400);
      }
      await world.idle();
      expect(world.got("draft.save").map((s) => [s.baseRev, s.text])).toEqual([["0", "xxxxx"]]);
      ca.setText("xxxxxx");
      world.timers.advance(DEBOUNCE);
      await world.idle();
      expect(world.got("draft.save").map((s) => [s.baseRev, s.text])).toEqual([
        ["0", "xxxxx"],
        ["1", "xxxxxx"],
      ]);
      expect(b.c().view).toMatchObject({ text: "xxxxxx", rev: "2" });
    });

    it("never overwrites newer text: a dirty window gets an explicit conflict, and Keep mine saves over it", async () => {
      const [a, b] = await world.pair(A, B);
      const [ca, cb] = [a.c(), b.c()];
      ca.setText("Friday");
      await ca.flush();
      await world.idle();
      cb.setText("Saturday");
      ca.setText("Sunday");
      await ca.flush();
      await world.idle();
      expect(cb.view).toMatchObject({ text: "Saturday", rev: "1", status: "conflict", conflict: { theirs: { rev: "2", text: "Sunday" } }, canSend: false });
      expect(await cb.send()).toEqual({ ok: false, reason: "conflict" });
      world.timers.advance(MAX_WAIT * 5);
      await world.idle();
      expect(world.got("draft.save", b)).toEqual([]);
      await cb.keepMine();
      await world.idle();
      expect(world.got("draft.save", b)).toEqual([expect.objectContaining({ baseRev: "2", text: "Saturday" })]);
      expect(cb.view).toMatchObject({ text: "Saturday", rev: "3", status: "synced", conflict: null });
      expect(ca.view).toMatchObject({ text: "Saturday", rev: "3", status: "synced" });
    });

    it("keeps a stale save's rejection, never resends it, and Take theirs drops the local text", async () => {
      const [a, b] = await world.pair(A, B);
      const [ca, cb] = [a.c(), b.c()];
      ca.setText("Plan");
      await ca.flush();
      await world.idle();
      world.botd.holdStream = true;
      ca.setText("Plan A");
      await ca.flush();
      expect(ca.view).toMatchObject({ rev: "2", status: "synced" });
      cb.setText("Plan B");
      world.timers.advance(DEBOUNCE);
      await world.idle();
      expect(world.got("draft.save", b)).toEqual([expect.objectContaining({ baseRev: "1", text: "Plan B" })]);
      expect(cb.view).toMatchObject({ text: "Plan B", status: "conflict", conflict: { theirs: { rev: "2", text: "Plan A" } } });
      world.timers.advance(60_000);
      world.botd.release();
      await world.idle();
      expect(world.got("draft.save", b)).toHaveLength(1);
      expect(cb.view.status).toBe("conflict");
      cb.takeTheirs();
      world.timers.advance(60_000);
      await world.idle();
      expect(cb.view).toMatchObject({ text: "Plan A", rev: "2", status: "synced", conflict: null });
      expect(world.got("draft.save", b)).toHaveLength(1);
    });

    it("the same text saved in both windows converges without a conflict", async () => {
      const [a, b] = await world.pair(A, B);
      const [ca, cb] = [a.c(), b.c()];
      world.botd.holdStream = true;
      ca.setText("Same");
      cb.setText("Same");
      await ca.flush();
      await cb.flush();
      world.botd.release();
      await world.idle();
      expect([ca.view, cb.view]).toEqual([expect.objectContaining({ text: "Same", rev: "1", status: "synced" }), expect.objectContaining({ text: "Same", rev: "1", status: "synced" })]);
    });

    it("Discard clears the Draft in every window", async () => {
      const [a, b] = await world.pair(A, B);
      const [ca, cb] = [a.c(), b.c()];
      ca.setText("Draft");
      await ca.flush();
      await world.idle();
      await cb.discard();
      await world.idle();
      expect(world.got("draft.save", b)).toEqual([expect.objectContaining({ baseRev: "1", text: "" })]);
      expect([ca.view.text, ca.view.rev, cb.view.text, cb.view.rev]).toEqual(["", "2", "", "2"]);
    });

    it("sends once when the answer is lost and the retry carries the same ID and body", async () => {
      const [a, b] = await world.pair(A, B);
      const [ca, cb] = [a.c(), b.c()];
      ca.setText("Ship it");
      await ca.flush();
      await world.idle();
      world.botd.fail({ kind: "message.send", when: "after" });
      const sent = await ca.send();
      expect(sent).toMatchObject({ ok: true, message: { commandId: "cmd_a_0002", draftRev: "1", text: "Ship it" } });
      await world.idle();
      const want = { protocolVersion: "1.0", commandId: "cmd_a_0002", kind: "message.send", threadId: "th_1", draftRev: "1", text: "Ship it" };
      expect(posted(a, "cmd_a_0002")).toEqual([want, want]);
      expect(world.got("message.send")).toEqual([want, want]);
      expect(world.botd.messages.get("th_1")!.map((m) => m.text)).toEqual(["Ship it"]);
      for (const w of [a, b]) expect(world.texts(w)).toEqual(["Ship it"]);
      expect(ca.view).toMatchObject({ text: "", rev: "2", status: "synced", outgoing: [], canSend: false });
      expect(cb.view).toMatchObject({ text: "", rev: "2", status: "synced", outgoing: [] });
    });

    it("shows a send as outgoing until its commit arrives, and never twice", async () => {
      const [a, b] = await world.pair(A, B);
      const [ca, cb] = [a.c(), b.c()];
      world.botd.sendsPending = true;
      ca.setText("Later");
      await ca.flush();
      await world.idle();
      await ca.send();
      await world.idle();
      expect(ca.view).toMatchObject({ text: "", outgoing: [{ commandId: "cmd_a_0002", state: "accepted", text: "Later" }], canSend: false });
      expect(cb.view).toMatchObject({ text: "Later", rev: "1" });
      ca.setText("And then");
      world.timers.advance(DEBOUNCE);
      await world.idle();
      expect(world.got("draft.save", a)).toHaveLength(1);
      world.botd.commitPending();
      await world.idle();
      expect(world.texts(a)).toEqual(["Later"]);
      expect(ca.view.outgoing).toEqual([]);
      expect(cb.view).toMatchObject({ text: "", rev: "2" });
      // What was typed after the send is a new Draft over the consumed revision.
      world.timers.advance(DEBOUNCE);
      await world.idle();
      expect(world.got("draft.save", a).at(-1)).toMatchObject({ baseRev: "2", text: "And then" });
      await world.idle();
      expect(cb.view).toMatchObject({ text: "And then", rev: "3" });
    });

    it("looks a pending send up by ID when its commit doesn't reach the window", async () => {
      const [a] = await world.pair(A, B);
      const ca = a.c();
      world.botd.sendsPending = true;
      ca.setText("Later");
      await ca.flush();
      await world.idle();
      await ca.send();
      world.botd.holdStream = true;
      world.botd.commitPending();
      world.timers.advance(1000);
      await world.idle();
      expect(a.rig.requests.filter((r) => r.path === "/api/v1/commands/cmd_a_0002")).toHaveLength(1);
      expect(ca.view.outgoing).toEqual([expect.objectContaining({ state: "accepted", messageId: "msg_1" })]);
      world.botd.release();
      await world.idle();
      expect(ca.view.outgoing).toEqual([]);
      expect(world.texts(a)).toEqual(["Later"]);
    });

    it("resolves a send whose every attempt failed in transit by its ID once connected again", async () => {
      const [a, b] = await world.pair(A, B);
      const ca = a.c();
      ca.setText("Ship it");
      await ca.flush();
      await world.idle();
      world.botd.fail({ kind: "message.send", when: "after", thenDown: true });
      const sent = await ca.send();
      expect(sent).toMatchObject({ ok: true, message: { state: "unknown" } });
      expect(ca.view).toMatchObject({ text: "", canSend: false });
      world.botd.up();
      await world.idle();
      expect(world.got("message.send")).toHaveLength(1);
      expect(new Set(posted(a, "cmd_a_0002").map((x) => JSON.stringify(x))).size).toBe(1);
      expect(ca.view).toMatchObject({ text: "", rev: "2", outgoing: [] });
      for (const w of [a, b]) expect(world.texts(w)).toEqual(["Ship it"]);
    });

    it("puts a send that never arrived back into the composer, and never resends it by itself", async () => {
      const [a, b] = await world.pair(A, B);
      const ca = a.c();
      ca.setText("Ship it");
      await ca.flush();
      await world.idle();
      world.botd.fail({ kind: "message.send", when: "before", thenDown: true });
      await ca.send();
      expect(ca.view.outgoing).toEqual([expect.objectContaining({ state: "unknown" })]);
      world.botd.up();
      await world.idle();
      expect(a.rig.requests.filter((r) => r.path === "/api/v1/commands/cmd_a_0002")).toHaveLength(1);
      expect(ca.view).toMatchObject({ text: "Ship it", rev: "1", status: "synced", outgoing: [], canSend: true });
      world.timers.advance(60_000);
      await world.idle();
      expect(world.got("message.send")).toEqual([]);
      expect(world.texts(b)).toEqual([]);
      await ca.send();
      await world.idle();
      expect(world.got("message.send")).toEqual([expect.objectContaining({ commandId: "cmd_a_0003", draftRev: "1" })]);
      for (const w of [a, b]) expect(world.texts(w)).toEqual(["Ship it"]);
    });

    it("looks up a send lost in transit while the stream stays up, again after a lost lookup, and frees the composer", async () => {
      const [a, b] = await world.pair(A, B);
      const ca = a.c();
      ca.setText("Ship it");
      await ca.flush();
      await world.idle();
      const lost = { kind: "message.send", when: "before" } as const;
      world.botd.fail(lost, lost, lost);
      world.botd.lostLookups = 1;
      expect(await ca.send()).toMatchObject({ ok: true, message: { state: "unknown" } });
      expect(a.rig.sync.view.status).toBe("live");
      expect(await ca.send()).toEqual({ ok: false, reason: "busy" });
      const lookups = () => a.rig.requests.filter((r) => r.path === "/api/v1/commands/cmd_a_0002");
      world.timers.advance(1000);
      await world.idle();
      expect(lookups()).toHaveLength(1);
      expect(ca.view.outgoing).toEqual([expect.objectContaining({ state: "unknown" })]);
      world.timers.advance(1000);
      await world.idle();
      expect(lookups()).toHaveLength(2);
      expect(ca.view).toMatchObject({ text: "Ship it", rev: "1", status: "synced", outgoing: [], canSend: true });
      expect(world.got("message.send")).toEqual([]);
      await ca.send();
      await world.idle();
      for (const w of [a, b]) expect(world.texts(w)).toEqual(["Ship it"]);
    });

    it("restores a send that never arrived as a conflict over a newer Draft another window saved meanwhile", async () => {
      const [a, b] = await world.pair(A, B);
      const [ca, cb] = [a.c(), b.c()];
      ca.setText("Ship it");
      await ca.flush();
      await world.idle();
      const lost = { kind: "message.send", when: "before" } as const;
      world.botd.fail(lost, lost, lost);
      expect(await ca.send()).toMatchObject({ ok: true, message: { state: "unknown" } });
      cb.setText("Newer words");
      await cb.flush();
      await world.idle();
      expect(ca.view).toMatchObject({ text: "Newer words", rev: "2", status: "synced", outgoing: [expect.objectContaining({ state: "unknown" })] });
      world.timers.advance(1000);
      await world.idle();
      expect(a.rig.requests.filter((r) => r.path === "/api/v1/commands/cmd_a_0002")).toHaveLength(1);
      expect(ca.view).toMatchObject({ text: "Ship it", rev: "1", status: "conflict", conflict: { theirs: { rev: "2", text: "Newer words" } }, outgoing: [], canSend: false });
      world.timers.advance(MAX_WAIT * 5);
      await world.idle();
      expect(world.got("draft.save", a)).toEqual([expect.objectContaining({ baseRev: "0", text: "Ship it" })]);
      expect(cb.view).toMatchObject({ text: "Newer words", rev: "2", status: "synced" });
      await ca.keepMine();
      await world.idle();
      expect(world.got("draft.save", a).at(-1)).toMatchObject({ baseRev: "2", text: "Ship it" });
      expect(cb.view).toMatchObject({ text: "Ship it", rev: "3", status: "synced" });
      expect(world.got("message.send")).toEqual([]);
    });

    it("finds a send whose every answer was lost by its ID while the stream holds its commit, and shows it once", async () => {
      const [a, b] = await world.pair(A, B);
      const ca = a.c();
      ca.setText("Ship it");
      await ca.flush();
      await world.idle();
      world.botd.holdStream = true;
      const lost = { kind: "message.send", when: "after" } as const;
      world.botd.fail(lost, lost, lost);
      expect(await ca.send()).toMatchObject({ ok: true, message: { state: "unknown" } });
      world.timers.advance(1000);
      await world.idle();
      expect(ca.view.outgoing).toEqual([expect.objectContaining({ state: "accepted", messageId: "msg_1" })]);
      world.botd.release();
      await world.idle();
      expect(ca.view).toMatchObject({ text: "", rev: "2", outgoing: [] });
      expect(new Set(world.got("message.send").map((x) => JSON.stringify(x))).size).toBe(1);
      for (const w of [a, b]) expect(world.texts(w)).toEqual(["Ship it"]);
    });

    it("refuses a send over a stale revision, keeps its text, and sends it after Keep mine", async () => {
      const [a, b] = await world.pair(A, B);
      const [ca, cb] = [a.c(), b.c()];
      ca.setText("Plan");
      await ca.flush();
      await world.idle();
      world.botd.holdStream = true;
      ca.setText("Plan A");
      await ca.flush();
      cb.setText("Plan B");
      const sent = await cb.send();
      expect(sent).toMatchObject({ ok: true, message: { state: "failed", failure: "conflict" } });
      expect(cb.view).toMatchObject({ text: "Plan B", status: "conflict", conflict: { theirs: { rev: "2", text: "Plan A" } }, outgoing: [] });
      world.botd.release();
      await world.idle();
      expect(world.botd.messages.get("th_1")).toEqual([]);
      await cb.keepMine();
      await world.idle();
      expect(cb.view).toMatchObject({ text: "Plan B", rev: "3", status: "synced" });
      await cb.send();
      await world.idle();
      for (const w of [a, b]) expect(world.texts(w)).toEqual(["Plan B"]);
      expect([ca.view.text, cb.view.text]).toEqual(["", ""]);
    });

    it("keeps unsaved text through a dropped connection and saves it once back", async () => {
      const [a, b] = await world.pair(A, B);
      const ca = a.c();
      world.botd.goDown();
      ca.setText("Offline words");
      world.timers.advance(DEBOUNCE);
      await world.idle();
      expect(ca.view).toMatchObject({ text: "Offline words", status: "offline" });
      expect(world.got("draft.save")).toEqual([]);
      world.botd.up();
      await world.idle();
      expect(world.got("draft.save")).toEqual([expect.objectContaining({ commandId: "cmd_a_0001", baseRev: "0", text: "Offline words" })]);
      expect(new Set(posted(a, "cmd_a_0001").map((x) => JSON.stringify(x))).size).toBe(1);
      expect(ca.view).toMatchObject({ status: "synced", rev: "1" });
      expect(b.c().view.text).toBe("Offline words");
    });

    it("keeps a thread's composer to that thread", async () => {
      const [a, b] = await world.pair(A, B);
      a.c("th_1").setText("one");
      a.c("th_2").setText("two");
      world.timers.advance(DEBOUNCE);
      await world.idle();
      expect(world.got("draft.save").map((s) => [s.threadId, s.text]).sort()).toEqual([
        ["th_1", "one"],
        ["th_2", "two"],
      ]);
      expect([b.c("th_1").view.text, b.c("th_2").view.text]).toEqual(["one", "two"]);
      expect(() => a.c("../th_1")).toThrow();
    });
  });

  describe(`Read Markers and unread counts, ${label} (ADR 0386, M3)`, () => {
    beforeEach(() => {
      world = new World({ th_1: ["Which venue?", "Two options.", "Or a third."] });
    });

    const marker = (w: Win) => w.rig.sync.state.readMarkers.get("th_1")?.seq;
    const unread = (w: Win) => [w.chat.reads.unread(), w.chat.reads.unread("th_1")];

    it("reads through the newest message on screen, and every window's count clears", async () => {
      const [a, b] = await world.pair(A, B);
      expect([unread(a), unread(b)]).toEqual([
        [3, 3],
        [3, 3],
      ]);
      expect(a.chat.reads.viewed("th_1")).toBe(true);
      await world.idle();
      expect(world.got("read.advance")).toEqual([{ protocolVersion: "1.0", commandId: "cmd_a_0001", kind: "read.advance", threadId: "th_1", messageId: "msg_3", seq: "3" }]);
      expect([marker(a), marker(b), unread(a), unread(b)]).toEqual(["3", "3", [0, 0], [0, 0]]);
      // Covered already: nothing goes out, from either window.
      expect(a.chat.reads.viewed("th_1", "msg_1")).toBe(false);
      expect(b.chat.reads.viewed("th_1")).toBe(false);
      expect(a.chat.reads.viewed("th_1", "msg_404")).toBe(false);
      world.botd.say("th_1", "Booked.");
      await world.idle();
      expect([unread(a), unread(b)]).toEqual([
        [1, 1],
        [1, 1],
      ]);
      b.visible = false;
      expect(b.chat.reads.viewed("th_1")).toBe(false);
      b.visible = true;
      expect(b.chat.reads.viewed("th_1")).toBe(true);
      await world.idle();
      expect(world.got("read.advance").map((r) => [r.commandId, r.seq])).toEqual([
        ["cmd_a_0001", "3"],
        ["cmd_b_0001", "5"],
      ]);
      expect([marker(a), marker(b), unread(a), unread(b)]).toEqual(["5", "5", [0, 0], [0, 0]]);
    });

    it("tells read listeners when another window's read or a new message changes the marker or the count", async () => {
      const [a, b] = await world.pair(A, B);
      const heard = jest.fn();
      b.chat.reads.subscribe(heard);
      a.chat.reads.viewed("th_1");
      await world.idle();
      expect(heard).toHaveBeenCalled();
      expect([b.chat.reads.marker("th_1"), unread(b)]).toEqual(["3", [0, 0]]);
      heard.mockClear();
      world.botd.say("th_1", "Booked.");
      await world.idle();
      expect(heard).toHaveBeenCalled();
      expect(unread(b)).toEqual([1, 1]);
      heard.mockClear();
      a.c().setText("not a read");
      world.timers.advance(DEBOUNCE);
      await world.idle();
      expect(b.c().view.text).toBe("not a read");
      expect(heard).not.toHaveBeenCalled();
    });

    it("never moves back: a late read of an older message is a no-op and the newer marker stands", async () => {
      const [a, b] = await world.pair(A, B);
      world.botd.holdStream = true;
      expect(a.chat.reads.viewed("th_1")).toBe(true);
      await world.idle();
      expect(a.chat.reads.marker("th_1")).toBe("3");
      expect(b.chat.reads.viewed("th_1", "msg_2")).toBe(true);
      await world.idle();
      expect(b.chat.reads.marker("th_1")).toBe("2");
      world.botd.release();
      await world.idle();
      expect(world.botd.markers.get("th_1")).toMatchObject({ seq: "3" });
      expect(world.botd.seq).toBe(4);
      expect([marker(a), marker(b), a.chat.reads.marker("th_1"), b.chat.reads.marker("th_1")]).toEqual(["3", "3", "3", "3"]);
      expect([unread(a), unread(b)]).toEqual([
        [0, 0],
        [0, 0],
      ]);
    });

    it("retries a read whose answer was lost with the same ID, and commits it once", async () => {
      const [a, b] = await world.pair(A, B);
      world.botd.fail({ kind: "read.advance", when: "after" });
      a.chat.reads.viewed("th_1");
      await world.idle();
      const reads = world.got("read.advance");
      expect(reads).toHaveLength(2);
      expect(reads[1]).toEqual(reads[0]);
      expect(world.botd.seq).toBe(4);
      expect([marker(a), marker(b)]).toEqual(["3", "3"]);
    });

    it("sends only the furthest read once back online", async () => {
      const [a, b] = await world.pair(A, B);
      world.botd.goDown();
      expect(a.chat.reads.viewed("th_1", "msg_1")).toBe(true);
      await world.idle();
      expect(a.chat.reads.pending("th_1")).toBe(true);
      expect(a.chat.reads.viewed("th_1", "msg_2")).toBe(true);
      await world.idle();
      world.botd.up();
      await world.idle();
      expect(world.got("read.advance").map((r) => [r.commandId, r.messageId])).toEqual([["cmd_a_0002", "msg_2"]]);
      expect(a.chat.reads.pending("th_1")).toBe(false);
      expect([marker(a), marker(b), unread(a), unread(b)]).toEqual(["2", "2", [1, 1], [1, 1]]);
    });

    it("drops a read botd refuses (422): nothing is kept and nothing is retried", async () => {
      const [a] = await world.pair(A, B);
      world.botd.fail({ kind: "read.advance", when: "before", status: 422 });
      a.chat.reads.viewed("th_1");
      await world.idle();
      world.timers.advance(60_000);
      await world.idle();
      expect(posted(a, "cmd_a_0001")).toHaveLength(1);
      expect(a.chat.reads.pending("th_1")).toBe(false);
      expect(marker(a)).toBeUndefined();
    });
  });
}

describe("a window's session ends with what it typed (ADR 0386)", () => {
  beforeEach(() => {
    world = new World();
  });

  for (const mode of MODES) {
    it(`${mode}: locking empties every composer and nothing typed is saved after`, async () => {
      const a = await world.open(mode, "a");
      await world.idle();
      const ca = a.c();
      ca.setText("secret plans");
      a.rig.lock();
      await world.idle();
      expect(ca.view).toMatchObject({ text: "", rev: null, status: "loading", outgoing: [] });
      world.timers.advance(60_000);
      await world.idle();
      a.rig.unlock();
      await world.idle();
      expect(world.got("draft.save")).toEqual([]);
      expect(ca.view).toMatchObject({ text: "", rev: "0", status: "synced" });
    });

    it(`${mode}: a send answered after sign-out lands nowhere`, async () => {
      const a = await world.open(mode, "a");
      await world.idle();
      const ca = a.c();
      ca.setText("Ship it");
      const go = world.botd.stall("message.send");
      const sending = ca.send();
      await world.idle();
      await a.rig.signOut();
      await world.idle();
      go();
      expect(await sending).toEqual({ ok: false, reason: "not_connected" });
      await world.idle();
      expect(ca.view).toMatchObject({ text: "", outgoing: [], status: "loading" });
    });

    it(`${mode}: switching account drops unsaved text instead of saving it for the new account`, async () => {
      const a = await world.open(mode, "a");
      await world.idle();
      a.c().setText("for Ana only");
      await a.rig.switchAccount("acct_bo");
      world.timers.advance(60_000);
      await world.idle();
      expect(world.got("draft.save")).toEqual([]);
      expect(a.c().view.text).toBe("");
    });

    it(`${mode}: a 426 freezes the composer with its text kept, and nothing more is sent`, async () => {
      const a = await world.open(mode, "a");
      await world.idle();
      const ca = a.c();
      world.botd.fail({ kind: "draft.save", when: "before", status: 426 });
      ca.setText("kept here");
      world.timers.advance(DEBOUNCE);
      await world.idle();
      expect(a.rig.sync.view.updateRequired).toBe(true);
      expect(ca.view).toMatchObject({ text: "kept here", status: "frozen", canSend: false });
      expect(await ca.send()).toEqual({ ok: false, reason: "frozen" });
      ca.setText("kept here, still");
      world.timers.advance(60_000);
      await world.idle();
      expect(a.rig.requests.filter((r) => r.method === "POST")).toHaveLength(1);
    });

    it(`${mode}: a 426 in one thread stops retries and lookups in every other, and keeps their text`, async () => {
      world = new World({ th_1: [], th_2: [], th_3: [] });
      const a = await world.open(mode, "a");
      await world.idle();
      world.botd.sendsPending = true;
      a.c("th_2").setText("pending one");
      await a.c("th_2").send();
      await world.idle();
      world.botd.sendsPending = false;
      expect(a.c("th_2").view.outgoing).toEqual([expect.objectContaining({ state: "accepted" })]);
      // th_3's first attempt is held, then lost in transit: without the gate it would be retried.
      world.botd.fail({ kind: "message.send", when: "before" });
      const go = world.botd.stall("message.send");
      a.c("th_3").setText("held one");
      const sending = a.c("th_3").send();
      await world.idle();
      world.botd.fail({ kind: "draft.save", when: "before", status: 426 });
      a.c().setText("kept here");
      world.timers.advance(DEBOUNCE);
      await world.idle();
      expect(a.rig.sync.view.updateRequired).toBe(true);
      const lookups = () => a.rig.requests.filter((r) => r.method === "GET" && r.path.startsWith("/api/v1/commands/")).length;
      const before = lookups();
      go();
      expect(await sending).toMatchObject({ ok: true, message: { state: "unknown", text: "held one" } });
      world.timers.advance(60_000);
      await world.idle();
      expect(posted(a, "cmd_a_0002")).toEqual([expect.objectContaining({ threadId: "th_3", text: "held one" })]);
      expect(lookups()).toBe(before);
      expect(world.got("message.send").map((c) => c.threadId)).toEqual(["th_2"]);
      expect(a.c().view).toMatchObject({ text: "kept here", status: "frozen" });
      expect(a.c("th_2").view.outgoing).toEqual([expect.objectContaining({ state: "accepted", text: "pending one" })]);
      expect(a.c("th_3").view.outgoing).toEqual([expect.objectContaining({ state: "unknown", text: "held one" })]);
    });

    it(`${mode}: the largest Draft crosses, and a longer one is never sent`, async () => {
      const a = await world.open(mode, "a");
      await world.idle();
      const ca = a.c();
      const most = "\u{1F600}".repeat(MAX_TEXT);
      ca.setText(most);
      expect(ca.view.tooLong).toBe(false);
      world.timers.advance(DEBOUNCE);
      await world.idle();
      expect(world.got("draft.save").map((s) => s.text === most)).toEqual([true]);
      expect(ca.view).toMatchObject({ status: "synced", rev: "1" });
      ca.setText(`${most}!`);
      expect(ca.view).toMatchObject({ tooLong: true, canSend: false, status: "unsaved" });
      world.timers.advance(60_000);
      await world.idle();
      expect(world.got("draft.save")).toHaveLength(1);
      expect(await ca.send()).toEqual({ ok: false, reason: "too_long" });
    });
  }
});
