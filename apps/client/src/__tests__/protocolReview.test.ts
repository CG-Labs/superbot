// Review cards on Windows and the web (ADR 0387), over both platform transports: full cards from
// the mirror, the unlock gate (a challenge for exactly what is shown, only while live, dropped on
// lock), `card.decide` with one command ID per intent, and Q8's first decision wins: every other
// window loses its actions the moment it hears, from its stream or from botd's `409`.
import { CardReview, canonicalJson, lockReviewWhenHidden, REVIEW_MARGIN_MS, webSha256Hex, type ReviewCardView } from "../protocol/review";
import type { Card } from "../protocol/schema";
import { OLDER } from "../testing/browserFakes";
import { makeRig, MODES, settle, type Answer, type Jar, type Mode, type Req, type Rig, type RigOptions } from "../testing/mirrorRigs";
import { approval, ReviewBotd, T0 } from "../testing/reviewBotd";

const immediately = { sleep: async () => {}, random: () => 0.5 };

const rigs: Rig[] = [];
const reviews: CardReview[] = [];
afterEach(() => {
  for (const r of reviews.splice(0)) r.dispose();
  for (const r of rigs.splice(0)) r.dispose();
});

interface Win {
  name: string;
  rig: Rig;
  review: CardReview;
  /** This window's clock, which may differ from botd's. */
  clock: { now: number | null };
}

/** Waits for the digest checks, which run off the main thread. */
async function verified(review: CardReview) {
  for (let i = 0; i < 100 && review.snapshot.cards.some((c) => c.status === "pending" && c.verified === null); i++) await settle(1);
}

async function windowOn(botd: ReviewBotd, name: string, mode: Mode, opts: RigOptions & { held?: boolean; sha256Hex?: (text: string) => Promise<string> } = {}): Promise<Win> {
  const rig = await makeRig(mode, { ...opts, sync: { ...immediately, ...opts.sync } });
  rigs.push(rig);
  botd.attach(name, rig);
  if (opts.held) botd.hold(name);
  const clock: { now: number | null } = { now: null };
  let k = 0;
  const review = new CardReview(rig.sync, { now: () => clock.now ?? botd.now, newCommandId: () => `cmd_${name}_${String(++k).padStart(4, "0")}`, sha256Hex: opts.sha256Hex });
  reviews.push(review);
  rig.sync.start();
  await settle();
  await verified(review);
  return { name, rig, review, clock };
}

const cardOf = (w: Win, id = "card_rpt"): ReviewCardView => {
  const c = w.review.card(id);
  if (!c) throw new Error(`${w.name} shows no ${id}`);
  return c;
};
const posts = (rig: Rig) => rig.requests.filter((r) => r.method === "POST");
const decides = (rig: Rig) => posts(rig).filter((r) => r.path === "/api/v1/commands");
const headerCount = (req: Req, name: string) => Object.keys(req.headers ?? {}).filter((k) => k.toLowerCase() === name.toLowerCase()).length;
const actionable = (c: ReviewCardView) => c.canUnlock || c.canDecide;

function deferred() {
  let resolve!: (a: Answer) => void;
  const promise = new Promise<Answer>((r) => (resolve = r));
  return { promise, resolve };
}

for (const mode of MODES) {
  describe(`review cards, ${mode} (ADR 0387)`, () => {
    let botd: ReviewBotd;
    let card: Card;
    beforeEach(async () => {
      card = await approval("card_rpt", { rev: "6" });
      botd = new ReviewBotd([card]);
    });

    describe("full cards", () => {
      it("shows everything a reviewer needs, checked against the digest", async () => {
        const w = await windowOn(botd, "web", mode);
        expect(w.review.snapshot.view).toMatchObject({ status: "live", canAct: true });
        expect(cardOf(w)).toMatchObject({
          id: "card_rpt",
          kind: "approval",
          title: "Send the Q4 expense report",
          terms: [
            { label: "To", value: "finance@example.com" },
            { label: "Total", value: "€1,240.00" },
          ],
          options: [
            { id: "approve", label: "Approve", effect: "approve" },
            { id: "deny", label: "Deny", effect: "deny" },
          ],
          botName: "Ops",
          threadTitle: "Expenses",
          rev: "6",
          expiresAt: card.expiresAt,
          status: "pending",
          resolution: null,
          phase: "locked",
          verified: true,
          blocked: null,
          canUnlock: true,
          canDecide: false,
          notice: null,
        });
      });

      it("lists waiting cards first, soonest expiry first, then closed ones newest first", async () => {
        botd.cards.set("card_b", await approval("card_b", { title: "Pay the invoice", expiresAt: T0 + 600_000 }));
        const w = await windowOn(botd, "web", mode);
        expect(w.review.snapshot.cards.map((c) => c.id)).toEqual(["card_b", "card_rpt"]);
        await w.review.unlock("card_b");
        await w.review.decide("card_b", "deny");
        await settle();
        expect(w.review.snapshot.cards.map((c) => [c.id, c.status])).toEqual([
          ["card_rpt", "pending"],
          ["card_b", "denied"],
        ]);
      });

      it("won't review a card whose digest doesn't match what it shows", async () => {
        botd.cards.set("card_rpt", { ...card, terms: [{ label: "To", value: "someone-else@example.com" }] });
        const w = await windowOn(botd, "web", mode);
        expect(cardOf(w)).toMatchObject({ verified: false, blocked: "unverified", canUnlock: false });
        expect(await w.review.unlock("card_rpt")).toBe("refused");
        expect(posts(w.rig)).toEqual([]);
      });

      it("checks a card again when a fresh snapshot brings other details under the same digest", async () => {
        const w = await windowOn(botd, "web", mode);
        expect(cardOf(w)).toMatchObject({ verified: true, canUnlock: true });
        botd.cards.set("card_rpt", { ...card, terms: [{ label: "To", value: "someone-else@example.com" }] });
        await w.rig.sync.takeSnapshot();
        await settle();
        await verified(w.review);
        expect(cardOf(w)).toMatchObject({ rev: "6", terms: [{ value: "someone-else@example.com" }], verified: false, blocked: "unverified", canUnlock: false });
        expect(await w.review.unlock("card_rpt")).toBe("refused");
      });

      it("checks every card again after a session change", async () => {
        const hashed: string[] = [];
        const w = await windowOn(botd, "web", mode, { sha256Hex: (t) => (hashed.push(t), webSha256Hex(t)) });
        expect(hashed).toHaveLength(1);
        w.rig.lock();
        await settle();
        w.rig.unlock();
        await settle();
        await verified(w.review);
        expect(hashed).toHaveLength(2);
        expect(cardOf(w)).toMatchObject({ verified: true, canUnlock: true });
      });

      it("shows a card it can't decide here, without actions", async () => {
        botd.cards.set("card_rpt", await approval("card_rpt", { kind: "choice", options: [{ id: "a", label: "Tuesday", effect: "choose" }] }));
        const w = await windowOn(botd, "web", mode);
        expect(cardOf(w)).toMatchObject({ kind: "choice", blocked: "not_decidable", canUnlock: false, canDecide: false });
        expect(await w.review.unlock("card_rpt")).toBe("refused");
      });

      it("hands out a card's own fields in canonical JSON, as botd digests them", () => {
        expect(canonicalJson({ b: ["x", { d: "1", c: "é" }], a: "\"q\"" })).toBe('{"a":"\\"q\\"","b":["x",{"c":"é","d":"1"}]}');
        expect(() => canonicalJson({ n: 1 })).toThrow(TypeError);
      });
    });

    describe("the unlock gate", () => {
      it("decides nothing before a review, and reviews exactly what is shown", async () => {
        const w = await windowOn(botd, "web", mode);
        expect(await w.review.decide("card_rpt", "approve")).toBe("refused");
        expect(posts(w.rig)).toEqual([]);
        expect(await w.review.unlock("card_rpt")).toBe("ready");
        const [challenge] = posts(w.rig);
        expect(challenge).toMatchObject({ path: "/api/v1/cards/card_rpt/challenges", body: { protocolVersion: "1.0", rev: "6", digest: card.digest } });
        expect(Object.keys(challenge.body as object).sort()).toEqual(["digest", "protocolVersion", "rev"]);
        expect(cardOf(w)).toMatchObject({ phase: "ready", canUnlock: false, canDecide: true, reviewExpiresAt: T0 + 60_000 - REVIEW_MARGIN_MS });
      });

      it("waits for the end of replay before reviewing", async () => {
        const w = await windowOn(botd, "web", mode, { held: true });
        expect(w.review.snapshot.view.canAct).toBe(false);
        expect(cardOf(w)).toMatchObject({ status: "pending", blocked: "connecting", canUnlock: false });
        expect(await w.review.unlock("card_rpt")).toBe("refused");
        await botd.release("web");
        await verified(w.review);
        expect(cardOf(w)).toMatchObject({ blocked: null, canUnlock: true });
      });

      it("takes the actions away while the stream is down", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        botd.hold("web");
        w.rig.lines.at(-1)!.end("fail");
        await settle();
        expect(w.review.snapshot.view.canAct).toBe(false);
        expect(cardOf(w)).toMatchObject({ blocked: "connecting", canDecide: false });
        expect(await w.review.decide("card_rpt", "approve")).toBe("refused");
        await botd.release("web");
        expect(cardOf(w)).toMatchObject({ blocked: null, phase: "ready", canDecide: true });
      });

      it("discards the challenge on a review lock, and needs a fresh one after", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        w.review.lock();
        expect(cardOf(w)).toMatchObject({ phase: "locked", canDecide: false, canUnlock: true });
        expect(await w.review.decide("card_rpt", "approve")).toBe("refused");
        expect(await w.review.unlock("card_rpt")).toBe("ready");
        expect(await w.review.decide("card_rpt", "approve")).toBe("committed");
        expect((decides(w.rig)[0].body as Record<string, string>).challenge).toBe("chl_web_2");
      });

      it("drops a challenge that answers after a lock", async () => {
        const w = await windowOn(botd, "web", mode);
        const late = deferred();
        botd.override = (_n, req) => (req.path.endsWith("/challenges") ? late.promise : undefined);
        const pending = w.review.unlock("card_rpt");
        await settle();
        expect(cardOf(w)).toMatchObject({ phase: "unlocking", canUnlock: false, canDecide: false });
        w.review.lock();
        late.resolve({ status: 201, body: { challenge: "chl_late_1", cardId: "card_rpt", rev: "6", digest: card.digest, expiresAt: T0 + 60_000 } });
        expect(await pending).toBe("locked");
        expect(cardOf(w)).toMatchObject({ phase: "locked", canDecide: false });
      });

      for (const answer of [
        { status: 201, body: { challenge: "chl_old_1", cardId: "card_rpt", rev: "6", digest: "", expiresAt: T0 + 60_000 } },
        { status: 500, body: { code: "internal", error: "Something went wrong." } },
      ]) {
        it(`drops an older unlock's ${answer.status} once a newer unlock has landed`, async () => {
          const w = await windowOn(botd, "web", mode);
          const first = deferred();
          let calls = 0;
          botd.override = (_n, req) => (req.path.endsWith("/challenges") && ++calls === 1 ? first.promise : undefined);
          const older = w.review.unlock("card_rpt");
          await settle();
          w.review.lock();
          expect(await w.review.unlock("card_rpt")).toBe("ready");
          first.resolve(answer.status === 201 ? { status: 201, body: { ...answer.body, digest: card.digest } } : answer);
          expect(await older).toBe("superseded");
          expect(cardOf(w)).toMatchObject({ phase: "ready", canDecide: true, notice: null });
          expect(await w.review.decide("card_rpt", "approve")).toBe("committed");
          expect((decides(w.rig)[0].body as Record<string, string>).challenge).toBe("chl_web_1");
        });
      }

      it("keeps a card locked when an unlock it gave up on answers", async () => {
        const w = await windowOn(botd, "web", mode);
        const late = deferred();
        botd.override = (_n, req) => (req.path.endsWith("/challenges") ? late.promise : undefined);
        const pending = w.review.unlock("card_rpt");
        await settle();
        w.review.relockCard("card_rpt");
        late.resolve({ status: 201, body: { challenge: "chl_late_1", cardId: "card_rpt", rev: "6", digest: card.digest, expiresAt: T0 + 60_000 } });
        expect(await pending).toBe("superseded");
        expect(cardOf(w)).toMatchObject({ phase: "locked", canDecide: false, canUnlock: true });
      });

      it("locks the review when the page is hidden", async () => {
        const w = await windowOn(botd, "web", mode);
        const fns = new Set<() => void>();
        const doc = { visibilityState: "visible" as DocumentVisibilityState, addEventListener: (_: string, fn: () => void) => fns.add(fn), removeEventListener: (_: string, fn: () => void) => fns.delete(fn) };
        const off = lockReviewWhenHidden(w.review, doc as unknown as Document);
        await w.review.unlock("card_rpt");
        fns.forEach((fn) => fn());
        expect(cardOf(w).phase).toBe("ready");
        doc.visibilityState = "hidden";
        fns.forEach((fn) => fn());
        expect(cardOf(w)).toMatchObject({ phase: "locked", canDecide: false });
        off();
        expect(fns.size).toBe(0);
      });

      it("ends the review at a session lock, and the card waits behind the gate after unlock", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        w.rig.lock();
        await settle();
        expect(w.review.snapshot).toMatchObject({ view: { status: "locked", canAct: false }, cards: [] });
        w.rig.unlock();
        await settle();
        await verified(w.review);
        expect(cardOf(w)).toMatchObject({ phase: "locked", canUnlock: true, canDecide: false });
      });

      it("drops a decision's answer that lands after the session changed", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        const late = deferred();
        botd.override = (_n, req) => (req.path === "/api/v1/commands" ? late.promise : undefined);
        const pending = w.review.decide("card_rpt", "approve");
        await settle();
        expect(cardOf(w)).toMatchObject({ phase: "submitting", canDecide: false, chosen: "approve" });
        await w.rig.switchAccount("acct_ben");
        late.resolve({ status: 200, body: { commandId: "cmd_web_0001", kind: "card.decide", state: "committed", epoch: "ep_1", seq: "101", entity: { kind: "card", id: "card_rpt", rev: "7" }, decisionId: "dec_9" } });
        expect(await pending).toBe("superseded");
        botd.override = null;
        await settle();
        await verified(w.review);
        expect(cardOf(w)).toMatchObject({ status: "pending", phase: "locked", decidedHere: null, notice: null });
      });

      it("drops the held review when the card's review window runs out", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        w.clock.now = T0 + 60_000 - REVIEW_MARGIN_MS;
        w.review.refresh();
        expect(cardOf(w)).toMatchObject({ phase: "locked", canDecide: false, canUnlock: true, notice: { kind: "review_expired" } });
        expect(await w.review.decide("card_rpt", "approve")).toBe("refused");
        expect(decides(w.rig)).toEqual([]);
      });

      it("relocks when botd says the challenge is no longer good", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        w.clock.now = T0;
        botd.now = T0 + 61_000;
        expect(await w.review.decide("card_rpt", "approve")).toBe("challenge_invalid");
        expect(cardOf(w)).toMatchObject({ status: "pending", phase: "locked", canUnlock: true, notice: { kind: "review_expired" } });
        expect(botd.decisions).toBe(0);
      });

      it("puts one card back behind the gate", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        w.review.relockCard("card_rpt");
        expect(cardOf(w)).toMatchObject({ phase: "locked", canDecide: false });
      });
    });

    describe("deciding", () => {
      for (const [optionId, outcome] of [
        ["approve", "approved"],
        ["deny", "denied"],
      ] as const) {
        it(`${optionId}s with one command naming what was reviewed`, async () => {
          const w = await windowOn(botd, "web", mode);
          await w.review.unlock("card_rpt");
          botd.hold("web");
          expect(await w.review.decide("card_rpt", optionId)).toBe("committed");
          const [sent] = decides(w.rig);
          expect(sent.body).toEqual({ protocolVersion: "1.0", commandId: "cmd_web_0001", kind: "card.decide", cardId: "card_rpt", rev: "6", digest: card.digest, optionId, challenge: "chl_web_1" });
          if (mode === "browser") {
            expect(headerCount(sent, "SuperBot-CSRF-Token")).toBe(1);
            expect(headerCount(sent, "Authorization")).toBe(0);
          }
          // The receipt takes the actions away before the stream says so; the mirror itself waits for the commit.
          expect(cardOf(w)).toMatchObject({ status: outcome, phase: "confirming", decidedHere: true, chosen: optionId, canUnlock: false, canDecide: false });
          expect(w.rig.sync.state.cards.get("card_rpt")).toMatchObject({ state: "open" });
          await botd.release("web");
          expect(w.rig.sync.state.cards.get("card_rpt")).toMatchObject({ state: "closed", rev: "7", resolution: { outcome, decisionId: "dec_1" } });
          expect(cardOf(w)).toMatchObject({ status: outcome, phase: "done", decidedHere: true, rev: "7" });
          expect(await w.review.decide("card_rpt", optionId)).toBe("refused");
          expect(decides(w.rig)).toHaveLength(1);
        });
      }

      it("sends one decision however often it's pressed", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        const results = await Promise.all([w.review.decide("card_rpt", "approve"), w.review.decide("card_rpt", "approve"), w.review.decide("card_rpt", "deny")]);
        expect(results).toEqual(["committed", "refused", "refused"]);
        expect(decides(w.rig)).toHaveLength(1);
      });

      it("refuses an option the card doesn't have", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        expect(await w.review.decide("card_rpt", "maybe")).toBe("refused");
        expect(cardOf(w).canDecide).toBe(true);
      });

      it("looks a lost answer up, and keeps the command ID", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        botd.hold("web");
        botd.fault("web", (r) => r.path === "/api/v1/commands", "lose");
        expect(await w.review.decide("card_rpt", "approve")).toBe("unknown");
        await settle();
        expect(w.rig.requests.filter((r) => r.path.startsWith("/api/v1/commands")).map((r) => `${r.method} ${r.path}`)).toEqual(["POST /api/v1/commands", "GET /api/v1/commands/cmd_web_0001"]);
        expect(cardOf(w)).toMatchObject({ status: "approved", decidedHere: true, canDecide: false });
        expect(botd.decisions).toBe(1);
      });

      it("resends the same body under the same ID when botd never took it", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        botd.fault("web", (r) => r.path === "/api/v1/commands", "fail");
        expect(await w.review.decide("card_rpt", "deny")).toBe("unknown");
        await settle();
        const sent = decides(w.rig);
        expect(sent).toHaveLength(2);
        expect(sent[1].body).toEqual(sent[0].body);
        expect(w.rig.requests.some((r) => r.path === "/api/v1/commands/cmd_web_0001")).toBe(true);
        expect(cardOf(w)).toMatchObject({ status: "denied", decidedHere: true });
        expect(botd.decisions).toBe(1);
      });

      it("waits, actions hidden, while an answer stays unknown, and checks again on request", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        botd.fault("web", (r) => r.path === "/api/v1/commands", "fail");
        botd.fault("web", (r) => r.path.startsWith("/api/v1/commands/"), "lose");
        expect(await w.review.decide("card_rpt", "approve")).toBe("unknown");
        await settle();
        expect(cardOf(w)).toMatchObject({ status: "pending", phase: "unknown", canUnlock: false, canDecide: false, notice: { kind: "unconfirmed" }, chosen: "approve" });
        expect(await w.review.recover("card_rpt")).toBe("committed");
        await settle();
        expect(cardOf(w)).toMatchObject({ status: "approved", phase: "done", decidedHere: true });
        expect(new Set(decides(w.rig).map((r) => (r.body as Record<string, string>).commandId))).toEqual(new Set(["cmd_web_0001"]));
      });

      it("learns the win was its own when the stream closes the card before a lost answer is found", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        botd.fault("web", (r) => r.path === "/api/v1/commands", "lose");
        botd.fault("web", (r) => r.path.startsWith("/api/v1/commands/"), "lose");
        expect(await w.review.decide("card_rpt", "approve")).toBe("unknown");
        await settle();
        expect(cardOf(w)).toMatchObject({ status: "approved", phase: "done", decidedHere: null, canUnlock: false, canDecide: false });
        expect(await w.review.recover("card_rpt")).toBe("committed");
        expect(cardOf(w)).toMatchObject({ status: "approved", decidedHere: true });
        expect(decides(w.rig)).toHaveLength(1);
      });

      it("looks a lost decision up after a lock, but never sends it again", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        botd.fault("web", (r) => r.path === "/api/v1/commands", "fail");
        const lookup = deferred();
        botd.override = (_n, req) => (req.path.startsWith("/api/v1/commands/") ? lookup.promise : undefined);
        expect(await w.review.decide("card_rpt", "approve")).toBe("unknown");
        await settle();
        w.review.lock();
        lookup.resolve({ status: 404, body: { code: "not_found", error: "No command with that ID." } });
        await settle();
        expect(decides(w.rig)).toHaveLength(1);
        expect(cardOf(w)).toMatchObject({ status: "pending", phase: "locked", canDecide: false, canUnlock: true, notice: { kind: "review_expired" } });
        expect(await w.review.recover("card_rpt")).toBe("refused");
        expect(botd.decisions).toBe(0);
      });

      it("won't resend a lost decision found while the stream is down, until it's back", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        botd.fault("web", (r) => r.path === "/api/v1/commands", "fail");
        const lookup = deferred();
        botd.override = (_n, req) => (req.path.startsWith("/api/v1/commands/") ? lookup.promise : undefined);
        expect(await w.review.decide("card_rpt", "approve")).toBe("unknown");
        await settle();
        botd.hold("web");
        w.rig.lines.at(-1)!.end("fail");
        await settle();
        expect(w.review.snapshot.view.canAct).toBe(false);
        lookup.resolve({ status: 404, body: { code: "not_found", error: "No command with that ID." } });
        await settle();
        expect(decides(w.rig)).toHaveLength(1);
        expect(cardOf(w)).toMatchObject({ phase: "unknown", canDecide: false, notice: { kind: "unconfirmed" } });
        botd.override = null;
        await botd.release("web");
        expect(await w.review.recover("card_rpt")).toBe("committed");
        const sent = decides(w.rig);
        expect(sent).toHaveLength(2);
        expect(sent[1].body).toEqual(sent[0].body);
        expect(botd.decisions).toBe(1);
      });

      for (const [status, kind, result] of [
        [403, "forbidden", "forbidden"],
        [404, "unavailable", "unavailable"],
      ] as const) {
        it(`says why botd refused a review with ${status}`, async () => {
          const w = await windowOn(botd, "web", mode);
          botd.override = (_n, req) => (req.path.endsWith("/challenges") ? { status, body: { code: kind, error: "No." } } : undefined);
          expect(await w.review.unlock("card_rpt")).toBe(result);
          expect(cardOf(w)).toMatchObject({ phase: "locked", canDecide: false, notice: { kind } });
        });
      }

      it("shuts the version gate on a 426", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        botd.override = (_n, req) => (req.path === "/api/v1/commands" ? { status: 426, body: OLDER } : undefined);
        expect(await w.review.decide("card_rpt", "approve")).toBe("update_required");
        expect(w.rig.sync.view).toMatchObject({ status: "update_required", canAct: false });
        expect(cardOf(w)).toMatchObject({ status: "pending", blocked: "update_required", canUnlock: false, notice: { kind: "update_required" } });
      });

      it("says so when the session has ended", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        botd.override = (_n, req) => (req.path === "/api/v1/commands" ? { status: 401, body: { code: "unauthorized", error: "Sign in again." } } : undefined);
        if (mode === "browser") {
          // The web session signs the tab out at a 401, which ends the mirror and every review in it.
          expect(await w.review.decide("card_rpt", "approve")).toBe("superseded");
          expect(w.review.snapshot).toMatchObject({ view: { status: "signed_out" }, cards: [] });
        } else {
          expect(await w.review.decide("card_rpt", "approve")).toBe("signed_out");
          expect(cardOf(w)).toMatchObject({ phase: "locked", canDecide: false, notice: { kind: "signed_out" } });
        }
      });
    });

    describe("the first decision wins (M4)", () => {
      it("closes the card in a window the moment its stream hears", async () => {
        const a = await windowOn(botd, "one", mode);
        const b = await windowOn(botd, "two", mode);
        await b.review.unlock("card_rpt");
        expect(cardOf(b).canDecide).toBe(true);
        await a.review.unlock("card_rpt");
        expect(await a.review.decide("card_rpt", "approve")).toBe("committed");
        await settle();
        expect(cardOf(b)).toMatchObject({ status: "approved", decidedHere: false, phase: "done", canUnlock: false, canDecide: false, resolution: { by: "account", decisionId: "dec_1" } });
        expect(cardOf(a)).toMatchObject({ status: "approved", decidedHere: true });
        expect(await b.review.decide("card_rpt", "deny")).toBe("refused");
        expect(decides(b.rig)).toEqual([]);
      });

      it("takes a lagging window's late decision back with the winner's outcome", async () => {
        const a = await windowOn(botd, "one", mode);
        const b = await windowOn(botd, "two", mode);
        await a.review.unlock("card_rpt");
        await b.review.unlock("card_rpt");
        botd.hold("two");
        await a.review.decide("card_rpt", "approve");
        expect(cardOf(b)).toMatchObject({ status: "pending", canDecide: true });
        expect(await b.review.decide("card_rpt", "deny")).toBe("already_resolved");
        expect(cardOf(b)).toMatchObject({ status: "approved", decidedHere: false, phase: "done", canUnlock: false, canDecide: false, notice: { kind: "decided_elsewhere", outcome: "approved" } });
        expect(b.rig.sync.state.cards.get("card_rpt")).toMatchObject({ state: "open" });
        await botd.release("two");
        expect(b.rig.sync.state.cards.get("card_rpt")).toMatchObject({ state: "closed", rev: "7" });
        expect(cardOf(b)).toMatchObject({ status: "approved", decidedHere: false, phase: "done", notice: { kind: "decided_elsewhere" } });
        expect(botd.decisions).toBe(1);
      });

      it("lets exactly one of two simultaneous decisions win, and both converge", async () => {
        const a = await windowOn(botd, "one", mode);
        const b = await windowOn(botd, "two", mode);
        await a.review.unlock("card_rpt");
        await b.review.unlock("card_rpt");
        const results = await Promise.all([a.review.decide("card_rpt", "approve"), b.review.decide("card_rpt", "deny")]);
        expect([...results].sort()).toEqual(["already_resolved", "committed"]);
        await settle();
        const winner = results[0] === "committed" ? "approved" : "denied";
        for (const w of [a, b]) {
          expect(cardOf(w)).toMatchObject({ status: winner, phase: "done", canUnlock: false, canDecide: false });
          expect(w.rig.sync.state.cards.get("card_rpt")).toMatchObject({ state: "closed", rev: "7" });
        }
        expect([cardOf(a).decidedHere, cardOf(b).decidedHere].sort()).toEqual([false, true]);
        expect(botd.decisions).toBe(1);
      });

      it("refuses to review a card another window already decided", async () => {
        const a = await windowOn(botd, "one", mode);
        const b = await windowOn(botd, "two", mode);
        await a.review.unlock("card_rpt");
        botd.hold("two");
        await a.review.decide("card_rpt", "deny");
        expect(await b.review.unlock("card_rpt")).toBe("already_resolved");
        expect(cardOf(b)).toMatchObject({ status: "denied", canUnlock: false, notice: { kind: "decided_elsewhere", outcome: "denied" } });
      });

      it("asks for a fresh review when the card changed under a lagging window", async () => {
        const a = await windowOn(botd, "one", mode);
        const b = await windowOn(botd, "two", mode);
        await b.review.unlock("card_rpt");
        botd.hold("two");
        await botd.revise("card_rpt", { terms: [{ label: "Total", value: "€12,400.00" }] });
        expect(cardOf(a)).toMatchObject({ rev: "7", canUnlock: true });
        expect(await b.review.decide("card_rpt", "approve")).toBe("stale_review");
        expect(cardOf(b)).toMatchObject({ status: "pending", rev: "6", phase: "locked", blocked: "changing", canUnlock: false, notice: { kind: "changed" } });
        await botd.release("two");
        await verified(b.review);
        expect(cardOf(b)).toMatchObject({ rev: "7", terms: [{ label: "Total", value: "€12,400.00" }], blocked: null, canUnlock: true });
        expect(await b.review.unlock("card_rpt")).toBe("ready");
        expect(await b.review.decide("card_rpt", "approve")).toBe("committed");
        expect(decides(b.rig).map((r) => (r.body as Record<string, string>).rev)).toEqual(["6", "7"]);
      });

      it("drops a held review when a new revision streams in", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        await botd.revise("card_rpt", { title: "Send the Q4 expense report to the board" });
        await verified(w.review);
        expect(cardOf(w)).toMatchObject({ rev: "7", phase: "locked", canDecide: false, canUnlock: true, notice: { kind: "changed" } });
        expect(await w.review.decide("card_rpt", "approve")).toBe("refused");
      });

      it("locks out an expired card, then shows botd's closure", async () => {
        const w = await windowOn(botd, "web", mode);
        await w.review.unlock("card_rpt");
        w.clock.now = card.expiresAt;
        w.review.refresh();
        expect(cardOf(w)).toMatchObject({ status: "expired", phase: "done", canUnlock: false, canDecide: false, resolution: null });
        expect(await w.review.decide("card_rpt", "approve")).toBe("refused");
        botd.now = card.expiresAt;
        await botd.close("card_rpt", "expired");
        expect(cardOf(w)).toMatchObject({ status: "expired", resolution: { by: "timeout" } });
        expect(decides(w.rig)).toEqual([]);
      });

      it("shows a cancelled card closed, and lets it be dismissed", async () => {
        const w = await windowOn(botd, "web", mode);
        await botd.close("card_rpt", "cancelled");
        expect(cardOf(w)).toMatchObject({ status: "cancelled", canUnlock: false });
        w.review.dismiss("card_rpt");
        expect(w.review.card("card_rpt")).toBeUndefined();
      });

      it("never leaves actions on any card once it has closed", async () => {
        const wins = [await windowOn(botd, "one", mode), await windowOn(botd, "two", mode), await windowOn(botd, "three", mode)];
        for (const w of wins) await w.review.unlock("card_rpt");
        const seen: ReviewCardView[] = [];
        for (const w of wins) w.review.subscribe((s) => seen.push(...s.cards));
        botd.hold("three");
        await wins[0].review.decide("card_rpt", "approve");
        await wins[2].review.decide("card_rpt", "approve");
        await botd.release("three");
        for (const c of seen.filter((c) => c.status !== "pending")) expect(actionable(c)).toBe(false);
        for (const w of wins) expect(cardOf(w)).toMatchObject({ status: "approved", phase: "done" });
      });
    });
  });
}

describe("review cards in two browser tabs (ADR 0387)", () => {
  it("converges both tabs when one decides, through the shared cookie session", async () => {
    const botd = new ReviewBotd([await approval("card_rpt", { rev: "6" })]);
    const jar: Jar = { account: "acct_ana", signedIn: true, sessions: 1 };
    const a = await windowOn(botd, "taba", "browser", { jar });
    const b = await windowOn(botd, "tabb", "browser", { jar });
    await a.review.unlock("card_rpt");
    await b.review.unlock("card_rpt");
    expect(await a.review.decide("card_rpt", "approve")).toBe("committed");
    await settle();
    expect(cardOf(b)).toMatchObject({ status: "approved", decidedHere: false, canDecide: false });
    expect(await b.review.decide("card_rpt", "deny")).toBe("refused");
    expect(decides(b.rig)).toEqual([]);
    for (const req of [...posts(a.rig), ...posts(b.rig)]) {
      expect(headerCount(req, "SuperBot-CSRF-Token")).toBe(1);
      expect(headerCount(req, "Authorization")).toBe(0);
    }
  });
});

describe("review cards on Windows (ADR 0387)", () => {
  it("drops a challenge answering after the main process changed session", async () => {
    const botd = new ReviewBotd([await approval("card_rpt", { rev: "6" })]);
    const w = await windowOn(botd, "win", "electron");
    const late = deferred();
    botd.override = (_n, req) => (req.path.endsWith("/challenges") ? late.promise : undefined);
    const pending = w.review.unlock("card_rpt");
    await settle();
    w.rig.lock();
    late.resolve({ status: 201, body: { challenge: "chl_late_1", cardId: "card_rpt", rev: "6", digest: "sha256:0", expiresAt: T0 + 60_000 } });
    expect(await pending).toBe("superseded");
    expect(w.review.snapshot.cards).toEqual([]);
  });

  it("sends no credentials from the renderer", async () => {
    const botd = new ReviewBotd([await approval("card_rpt", { rev: "6" })]);
    const w = await windowOn(botd, "win", "electron");
    await w.review.unlock("card_rpt");
    await w.review.decide("card_rpt", "approve");
    for (const req of posts(w.rig)) expect(JSON.stringify(req.body)).not.toMatch(/token|authorization|cookie|csrf/i);
  });
});
