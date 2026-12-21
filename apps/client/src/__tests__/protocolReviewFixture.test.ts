// Replays the canonical M4 trace (first decision wins) through the review cards (ADR 0387), on
// the Windows transport and again on the browser session. Every challenge and every winning
// decision in the trace is made by a window's `CardReview` from what its mirror shows, and must
// match the trace byte for byte. The late decisions in the trace are ones a W8 window refuses
// itself, because its mirror already closed the card or moved it on; the test checks that, then
// sends them raw so botd's side of the trace still plays out.
import fs from "fs";
import path from "path";
import { CardReview, cardDigest } from "../protocol/review";
import type { Card } from "../protocol/schema";
import { makeRig, MODES, settle, type Req, type Rig } from "../testing/mirrorRigs";

const FIXTURES = path.resolve(__dirname, "../../../../protocol/v1/fixtures");

type Json = Record<string, unknown>;
interface FxRecord {
  event: string;
  id?: string;
  data: unknown;
}
interface FxStep {
  window: string;
  note: string;
  request?: { method: "GET" | "POST"; path: string; headers?: Record<string, string>; body?: Json };
  response?: { status: number; body?: unknown };
  sse?: FxRecord[];
  local?: string;
}
interface Fixture {
  windows: Record<string, { account: string }>;
  steps: FxStep[];
  expect: Record<string, { seq: string; cards: Record<string, { state: string; rev: string; outcome?: string }> }>;
}

const load = (file: string) => JSON.parse(fs.readFileSync(path.join(FIXTURES, file), "utf8")) as Fixture;
const m4 = load("m4-first-decision-wins.json");
const NOW = 1797724900000;

function encode(records: FxRecord[]): Uint8Array {
  return new TextEncoder().encode(records.map((r) => `event: ${r.event}\n${r.id ? `id: ${r.id}\n` : ""}data: ${JSON.stringify(r.data)}\n\n`).join(""));
}

/** Every card carried anywhere in a value: snapshots, upserts and the like. */
function cardsIn(v: unknown, out: Card[] = []): Card[] {
  if (Array.isArray(v)) v.forEach((x) => cardsIn(x, out));
  else if (v && typeof v === "object") {
    const o = v as Json;
    if (typeof o.digest === "string" && Array.isArray(o.terms) && Array.isArray(o.options)) out.push(o as unknown as Card);
    else Object.values(o).forEach((x) => cardsIn(x, out));
  }
  return out;
}

interface Win {
  name: string;
  rig: Rig;
  review: CardReview;
  next: { method: string; path: string; body?: Json; status: number; answer?: unknown } | null;
  commandId: string | null;
}

async function verified(wins: Win[]) {
  for (let i = 0; i < 100 && wins.some((w) => w.review.snapshot.cards.some((c) => c.status === "pending" && c.verified === null)); i++) await settle(1);
}

describe("card digests (ADR 0387)", () => {
  const files = fs.readdirSync(FIXTURES).filter((f) => f.endsWith(".json") && f !== "fixture.schema.json");
  const cards = files.flatMap((f) => cardsIn(load(f).steps).map((c) => ({ file: f, card: c })));

  it("finds the cards in the fixtures", () => {
    expect(new Set(cards.map((c) => c.card.digest)).size).toBeGreaterThanOrEqual(3);
  });

  it("reproduces botd's digest of every card in every fixture", async () => {
    for (const { file, card } of cards) expect([file, card.id, card.rev, await cardDigest(card)]).toEqual([file, card.id, card.rev, card.digest]);
  });
});

for (const mode of MODES) {
  describe(`M4 through the review cards, ${mode} (ADR 0387)`, () => {
    const wins: Record<string, Win> = {};

    afterEach(() => {
      for (const w of Object.values(wins)) {
        w.review.dispose();
        w.rig.dispose();
      }
    });

    it("decides first where the trace does, refuses the late ones itself, and converges every window", async () => {
      for (const [name, def] of Object.entries(m4.windows)) {
        const rig = await makeRig(mode, { accountId: def.account, sync: { autoRefetch: false } });
        const w: Win = { name, rig, review: null as unknown as CardReview, next: null, commandId: null };
        w.review = new CardReview(rig.sync, {
          now: () => NOW,
          newCommandId: () => {
            if (!w.commandId) throw new Error(`${name} decided where the trace doesn't`);
            return w.commandId;
          },
        });
        rig.handle((req: Req) => {
          const want = w.next;
          if (!want) throw new Error(`${name} made an unscripted ${req.method} ${req.path}`);
          w.next = null;
          expect(`${req.method} ${req.path}`).toBe(`${want.method} ${want.path}`);
          if (want.body) expect(req.body).toEqual(want.body);
          return want.status === 200 && req.path.startsWith("/api/v1/events") ? "stream" : { status: want.status, body: want.answer };
        });
        wins[name] = w;
      }
      const all = Object.values(wins);
      const seen: string[] = [];

      for (const [i, step] of m4.steps.entries()) {
        const w = wins[step.window];
        const where = `step ${i} (${step.note})`;
        if (step.sse) {
          w.rig.lines.at(-1)!.push(encode(step.sse));
        } else if (step.local === "lock") {
          w.review.lock();
          expect(w.review.card("card_rpt")).toMatchObject({ phase: "locked", canDecide: false, canUnlock: true });
          seen.push(`${w.name} locked`);
        } else if (step.local === "unlock") {
          expect(w.review.card("card_rpt")).toMatchObject({ phase: "locked", canDecide: false });
        } else if (step.request) {
          const req = step.request;
          const u = new URL(req.path, "https://superbot.example.test");
          w.next = { method: req.method, path: req.path, body: req.method === "POST" ? req.body : undefined, status: step.response!.status, answer: step.response!.body };
          const route = `${req.method} ${u.pathname}`;
          let m: RegExpMatchArray | null;
          if (route === "GET /api/v1/snapshot") await w.rig.sync.takeSnapshot();
          else if (route === "GET /api/v1/events") await w.rig.sync.openStream({ via: "header" });
          else if ((m = route.match(/^POST \/api\/v1\/cards\/(.+)\/challenges$/))) {
            expect([where, await w.review.unlock(m[1])]).toEqual([where, "ready"]);
            expect(w.review.card(m[1])).toMatchObject({ canDecide: true });
            seen.push(`${w.name} reviewed ${m[1]}@${req.body!.rev}`);
          } else if (route === "POST /api/v1/commands") {
            const body = req.body as Json & { cardId: string; optionId: string; commandId: string };
            const card = w.review.card(body.cardId)!;
            if (step.response!.status === 200) {
              expect([where, card.canDecide]).toEqual([where, true]);
              w.commandId = body.commandId;
              expect([where, await w.review.decide(body.cardId, body.optionId)]).toEqual([where, "committed"]);
              w.commandId = null;
              seen.push(`${w.name} decided ${body.cardId}`);
            } else {
              // A W8 window never sends this: its mirror closed the card, or moved past what it reviewed.
              const closed = w.rig.sync.state.cards.get(body.cardId)?.state === "closed";
              expect([where, card.canDecide, closed || card.notice?.kind === "changed"]).toEqual([where, false, true]);
              const before = w.rig.requests.length;
              expect(await w.review.decide(body.cardId, body.optionId)).toBe("refused");
              expect(w.rig.requests.length).toBe(before);
              const unversioned: Json = { ...body };
              delete unversioned.protocolVersion;
              const res = await w.rig.client()!.command(unversioned as never);
              expect([where, res.kind, res.status]).toEqual([where, "rejected", 409]);
              seen.push(`${w.name} refused ${body.cardId}`);
            }
          } else if ((m = route.match(/^GET \/api\/v1\/commands\/(.+)$/))) {
            const res = await w.rig.client()!.lookup(m[1]);
            expect(res).toMatchObject({ kind: "ok", body: { state: "rejected", rejection: { code: "already_resolved" } } });
          } else throw new Error(`no window action for ${route}`);
          expect([where, w.next]).toEqual([where, null]);
        }
        await settle();
        await verified(all);

        // Between the winning receipt and the stream's closure, the winner already shows the outcome.
        if (step.request?.path === "/api/v1/commands" && step.response?.status === 200) {
          const body = step.request.body as { cardId: string };
          expect(w.review.card(body.cardId)).toMatchObject({ phase: "confirming", decidedHere: true, canDecide: false });
          expect(w.rig.sync.state.cards.get(body.cardId)?.state).toBe("open");
        }
        // No window keeps an action on a card its mirror has closed.
        for (const x of all) {
          for (const c of x.review.snapshot.cards) if (x.rig.sync.state.cards.get(c.id)?.state === "closed") expect([where, x.name, c.id, c.canUnlock || c.canDecide]).toEqual([where, x.name, c.id, false]);
        }
      }

      expect(seen).toEqual([
        "iphone reviewed card_rpt@6",
        "iphone locked",
        "iphone reviewed card_rpt@6",
        "web reviewed card_rpt@6",
        "web decided card_rpt",
        "iphone refused card_rpt",
        "iphone refused card_rpt",
        "web reviewed card_rpt2@1",
        "web refused card_rpt2",
        "web reviewed card_rpt2@2",
        "mac reviewed card_rpt2@2",
        "mac decided card_rpt2",
        "web refused card_rpt2",
      ]);
      for (const [name, want] of Object.entries(m4.expect)) {
        const w = wins[name];
        expect([name, w.rig.sync.state.seq]).toEqual([name, want.seq]);
        for (const [id, c] of Object.entries(want.cards)) {
          expect([name, w.rig.sync.state.cards.get(id)]).toMatchObject([name, { state: c.state, rev: c.rev, resolution: { outcome: c.outcome } }]);
          expect([name, w.review.card(id)]).toMatchObject([name, { status: c.outcome, phase: "done", canUnlock: false, canDecide: false }]);
        }
      }
      expect(wins.web.review.card("card_rpt")!.decidedHere).toBe(true);
      expect(wins.iphone.review.card("card_rpt")!.decidedHere).toBe(false);
      expect(wins.mac.review.card("card_rpt2")!.decidedHere).toBe(true);
      expect(wins.web.review.card("card_rpt2")!.decidedHere).toBe(false);
    });
  });
}
