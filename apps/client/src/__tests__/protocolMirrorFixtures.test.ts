// Replays every canonical trace in protocol/v1/fixtures through the whole mirror (ADR 0383):
// each window is a `MirrorSync` over the Windows transport (W4) and again over the browser
// session (W5), botd's answers come from the trace, and each window must end holding exactly
// the mirror the trace expects, as the Rust reference mirror does. Each request in the trace
// must be one the window made itself. Transport-level replay, and the conformance manifest,
// stay with protocolFixtures.test.ts.
import fs from "fs";
import path from "path";
import { compareCounters } from "../protocol/decode";
import type { MirrorState } from "../protocol/mirror";
import type { MirrorSync } from "../protocol/mirrorSync";
import { makeRig, MODES, settle, type Mode, type Req, type Rig } from "../testing/mirrorRigs";

const FIXTURES = path.resolve(__dirname, "../../../../protocol/v1/fixtures");

type Json = Record<string, unknown>;
interface FxRecord {
  event: string;
  id?: string;
  data: unknown;
  delivery?: string;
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
  id: string;
  windows: Record<string, { server: string; account: string; client: string; protocolVersion: string | null }>;
  steps: FxStep[];
  expect: Record<string, Json>;
}

const fixtures: (Fixture & { file: string })[] = fs
  .readdirSync(FIXTURES)
  .filter((f) => f.endsWith(".json") && f !== "fixture.schema.json")
  .sort()
  .map((file) => ({ ...(JSON.parse(fs.readFileSync(path.join(FIXTURES, file), "utf8")) as Fixture), file }));

interface Wire {
  name: string;
  eol: "\n" | "\r\n";
  chunk: number;
}
const WIRES: Wire[] = [
  { name: "one read per step, LF", eol: "\n", chunk: Infinity },
  { name: "five bytes per read, CRLF", eol: "\r\n", chunk: 5 },
];

function encode(records: FxRecord[], eol: string): Uint8Array {
  const text = records.map((r) => `event: ${r.event}${eol}${r.id ? `id: ${r.id}${eol}` : ""}data: ${JSON.stringify(r.data)}${eol}${eol}`).join("");
  return new TextEncoder().encode(text);
}

/** The window's mirror in the trace's terms: only the listed parts, each in full. */
function view(sync: MirrorSync, keys: string[]): Json {
  const s: MirrorState = sync.state;
  const pick = <V, T>(m: ReadonlyMap<string, V>, f: (v: V) => T) => Object.fromEntries([...m].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => [k, f(v)]));
  const parts: Record<string, () => unknown> = {
    seq: () => s.seq,
    epoch: () => s.epoch,
    stale: () => s.stale,
    updateRequired: () => sync.view.updateRequired,
    messages: () => Object.fromEntries([...s.messages].filter(([, l]) => l.length).map(([t, l]) => [t, l.map((m) => ({ id: m.id, text: m.text }))])),
    previews: () => pick(s.previews, (p) => p.text),
    drafts: () => pick(s.drafts, (d) => ({ rev: d.rev, text: d.text })),
    readMarkers: () => pick(s.readMarkers, (r) => r.seq),
    unreadTotal: () => s.unread.total,
    cards: () => pick(s.cards, (c) => ({ state: c.state, rev: c.rev, ...(c.resolution ? { outcome: c.resolution.outcome } : {}) })),
    runs: () => pick(s.runs, (r) => r.state),
    steps: () => pick(s.steps, (r) => r.state),
    workflows: () => Object.fromEntries((s.capabilities?.workflows ?? []).map((w) => [w.id, w.enabled])),
  };
  return Object.fromEntries(keys.map((k) => [k, parts[k]()]));
}

interface Win {
  rig: Rig;
  sync: MirrorSync;
  next: { req: Req; status: number; body?: unknown } | null;
  signedOut: boolean;
}

function header(h: Record<string, string> | undefined, name: string): string | undefined {
  return Object.entries(h ?? {}).find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1];
}

function unversioned(body: Json | undefined): Json {
  const rest = { ...(body ?? {}) };
  delete rest.protocolVersion;
  return rest;
}

/** Does what a window does to make the trace's request, through the mirror where it is the mirror's. */
async function perform(w: Win, step: FxStep): Promise<void> {
  const { sync, rig } = w;
  const req = step.request!;
  const u = new URL(req.path, "https://superbot.example.test");
  const route = `${req.method} ${u.pathname}`;
  const client = rig.client()!;
  let m: RegExpMatchArray | null;
  if (route === "GET /api/v1/snapshot") return void (await sync.takeSnapshot());
  if (route === "GET /api/v1/capabilities") return void (await sync.refreshCapabilities());
  if (route === "GET /api/v1/events") {
    const via = u.searchParams.has("cursor") ? "query" : "header";
    const cursor = header(req.headers, "Last-Event-ID") ?? u.searchParams.get("cursor")!;
    if (cursor === sync.state.cursor && !sync.state.stale) {
      const opened = await sync.openStream({ via });
      expect(opened.opened).toBe(step.response!.status === 200);
      return;
    }
    // A cursor the mirror doesn't hold, such as an old tab's: whatever botd says, nothing applies.
    const res = await rig.events(cursor, via);
    if (res.kind === "ok") res.body.close();
    if (res.kind === "resnapshot_required") sync.invalidate();
    return;
  }
  if ((m = route.match(/^GET \/api\/v1\/replies\/(.+)$/))) {
    expect(sync.state.previews.get(m[1])?.broken).toBe(true);
    return void (await sync.refetchReply(m[1]));
  }
  if (route === "GET /api/v1/history") {
    const token = u.searchParams.get("token")!;
    const thread = [...sync.state.history].find(([, t]) => t === token)?.[0];
    if (thread !== undefined) return void (await sync.loadOlder(thread));
    return void (await client.history(token));
  }
  if (route === "GET /api/protocol") return void (await client.discover());
  if (route === "POST /api/v1/commands") return void (await client.command(unversioned(req.body) as never));
  if ((m = route.match(/^GET \/api\/v1\/commands\/(.+)$/))) return void (await client.lookup(m[1]));
  if ((m = route.match(/^POST \/api\/v1\/cards\/(.+)\/challenges$/))) {
    const { rev, digest } = req.body as { rev: string; digest: string };
    return void (await client.challenge(m[1], { rev, digest }));
  }
  throw new Error(`no window action for ${route}`);
}

type Checkpoints = Record<number, (wins: Record<string, Win>) => void>;

async function replay(fx: Fixture, mode: Mode, wire: Wire, checkpoints: Checkpoints = {}): Promise<Record<string, Win>> {
  const wins: Record<string, Win> = {};
  for (const [name, def] of Object.entries(fx.windows)) {
    const rig = await makeRig(mode, { accountId: def.account, sync: { autoRefetch: false } });
    const win: Win = { rig, sync: rig.sync, next: null, signedOut: false };
    rig.handle((req) => {
      const want = win.next;
      if (!want) throw new Error(`${name} made an unscripted ${req.method} ${req.path}`);
      win.next = null;
      if (want.req.cursor !== undefined) {
        expect({ method: req.method, cursor: req.cursor }).toEqual({ method: want.req.method, cursor: want.req.cursor });
        if (mode === "browser") expect(req.via).toBe(want.req.via);
      } else expect(`${req.method} ${req.path}`).toBe(`${want.req.method} ${want.req.path}`);
      return want.status === 200 && req.path.startsWith("/api/v1/events") ? "stream" : { status: want.status, body: want.body };
    });
    wins[name] = win;
  }
  for (const [i, step] of fx.steps.entries()) {
    const w = wins[step.window];
    const where = `step ${i} (${step.note})`;
    if (step.request) {
      if (w.signedOut) {
        expect([where, step.response!.status]).toEqual([where, 401]);
        expect(w.rig.client()).toBeNull();
        expect(await w.sync.takeSnapshot()).toBe("no_session");
        continue;
      }
      const u = new URL(step.request.path, "https://superbot.example.test");
      const isEvents = u.pathname === "/api/v1/events";
      const cursor = isEvents ? (header(step.request.headers, "Last-Event-ID") ?? u.searchParams.get("cursor") ?? undefined) : undefined;
      w.next = { req: { method: step.request.method, path: step.request.path, cursor, via: u.searchParams.has("cursor") ? "query" : "header" }, status: step.response!.status, body: step.response!.body };
      await perform(w, step);
      expect([where, w.next]).toEqual([where, null]);
    } else if (step.sse) {
      const line = w.rig.lines.at(-1);
      expect([where, line && !line.closed]).toEqual([where, true]);
      const bytes = encode(step.sse, wire.eol);
      for (let at = 0; at < bytes.length; at += Math.min(wire.chunk, bytes.length)) line!.push(bytes.subarray(at, at + wire.chunk));
    } else if (step.local === "offline") {
      w.rig.lines.at(-1)?.end("fail");
    } else if (step.local === "close") {
      w.sync.closeStream();
    } else if (step.local === "sign_out") {
      await w.rig.signOut();
      w.signedOut = true;
    }
    // "lock" in these traces is the review lock (Q19): it discards challenges, a W8 concern, and
    // leaves the mirror. The app lock that empties the mirror is in protocolMirrorSync.test.ts.
    await settle();
    checkpoints[i]?.(wins);
  }
  return wins;
}

function dispose(wins: Record<string, Win>) {
  for (const w of Object.values(wins)) w.rig.dispose();
}

describe("the mirror replays every canonical fixture (ADR 0383)", () => {
  it("has the canonical fixtures", () => {
    expect(fixtures.map((f) => f.file)).toEqual(expect.arrayContaining(["m1-stream-mid-join.json", "m1-history-merge.json", "m5-isolation.json", "q21-version-mismatch.json"]));
  });

  for (const mode of MODES) {
    for (const wire of WIRES) {
      describe(`${mode}, ${wire.name}`, () => {
        for (const fx of fixtures) {
          it(`${fx.file}: every window ends with the expected mirror`, async () => {
            const wins = await replay(fx, mode, wire);
            try {
              for (const [name, want] of Object.entries(fx.expect)) {
                expect([name, view(wins[name].sync, Object.keys(want))]).toEqual([name, want]);
              }
            } finally {
              dispose(wins);
            }
          });
        }
      });
    }
  }
});

describe("M1 mid-stream reconstruction, step by step (ADR 0383)", () => {
  const m1 = fixtures.find((f) => f.file === "m1-stream-mid-join.json")!;

  for (const mode of MODES) {
    it(`${mode}: a mid-join keeps the prefix, ignores the repeat, breaks at the hole and heals from the refetch`, async () => {
      const seen: string[] = [];
      const preview = (w: Win) => w.sync.state.previews.get("rpl_1");
      const joined = m1.steps.findIndex((s) => s.window === "mac" && s.sse);
      const refetched = m1.steps.findIndex((s) => s.window === "mac" && s.request?.path === "/api/v1/replies/rpl_1");
      const reordered = m1.steps.findIndex((s) => s.window === "web" && s.sse?.some((r) => r.delivery === "reordered"));
      const late = m1.steps.findIndex((s) => s.window === "iphone" && s.sse?.some((r) => r.delivery === "late"));
      const [streamed, more] = m1.steps.flatMap((s, i) => (s.window === "iphone" && s.sse?.some((r) => r.event === "delta" && !r.delivery) ? [i] : []));
      expect([streamed, more, joined, refetched, reordered, late].every((i) => i > 0)).toBe(true);

      const wins = await replay(m1, mode, WIRES[0], {
        [streamed]: ({ iphone }) => {
          // Offsets are UTF-8 bytes: "You’ve got " is 11 characters but 13 bytes.
          expect(preview(iphone)).toMatchObject({ text: "You’ve got two meetings", bytes: 25, broken: false });
          seen.push("streamed");
        },
        [more]: ({ iphone }) => {
          expect(preview(iphone)).toMatchObject({ text: "You’ve got two meetings and a call.", bytes: 37, broken: false });
          seen.push("more");
        },
        [joined - 1]: ({ mac }) => {
          // The snapshot at 42 holds the streaming prefix, and the cursor that names 42.
          expect(mac.sync.state.seq).toBe("42");
          expect(preview(mac)).toMatchObject({ text: "You’ve got two meetings", bytes: 25, broken: false });
          seen.push("joined");
        },
        [joined]: ({ mac }) => {
          // The repeat at 13 changed nothing; the delta at 37 left a hole.
          expect(preview(mac)).toMatchObject({ text: "You’ve got two meetings", broken: true });
          seen.push("hole");
        },
        [refetched]: ({ mac }) => {
          expect(preview(mac)).toEqual(expect.objectContaining({ text: "You’ve got two meetings and a call. Lunch is free.", bytes: 52, broken: false }));
          seen.push("healed");
        },
        [reordered]: ({ web }) => {
          // 42 before 41 is a gap: frozen at 40 until a fresh snapshot.
          expect(web.sync.state).toMatchObject({ seq: "40", stale: true });
          expect(web.sync.view.status).toBe("stale");
          seen.push("gap");
        },
        [late]: ({ iphone }) => {
          // The final message replaced the preview, and the late delta found the reply fenced.
          expect(preview(iphone)).toBeUndefined();
          expect(iphone.sync.state.fenced.get("rpl_1")).toBe(1);
          expect(iphone.sync.view.status).toBe("live");
          seen.push("fenced");
        },
      });
      try {
        expect(seen).toEqual(["streamed", "joined", "hole", "more", "healed", "gap", "fenced"]);
        for (const w of Object.values(wins)) {
          expect(compareCounters(w.sync.state.seq!, "44")).toBe(0);
          expect(w.sync.state.cursor).toBe("cur_1_44");
        }
      } finally {
        dispose(wins);
      }
    });
  }
});
