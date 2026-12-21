// The canonical M2 and M3 traces (protocol/v1/fixtures), with the Windows or web window driven
// by the composer and the Read Marker tracker (ADR 0386) instead of by hand: each command it
// sends must be the trace's, byte for byte, with the trace's command ID, and nothing else may
// go out. The other device (the iPhone) makes its requests directly. Both transports.
import fs from "fs";
import path from "path";
import { MirrorChat } from "../protocol/chat";
import type { DraftComposer } from "../protocol/composer";
import { ManualTimers } from "../testing/fakeBotd";
import { makeRig, MODES, settle, type Mode, type Rig } from "../testing/mirrorRigs";

const FIXTURES = path.resolve(__dirname, "../../../../protocol/v1/fixtures");

type Json = Record<string, unknown>;
interface FxStep {
  window: string;
  note: string;
  request?: { method: "GET" | "POST"; path: string; headers?: Record<string, string>; body?: Json };
  response?: { status: number; body?: unknown };
  sse?: { event: string; id?: string; data: unknown }[];
  local?: string;
}
interface Fixture {
  windows: Record<string, { account: string; client: string }>;
  steps: FxStep[];
  expect: Record<string, Json>;
}

const load = (file: string): Fixture => JSON.parse(fs.readFileSync(path.join(FIXTURES, file), "utf8")) as Fixture;

function encode(records: NonNullable<FxStep["sse"]>): Uint8Array {
  return new TextEncoder().encode(records.map((r) => `event: ${r.event}\n${r.id ? `id: ${r.id}\n` : ""}data: ${JSON.stringify(r.data)}\n\n`).join(""));
}

const header = (h: Record<string, string> | undefined, name: string) => Object.entries(h ?? {}).find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1];

interface Win {
  rig: Rig;
  chat: MirrorChat | null;
  ids: string[];
  next: { method: string; path: string; body?: Json; status: number; answer?: unknown } | null;
  unscripted: string[];
}

/** What the window does for a step: the composer or the tracker on Windows and the web, by hand elsewhere. */
async function act(w: Win, step: FxStep, composer: (threadId: string) => DraftComposer): Promise<void> {
  const req = step.request!;
  const u = new URL(req.path, "https://superbot.example.test");
  const sync = w.rig.sync;
  if (req.method === "GET" && u.pathname === "/api/v1/snapshot") return void (await sync.takeSnapshot());
  if (req.method === "GET" && u.pathname === "/api/v1/events") {
    expect(header(req.headers, "Last-Event-ID")).toBe(sync.state.cursor);
    return void (await sync.openStream());
  }
  const body = req.body ?? {};
  if (req.method === "POST" && w.chat && body.kind !== undefined && !w.rig.requests.some((r) => (r.body as Json | undefined)?.commandId === body.commandId)) {
    w.ids.push(String(body.commandId));
    const c = composer(String(body.threadId));
    if (body.kind === "draft.save") {
      c.setText(String(body.text));
      return c.flush();
    }
    if (body.kind === "message.send") {
      expect(c.view.text).toBe(body.text);
      expect(c.view.canSend).toBe(true);
      return void (await c.send());
    }
    if (body.kind === "read.advance") {
      expect(w.chat.reads.viewed(String(body.threadId), String(body.messageId))).toBe(true);
      return settle();
    }
  }
  // The other device, and the trace's demonstrations of what botd answers a retry or a lookup.
  const client = w.rig.client()!;
  if (req.method === "POST") {
    const rest = { ...body };
    delete rest.protocolVersion;
    return void (await client.command(rest as never));
  }
  const m = u.pathname.match(/^\/api\/v1\/commands\/(.+)$/);
  if (m) return void (await client.lookup(m[1]));
  throw new Error(`no action for ${req.method} ${req.path}`);
}

type Checks = Record<string, (wins: Record<string, Win>, composer: (w: string, th: string) => DraftComposer) => void>;

async function replay(fx: Fixture, mode: Mode, composerWindow: string, checks: Checks = {}) {
  const timers = new ManualTimers();
  const wins: Record<string, Win> = {};
  for (const [name, def] of Object.entries(fx.windows)) {
    const rig = await makeRig(mode, { accountId: def.account, sync: { autoRefetch: false } });
    const w: Win = { rig, chat: null, ids: [], next: null, unscripted: [] };
    if (name === composerWindow) {
      w.chat = new MirrorChat(rig.sync, {
        timers,
        retry: { retries: 0, backoff: { min: 1, max: 1 }, sleep: async () => {}, random: () => 0.5 },
        newCommandId: () => {
          const id = w.ids.shift();
          if (!id) throw new Error("the window minted a command ID the trace doesn't have");
          return id;
        },
        foreground: () => true,
      });
    }
    rig.handle((req) => {
      const want = w.next;
      if (!want) {
        w.unscripted.push(`${req.method} ${req.path}`);
        return { status: 503, body: { code: "unavailable", error: "unscripted" } };
      }
      w.next = null;
      expect(`${req.method} ${req.path.split("?")[0]}`).toBe(`${want.method} ${want.path}`);
      if (want.body) expect(req.body).toEqual(want.body);
      return want.status === 200 && req.path.startsWith("/api/v1/events") ? "stream" : { status: want.status, body: want.answer };
    });
    wins[name] = w;
  }
  const composer = (name: string, threadId: string) => wins[name].chat!.composer(threadId);
  for (const [i, step] of fx.steps.entries()) {
    const w = wins[step.window];
    const where = `step ${i} (${step.note})`;
    if (step.request) {
      w.next = { method: step.request.method, path: step.request.path, body: step.request.body, status: step.response!.status, answer: step.response!.body };
      await act(w, step, (th) => composer(step.window, th));
      expect([where, w.next]).toEqual([where, null]);
    } else if (step.sse) {
      w.rig.lines.at(-1)!.push(encode(step.sse));
    } else if (step.local === "offline") {
      w.rig.lines.at(-1)?.end("fail");
    }
    await settle();
    checks[`${step.window}: ${step.note}`]?.(wins, composer);
  }
  for (const [name, w] of Object.entries(wins)) expect([name, w.unscripted, w.ids]).toEqual([name, [], []]);
  return wins;
}

const rigs: Rig[] = [];
afterEach(() => {
  for (const r of rigs.splice(0)) r.dispose();
});

for (const mode of MODES) {
  describe(`the canonical traces with the composer driving the window, ${mode} (ADR 0386)`, () => {
    it("M2: follows the other device, saves and sends with the trace's IDs, then follows the kept text", async () => {
      const fx = load("m2-draft-sync-conflict.json");
      const seen: string[] = [];
      const wins = await replay(fx, mode, "windows", {
        "windows: Snapshot at 60": (_, c) => {
          expect(c("windows", "th_2").view).toMatchObject({ text: "Book the", rev: "2", status: "synced" });
          seen.push("snapshot");
        },
        "windows: Revision 3 reaches the PC": (_, c) => {
          expect(c("windows", "th_2").view).toMatchObject({ text: "Book the venue", rev: "3", status: "synced" });
          seen.push("followed");
        },
        "windows: Sends revision 4; botd accepts it as pending": (_, c) => {
          expect(c("windows", "th_2").view).toMatchObject({ text: "", outgoing: [{ commandId: "cmd_win_send_0001", state: "accepted" }] });
          seen.push("pending");
        },
        "windows: The send consumes revision 4: an empty revision 5 with a tombstone": (_, c) => {
          expect(c("windows", "th_2").view).toMatchObject({ text: "", rev: "5", status: "synced", outgoing: [] });
          seen.push("consumed");
        },
        "windows: Revision 6 reaches the PC": (_, c) => {
          expect(c("windows", "th_2").view).toMatchObject({ text: "Book the venue, and catering", rev: "6", status: "synced", conflict: null });
          seen.push("kept text followed");
        },
      });
      Object.values(wins).forEach((w) => rigs.push(w.rig));
      expect(seen).toEqual(["snapshot", "followed", "pending", "consumed", "kept text followed"]);
      for (const name of Object.keys(fx.expect)) {
        const s = wins[name].rig.sync.state;
        expect([name, s.seq, s.drafts.get("th_2")?.rev, s.drafts.get("th_2")?.text]).toEqual([name, "64", "6", "Book the venue, and catering"]);
      }
      wins.windows.chat!.dispose();
    });

    it("M3: reads through the newest message with the trace's ID and ends with the phone's marker", async () => {
      const fx = load("m3-read-markers-forward-only.json");
      const wins = await replay(fx, mode, "web", {
        "web: Reads through msg_b2": ({ web }) => {
          expect(web.chat!.reads.marker("th_3")).toBe("80");
        },
        "web: Marker 82 reaches the web": ({ web }) => {
          // Covered: no read of an older message, or of the one just read, goes out.
          expect(web.chat!.reads.viewed("th_3", "msg_b2")).toBe(false);
          expect(web.chat!.reads.viewed("th_3")).toBe(false);
        },
      });
      Object.values(wins).forEach((w) => rigs.push(w.rig));
      for (const name of Object.keys(fx.expect)) {
        const s = wins[name].rig.sync.state;
        expect([name, s.seq, s.readMarkers.get("th_3")?.seq, s.unread.total]).toEqual([name, "83", "82", 0]);
      }
      expect([wins.web.chat!.reads.marker("th_3"), wins.web.chat!.reads.unread()]).toEqual(["82", 0]);
      wins.web.chat!.dispose();
    });
  });
}
