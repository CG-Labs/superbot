// Replays protocol/v1/fixtures through the typed client, the SSE parser and the stream cursor
// (ADR 0365). The mirror's entities are W6's (protocolMirrorFixtures.test.ts); here each window's requests, decoded records and
// end position (seq, epoch, stale, updateRequired) must match the trace. protocol/v1/conformance.json
// (ADR 0368) lists every fixture: each negative trace a window can see is refused with the
// manifest's text, and the rest must replay clean, so the manifest changes when this client
// starts catching one.
import fs from "fs";
import path from "path";
import { isDeepStrictEqual } from "util";
import { ProtocolClient, versionGate, type FetchLike, type RequestInitLike, type ResponseLike, type Result } from "../protocol/client";
import { LAST_EVENT_ID_HEADER, PROTOCOL_VERSION, VERSION_HEADER, type SseRecord } from "../protocol/schema";
import { follow, StreamCursor, type BodyReader, type EventStream, type StreamEnd } from "../protocol/stream";

const FIXTURES = path.resolve(__dirname, "../../../../protocol/v1/fixtures");
const MANIFEST = path.resolve(FIXTURES, "../conformance.json");

type Verdict = { refuses: string } | "unseen";
interface Manifest {
  protocolVersion: string;
  canonical: Record<string, string>;
  invalid: Record<string, { violates: string; typescript: Verdict }>;
}

type Json = Record<string, unknown>;
interface FxWindow {
  server: string;
  account: string;
  client: string;
  protocolVersion: string | null;
}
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
  scenario: string;
  protocolVersion: string;
  windows: Record<string, FxWindow>;
  steps: FxStep[];
  expect: Record<string, Json>;
  violates?: string;
}

function files(dir: string): string[] {
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith(".json") && f !== "fixture.schema.json")
    .sort();
}

function load(dir: string): (Fixture & { file: string })[] {
  return files(dir).map((file) => ({ ...(JSON.parse(fs.readFileSync(path.join(dir, file), "utf8")) as Fixture), file }));
}

/** Notes that this runtime covered a fixture, for the cross-runtime parity check. Only when
 *  `SUPERBOT_CONFORMANCE_DIR` is set, as `protocol/v1/check.sh` and CI do. */
function report(kind: "canonical" | "invalid", file: string, outcome: "replayed" | "refused" | "unseen") {
  const root = process.env.SUPERBOT_CONFORMANCE_DIR;
  if (!root) return;
  const dir = path.join(root, "typescript", kind);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, file), outcome);
}

/** A response body the test writes into as the trace's SSE steps arrive. */
class Pipe implements BodyReader {
  private chunks: Uint8Array[] = [];
  private waiting: ((r: { done: boolean; value?: Uint8Array }) => void) | null = null;
  private done = false;

  push(chunk: Uint8Array) {
    if (this.done) return;
    if (this.waiting) {
      const w = this.waiting;
      this.waiting = null;
      w({ done: false, value: chunk });
    } else this.chunks.push(chunk);
  }

  read(): Promise<{ done: boolean; value?: Uint8Array }> {
    const next = this.chunks.shift();
    if (next) return Promise.resolve({ done: false, value: next });
    if (this.done) return Promise.resolve({ done: true });
    return new Promise((r) => (this.waiting = r));
  }

  cancel() {
    this.done = true;
    this.chunks = [];
    this.waiting?.({ done: true });
    this.waiting = null;
  }
}

/** How the harness puts records on the wire: line endings, chunking and multi-line data vary. */
interface Wire {
  name: string;
  eol: "\n" | "\r\n" | "\r";
  chunk: "whole" | "bytes" | "random";
  multiline?: boolean;
}

const WIRES: Wire[] = [
  { name: "one read per step, LF", eol: "\n", chunk: "whole" },
  { name: "one byte per read, CRLF", eol: "\r\n", chunk: "bytes" },
  { name: "one byte per read, CR, multi-line data", eol: "\r", chunk: "bytes", multiline: true },
  { name: "random reads, LF, multi-line data", eol: "\n", chunk: "random", multiline: true },
  { name: "random reads, CRLF", eol: "\r\n", chunk: "random" },
];

function encode(records: FxRecord[], wire: Wire): Uint8Array {
  const e = wire.eol;
  let text = `: heartbeat${e}`;
  for (const r of records) {
    text += `event: ${r.event}${e}`;
    if (r.id !== undefined) text += `id: ${r.id}${e}`;
    const json = wire.multiline ? JSON.stringify(r.data, null, 1) : JSON.stringify(r.data);
    for (const line of json.split("\n")) text += `data: ${line}${e}`;
    text += `${e}:${e}`;
  }
  return new TextEncoder().encode(text);
}

function chunks(data: Uint8Array, wire: Wire, seed: { n: number }): Uint8Array[] {
  if (wire.chunk === "whole") return [data];
  if (wire.chunk === "bytes") return Array.from(data, (_, i) => data.subarray(i, i + 1));
  const out: Uint8Array[] = [];
  for (let at = 0; at < data.length; ) {
    seed.n = (seed.n * 1103515245 + 12345) & 0x7fffffff;
    const len = 1 + (seed.n % 97);
    out.push(data.subarray(at, at + len));
    at += len;
  }
  return out;
}

const tick = () => new Promise((r) => setTimeout(r, 0));

function withoutDelivery(r: FxRecord): SseRecord {
  const wire: Partial<FxRecord> = { ...r };
  delete wire.delivery;
  return wire as unknown as SseRecord;
}

function headerOf(headers: Record<string, string> | undefined, name: string): string | undefined {
  return Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1];
}

interface Win {
  name: string;
  fx: FxWindow;
  client: ProtocolClient;
  cursor: StreamCursor;
  next: FxStep["response"] | null;
  sent: { url: string; init: RequestInitLike } | null;
  pipe: Pipe | null;
  stream: { events: EventStream; done: Promise<StreamEnd> } | null;
  delivered: SseRecord[];
}

/** Replays one trace and returns every place the client disagreed with it. */
async function replay(fx: Fixture, wire: Wire): Promise<string[]> {
  const problems: string[] = [];
  const seed = { n: 42 };
  const wins = new Map<string, Win>();
  for (const [name, w] of Object.entries(fx.windows)) {
    const win: Win = { name, fx: w, client: null as unknown as ProtocolClient, cursor: new StreamCursor(), next: null, sent: null, pipe: null, stream: null, delivered: [] };
    const fetchImpl: FetchLike = async (url, init) => {
      win.sent = { url, init };
      const resp = win.next;
      win.next = null;
      if (!resp) throw new Error(`${name}: unexpected request ${init.method} ${url}`);
      const res: ResponseLike = {
        status: resp.status,
        json: async () => {
          if (resp.body === undefined) throw new SyntaxError("no body");
          return JSON.parse(JSON.stringify(resp.body));
        },
      };
      if (url.includes("/api/v1/events") && resp.status === 200) {
        win.pipe = new Pipe();
        const pipe = win.pipe;
        res.body = { getReader: () => pipe };
      }
      return res;
    };
    win.client = new ProtocolClient({
      baseUrl: `https://${w.server.replace(/_/g, "-")}.test`,
      fetch: fetchImpl,
      auth: () => ({ Authorization: "Bearer sbs_test" }),
      protocolVersion: w.protocolVersion ?? PROTOCOL_VERSION,
    });
    wins.set(name, win);
  }

  const closeStream = async (win: Win) => {
    if (!win.stream) return;
    win.stream.events.close();
    await win.stream.done;
    win.stream = null;
    win.pipe = null;
  };

  for (const [i, step] of fx.steps.entries()) {
    const win = wins.get(step.window)!;
    const at = `${fx.id} step ${i} (${step.note})`;
    if (step.local) {
      if (step.local === "close" || step.local === "offline") await closeStream(win);
      if (step.local === "sign_out") {
        await closeStream(win);
        win.cursor.signOut();
      }
      continue;
    }
    if (step.sse) {
      if (!win.pipe || !win.stream) {
        problems.push(`${at}: records for a window without an open stream`);
        continue;
      }
      const before = win.delivered.length;
      for (const c of chunks(encode(step.sse, wire), wire, seed)) win.pipe.push(c);
      await tick();
      const got = win.delivered.slice(before);
      const want = step.sse.map(withoutDelivery).slice(0, got.length);
      if (!isDeepStrictEqual(got, want)) problems.push(`${at}: decoded ${JSON.stringify(got)}, not ${JSON.stringify(want)}`);
      if (got.length < step.sse.length && !win.stream.events.isClosed) problems.push(`${at}: only ${got.length} of ${step.sse.length} records reached an open stream`);
      continue;
    }

    const req = step.request!;
    const status = step.response!.status;
    win.next = step.response!;
    const p = req.path;
    let result: Result<unknown> | { kind: "rejected"; status: 409; body: unknown };
    const body = req.body ? (({ protocolVersion: _v, ...rest }) => rest)(req.body) : undefined;
    if (p === "/api/protocol") result = await win.client.discover();
    else if (p === "/api/v1/snapshot") result = await win.client.snapshot();
    else if (p === "/api/v1/capabilities") result = await win.client.capabilities();
    else if (p.startsWith("/api/v1/history?token=")) result = await win.client.history(p.split("=")[1]);
    else if (p.startsWith("/api/v1/replies/")) result = await win.client.reply(p.split("/").pop()!);
    else if (p === "/api/v1/commands" && req.method === "POST") result = await win.client.command(body as never);
    else if (p.startsWith("/api/v1/commands/")) result = await win.client.lookup(p.split("/").pop()!);
    else if (/^\/api\/v1\/cards\/[^/]+\/challenges$/.test(p)) result = await win.client.challenge(p.split("/")[4], body as never);
    else if (p.startsWith("/api/v1/events")) {
      await closeStream(win);
      const query = p.split("cursor=")[1];
      const cursor = query ?? headerOf(req.headers, LAST_EVENT_ID_HEADER)!;
      const opened = await win.client.events({ cursor, via: query ? "query" : "header" });
      result = opened;
      if (opened.kind === "ok") {
        if (cursor !== win.cursor.resumeFrom()) problems.push(`${at}: resumed at ${cursor}, but the cursor says ${win.cursor.resumeFrom()}`);
        const delivered = win.delivered;
        const done = follow(opened.body, win.cursor, { onRecord: (r) => delivered.push(r), onMalformed: (why) => problems.push(`${at}: malformed record: ${why}`) });
        win.stream = { events: opened.body, done };
      } else if (opened.kind === "resnapshot_required") win.cursor.resnapshot();
    } else throw new Error(`${at}: no client call for ${req.method} ${p}`);

    const sent = win.sent!;
    if (sent.url !== `${win.client.baseUrl}${p}` || sent.init.method !== req.method) problems.push(`${at}: sent ${sent.init.method} ${sent.url}`);
    if (win.fx.protocolVersion !== null && sent.init.headers[VERSION_HEADER] !== headerOf(req.headers, VERSION_HEADER)) {
      problems.push(`${at}: sent version ${sent.init.headers[VERSION_HEADER]}`);
    }
    if (headerOf(sent.init.headers, LAST_EVENT_ID_HEADER) !== headerOf(req.headers, LAST_EVENT_ID_HEADER)) problems.push(`${at}: sent another Last-Event-ID`);
    if (req.body && !isDeepStrictEqual(JSON.parse(sent.init.body ?? "null"), req.body)) problems.push(`${at}: sent body ${sent.init.body}`);
    if (p === "/api/protocol" && "authorization" in Object.fromEntries(Object.keys(sent.init.headers).map((k) => [k.toLowerCase(), 1]))) {
      problems.push(`${at}: credentials sent to public discovery`);
    }

    const want =
      status === 426 ? "update_required"
      : status === 401 ? "unauthorized"
      : status === 409 ? "rejected"
      : status === 410 && p.startsWith("/api/v1/events") ? "resnapshot_required"
      : status >= 200 && status < 300 ? "ok"
      : "error";
    if (result.kind !== want) problems.push(`${at}: ${status} read as ${result.kind}${"reason" in result ? ` (${result.reason})` : ""}`);
    if (result.kind === "update_required") {
      if (!result.body) problems.push(`${at}: couldn't read the 426 body`);
      win.cursor.updateRequired(result.body);
    }
    if (result.kind === "ok" && p === "/api/v1/snapshot") win.cursor.snapshot(result.body as never);
    if (result.kind === "ok" && p === "/api/protocol") {
      const info = result.body as Parameters<typeof versionGate>[0];
      const gate = versionGate(info, win.client.protocolVersion);
      const said = info.compatibility;
      if (said && (said.match !== gate.match || said.action !== gate.action)) problems.push(`${at}: discovery says ${said.match}, the client works out ${gate.match}`);
    }
  }

  for (const win of wins.values()) await closeStream(win);
  for (const [name, want] of Object.entries(fx.expect)) {
    const s = wins.get(name)!.cursor.state;
    const got: Json = { seq: s.seq, epoch: s.epoch, stale: s.stale, updateRequired: s.updateRequired };
    for (const key of ["seq", "epoch", "stale", "updateRequired"]) {
      if (key in want && got[key] !== want[key]) problems.push(`${fx.id}: ${name} ends with ${key} ${String(got[key])}, not ${String(want[key])}`);
    }
  }
  return problems;
}

const manifest = JSON.parse(fs.readFileSync(MANIFEST, "utf8")) as Manifest;
const canonical = load(FIXTURES);
const invalid = load(path.join(FIXTURES, "invalid"));

describe("conformance.json", () => {
  it("lists every fixture on disk, and no others", () => {
    expect(Object.keys(manifest.canonical).sort()).toEqual(canonical.map((f) => f.file));
    expect(Object.keys(manifest.invalid).sort()).toEqual(invalid.map((f) => f.file));
    expect(manifest.protocolVersion).toBe(PROTOCOL_VERSION);
  });
});

describe("canonical fixtures", () => {
  it("covers every scenario", () => {
    expect(canonical.map((f) => f.scenario).sort()).toEqual(["M1", "M1", "M2", "M3", "M4", "M5", "Q20", "Q21"]);
    for (const f of canonical) {
      expect(f.protocolVersion).toBe(PROTOCOL_VERSION);
      expect(manifest.canonical[f.file]).toBe(f.scenario);
    }
  });

  for (const fx of canonical) {
    describe(fx.id, () => {
      it.each(WIRES.map((w) => [w.name, w] as const))("replays with %s", async (_name, wire) => {
        expect(await replay(fx, wire)).toEqual([]);
        report("canonical", fx.file, "replayed");
      });
    });
  }
});

describe("invalid fixtures", () => {
  it.each(invalid.map((fx) => [fx.file, fx] as const))("%s gets the manifest's verdict", async (file, fx) => {
    const entry = manifest.invalid[file];
    expect(entry?.violates).toBe(fx.violates);
    const verdict = entry.typescript;
    const problems = (await replay(fx, WIRES[0])).join("\n");
    if (verdict === "unseen") {
      expect(problems).toBe("");
      report("invalid", file, "unseen");
    } else {
      expect(problems).toContain(verdict.refuses);
      report("invalid", file, "refused");
    }
  });
});
