import fs from "fs";
import path from "path";
import { ProtocolClient, versionGate, type FetchLike, type RequestInitLike, type ResponseLike } from "../protocol/client";
import {
  compareCounters,
  compareVersions,
  decodeProtocolInfo,
  decodeUpdateRequired,
  nextCounter,
  PATTERNS,
} from "../protocol/decode";
import { BUILD_HEADER, LAST_EVENT_ID_HEADER, PROTOCOL_VERSION, VERSION_HEADER, type Snapshot, type SseRecord } from "../protocol/schema";
import { MAX_LINE_BYTES } from "../protocol/sse";
import { decodeRecord, EventStream, follow, StreamCursor, type BodyReader } from "../protocol/stream";

const OPENAPI = fs.readFileSync(path.resolve(__dirname, "../../../../protocol/v1/openapi.yaml"), "utf8");
const BASE = "https://superbot.example.test";

type Sent = { url: string; init: RequestInitLike };

function reader(...parts: string[]): BodyReader & { cancelled: boolean } {
  const chunks = parts.map((p) => new TextEncoder().encode(p));
  return {
    cancelled: false,
    async read() {
      const value = chunks.shift();
      return value ? { done: false, value } : { done: true };
    },
    cancel() {
      this.cancelled = true;
    },
  };
}

function respond(status: number, body?: unknown, stream?: BodyReader): ResponseLike {
  return {
    status,
    json: async () => {
      if (body === undefined) throw new SyntaxError("empty");
      return JSON.parse(JSON.stringify(body));
    },
    body: stream ? { getReader: () => stream } : null,
  };
}

function setup(answer: (url: string, init: RequestInitLike) => ResponseLike, opts: Partial<ConstructorParameters<typeof ProtocolClient>[0]> = {}) {
  const sent: Sent[] = [];
  const fetchImpl: FetchLike = async (url, init) => {
    sent.push({ url, init });
    return answer(url, init);
  };
  const client = new ProtocolClient({ baseUrl: BASE, fetch: fetchImpl, auth: () => ({ Authorization: "Bearer sbs_test" }), ...opts });
  return { client, sent };
}

const lower = (h: Record<string, string>) => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));

const SNAPSHOT = {
  protocolVersion: "1.0",
  scope: { serverId: "srv_home", accountId: "acct_ana" },
  epoch: "ep_1",
  head: "30",
  cursor: "cur_1_30",
  generatedAt: 1797724830000,
  capabilities: { revision: "1", workflows: [] },
  bots: [],
  arrangement: { rev: "1", order: [], pins: [] },
  threads: [],
  messages: [],
  history: [],
  drafts: [],
  readMarkers: [],
  runs: [],
  steps: [],
  replies: [],
  cards: [],
} as unknown as Snapshot;

const OLDER = {
  code: "update_required",
  error: "This Server speaks protocol 1.1. This app speaks 1.0.",
  serverVersion: "1.1",
  clientVersion: "1.0",
  direction: "client_older",
  action: "update_client",
  readOnlyFormats: [],
};

function commit(seq: number, epoch = "ep_1"): SseRecord {
  return {
    event: "commit",
    id: `cur_1_${seq}`,
    data: { epoch, seq: String(seq), prev: String(seq - 1), at: 1797724830000 + seq, changes: [{ kind: "read.advanced" } as never] },
  };
}

function wire(records: SseRecord[]): string {
  return records.map((r) => `event: ${r.event}\n${"id" in r && r.id ? `id: ${r.id}\n` : ""}data: ${JSON.stringify(r.data)}\n\n`).join("");
}

describe("the contract the client is built from", () => {
  it("speaks the version openapi.yaml describes", () => {
    expect(OPENAPI).toMatch(new RegExp(`^  version: "${PROTOCOL_VERSION.replace(".", "\\.")}"$`, "m"));
    expect(OPENAPI).toContain(`name: ${VERSION_HEADER}\n`);
  });

  it.each(Object.keys(PATTERNS))("checks %s with the pattern openapi.yaml gives", (name) => {
    const m = OPENAPI.match(new RegExp(`^    ${name}:\\n      type: string\\n      pattern: (".*")$`, "m"));
    expect(m).not.toBeNull();
    expect(PATTERNS[name as keyof typeof PATTERNS].source).toBe(JSON.parse(m![1]));
  });
});

describe("counters and versions", () => {
  it("compares counters as numbers, past 2^53", () => {
    expect(compareCounters("9", "10")).toBe(-1);
    expect(compareCounters("9007199254740993", "9007199254740992")).toBe(1);
    expect(compareCounters("42", "42")).toBe(0);
    expect(nextCounter("0")).toBe("1");
    expect(nextCounter("199")).toBe("200");
    expect(nextCounter("9999999999999999999")).toBe("10000000000000000000");
  });

  it("orders versions by major then minor", () => {
    expect(compareVersions("1.0", "1.0")).toBe("exact");
    expect(compareVersions("1.9", "1.10")).toBe("client_older");
    expect(compareVersions("2.0", "1.10")).toBe("client_newer");
  });
});

describe("ProtocolClient requests", () => {
  it("refuses a base URL that isn't an http(s) origin", () => {
    for (const baseUrl of ["file:///srv", "javascript:alert(1)", "https://h.test/app", "https://h.test?x", "h.test"]) {
      expect(() => new ProtocolClient({ baseUrl })).toThrow(TypeError);
    }
    expect(new ProtocolClient({ baseUrl: " https://h.test// " }).baseUrl).toBe("https://h.test");
  });

  it("sends the exact version on every request and credentials only under /api/v1/", async () => {
    const { client, sent } = setup((url) => (url.endsWith("/api/protocol") ? respond(200, { protocolVersion: "1.0", server: { id: "srv" }, readOnlyFormats: [] }) : respond(200, SNAPSHOT)), {
      clientBuild: "web/2026.12.20",
    });
    await client.discover();
    await client.snapshot();
    const [discovery, snapshot] = sent.map((s) => lower(s.init.headers));
    expect(discovery[VERSION_HEADER.toLowerCase()]).toBe(PROTOCOL_VERSION);
    expect(discovery.authorization).toBeUndefined();
    expect(snapshot[VERSION_HEADER.toLowerCase()]).toBe(PROTOCOL_VERSION);
    expect(snapshot[BUILD_HEADER.toLowerCase()]).toBe("web/2026.12.20");
    expect(snapshot.authorization).toBe("Bearer sbs_test");
    expect(sent.map((s) => s.url)).toEqual([`${BASE}/api/protocol`, `${BASE}/api/v1/snapshot`]);
  });

  it("never lets a caller change or duplicate the version header", async () => {
    const { client, sent } = setup(() => respond(200, SNAPSHOT), {
      auth: () => ({ Authorization: "Bearer sbs_test", "superbot-protocol-version": "9.9", "SUPERBOT-CLIENT-BUILD": "spoof" }),
    });
    await client.snapshot();
    const versions = Object.entries(sent[0].init.headers).filter(([k]) => k.toLowerCase() === VERSION_HEADER.toLowerCase());
    expect(versions).toEqual([[VERSION_HEADER, PROTOCOL_VERSION]]);
    expect(Object.keys(sent[0].init.headers).some((k) => k.toLowerCase() === BUILD_HEADER.toLowerCase())).toBe(false);
  });

  it("fills in the command's version, over anything the caller passed", async () => {
    const { client, sent } = setup(() => respond(202, { commandId: "cmd_test_0001", kind: "read.advance", state: "pending" }));
    const res = await client.command({ commandId: "cmd_test_0001", kind: "read.advance", threadId: "th_1", seq: "4", protocolVersion: "9.9" } as never);
    expect(res.kind).toBe("ok");
    expect(JSON.parse(sent[0].init.body!).protocolVersion).toBe(PROTOCOL_VERSION);
  });

  it("refuses path parameters outside the contract's patterns", () => {
    const { client } = setup(() => respond(200, {}));
    expect(() => client.reply("../snapshot")).toThrow(TypeError);
    expect(() => client.lookup("short")).toThrow(TypeError);
    expect(() => client.history("a b")).toThrow(TypeError);
    expect(() => client.challenge("card/1", {} as never)).toThrow(TypeError);
    return expect(client.events({ cursor: "cur\nx" })).rejects.toThrow(TypeError);
  });
});

describe("ProtocolClient failures", () => {
  it("reads a 426 into update_required, keeping only the contract's fields", async () => {
    const { client } = setup(() => respond(426, { ...OLDER, updateUrl: "http://evil.test/setup.exe", downloadUrl: "javascript:alert(1)" }));
    const res = await client.snapshot();
    expect(res).toEqual({ kind: "update_required", status: 426, body: OLDER });
  });

  it("still shuts the gate on a 426 it can't read", async () => {
    for (const body of [undefined, { ...OLDER, action: "contact_server_admin" }, { ...OLDER, direction: "missing" }, { ...OLDER, clientVersion: "1.2" }]) {
      const { client } = setup(() => respond(426, body));
      expect(await client.capabilities()).toEqual({ kind: "update_required", status: 426, body: null });
    }
  });

  it("treats a snapshot of another version as update_required", async () => {
    const { client } = setup(() => respond(200, { ...SNAPSHOT, protocolVersion: "1.1" }));
    expect(await client.snapshot()).toEqual({ kind: "update_required", status: 426, body: null });
  });

  it("reads 410 on the event stream as resnapshot_required", async () => {
    const gone = { code: "resnapshot_required", error: "Cursor expired.", reason: "cursor_expired" };
    const { client, sent } = setup(() => respond(410, gone));
    expect(await client.events({ cursor: "cur_1_30" })).toEqual({ kind: "resnapshot_required", status: 410, body: gone });
    expect(lower(sent[0].init.headers)[LAST_EVENT_ID_HEADER.toLowerCase()]).toBe("cur_1_30");
    const { client: other } = setup(() => respond(410, { code: "resnapshot_required", error: "x", reason: "bored" }));
    expect(await other.events({ cursor: "cur_1_30", via: "query" })).toEqual({ kind: "resnapshot_required", status: 410, body: null });
  });

  it("reads 410 on history as an expired page, not a resnapshot", async () => {
    const { client } = setup(() => respond(410, { code: "page_expired", error: "Page expired." }));
    expect(await client.history("tok_1")).toEqual({ kind: "error", status: 410, code: "page_expired", message: "Page expired." });
  });

  it("types 409 rejections and refuses unknown codes", async () => {
    const conflict = { code: "already_resolved", error: "Approved on another device.", cardId: "card_1" };
    const { client } = setup(() => respond(409, conflict));
    expect(await client.challenge("card_1", { rev: "1", digest: `sha256:${"0".repeat(64)}` } as never)).toEqual({ kind: "rejected", status: 409, body: conflict });
    const { client: odd } = setup(() => respond(409, { code: "revision_conflict", error: "x" }));
    expect((await odd.challenge("card_1", {} as never)).kind).toBe("invalid_response");
  });

  it("reports 401 and other errors, and bodies that don't fit", async () => {
    expect((await setup(() => respond(401, { code: "unauthorized", error: "x" })).client.snapshot()).kind).toBe("unauthorized");
    expect(await setup(() => respond(404, { code: "not_found", error: "No reply." })).client.reply("rep_1")).toEqual({ kind: "error", status: 404, code: "not_found", message: "No reply." });
    expect(await setup(() => respond(200, undefined)).client.snapshot()).toEqual({ kind: "invalid_response", status: 200, reason: "body is not JSON" });
    expect(await setup(() => respond(200, { ...SNAPSHOT, head: 30 })).client.snapshot()).toEqual({ kind: "invalid_response", status: 200, reason: "snapshot.head is not a string" });
    expect(await setup(() => respond(200, { commandId: "cmd_test_0001", kind: "read.advance", state: "committed" })).client.lookup("cmd_test_0001")).toEqual({
      kind: "invalid_response",
      status: 200,
      reason: "a committed receipt names no sequence",
    });
    expect(await setup(() => respond(200)).client.events({ cursor: "cur_1_30" })).toEqual({ kind: "invalid_response", status: 200, reason: "no event stream" });
  });
});

describe("discovery and the version gate", () => {
  const info = (protocolVersion: string, compatibility?: object) => ({ protocolVersion, server: { id: "srv_home", build: "botd/1", extra: 1 }, readOnlyFormats: [], future: true, ...(compatibility ? { compatibility } : {}) });

  it("ignores fields it doesn't know", () => {
    expect(decodeProtocolInfo(info("1.0"))).toEqual({ ok: true, value: { protocolVersion: "1.0", server: { id: "srv_home", build: "botd/1" }, readOnlyFormats: [] } });
  });

  it("refuses compatibility that contradicts itself", () => {
    expect(decodeProtocolInfo(info("1.0", { clientVersion: "1.1", match: "client_newer", action: "update_client" }))).toEqual({ ok: false, reason: "compatibility.action doesn't fit client_newer" });
    expect(decodeProtocolInfo(info("1.0", { clientVersion: "1.1", match: "exact" }))).toEqual({ ok: false, reason: "compatibility.match contradicts the versions" });
  });

  it("works out the gate from the versions, even with no compatibility", () => {
    const at = (v: string) => decodeProtocolInfo(info(v)) as { ok: true; value: never };
    expect(versionGate(at("1.0").value, "1.0")).toEqual({ match: "exact", serverVersion: "1.0", clientVersion: "1.0" });
    expect(versionGate(at("1.1").value, "1.0")).toEqual({ match: "client_older", serverVersion: "1.1", clientVersion: "1.0", action: "update_client" });
    expect(versionGate(at("1.0").value, "1.1")).toEqual({ match: "client_newer", serverVersion: "1.0", clientVersion: "1.1", action: "contact_server_admin" });
  });

  it("refuses update_required bodies the contract rules out", () => {
    expect(decodeUpdateRequired({ ...OLDER, code: "nope" }).ok).toBe(false);
    expect(decodeUpdateRequired({ ...OLDER, direction: "client_newer", action: "update_client", clientVersion: "1.2" })).toEqual({ ok: false, reason: "update_required.action doesn't fit client_newer" });
    const missing: Record<string, unknown> = { ...OLDER };
    delete missing.clientVersion;
    expect(decodeUpdateRequired({ ...missing, direction: "missing" }).ok).toBe(true);
    expect(decodeUpdateRequired({ ...OLDER, direction: "missing" })).toEqual({ ok: false, reason: "update_required.clientVersion doesn't fit its direction" });
  });
});

describe("decodeRecord", () => {
  const msg = (event: string, data: string, id?: string) => ({ event, data, id, lastEventId: id ?? "" });

  it("refuses malformed frames", () => {
    expect(decodeRecord(msg("delta", "{", undefined))).toEqual({ ok: false, reason: "delta: data is not JSON" });
    expect(decodeRecord(msg("delta", "{}", "cur_1_3"))).toEqual({ ok: false, reason: "delta: only commit records carry an id" });
    expect(decodeRecord(msg("commit", JSON.stringify(commit(3).data)))).toEqual({ ok: false, reason: "commit: a commit needs a cursor id" });
    expect(decodeRecord(msg("commit", JSON.stringify({ ...commit(3).data, prev: "1" }), "cur_1_3"))).toEqual({ ok: false, reason: "commit: commit.seq doesn't follow commit.prev" });
    expect(decodeRecord(msg("commit", JSON.stringify({ ...commit(3).data, changes: [] }), "cur_1_3"))).toEqual({ ok: false, reason: "commit: commit.changes is empty" });
    expect(decodeRecord(msg("delta", JSON.stringify({ replyId: "r", runId: "u", threadId: "t", generation: 0, offset: 0, text: "a" })))).toEqual({
      ok: false,
      reason: "delta: delta.generation is not an integer of at least 1",
    });
    expect(decodeRecord(msg("message", "{}"))).toEqual({ ok: false, reason: "message: not a protocol v1 record" });
  });

  it("reads every v1 event", () => {
    const records: SseRecord[] = [
      commit(31),
      { event: "delta", data: { replyId: "rep_1", runId: "run_1", threadId: "th_1", generation: 1, offset: 0, text: "Hé" } },
      { event: "caught_up", data: { epoch: "ep_1", seq: "31" } },
      { event: "reset", data: { code: "resnapshot_required", error: "Epoch changed.", reason: "epoch_changed" } },
      { event: "update_required", data: OLDER as never },
    ];
    for (const r of records) {
      expect(decodeRecord(msg(r.event, JSON.stringify(r.data), "id" in r ? r.id : undefined))).toEqual({ ok: true, value: r });
    }
  });
});

describe("StreamCursor", () => {
  const at30 = () => {
    const c = new StreamCursor();
    c.snapshot(SNAPSHOT);
    return c;
  };

  it("applies commits in order, ignores repeats and resumes from the last applied id", () => {
    const c = at30();
    expect(c.resumeFrom()).toBe("cur_1_30");
    expect(c.record(commit(31))).toBe("apply");
    expect(c.record(commit(31))).toBe("ignore");
    expect(c.record(commit(30))).toBe("ignore");
    expect(c.record(commit(32))).toBe("apply");
    expect(c.state.seq).toBe("32");
    expect(c.resumeFrom()).toBe("cur_1_32");
  });

  it("goes stale on a gap, a new epoch, a mismatched caught_up or a reset, and ignores what follows", () => {
    for (const bad of [commit(32), commit(31, "ep_2"), { event: "caught_up", data: { epoch: "ep_1", seq: "29" } } as SseRecord, { event: "reset", data: { code: "resnapshot_required", error: "x", reason: "lagged" } } as SseRecord]) {
      const c = at30();
      expect(c.record(bad)).toBe("resnapshot");
      expect(c.state.stale).toBe(true);
      expect(c.resumeFrom()).toBeNull();
      expect(c.record(commit(31))).toBe("ignore");
      c.snapshot(SNAPSHOT);
      expect(c.state.stale).toBe(false);
    }
  });

  it("refuses commits before any snapshot", () => {
    expect(new StreamCursor().record(commit(1))).toBe("resnapshot");
  });

  it("goes live on caught_up and lets actions run only then", () => {
    const c = at30();
    c.opened();
    expect(c.canAct()).toBe(false);
    expect(c.record({ event: "caught_up", data: { epoch: "ep_1", seq: "30" } })).toBe("apply");
    expect(c.canAct()).toBe(true);
    c.disconnected();
    expect(c.canAct()).toBe(false);
  });

  it("shuts the version gate on update_required until a fresh snapshot", () => {
    const c = at30();
    c.opened();
    expect(c.record({ event: "update_required", data: OLDER as never })).toBe("update_required");
    expect(c.state).toMatchObject({ stale: true, updateRequired: true, update: OLDER, connected: false, live: false });
    expect(c.resumeFrom()).toBeNull();
    c.updateRequired(null);
    expect(c.state.update).toEqual(OLDER);
    c.snapshot(SNAPSHOT);
    expect(c.state).toMatchObject({ stale: false, updateRequired: false, update: null });
  });

  it("forgets everything on sign-out", () => {
    const c = at30();
    c.signOut();
    expect(c.state).toMatchObject({ seq: null, epoch: null, cursor: null });
  });
});

describe("following an event stream", () => {
  it("applies records, counts heartbeats, then reconnects from the last applied commit", async () => {
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    const first = reader(": hi\n\n", wire([commit(31), commit(32)]).slice(0, 37), wire([commit(31), commit(32)]).slice(37));
    let heartbeats = 0;
    const seen: string[] = [];
    const end = await follow(new EventStream(first, cursor.resumeFrom()), cursor, { onRecord: (r, v) => seen.push(`${r.event}:${v}`), onHeartbeat: () => heartbeats++ });
    expect(end).toBe("ended");
    expect(seen).toEqual(["commit:apply", "commit:apply"]);
    expect(heartbeats).toBe(1);
    expect(cursor.state.connected).toBe(false);

    const { client, sent } = setup(() => respond(200, undefined, reader(wire([commit(33), { event: "caught_up", data: { epoch: "ep_1", seq: "33" } }]))));
    const opened = await client.events({ cursor: cursor.resumeFrom()! });
    expect(lower(sent[0].init.headers)[LAST_EVENT_ID_HEADER.toLowerCase()]).toBe("cur_1_32");
    if (opened.kind !== "ok") throw new Error(opened.kind);
    const live: boolean[] = [];
    await follow(opened.body, cursor, { onRecord: () => live.push(cursor.canAct()) });
    expect(live).toEqual([false, true]);
    expect(cursor.state.seq).toBe("33");
  });

  it("sends the cursor in the query when asked", async () => {
    const { client, sent } = setup(() => respond(200, undefined, reader("")));
    await client.events({ cursor: "cur_1_30", via: "query" });
    expect(sent[0].url).toBe(`${BASE}/api/v1/events?cursor=cur_1_30`);
    expect(lower(sent[0].init.headers)[LAST_EVENT_ID_HEADER.toLowerCase()]).toBeUndefined();
  });

  it("stops and resnapshots on a malformed frame", async () => {
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    const body = reader(wire([commit(31)]), 'event: delta\nid: cur_1_31\ndata: {"text":"x"}\n\n', wire([commit(32)]));
    const reasons: string[] = [];
    const applied: string[] = [];
    const end = await follow(new EventStream(body, "cur_1_30"), cursor, { onMalformed: (why) => reasons.push(why), onRecord: (r) => applied.push(r.event) });
    expect(end).toBe("resnapshot");
    expect(reasons).toEqual(["delta: only commit records carry an id"]);
    expect(applied).toEqual(["commit"]);
    expect(cursor.state).toMatchObject({ stale: true, seq: "31", connected: false });
    expect(body.cancelled).toBe(true);
  });

  it("closes on update_required and reset", async () => {
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    const body = reader(wire([{ event: "update_required", data: OLDER as never }, commit(31)]));
    expect(await follow(new EventStream(body, "cur_1_30"), cursor)).toBe("update_required");
    expect(cursor.state).toMatchObject({ updateRequired: true, seq: "30" });

    cursor.snapshot(SNAPSHOT);
    const stream = new EventStream(reader(wire([{ event: "reset", data: { code: "resnapshot_required", error: "x", reason: "epoch_changed" } }])), "cur_1_30");
    expect(await follow(stream, cursor)).toBe("resnapshot");
    expect(stream.isClosed).toBe(true);
  });

  it("won't resume past a commit the mirror failed to apply", async () => {
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    cursor.opened();
    cursor.record({ event: "caught_up", data: { epoch: "ep_1", seq: "30" } });
    const body = reader(wire([commit(31), commit(32)]));
    const applied: string[] = [];
    const stream = new EventStream(body, "cur_1_30");
    const failed = follow(stream, cursor, {
      onRecord: (r) => {
        if (r.event === "commit" && r.data.seq === "31") throw new Error("mirror failed");
        applied.push(r.event);
      },
    });
    await expect(failed).rejects.toThrow("mirror failed");
    expect(applied).toEqual([]);
    expect(cursor.state).toMatchObject({ stale: true, connected: false, live: false });
    expect(cursor.resumeFrom()).toBeNull();
    expect(cursor.canAct()).toBe(false);
    expect(stream.isClosed).toBe(true);
    expect(body.cancelled).toBe(true);
  });

  it("treats a dropped connection as a disconnect, not a gap", async () => {
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    let reads = 0;
    const chunk = new TextEncoder().encode(wire([commit(31)]));
    const body: BodyReader = {
      read: async () => {
        if (reads++ === 0) return { done: false, value: chunk };
        throw new TypeError("network error");
      },
    };
    expect(await follow(new EventStream(body, "cur_1_30"), cursor)).toBe("failed");
    expect(cursor.state).toMatchObject({ connected: false, stale: false, seq: "31" });
    expect(cursor.resumeFrom()).toBe("cur_1_31");
  });

  it("stops on a line past the limit", async () => {
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    const huge = new Uint8Array(MAX_LINE_BYTES + 1).fill(0x61);
    const chunks = [new TextEncoder().encode("data: "), huge];
    const body: BodyReader & { cancelled?: boolean } = {
      read: async () => {
        const value = chunks.shift();
        return value ? { done: false, value } : { done: true };
      },
      cancel() {
        this.cancelled = true;
      },
    };
    const reasons: string[] = [];
    expect(await follow(new EventStream(body, "cur_1_30"), cursor, { onMalformed: (why) => reasons.push(why) })).toBe("resnapshot");
    expect(reasons).toEqual(["event stream line is too long"]);
    expect(cursor.state.stale).toBe(true);
    expect(body.cancelled).toBe(true);
  });

  it("reports a stream the window closed itself", async () => {
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    let release: (r: { done: boolean }) => void = () => {};
    const body: BodyReader = { read: () => new Promise((r) => (release = r)), cancel: () => release({ done: true }) };
    const stream = new EventStream(body, "cur_1_30");
    const done = follow(stream, cursor);
    expect(cursor.state.connected).toBe(true);
    stream.close();
    expect(await done).toBe("closed");
    expect(cursor.state.connected).toBe(false);
  });

  it("reports a close as a close even when the pending read rejects", async () => {
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    let abort: (e: Error) => void = () => {};
    const body: BodyReader = { read: () => new Promise((_, reject) => (abort = reject)), cancel: () => abort(new Error("aborted")) };
    const stream = new EventStream(body, "cur_1_30");
    const done = follow(stream, cursor);
    stream.close();
    expect(await done).toBe("closed");
  });
});
