import {
  DesktopProtocol,
  DesktopTransportError,
  desktopProtocolBridge,
  PROTOCOL_CALLS,
  type DesktopProtocolBridge,
  type ProtocolEvent,
  type ProtocolLifecycle,
  type TransportAnswer,
} from "../protocol/desktop";
import type { Snapshot, SseRecord } from "../protocol/schema";
import { follow, StreamCursor } from "../protocol/stream";

const HOME = { serverId: "a".repeat(32), server: "https://home.example.test", accountId: "u_alice" };
const WORK = { serverId: "b".repeat(32), server: "https://work.example.test", accountId: "u_bob" };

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

function commit(seq: number): SseRecord {
  return {
    event: "commit",
    id: `cur_1_${seq}`,
    data: { epoch: "ep_1", seq: String(seq), prev: String(seq - 1), at: 1797724830000 + seq, changes: [{ kind: "read.advanced" } as never] },
  };
}

const wire = (records: SseRecord[]) =>
  new TextEncoder().encode(records.map((r) => `event: ${r.event}\n${"id" in r && r.id ? `id: ${r.id}\n` : ""}data: ${JSON.stringify(r.data)}\n\n`).join(""));

const tick = () => new Promise((r) => setTimeout(r, 0));

/** Stands in for the main process behind `window.superbotDesktop`. */
function fakeMain(initial: Partial<ProtocolLifecycle> = {}) {
  let lifecycle: ProtocolLifecycle = { generation: 1, available: true, locked: false, active: HOME, updateRequired: false, update: null, ...initial };
  const eventFns = new Set<(e: ProtocolEvent) => void>();
  const lifecycleFns = new Set<(s: ProtocolLifecycle) => void>();
  const calls: [string, unknown][] = [];
  const unsubscribed: string[] = [];
  let answer: (call: string, req: { generation: number } & Record<string, unknown>) => TransportAnswer | Promise<TransportAnswer> = (_c, req) => ({
    kind: "response",
    generation: req.generation,
    status: 200,
    json: true,
    body: SNAPSHOT,
  });
  const record = (name: string) => async (req: { generation: number } & Record<string, unknown>) => {
    calls.push([name, req]);
    return answer(name, req);
  };
  const bridge: DesktopProtocolBridge = {
    protocolState: async () => lifecycle,
    protocolDiscover: record("discover"),
    protocolGet: record("get"),
    protocolCommand: record("command"),
    protocolChallenge: record("challenge"),
    protocolSubscribe: record("subscribe"),
    protocolUnsubscribe: async ({ subscriptionId }) => void unsubscribed.push(subscriptionId),
    protocolBriefing: (req) => record("briefing")({ ...req }),
    onProtocolEvent: (fn) => {
      eventFns.add(fn);
      return () => eventFns.delete(fn);
    },
    onProtocolLifecycle: (fn) => {
      lifecycleFns.add(fn);
      return () => lifecycleFns.delete(fn);
    },
  };
  return {
    bridge,
    calls,
    unsubscribed,
    listeners: () => eventFns.size + lifecycleFns.size,
    answer: (fn: typeof answer) => (answer = fn),
    push: (e: ProtocolEvent) => eventFns.forEach((fn) => fn(e)),
    lifecycle: (next: Partial<ProtocolLifecycle>) => {
      lifecycle = { ...lifecycle, ...next };
      lifecycleFns.forEach((fn) => fn(lifecycle));
    },
  };
}

function ids() {
  let n = 0;
  return () => `sub_${String(++n).padStart(8, "0")}`;
}

async function started(initial?: Partial<ProtocolLifecycle>, opts: { maxQueuedBytes?: number } = {}) {
  const main = fakeMain(initial);
  const dp = new DesktopProtocol(main.bridge, { newId: ids(), ...opts });
  await dp.start();
  return { main, dp };
}

describe("the desktop protocol bridge (ADR 0375)", () => {
  it("is found only when every protocol call is there", () => {
    const { bridge } = fakeMain();
    expect(desktopProtocolBridge({ superbotDesktop: bridge })).toBe(bridge);
    expect(desktopProtocolBridge({ superbotDesktop: { ...bridge, protocolSubscribe: undefined } })).toBeNull();
    expect(desktopProtocolBridge({})).toBeNull();
    expect(desktopProtocolBridge(null)).toBeNull();
    expect([...PROTOCOL_CALLS].sort()).toEqual(Object.keys(bridge).sort());
  });

  it("offers no client while locked or signed out", async () => {
    expect((await started({ locked: true })).dp.client()).toBeNull();
    expect((await started({ active: null })).dp.client()).toBeNull();
  });

  it("routes each ProtocolClient call to its bridge call with the current generation, and decodes the answer", async () => {
    const { main, dp } = await started({ generation: 7 });
    const client = dp.client()!;
    expect(client.baseUrl).toBe(HOME.server);
    const snap = await client.snapshot();
    expect(snap).toEqual({ kind: "ok", status: 200, body: SNAPSHOT });
    main.answer((_c, req) => ({ kind: "response", generation: req.generation, status: 500, json: true, body: { code: "internal", error: "boom" } }));
    await client.capabilities();
    await client.history("page.1");
    await client.reply("rep_1");
    await client.lookup("cmd_00000001");
    await client.discover();
    const sent = await client.command({ commandId: "cmd_00000002", kind: "read.advance", threadId: "t1", seq: "3" } as never);
    expect(sent).toEqual({ kind: "error", status: 500, code: "internal", message: "boom" });
    await client.challenge("card_1", { rev: "2", digest: `sha256:${"0".repeat(64)}` });
    expect(main.calls).toEqual([
      ["get", { generation: 7, resource: "snapshot" }],
      ["get", { generation: 7, resource: "capabilities" }],
      ["get", { generation: 7, resource: "history", id: "page.1" }],
      ["get", { generation: 7, resource: "reply", id: "rep_1" }],
      ["get", { generation: 7, resource: "command", id: "cmd_00000001" }],
      ["discover", { generation: 7 }],
      ["command", { generation: 7, command: { commandId: "cmd_00000002", kind: "read.advance", threadId: "t1", seq: "3", protocolVersion: "1.0" } }],
      ["challenge", { generation: 7, cardId: "card_1", request: { rev: "2", digest: `sha256:${"0".repeat(64)}` } }],
    ]);
  });

  it("turns the main process's errors into typed errors with fixed messages", async () => {
    const { main, dp } = await started();
    main.answer((_c, req) => ({ kind: "error", generation: req.generation, code: "locked", message: "SuperBot is locked." }));
    await expect(dp.client()!.snapshot()).rejects.toMatchObject({ name: "DesktopTransportError", code: "locked" });
    main.answer((_c, req) => ({ kind: "response", generation: req.generation, status: 502, json: false, body: null }));
    expect(await dp.client()!.snapshot()).toEqual({ kind: "error", status: 502, code: null, message: null });
  });

  it("shows the main process's version gate as the contract's update_required (Q21)", async () => {
    const { main, dp } = await started();
    main.answer((_c, req) => ({ kind: "response", generation: req.generation, status: 426, json: true, body: OLDER, local: true }));
    const res = await dp.client()!.command({ commandId: "cmd_00000001", kind: "read.advance", threadId: "t1", seq: "3" } as never);
    expect(res).toEqual({ kind: "update_required", status: 426, body: OLDER });
    const changes: ProtocolLifecycle[] = [];
    dp.onChange((s) => changes.push(s));
    main.lifecycle({ updateRequired: true, update: OLDER as never });
    expect(dp.state?.updateRequired).toBe(true);
    expect(changes).toHaveLength(1);
  });

  it("names a Daily Briefing call for the main process, which picks its route (ADR 0390)", async () => {
    const { main, dp } = await started();
    main.answer((_c, req) => ({ kind: "response", generation: req.generation, status: 200, json: true, body: { sources: [] } }));
    expect(await dp.briefing({ call: "sources" })).toEqual({ status: 200, body: { sources: [] } });
    await dp.briefing({ call: "setRoutine", time: "07:30", timezone: "UTC" });
    expect(main.calls.slice(-2)).toEqual([
      ["briefing", { generation: 1, call: "sources" }],
      ["briefing", { generation: 1, call: "setRoutine", time: "07:30", timezone: "UTC" }],
    ]);
    main.answer((_c, req) => ({ kind: "response", generation: req.generation, status: 502, json: false, body: null }));
    expect(await dp.briefing({ call: "routine" })).toEqual({ status: 502, body: null });
    main.answer((_c, req) => ({ kind: "error", generation: req.generation, code: "invalid", message: "That request isn't allowed." }));
    await expect(dp.briefing({ call: "routine" })).rejects.toMatchObject({ code: "invalid" });
    main.lifecycle({ generation: 2, locked: true });
    await expect(dp.briefing({ call: "sources" })).rejects.toMatchObject({ code: "locked" });
  });

  it("refuses requests the transport has no channel for", async () => {
    const { dp } = await started();
    const client = dp.client()!;
    const fetchImpl = (client as unknown as { fetchImpl: (u: string, i: object) => Promise<unknown> }).fetchImpl;
    await expect(fetchImpl(`${HOME.server}/api/admin/users`, { method: "GET", headers: {} })).rejects.toMatchObject({ code: "invalid" });
    await expect(fetchImpl(`${HOME.server}/api/v1/snapshot`, { method: "POST", headers: {} })).rejects.toMatchObject({ code: "invalid" });
  });

  it("reads a snapshot and follows the stream from its cursor, keeping bytes that arrive before the answer", async () => {
    const { main, dp } = await started();
    const cursor = new StreamCursor();
    dp.track(cursor);
    const client = dp.client()!;
    const snap = await client.snapshot();
    if (snap.kind !== "ok") throw new Error("no snapshot");
    cursor.snapshot(snap.body);
    main.answer((call, req) => {
      if (call !== "subscribe") throw new Error(call);
      main.push({ subscriptionId: req.subscriptionId as string, generation: req.generation, type: "data", chunk: wire([commit(31)]) });
      return { kind: "stream", generation: req.generation, subscriptionId: req.subscriptionId as string, status: 200 };
    });
    const opened = await client.events({ cursor: cursor.resumeFrom()! });
    if (opened.kind !== "ok") throw new Error("no stream");
    expect(main.calls.at(-1)).toEqual(["subscribe", { generation: 1, subscriptionId: "sub_00000001", cursor: "cur_1_30" }]);
    const applied: string[] = [];
    const done = follow(opened.body, cursor, { onRecord: (r, v) => v === "apply" && r.event === "commit" && applied.push(r.id) });
    await tick();
    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "data", chunk: wire([commit(32), { event: "caught_up", data: { epoch: "ep_1", seq: "32" } } as SseRecord]) });
    await tick();
    expect(cursor.canAct()).toBe(true);
    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "end" });
    expect(await done).toBe("ended");
    expect(applied).toEqual(["cur_1_31", "cur_1_32"]);
    expect(cursor.resumeFrom()).toBe("cur_1_32");
  });

  it("ends a stream as failed when the main process says the connection dropped", async () => {
    const { main, dp } = await started();
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    main.answer((_c, req) => ({ kind: "stream", generation: req.generation, subscriptionId: req.subscriptionId as string, status: 200 }));
    const opened = await dp.client()!.events({ cursor: "cur_1_30" });
    if (opened.kind !== "ok") throw new Error("no stream");
    const done = follow(opened.body, cursor);
    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "failed" });
    expect(await done).toBe("failed");
    expect(cursor.resumeFrom()).toBe("cur_1_30");
  });

  it("passes a refused stream through as the contract's failure, and forgets it", async () => {
    const { main, dp } = await started();
    main.answer((_c, req) => ({ kind: "response", generation: req.generation, status: 410, json: true, body: { code: "resnapshot_required", error: "x", reason: "lagged" } }));
    const res = await dp.client()!.events({ cursor: "cur_1_30" });
    expect(res.kind).toBe("resnapshot_required");
    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "data", chunk: wire([commit(31)]) });
    expect(dp.dropped).toBe(1);
  });

  it("closes the stream in the main process when the page cancels it", async () => {
    const { main, dp } = await started();
    main.answer((_c, req) => ({ kind: "stream", generation: req.generation, subscriptionId: req.subscriptionId as string, status: 200 }));
    const opened = await dp.client()!.events({ cursor: "cur_1_30" });
    if (opened.kind !== "ok") throw new Error("no stream");
    opened.body.close();
    await tick();
    expect(main.unsubscribed).toEqual(["sub_00000001"]);
    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "data", chunk: wire([commit(31)]) });
    expect(dp.dropped).toBe(1);
  });

  it("on a new generation, ends streams, empties tracked cursors, tells the page, and drops the old session's answers and bytes", async () => {
    const { main, dp } = await started();
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    dp.track(cursor);
    const resets: ProtocolLifecycle[] = [];
    dp.onReset((s) => resets.push(s));
    const oldClient = dp.client()!;
    main.answer((_c, req) => ({ kind: "stream", generation: req.generation, subscriptionId: req.subscriptionId as string, status: 200 }));
    const opened = await oldClient.events({ cursor: "cur_1_30" });
    if (opened.kind !== "ok") throw new Error("no stream");
    const applied: string[] = [];
    const done = follow(opened.body, cursor, { onRecord: (r, v) => v === "apply" && r.event === "commit" && applied.push(r.id) });
    // Bytes queued but not yet read when the switch lands must never be applied.
    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "data", chunk: wire([commit(31)]) });
    main.lifecycle({ generation: 2, active: WORK, reason: "switch" });
    expect(await done).toBe("ended");
    expect(applied).toEqual([]);
    expect(cursor.state.stale).toBe(false);
    expect(cursor.state.seq).toBeNull();
    expect(cursor.resumeFrom()).toBeNull();
    expect(resets).toEqual([expect.objectContaining({ generation: 2, active: WORK, reason: "switch" })]);

    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "data", chunk: wire([commit(32)]) });
    main.push({ subscriptionId: "sub_00000001", generation: 2, type: "data", chunk: wire([commit(32)]) });
    expect(dp.dropped).toBe(2);

    // The main process answers late, even with the new generation: the old client still refuses it.
    main.answer((_c, req) => ({ kind: "response", generation: 2, status: 200, json: true, body: { ...SNAPSHOT, scope: { serverId: "srv_home", accountId: String(req.generation) } } }));
    await expect(oldClient.snapshot()).rejects.toBeInstanceOf(DesktopTransportError);
    await expect(oldClient.snapshot()).rejects.toMatchObject({ code: "session_changed" });
    const fresh = dp.client()!;
    expect(fresh.baseUrl).toBe(WORK.server);
    expect((await fresh.snapshot()).kind).toBe("ok");
  });

  it("refuses an answer that lands after the session changed while it was in flight", async () => {
    const { main, dp } = await started();
    let release!: (a: TransportAnswer) => void;
    main.answer(() => new Promise((r) => (release = r)));
    const pending = dp.client()!.snapshot();
    await tick();
    main.lifecycle({ generation: 2, locked: true, reason: "lock" });
    release({ kind: "response", generation: 1, status: 200, json: true, body: SNAPSHOT });
    await expect(pending).rejects.toMatchObject({ code: "session_changed" });
    expect(dp.client()).toBeNull();
  });

  it("ignores a lifecycle older than the one it has, and lets go of the bridge on stop", async () => {
    const { main, dp } = await started({ generation: 5 });
    main.lifecycle({ generation: 4, locked: true });
    expect(dp.generation).toBe(5);
    expect(dp.state?.locked).toBe(false);
    expect(main.listeners()).toBe(2);
    dp.stop();
    expect(main.listeners()).toBe(0);
  });

  it("discovers a Server before signing in to it without a session", async () => {
    const { main, dp } = await started({ active: null });
    main.answer((_c, req) => ({ kind: "response", generation: req.generation, status: 200, json: true, body: { protocolVersion: "1.0", server: { id: "srv" }, readOnlyFormats: [] } }));
    const client = await dp.discover("https://new.example.test");
    const info = await client.discover();
    expect(info.kind).toBe("ok");
    expect(main.calls).toEqual([["discover", { generation: 1, server: "https://new.example.test" }]]);
    await expect(client.snapshot()).rejects.toMatchObject({ code: "invalid" });
  });

  it("works for a Server with a path prefix, leaving the prefix to the main process", async () => {
    const PREFIXED = { serverId: "c".repeat(32), server: "https://example.com/superbot", accountId: "u_carol" };
    const { main, dp } = await started({ active: PREFIXED });
    const client = dp.client()!;
    expect(client.baseUrl).toBe("https://example.com");
    main.answer((_c, req) => ({ kind: "response", generation: req.generation, status: 200, json: true, body: SNAPSHOT }));
    expect(await client.snapshot()).toEqual({ kind: "ok", status: 200, body: SNAPSHOT });
    main.answer((_c, req) => ({ kind: "stream", generation: req.generation, subscriptionId: req.subscriptionId as string, status: 200 }));
    expect((await client.events({ cursor: "cur_1_30" })).kind).toBe("ok");
    expect(main.calls).toEqual([
      ["get", { generation: 1, resource: "snapshot" }],
      ["subscribe", { generation: 1, subscriptionId: "sub_00000001", cursor: "cur_1_30" }],
    ]);
  });

  it("discovers a Server with a path prefix before signing in, passing the full URL on", async () => {
    const { main, dp } = await started({ active: null });
    main.answer((_c, req) => ({ kind: "response", generation: req.generation, status: 200, json: true, body: { protocolVersion: "1.0", server: { id: "srv" }, readOnlyFormats: [] } }));
    const client = await dp.discover("https://example.com/superbot");
    expect((await client.discover()).kind).toBe("ok");
    expect(main.calls).toEqual([["discover", { generation: 1, server: "https://example.com/superbot" }]]);
    await expect(dp.discover("not a url")).rejects.toMatchObject({ code: "invalid" });
  });

  it("discards bytes of a stream that ended unread when the session changes", async () => {
    const { main, dp } = await started();
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    main.answer((_c, req) => ({ kind: "stream", generation: req.generation, subscriptionId: req.subscriptionId as string, status: 200 }));
    const opened = await dp.client()!.events({ cursor: "cur_1_30" });
    if (opened.kind !== "ok") throw new Error("no stream");
    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "data", chunk: wire([commit(31)]) });
    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "end" });
    main.lifecycle({ generation: 2, active: WORK, reason: "switch" });
    const records: SseRecord[] = [];
    expect(await follow(opened.body, cursor, { onRecord: (r) => records.push(r) })).toBe("ended");
    expect(records).toEqual([]);
  });

  it("never sends a call whose signal was already aborted", async () => {
    const { main, dp } = await started();
    const client = dp.client()!;
    const gone = new AbortController();
    gone.abort();
    await expect(client.command({ commandId: "cmd_00000001", kind: "read.advance", threadId: "t1", seq: "3" } as never, gone.signal)).rejects.toMatchObject({ name: "AbortError" });
    await expect(client.challenge("card_1", { rev: "2", digest: `sha256:${"0".repeat(64)}` }, gone.signal)).rejects.toMatchObject({ name: "AbortError" });
    await expect(client.snapshot(gone.signal)).rejects.toMatchObject({ name: "AbortError" });
    await expect(client.discover(gone.signal)).rejects.toMatchObject({ name: "AbortError" });
    await expect(client.events({ cursor: "cur_1_30", signal: gone.signal })).rejects.toMatchObject({ name: "AbortError" });
    await expect((await dp.discover("https://new.example.test")).discover(gone.signal)).rejects.toMatchObject({ name: "AbortError" });
    expect(main.calls).toEqual([]);
  });

  it("closes its open streams in the main process when stopped", async () => {
    const { main, dp } = await started();
    main.answer((_c, req) => ({ kind: "stream", generation: req.generation, subscriptionId: req.subscriptionId as string, status: 200 }));
    const opened = await dp.client()!.events({ cursor: "cur_1_30" });
    await dp.client()!.events({ cursor: "cur_1_30" });
    if (opened.kind !== "ok") throw new Error("no stream");
    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "data", chunk: wire([commit(31)]) });
    dp.stop();
    await tick();
    expect(main.unsubscribed.sort()).toEqual(["sub_00000001", "sub_00000002"]);
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    const records: SseRecord[] = [];
    expect(await follow(opened.body, cursor, { onRecord: (r) => records.push(r) })).toBe("ended");
    expect(records).toEqual([]);
  });

  it("fails and closes a stream whose unread bytes pass the limit", async () => {
    const { main, dp } = await started(undefined, { maxQueuedBytes: 256 });
    main.answer((_c, req) => ({ kind: "stream", generation: req.generation, subscriptionId: req.subscriptionId as string, status: 200 }));
    const opened = await dp.client()!.events({ cursor: "cur_1_30" });
    if (opened.kind !== "ok") throw new Error("no stream");
    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "data", chunk: wire([commit(31)]) });
    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "data", chunk: new Uint8Array(300) });
    await tick();
    expect(main.unsubscribed).toEqual(["sub_00000001"]);
    const cursor = new StreamCursor();
    cursor.snapshot(SNAPSHOT);
    const records: SseRecord[] = [];
    expect(await follow(opened.body, cursor, { onRecord: (r) => records.push(r) })).toBe("failed");
    expect(records).toEqual([]);
    main.push({ subscriptionId: "sub_00000001", generation: 1, type: "data", chunk: wire([commit(32)]) });
    expect(dp.dropped).toBe(1);
  });
});
