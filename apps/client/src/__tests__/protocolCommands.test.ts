// Commands from a window (ADR 0386): one ID per intent, the same ID and body on every retry,
// retries only for failures that left botd nothing to keep, and lookups that tell "never
// arrived" apart from "still unsure".
import type { ProtocolClient } from "../protocol/client";
import { backoffDelay, lookupCommand, newCommandId, submitCommand, type WindowCommand } from "../protocol/commands";
import { PATTERNS } from "../protocol/decode";
import { DesktopTransportError } from "../protocol/desktop";

type Answer = unknown;

function fakeClient(answers: (Answer | Error)[]) {
  const sent: unknown[] = [];
  const looked: string[] = [];
  const next = async () => {
    const a = answers.shift();
    if (a === undefined) throw new Error("no more answers");
    if (a instanceof Error) throw a;
    return a;
  };
  const client = {
    command: (cmd: WindowCommand) => {
      sent.push(JSON.parse(JSON.stringify(cmd)));
      return next();
    },
    lookup: (id: string) => {
      looked.push(id);
      return next();
    },
  } as unknown as ProtocolClient;
  return { client, sent, looked };
}

const policy = { retries: 3, backoff: { min: 10, max: 80 }, sleep: jest.fn(async (_ms: number, _signal: AbortSignal) => {}), random: () => 0.5 };
const save: WindowCommand = { commandId: "cmd_test_0001", kind: "draft.save", threadId: "th_1", baseRev: "0", text: "hi" };
const receipt = (over: object = {}) => ({ kind: "ok", status: 200, body: { commandId: "cmd_test_0001", kind: "draft.save", state: "committed", epoch: "ep_1", seq: "5", ...over } });
const error = (status: number, code: string | null = null) => ({ kind: "error", status, code, message: null });
const signal = () => new AbortController().signal;

beforeEach(() => policy.sleep.mockClear());

describe("submitCommand (ADR 0386)", () => {
  it("retries a busy or unreachable Server with the same ID and body", async () => {
    const { client, sent } = fakeClient([error(503), new TypeError("Failed to fetch"), new DesktopTransportError("network", "x"), receipt()]);
    expect(await submitCommand(client, save, signal(), policy)).toMatchObject({ kind: "committed", receipt: { seq: "5" } });
    expect(sent).toEqual([save, save, save, save]);
    expect(policy.sleep.mock.calls.map(([ms]) => ms)).toEqual([8, 15, 30]);
  });

  it("gives up as unreachable after the last retry: it may have landed", async () => {
    const { client, sent } = fakeClient([error(502), error(504), error(429), error(500)]);
    expect(await submitCommand(client, save, signal(), policy)).toEqual({ kind: "unreachable", reason: "the Server answered 500" });
    expect(sent).toHaveLength(4);
  });

  it("never retries a refusal botd kept nothing of, or a stored rejection", async () => {
    for (const [answer, want] of [
      [error(422, "invalid_target"), { kind: "refused", status: 422, code: "invalid_target" }],
      [error(400, "invalid"), { kind: "refused", status: 400, code: "invalid" }],
      [error(403, "forbidden"), { kind: "refused", status: 403, code: "forbidden" }],
      [{ kind: "rejected", status: 409, body: { code: "revision_conflict", error: "x", entity: { kind: "draft", id: "th_1", rev: "2" } } }, { kind: "rejected", rejection: { code: "revision_conflict" } }],
      [{ kind: "unauthorized", status: 401 }, { kind: "unauthorized" }],
      [{ kind: "update_required", status: 426, body: null }, { kind: "update_required", body: null }],
      [new DesktopTransportError("too_large", "x"), { kind: "refused", status: 0, code: "too_large" }],
      [new DesktopTransportError("session_changed", "x"), { kind: "superseded" }],
      [new DesktopTransportError("locked", "x"), { kind: "superseded" }],
    ] as const) {
      const { client, sent } = fakeClient([answer as Answer]);
      expect(await submitCommand(client, save, signal(), policy)).toMatchObject(want);
      expect(sent).toHaveLength(1);
    }
  });

  it("takes a 202 as pending, and a receipt for another command as no answer", async () => {
    const { client } = fakeClient([receipt({ commandId: "cmd_test_0002" }), { kind: "ok", status: 202, body: { commandId: "cmd_test_0001", kind: "draft.save", state: "pending" } }]);
    expect(await submitCommand(client, save, signal(), policy)).toMatchObject({ kind: "pending" });
  });

  it("stops when the session goes, and refuses an ID botd would", async () => {
    const c = new AbortController();
    c.abort();
    const { client } = fakeClient([new TypeError("aborted")]);
    expect(await submitCommand(client, save, c.signal, policy)).toEqual({ kind: "superseded" });
    await expect(submitCommand(client, { ...save, commandId: "short" }, signal(), policy)).rejects.toThrow(TypeError);
  });
});

describe("lookupCommand (ADR 0386)", () => {
  it("tells never-arrived, committed, pending, rejected and unsure apart", async () => {
    const rejection = { code: "revision_conflict", error: "x", entity: { kind: "draft", id: "th_1", rev: "2" } };
    const cases = [
      [error(404, "not_found"), { kind: "unknown" }],
      [receipt(), { kind: "committed" }],
      [receipt({ state: "pending" }), { kind: "pending" }],
      [receipt({ state: "rejected", rejection }), { kind: "rejected", rejection }],
      [receipt({ kind: "message.send" }), { kind: "unreachable" }],
      [error(503), { kind: "unreachable" }],
      [new TypeError("Failed to fetch"), { kind: "unreachable" }],
      [new DesktopTransportError("session_changed", "x"), { kind: "superseded" }],
    ] as const;
    for (const [answer, want] of cases) {
      const { client, looked } = fakeClient([answer as Answer]);
      expect(await lookupCommand(client, "cmd_test_0001", "draft.save", signal())).toMatchObject(want);
      expect(looked).toEqual(["cmd_test_0001"]);
    }
  });
});

describe("command IDs and backoff (ADR 0386)", () => {
  it("mints IDs botd accepts, never the same twice", () => {
    const ids = new Set(Array.from({ length: 200 }, () => newCommandId()));
    expect(ids.size).toBe(200);
    for (const id of ids) expect(id).toMatch(PATTERNS.CommandId);
  });

  it("doubles from min to max", () => {
    const p = { backoff: { min: 100, max: 1000 }, random: () => 1 };
    expect([0, 1, 2, 3, 4, 30].map((n) => backoffDelay(p, n))).toEqual([100, 200, 400, 800, 1000, 1000]);
  });
});
