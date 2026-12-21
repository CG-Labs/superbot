// Commands from a window (ADR 0386): one ID per intent, minted and kept before the first
// request, and every retry of that intent sends the same ID and body, so botd answers a lost
// response with the stored receipt or rejection instead of acting twice. Only transient
// failures are retried; a refusal before the mutation boundary (400, 403, 422) left no record
// and would be refused again.
import type { ProtocolClient } from "./client";
import { PATTERNS } from "./decode";
import { DesktopTransportError } from "./desktop";
import type { Command, CommandRejection, Receipt, UpdateRequired } from "./schema";

export type Unversioned<T> = T extends unknown ? Omit<T, "protocolVersion"> : never;
export type WindowCommand = Unversioned<Command>;

export type CommandOutcome =
  /** `200`: committed now, or earlier under this ID; `noop` when nothing had to change. */
  | { kind: "committed"; receipt: Receipt }
  /** `202`: accepted; its commit or rejection comes later, by the stream or a lookup. */
  | { kind: "pending"; receipt: Receipt }
  /** `409`, stored under the ID: a retry gets the same. */
  | { kind: "rejected"; rejection: CommandRejection }
  /** Refused before the mutation boundary: nothing kept, so nothing to retry. */
  | { kind: "refused"; status: number; code: string | null }
  | { kind: "update_required"; body: UpdateRequired | null }
  | { kind: "unauthorized" }
  /** Every attempt failed in transit: botd may or may not hold it. Look it up, or resend the same ID and body. */
  | { kind: "unreachable"; reason: string }
  /** The session ended or changed while it was out; whatever came back belongs to no one now. */
  | { kind: "superseded" };

export type LookupOutcome =
  | { kind: "committed"; receipt: Receipt }
  | { kind: "pending"; receipt: Receipt }
  | { kind: "rejected"; rejection: CommandRejection }
  /** `404`: botd holds nothing under this ID for this Account. It never arrived. */
  | { kind: "unknown" }
  | { kind: "update_required"; body: UpdateRequired | null }
  | { kind: "unauthorized" }
  | { kind: "unreachable"; reason: string }
  | { kind: "superseded" };

export interface RetryPolicy {
  /** Attempts after the first, for transient failures only. */
  retries: number;
  /** Doubling delays from `min` to `max`, with jitter. */
  backoff: { min: number; max: number };
  sleep: (ms: number, signal: AbortSignal) => Promise<void>;
  random: () => number;
}

export const DEFAULT_RETRY: RetryPolicy = {
  retries: 3,
  backoff: { min: 250, max: 8_000 },
  sleep: (ms, signal) =>
    new Promise((resolve) => {
      if (signal.aborted) return resolve();
      const done = () => {
        clearTimeout(timer);
        signal.removeEventListener("abort", done);
        resolve();
      };
      const timer = setTimeout(done, ms);
      signal.addEventListener("abort", done);
    }),
  random: Math.random,
};

export function backoffDelay(policy: Pick<RetryPolicy, "backoff" | "random">, failures: number): number {
  const { min, max } = policy.backoff;
  const base = Math.min(max, min * 2 ** Math.min(failures, 16));
  return Math.round(base / 2 + (base / 2) * policy.random());
}

function randomHex(bytes: number): string {
  const b = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

/** A fresh command ID: 128 random bits, unique per Account for good. */
export function newCommandId(): string {
  return `cmd_${randomHex(16)}`;
}

/** A Server that is busy or failed before it could keep anything (botd says to retry with the same ID). */
const TRANSIENT_STATUS = new Set([408, 425, 429, 500, 502, 503, 504]);

type Attempt = { done: CommandOutcome } | { transient: string };

function isAbort(e: unknown): boolean {
  return typeof e === "object" && e !== null && (e as { name?: unknown }).name === "AbortError";
}

/** A throw from the transport: the desktop bridge names its reason; anything else is a dropped request. */
function thrown(e: unknown, signal: AbortSignal): Attempt {
  if (signal.aborted) return { done: { kind: "superseded" } };
  if (e instanceof DesktopTransportError) {
    if (e.code === "session_changed" || e.code === "locked" || e.code === "no_session") return { done: { kind: "superseded" } };
    if (e.code === "invalid" || e.code === "too_large") return { done: { kind: "refused", status: 0, code: e.code } };
    return { transient: e.code };
  }
  if (isAbort(e)) return { done: { kind: "superseded" } };
  return { transient: e instanceof Error ? e.message : String(e) };
}

function sameCommand(r: Receipt, cmd: WindowCommand): boolean {
  return r.commandId === cmd.commandId && r.kind === cmd.kind;
}

async function attemptSubmit(client: ProtocolClient, cmd: WindowCommand, signal: AbortSignal): Promise<Attempt> {
  let res: Awaited<ReturnType<ProtocolClient["command"]>>;
  try {
    res = await client.command(cmd, signal);
  } catch (e) {
    return thrown(e, signal);
  }
  if (signal.aborted) return { done: { kind: "superseded" } };
  switch (res.kind) {
    case "ok":
      if (!sameCommand(res.body, cmd)) return { transient: "the receipt names another command" };
      if (res.status === 202 || res.body.state === "pending") return { done: { kind: "pending", receipt: res.body } };
      if (res.body.state !== "committed") return { transient: `a ${res.body.state} receipt to a command` };
      return { done: { kind: "committed", receipt: res.body } };
    case "rejected":
      return { done: { kind: "rejected", rejection: res.body } };
    case "update_required":
      return { done: { kind: "update_required", body: res.body } };
    case "unauthorized":
      return { done: { kind: "unauthorized" } };
    case "invalid_response":
      return { transient: res.reason };
    case "resnapshot_required":
      return { transient: "a command answered 410" };
    case "error":
      if (TRANSIENT_STATUS.has(res.status)) return { transient: `the Server answered ${res.status}` };
      return { done: { kind: "refused", status: res.status, code: res.code } };
  }
}

/**
 * Sends `cmd` (whose `commandId` the caller already keeps) and retries transient failures with
 * the same ID and body. `unreachable` means it may have landed: look it up before deciding.
 */
export async function submitCommand(client: ProtocolClient, cmd: WindowCommand, signal: AbortSignal, policy: RetryPolicy = DEFAULT_RETRY): Promise<CommandOutcome> {
  if (!PATTERNS.CommandId.test(cmd.commandId)) throw new TypeError("not a command ID");
  let reason = "";
  for (let failures = 0; ; failures++) {
    const a = await attemptSubmit(client, cmd, signal);
    if ("done" in a) return a.done;
    reason = a.transient;
    if (failures >= policy.retries) return { kind: "unreachable", reason };
    await policy.sleep(backoffDelay(policy, failures), signal);
    if (signal.aborted) return { kind: "superseded" };
  }
}

/** `GET /api/v1/commands/{commandId}`: what botd holds under the ID, once. */
export async function lookupCommand(client: ProtocolClient, commandId: string, kind: WindowCommand["kind"], signal: AbortSignal): Promise<LookupOutcome> {
  let res: Awaited<ReturnType<ProtocolClient["lookup"]>>;
  try {
    res = await client.lookup(commandId, signal);
  } catch (e) {
    const a = thrown(e, signal);
    if ("transient" in a) return { kind: "unreachable", reason: a.transient };
    return a.done.kind === "superseded" ? { kind: "superseded" } : { kind: "unreachable", reason: "refused by the transport" };
  }
  if (signal.aborted) return { kind: "superseded" };
  switch (res.kind) {
    case "ok": {
      const r = res.body;
      if (r.commandId !== commandId || r.kind !== kind) return { kind: "unreachable", reason: "the receipt names another command" };
      if (r.state === "committed") return { kind: "committed", receipt: r };
      if (r.state === "pending") return { kind: "pending", receipt: r };
      return r.rejection ? { kind: "rejected", rejection: r.rejection } : { kind: "unreachable", reason: "a rejected receipt without its rejection" };
    }
    case "update_required":
      return { kind: "update_required", body: res.body };
    case "unauthorized":
      return { kind: "unauthorized" };
    case "error":
      if (res.status === 404) return { kind: "unknown" };
      return { kind: "unreachable", reason: `the Server answered ${res.status}` };
    default:
      return { kind: "unreachable", reason: res.kind === "invalid_response" ? res.reason : "a lookup answered 410" };
  }
}
