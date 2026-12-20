// Runtime checks on what botd sends, before any of it is trusted (ADR 0365). They check the
// fields the transport and the version gate act on; the mirror (W6) checks each change it applies.
import {
  CHANGE_KINDS,
  COMMAND_KINDS,
  DIRECTIONS,
  MATCHES,
  RESNAPSHOT_REASONS,
  REJECTION_CODES,
  CARD_REJECTION_CODES,
  type CardRejection,
  type CaughtUp,
  type CommandRejection,
  type Compatibility,
  type Envelope,
  type ProtocolInfo,
  type Receipt,
  type ReplyDelta,
  type ResnapshotRequired,
  type Snapshot,
  type UpdateAction,
  type UpdateRequired,
} from "./schema";

/** The patterns of openapi.yaml's string primitives; a test checks they match the file. */
export const PATTERNS = {
  ProtocolVersion: /^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$/,
  Counter: /^(0|[1-9][0-9]{0,18})$/,
  Id: /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/,
  CommandId: /^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$/,
  Cursor: /^[A-Za-z0-9_.~-]{1,512}$/,
  OpaqueToken: /^[A-Za-z0-9_.~-]{1,1024}$/,
  Digest: /^sha256:[0-9a-f]{64}$/,
} as const;

export type Decoded<T> = { ok: true; value: T } | { ok: false; reason: string };

type Obj = Record<string, unknown>;

class Invalid extends Error {}

function bad(reason: string): never {
  throw new Invalid(reason);
}

function decoder<T>(check: (x: unknown) => T): (x: unknown) => Decoded<T> {
  return (x) => {
    try {
      return { ok: true, value: check(x) };
    } catch (e) {
      if (e instanceof Invalid) return { ok: false, reason: e.message };
      throw e;
    }
  };
}

function obj(x: unknown, what: string): Obj {
  if (typeof x !== "object" || x === null || Array.isArray(x)) bad(`${what} is not an object`);
  return x as Obj;
}

function str(o: Obj, key: string, what: string, pattern?: RegExp): string {
  const v = o[key];
  if (typeof v !== "string") bad(`${what}.${key} is not a string`);
  if (pattern && !pattern.test(v)) bad(`${what}.${key} is malformed`);
  return v;
}

function optStr(o: Obj, key: string, what: string, pattern?: RegExp): string | undefined {
  return o[key] === undefined ? undefined : str(o, key, what, pattern);
}

function int(o: Obj, key: string, what: string, min = 0): number {
  const v = o[key];
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min) bad(`${what}.${key} is not an integer of at least ${min}`);
  return v;
}

function oneOf<T extends string>(o: Obj, key: string, what: string, allowed: readonly T[]): T {
  const v = str(o, key, what);
  if (!(allowed as readonly string[]).includes(v)) bad(`${what}.${key} is not one of ${allowed.join(", ")}`);
  return v as T;
}

function strings(o: Obj, key: string, what: string): string[] {
  const v = o[key];
  if (!Array.isArray(v) || v.some((s) => typeof s !== "string")) bad(`${what}.${key} is not a list of strings`);
  return v as string[];
}

/** Compares two counters (decimal strings without leading zeros) as the numbers they are. */
export function compareCounters(a: string, b: string): number {
  if (a.length !== b.length) return a.length < b.length ? -1 : 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

/** The counter after `n`, in the same spelling. */
export function nextCounter(n: string): string {
  const digits = n.split("");
  let i = digits.length - 1;
  while (i >= 0 && digits[i] === "9") digits[i--] = "0";
  if (i < 0) return `1${digits.join("")}`;
  digits[i] = String(Number(digits[i]) + 1);
  return digits.join("");
}

/** How a client's version compares with the Server's, as `GET /api/protocol` reports it. */
export function compareVersions(client: string, server: string): Compatibility["match"] {
  if (client === server) return "exact";
  const [cMaj, cMin] = client.split(".").map(Number);
  const [sMaj, sMin] = server.split(".").map(Number);
  return cMaj < sMaj || (cMaj === sMaj && cMin < sMin) ? "client_older" : "client_newer";
}

/** Who must act on a mismatch: an older or silent client updates itself; a newer one waits on the Server's admin. */
export function expectedAction(direction: UpdateRequired["direction"] | Compatibility["match"]): UpdateAction | undefined {
  if (direction === "exact") return undefined;
  return direction === "client_newer" ? "contact_server_admin" : "update_client";
}

const compatibility = (x: unknown): Compatibility => {
  const o = obj(x, "compatibility");
  const clientVersion = str(o, "clientVersion", "compatibility", PATTERNS.ProtocolVersion);
  const match = oneOf(o, "match", "compatibility", MATCHES);
  const action = o.action === undefined ? undefined : oneOf(o, "action", "compatibility", ["update_client", "contact_server_admin"] as const);
  if (action !== expectedAction(match)) bad(`compatibility.action doesn't fit ${match}`);
  return action ? { clientVersion, match, action } : { clientVersion, match };
};

/** `GET /api/protocol`. Every build ever shipped reads it, so unknown fields are ignored, not refused. */
export const decodeProtocolInfo = decoder((x): ProtocolInfo => {
  const o = obj(x, "protocol");
  const server = obj(o.server, "protocol.server");
  const info: ProtocolInfo = {
    protocolVersion: str(o, "protocolVersion", "protocol", PATTERNS.ProtocolVersion),
    server: { id: str(server, "id", "protocol.server", PATTERNS.Id) },
    readOnlyFormats: strings(o, "readOnlyFormats", "protocol"),
  };
  const build = optStr(server, "build", "protocol.server");
  if (build !== undefined) info.server.build = build;
  if (o.compatibility !== undefined) {
    info.compatibility = compatibility(o.compatibility);
    if (compareVersions(info.compatibility.clientVersion, info.protocolVersion) !== info.compatibility.match) {
      bad("compatibility.match contradicts the versions");
    }
  }
  return info;
});

/**
 * A `426 update_required` body or record. Only the fields the contract names are kept, so a
 * stray field such as a link never reaches the update banner: the Server never sends one.
 */
export const decodeUpdateRequired = decoder((x): UpdateRequired => {
  const o = obj(x, "update_required");
  if (o.code !== "update_required") bad("update_required.code is wrong");
  const direction = oneOf(o, "direction", "update_required", DIRECTIONS);
  const action = oneOf(o, "action", "update_required", ["update_client", "contact_server_admin"] as const);
  const serverVersion = str(o, "serverVersion", "update_required", PATTERNS.ProtocolVersion);
  const clientVersion = optStr(o, "clientVersion", "update_required", PATTERNS.ProtocolVersion);
  if (action !== expectedAction(direction)) bad(`update_required.action doesn't fit ${direction}`);
  if ((direction === "missing") !== (clientVersion === undefined)) bad("update_required.clientVersion doesn't fit its direction");
  if (clientVersion !== undefined && compareVersions(clientVersion, serverVersion) !== direction) {
    bad("update_required.direction contradicts the versions");
  }
  const body: UpdateRequired = {
    code: "update_required",
    error: str(o, "error", "update_required"),
    serverVersion,
    direction,
    action,
    readOnlyFormats: strings(o, "readOnlyFormats", "update_required"),
  };
  if (clientVersion !== undefined) body.clientVersion = clientVersion;
  return body;
});

export const decodeResnapshotRequired = decoder((x): ResnapshotRequired => {
  const o = obj(x, "resnapshot_required");
  if (o.code !== "resnapshot_required") bad("resnapshot_required.code is wrong");
  return {
    code: "resnapshot_required",
    error: str(o, "error", "resnapshot_required"),
    reason: oneOf(o, "reason", "resnapshot_required", RESNAPSHOT_REASONS),
  };
});

/** A `409` body: its code must be one of the stable rejections. The rest is the mirror's to read. */
export const decodeCommandRejection = decoder((x): CommandRejection => {
  const o = obj(x, "rejection");
  oneOf(o, "code", "rejection", REJECTION_CODES);
  str(o, "error", "rejection");
  return o as unknown as CommandRejection;
});

export const decodeCardRejection = decoder((x): CardRejection => {
  const o = obj(x, "rejection");
  oneOf(o, "code", "rejection", CARD_REJECTION_CODES);
  str(o, "error", "rejection");
  return o as unknown as CardRejection;
});

export const decodeReceipt = decoder((x): Receipt => {
  const o = obj(x, "receipt");
  str(o, "commandId", "receipt", PATTERNS.CommandId);
  oneOf(o, "kind", "receipt", COMMAND_KINDS);
  const state = oneOf(o, "state", "receipt", ["committed", "pending", "rejected"] as const);
  const seq = optStr(o, "seq", "receipt", PATTERNS.Counter);
  if (state === "committed" && seq === undefined) bad("a committed receipt names no sequence");
  return o as unknown as Receipt;
});

/** A JSON object whose entities the mirror (W6) checks as it applies them. */
export function decodeObject<T>(x: unknown): Decoded<T> {
  return decoder((y): T => obj(y, "body") as T)(x);
}

/** The parts of a snapshot the cursor relies on; the mirror (W6) checks the entities. */
export const decodeSnapshot = decoder((x): Snapshot => {
  const o = obj(x, "snapshot");
  str(o, "protocolVersion", "snapshot", PATTERNS.ProtocolVersion);
  const scope = obj(o.scope, "snapshot.scope");
  str(scope, "serverId", "snapshot.scope", PATTERNS.Id);
  str(scope, "accountId", "snapshot.scope", PATTERNS.Id);
  str(o, "epoch", "snapshot", PATTERNS.Id);
  str(o, "head", "snapshot", PATTERNS.Counter);
  str(o, "cursor", "snapshot", PATTERNS.Cursor);
  int(o, "generatedAt", "snapshot");
  for (const key of ["bots", "threads", "messages", "history", "drafts", "readMarkers", "runs", "steps", "replies", "cards"]) {
    if (!Array.isArray(o[key])) bad(`snapshot.${key} is not a list`);
  }
  return o as unknown as Snapshot;
});

export const decodeEnvelope = decoder((x): Envelope => {
  const o = obj(x, "commit");
  str(o, "epoch", "commit", PATTERNS.Id);
  const seq = str(o, "seq", "commit", PATTERNS.Counter);
  const prev = str(o, "prev", "commit", PATTERNS.Counter);
  int(o, "at", "commit");
  optStr(o, "commandId", "commit", PATTERNS.CommandId);
  if (nextCounter(prev) !== seq) bad("commit.seq doesn't follow commit.prev");
  const changes = o.changes;
  if (!Array.isArray(changes) || changes.length === 0) bad("commit.changes is empty");
  changes.forEach((c, i) => oneOf(obj(c, `commit.changes[${i}]`), "kind", `commit.changes[${i}]`, CHANGE_KINDS));
  return o as unknown as Envelope;
});

export const decodeReplyDelta = decoder((x): ReplyDelta => {
  const o = obj(x, "delta");
  const text = str(o, "text", "delta");
  if (text.length === 0) bad("delta.text is empty");
  return {
    replyId: str(o, "replyId", "delta", PATTERNS.Id),
    runId: str(o, "runId", "delta", PATTERNS.Id),
    threadId: str(o, "threadId", "delta", PATTERNS.Id),
    generation: int(o, "generation", "delta", 1),
    offset: int(o, "offset", "delta"),
    text,
  };
});

export const decodeCaughtUp = decoder((x): CaughtUp => {
  const o = obj(x, "caught_up");
  return { epoch: str(o, "epoch", "caught_up", PATTERNS.Id), seq: str(o, "seq", "caught_up", PATTERNS.Counter) };
});
