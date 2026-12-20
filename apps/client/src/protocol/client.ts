// The typed protocol v1 transport (ADR 0365): discovery, the exact version header on every
// `/api/v1/` request, typed results for 410 and 426, and the event stream.
import {
  decodeCardRejection,
  decodeCommandRejection,
  decodeObject,
  decodeProtocolInfo,
  decodeReceipt,
  decodeResnapshotRequired,
  decodeSnapshot,
  decodeUpdateRequired,
  compareVersions,
  expectedAction,
  PATTERNS,
  type Decoded,
} from "./decode";
import {
  BUILD_HEADER,
  LAST_EVENT_ID_HEADER,
  PROTOCOL_VERSION,
  VERSION_HEADER,
  type CardRejection,
  type ChallengeRequest,
  type Command,
  type CommandRejection,
  type Compatibility,
  type Cursor,
  type ProtocolInfo,
  type ResnapshotRequired,
  type UpdateAction,
  type UpdateRequired,
  type operations,
} from "./schema";
import { EventStream, type BodyReader } from "./stream";

/** The JSON body `operations[Op]` declares for `Status`, straight from the generated types. */
export type Body<Op extends keyof operations, Status extends number> = operations[Op]["responses"] extends Record<
  Status,
  { content: { "application/json": infer B } }
>
  ? B
  : never;

export interface RequestInitLike {
  method: "GET" | "POST";
  headers: Record<string, string>;
  body?: string;
  signal?: AbortSignal;
}

export interface ResponseLike {
  status: number;
  json(): Promise<unknown>;
  body?: { getReader(): BodyReader } | null;
}

export type FetchLike = (url: string, init: RequestInitLike) => Promise<ResponseLike>;

export interface ProtocolClientOptions {
  /** The Server's origin, such as `https://superbot.example.com`. */
  baseUrl: string;
  fetch?: FetchLike;
  /** Sent as `Authorization` and the like on `/api/v1/` requests; never on public discovery. */
  auth?: () => Record<string, string>;
  /** Informational, such as `web/2026.12.20`. */
  clientBuild?: string;
  /** The version this build speaks. Only tests that play another build change it. */
  protocolVersion?: string;
}

/** Why a request didn't succeed, in the terms the contract gives a client to act on. */
export type Failure =
  /** Q21: versions differ. `body` is null when botd's answer couldn't be read; the gate stays shut. */
  | { kind: "update_required"; status: 426; body: UpdateRequired | null }
  /** The cursor can't resume: freeze interaction and take a fresh snapshot. */
  | { kind: "resnapshot_required"; status: 410; body: ResnapshotRequired | null }
  | { kind: "unauthorized"; status: 401 }
  | { kind: "error"; status: number; code: string | null; message: string | null }
  | { kind: "invalid_response"; status: number; reason: string };

export type Result<T> = { kind: "ok"; status: number; body: T } | Failure;
export type Rejected<T> = { kind: "rejected"; status: 409; body: T };

/** A command or challenge request carries the version too; the client fills it in. */
type Unversioned<T> = T extends unknown ? Omit<T, "protocolVersion"> : never;

export interface VersionGate {
  match: Compatibility["match"];
  serverVersion: string;
  clientVersion: string;
  action?: UpdateAction;
}

/**
 * How this build compares with a Server, decided here from the two versions rather than taken
 * from botd's `compatibility`, so an old Server that sends none is still gated.
 */
export function versionGate(info: ProtocolInfo, clientVersion: string): VersionGate {
  const match = compareVersions(clientVersion, info.protocolVersion);
  const action = expectedAction(match);
  return { match, serverVersion: info.protocolVersion, clientVersion, ...(action ? { action } : {}) };
}

function errorOf(status: number, body: unknown): Failure {
  const o = typeof body === "object" && body !== null ? (body as Record<string, unknown>) : {};
  const code = typeof o.code === "string" ? o.code : null;
  const message = typeof o.error === "string" ? o.error : null;
  return { kind: "error", status, code, message };
}

interface CallOptions<T> {
  body?: unknown;
  signal?: AbortSignal;
  /** A decoder per success status the operation declares. */
  ok: Record<number, (x: unknown) => Decoded<T>>;
}

export class ProtocolClient {
  readonly baseUrl: string;
  readonly protocolVersion: string;
  private readonly fetchImpl: FetchLike;
  private readonly auth?: () => Record<string, string>;
  private readonly clientBuild?: string;

  constructor(opts: ProtocolClientOptions) {
    const base = opts.baseUrl.trim().replace(/\/+$/, "");
    if (!/^https?:\/\/[^/?#]+$/.test(base)) throw new TypeError("baseUrl must be an http(s) origin");
    this.baseUrl = base;
    this.protocolVersion = opts.protocolVersion ?? PROTOCOL_VERSION;
    if (!PATTERNS.ProtocolVersion.test(this.protocolVersion)) throw new TypeError("not a Protocol Version");
    this.fetchImpl = opts.fetch ?? ((url, init) => fetch(url, init) as unknown as Promise<ResponseLike>);
    this.auth = opts.auth;
    this.clientBuild = opts.clientBuild;
  }

  /** `GET /api/protocol`: public, so no credentials; it still sends the version to get `compatibility`. */
  discover(signal?: AbortSignal): Promise<Result<ProtocolInfo>> {
    return this.call<ProtocolInfo>("GET", "/api/protocol", { signal, ok: { 200: decodeProtocolInfo } });
  }

  capabilities(signal?: AbortSignal): Promise<Result<Body<"getCapabilities", 200>>> {
    return this.call<Body<"getCapabilities", 200>>("GET", "/api/v1/capabilities", { signal, ok: { 200: decodeObject } });
  }

  /** A snapshot of another Protocol Version is refused like a 426: it was never meant for this build. */
  async snapshot(signal?: AbortSignal): Promise<Result<Body<"getSnapshot", 200>>> {
    const res = await this.call<Body<"getSnapshot", 200>>("GET", "/api/v1/snapshot", { signal, ok: { 200: decodeSnapshot } });
    if (res.kind === "ok" && res.body.protocolVersion !== this.protocolVersion) {
      return { kind: "update_required", status: 426, body: null };
    }
    return res;
  }

  history(token: string, signal?: AbortSignal): Promise<Result<Body<"getHistory", 200>>> {
    if (!PATTERNS.OpaqueToken.test(token)) throw new TypeError("not a history token");
    return this.call<Body<"getHistory", 200>>("GET", `/api/v1/history?token=${token}`, { signal, ok: { 200: decodeObject } });
  }

  reply(replyId: string, signal?: AbortSignal): Promise<Result<Body<"getReply", 200>>> {
    if (!PATTERNS.Id.test(replyId)) throw new TypeError("not a reply ID");
    return this.call<Body<"getReply", 200>>("GET", `/api/v1/replies/${replyId}`, { signal, ok: { 200: decodeObject } });
  }

  /** `200` committed or `202` pending; `409` a stored rejection. Persist `commandId` before calling. */
  command(cmd: Unversioned<Command>, signal?: AbortSignal): Promise<Result<Body<"postCommand", 200>> | Rejected<CommandRejection>> {
    const body = { ...cmd, protocolVersion: this.protocolVersion } as Command;
    return this.call<Body<"postCommand", 200>, CommandRejection>("POST", "/api/v1/commands", { body, signal, ok: { 200: decodeReceipt, 202: decodeReceipt }, conflict: decodeCommandRejection });
  }

  lookup(commandId: string, signal?: AbortSignal): Promise<Result<Body<"getCommand", 200>>> {
    if (!PATTERNS.CommandId.test(commandId)) throw new TypeError("not a command ID");
    return this.call<Body<"getCommand", 200>>("GET", `/api/v1/commands/${commandId}`, { signal, ok: { 200: decodeReceipt } });
  }

  challenge(
    cardId: string,
    req: Unversioned<ChallengeRequest>,
    signal?: AbortSignal,
  ): Promise<Result<Body<"postCardChallenge", 201>> | Rejected<CardRejection>> {
    if (!PATTERNS.Id.test(cardId)) throw new TypeError("not a card ID");
    const body: ChallengeRequest = { ...req, protocolVersion: this.protocolVersion };
    return this.call<Body<"postCardChallenge", 201>, CardRejection>("POST", `/api/v1/cards/${cardId}/challenges`, { body, signal, ok: { 201: decodeObject }, conflict: decodeCardRejection });
  }

  /**
   * Opens `GET /api/v1/events` after `cursor`: the snapshot's, or the id of the last applied
   * commit. `via: "query"` is for transports that can't set `Last-Event-ID`.
   */
  async events(opts: { cursor: Cursor; via?: "header" | "query"; signal?: AbortSignal }): Promise<Result<EventStream>> {
    if (!PATTERNS.Cursor.test(opts.cursor)) throw new TypeError("not a cursor");
    const query = opts.via === "query";
    const path = query ? `/api/v1/events?cursor=${opts.cursor}` : "/api/v1/events";
    const headers: Record<string, string> = { Accept: "text/event-stream" };
    if (!query) headers[LAST_EVENT_ID_HEADER] = opts.cursor;
    const res = await this.fetchImpl(this.url(path), { method: "GET", headers: this.headers(path, headers), signal: opts.signal });
    if (res.status === 200) {
      const reader = res.body?.getReader();
      return reader ? { kind: "ok", status: 200, body: new EventStream(reader, opts.cursor) } : { kind: "invalid_response", status: 200, reason: "no event stream" };
    }
    return this.failure(res.status, await this.readJson(res), "resnapshot");
  }

  private url(path: string): string {
    return `${this.baseUrl}${path}`;
  }

  /** The version header is set last, so nothing a caller passes can change or drop it. */
  private headers(path: string, extra: Record<string, string>): Record<string, string> {
    const reserved = [VERSION_HEADER, BUILD_HEADER].map((h) => h.toLowerCase());
    const h: Record<string, string> = {};
    const add = (from: Record<string, string>) => {
      for (const [k, v] of Object.entries(from)) if (!reserved.includes(k.toLowerCase())) h[k] = v;
    };
    if (path.startsWith("/api/v1/")) add(this.auth?.() ?? {});
    add(extra);
    h[VERSION_HEADER] = this.protocolVersion;
    if (this.clientBuild) h[BUILD_HEADER] = this.clientBuild;
    return h;
  }

  private async readJson(res: ResponseLike): Promise<Decoded<unknown>> {
    try {
      return { ok: true, value: await res.json() };
    } catch {
      return { ok: false, reason: "body is not JSON" };
    }
  }

  private failure(status: number, json: Decoded<unknown>, gone: "resnapshot" | "error"): Failure {
    const body = json.ok ? json.value : null;
    if (status === 426) {
      const d = decodeUpdateRequired(body);
      return { kind: "update_required", status, body: d.ok ? d.value : null };
    }
    if (status === 410 && gone === "resnapshot") {
      const d = decodeResnapshotRequired(body);
      return { kind: "resnapshot_required", status, body: d.ok ? d.value : null };
    }
    if (status === 401) return { kind: "unauthorized", status };
    return errorOf(status, body);
  }

  private call<T>(method: "GET" | "POST", path: string, opts: CallOptions<T>): Promise<Result<T>>;
  private call<T, R>(method: "GET" | "POST", path: string, opts: CallOptions<T> & { conflict: (x: unknown) => Decoded<R> }): Promise<Result<T> | Rejected<R>>;
  private async call<T, R>(
    method: "GET" | "POST",
    path: string,
    opts: CallOptions<T> & { conflict?: (x: unknown) => Decoded<R> },
  ): Promise<Result<T> | Rejected<R>> {
    const extra: Record<string, string> = { Accept: "application/json" };
    if (opts.body !== undefined) extra["Content-Type"] = "application/json";
    const init: RequestInitLike = { method, headers: this.headers(path, extra), signal: opts.signal };
    if (opts.body !== undefined) init.body = JSON.stringify(opts.body);
    const res = await this.fetchImpl(this.url(path), init);
    const json = await this.readJson(res);
    const decode = opts.ok[res.status];
    if (decode) {
      if (!json.ok) return { kind: "invalid_response", status: res.status, reason: json.reason };
      const d = decode(json.value);
      return d.ok ? { kind: "ok", status: res.status, body: d.value } : { kind: "invalid_response", status: res.status, reason: d.reason };
    }
    if (res.status === 409 && opts.conflict) {
      const d = json.ok ? opts.conflict(json.value) : json;
      return d.ok ? { kind: "rejected", status: 409, body: d.value } : { kind: "invalid_response", status: 409, reason: d.reason };
    }
    return this.failure(res.status, json, "error");
  }
}
