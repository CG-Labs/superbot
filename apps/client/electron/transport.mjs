// The desktop app's protocol v1 transport (ADR 0375). Every authenticated `/api/v1/` request
// and event stream, and the Daily Briefing's own routes (ADR 0390), run here, in the main
// process, with the active session's token from the
// vault (ADR 0372); the page gets status, JSON bodies and stream bytes back, never the token.
// Each session change (lock, switch, sign-out, purge, a new sign-in) starts a new generation:
// every request and stream of the old one is aborted, and nothing it answers reaches a page.
// Nothing here imports Electron, so it runs under plain `node --test`.
import { serverBase } from "./login.mjs";

/** Must match src/protocol/schema.ts; the C2 gate checks every runtime's copy. */
export const PROTOCOL_VERSION = "1.0";
export const VERSION_HEADER = "SuperBot-Protocol-Version";
export const BUILD_HEADER = "SuperBot-Client-Build";
export const LAST_EVENT_ID_HEADER = "Last-Event-ID";

/** The contract's patterns for what goes into a path or header; src/protocol/decode.ts has the same. */
export const PATTERNS = Object.freeze({
  ProtocolVersion: /^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$/,
  Counter: /^(0|[1-9][0-9]{0,18})$/,
  Id: /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/,
  CommandId: /^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$/,
  Cursor: /^[A-Za-z0-9_.~-]{1,512}$/,
  OpaqueToken: /^[A-Za-z0-9_.~-]{1,1024}$/,
  Digest: /^sha256:[0-9a-f]{64}$/,
});

export const COMMAND_KINDS = Object.freeze(["draft.save", "message.send", "read.advance", "card.decide", "bots.arrange"]);
export const RESOURCES = Object.freeze(["capabilities", "snapshot", "history", "reply", "command"]);
const SUBSCRIPTION_ID = /^[A-Za-z0-9_-]{8,64}$/;

export const REQUEST_TIMEOUT_MS = 30_000;
/** A JSON answer larger than this is refused rather than held in memory. */
export const MAX_JSON_BYTES = 8 * 1024 * 1024;
/**
 * A command or challenge body larger than this never leaves the app. A Draft or message holds
 * up to 100,000 code points, which JSON escapes to at most 600 KB (six bytes for a control
 * character), so the largest valid command fits.
 */
export const MAX_BODY_BYTES = 1024 * 1024;
export const MAX_STREAMS_PER_WINDOW = 4;

/** Main to page, never page to main. preload.cjs repeats these; a test checks they match. */
export const PUSH = Object.freeze({
  event: "superbot:protocol-event",
  lifecycle: "superbot:protocol-lifecycle",
});

/** What a failed call tells the page: a fixed code, never a URL, header or botd's own text. */
export const ERRORS = Object.freeze({
  session_changed: "The session changed. Start again.",
  locked: "SuperBot is locked.",
  no_session: "Sign in first.",
  network: "Couldn't reach the Server.",
  timeout: "The Server took too long to answer.",
  too_large: "The Server's answer was too large.",
  busy: "Too many open event streams in this window.",
  invalid: "That request isn't allowed.",
});

const isObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
const exactKeys = (v, required, optional = []) =>
  isObject(v) && required.every((k) => k in v) && Object.keys(v).every((k) => required.includes(k) || optional.includes(k));
const isGeneration = (g) => Number.isSafeInteger(g) && g > 0;

/** A JSON value with nothing but plain data, at most `max` bytes serialized; null otherwise. */
export function plainJson(v, max = MAX_BODY_BYTES) {
  let text;
  try {
    text = JSON.stringify(v);
  } catch {
    return null;
  }
  if (typeof text !== "string" || Buffer.byteLength(text, "utf8") > max) return null;
  const copy = JSON.parse(text);
  return isObject(copy) ? copy : null;
}

// Argument checks for the bridge's protocol calls (null refuses the call before it runs).

export const parseDiscover = (v) => {
  if (!exactKeys(v, ["generation"], ["server"]) || !isGeneration(v.generation)) return null;
  if (v.server === undefined) return { generation: v.generation };
  const server = serverBase(v.server);
  return server ? { generation: v.generation, server } : null;
};

export const parseGet = (v) => {
  if (!exactKeys(v, ["generation", "resource"], ["id"]) || !isGeneration(v.generation) || !RESOURCES.includes(v.resource)) return null;
  const pattern = { capabilities: null, snapshot: null, history: PATTERNS.OpaqueToken, reply: PATTERNS.Id, command: PATTERNS.CommandId }[v.resource];
  if (!pattern) return v.id === undefined ? { generation: v.generation, resource: v.resource } : null;
  return typeof v.id === "string" && pattern.test(v.id) ? { generation: v.generation, resource: v.resource, id: v.id } : null;
};

export const parseCommand = (v) => {
  if (!exactKeys(v, ["generation", "command"]) || !isGeneration(v.generation)) return null;
  const command = plainJson(v.command);
  if (!command || typeof command.commandId !== "string" || !PATTERNS.CommandId.test(command.commandId)) return null;
  if (!COMMAND_KINDS.includes(command.kind)) return null;
  return { generation: v.generation, command };
};

export const parseChallenge = (v) => {
  if (!exactKeys(v, ["generation", "cardId", "request"]) || !isGeneration(v.generation)) return null;
  if (typeof v.cardId !== "string" || !PATTERNS.Id.test(v.cardId)) return null;
  const r = v.request;
  if (!exactKeys(r, ["rev", "digest"], ["protocolVersion"])) return null;
  if (typeof r.rev !== "string" || !PATTERNS.Counter.test(r.rev) || typeof r.digest !== "string" || !PATTERNS.Digest.test(r.digest)) return null;
  return { generation: v.generation, cardId: v.cardId, request: { rev: r.rev, digest: r.digest } };
};

export const parseSubscribe = (v) => {
  if (!exactKeys(v, ["generation", "subscriptionId", "cursor"]) || !isGeneration(v.generation)) return null;
  if (typeof v.subscriptionId !== "string" || !SUBSCRIPTION_ID.test(v.subscriptionId)) return null;
  if (typeof v.cursor !== "string" || !PATTERNS.Cursor.test(v.cursor)) return null;
  return { generation: v.generation, subscriptionId: v.subscriptionId, cursor: v.cursor };
};

export const parseUnsubscribe = (v) =>
  exactKeys(v, ["subscriptionId"]) && typeof v.subscriptionId === "string" && SUBSCRIPTION_ID.test(v.subscriptionId) ? { subscriptionId: v.subscriptionId } : null;

/**
 * The Daily Briefing's own routes (ADR 0390): the person's Microsoft 365 source (ADR 0374)
 * and Routine (ADR 0384), outside `/api/v1/`. The page names a call, never a path. `starts`
 * marks the calls that start or change something: Q21 holds them while versions differ, as it
 * holds commands. Stopping (pause, disconnect, turning it off) and reading never wait.
 * src/protocol/briefing.ts has the same table; a test checks they match.
 */
export const BRIEFING_CALLS = Object.freeze({
  sources: { method: "GET", path: "/api/sources" },
  connect: { method: "POST", path: "/api/sources/m365/connect", starts: true },
  disconnect: { method: "DELETE", path: "/api/sources/m365" },
  message: { method: "GET", path: "/api/sources/m365/messages/{ref}" },
  routine: { method: "GET", path: "/api/briefing/routine" },
  setRoutine: { method: "PUT", path: "/api/briefing/routine", starts: true },
  pause: { method: "POST", path: "/api/briefing/routine/pause" },
  resume: { method: "POST", path: "/api/briefing/routine/resume", starts: true },
  removeRoutine: { method: "DELETE", path: "/api/briefing/routine" },
});
/** Every path the token may go to: protocol v1, and the Daily Briefing's routes. */
const SESSION_PATH = /^\/api\/(v1\/|sources(\/m365(\/connect|\/messages\/[A-Za-z0-9_.~-]{1,1024})?)?$|briefing\/routine(\/pause|\/resume)?$)/;
/** R13's `HH:MM`, 24-hour. */
export const LOCAL_TIME = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
/** An IANA zone's shape (`UTC`, `Europe/Zurich`, `America/Argentina/Buenos_Aires`); botd checks it's real. */
export const TIME_ZONE = /^[A-Za-z][A-Za-z0-9_+-]{0,31}(\/[A-Za-z0-9_+-]{1,32}){0,2}$/;

export const parseBriefing = (v) => {
  if (!exactKeys(v, ["generation", "call"], ["ref", "time", "timezone"]) || !isGeneration(v.generation)) return null;
  if (typeof v.call !== "string" || !Object.hasOwn(BRIEFING_CALLS, v.call)) return null;
  const out = { generation: v.generation, call: v.call };
  if (v.call === "message") {
    if (typeof v.ref !== "string" || !PATTERNS.OpaqueToken.test(v.ref)) return null;
    out.ref = v.ref;
  } else if (v.ref !== undefined) return null;
  if (v.call === "setRoutine") {
    if (typeof v.time !== "string" || !LOCAL_TIME.test(v.time) || typeof v.timezone !== "string" || !TIME_ZONE.test(v.timezone)) return null;
    out.time = v.time;
    out.timezone = v.timezone;
  } else if (v.time !== undefined || v.timezone !== undefined) return null;
  return out;
};

/**
 * Spots an `update_required` record in stream bytes without holding the stream: it keeps
 * only the start of the current line, so a long `data:` line costs nothing.
 */
export function updateWatcher() {
  const decoder = new TextDecoder();
  let line = "";
  let afterCr = false;
  const ends = () => {
    const hit = line === "event:update_required" || line === "event: update_required";
    line = "";
    return hit;
  };
  return (chunk) => {
    let hit = false;
    for (const ch of decoder.decode(chunk, { stream: true })) {
      if (ch === "\n" && afterCr) {
        afterCr = false;
        continue;
      }
      afterCr = ch === "\r";
      if (ch === "\r" || ch === "\n") hit = ends() || hit;
      else if (line.length < 32) line += ch;
    }
    return hit;
  };
}

class Stale extends Error {}

/** Reads a body up to `max` bytes; `null` when it's longer. */
async function readCapped(res, max, signal) {
  const reader = res.body?.getReader?.();
  if (!reader) return typeof res.text === "function" ? Buffer.from(await res.text(), "utf8") : Buffer.alloc(0);
  const parts = [];
  let size = 0;
  for (;;) {
    if (signal.aborted) throw new Stale();
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      void Promise.resolve(reader.cancel?.()).catch(() => {});
      return null;
    }
    parts.push(Buffer.from(value));
  }
  return Buffer.concat(parts);
}

function parseBody(bytes) {
  if (!bytes || bytes.length === 0) return { json: false, body: null };
  try {
    return { json: true, body: JSON.parse(bytes.toString("utf8")) };
  } catch {
    return { json: false, body: null };
  }
}

/**
 * The transport. `vault` is ADR 0372's; `windows()` lists the app's web contents, which
 * get lifecycle changes, and each stream's bytes go to the one that opened it. Every answer names its generation; one
 * whose generation is no longer current is never returned, it's `session_changed`.
 */
export function createTransport({ vault, fetch, windows = () => [], clientBuild, timeoutMs = REQUEST_TIMEOUT_MS }) {
  let generation = 1;
  /** Requests of the current generation, so a reset can abort them all. */
  const inflight = new Set();
  /** Open streams by subscription ID: { controller, contents, generation }. */
  const streams = new Map();
  const watched = new WeakSet();
  let update = { required: false, body: null };

  const fail = (gen, code) => ({ kind: "error", generation: gen, code, message: ERRORS[code] });

  async function lifecycle() {
    const gen = generation;
    const status = await vault.status();
    const active = status.active && status.accounts.find((a) => a.serverId === status.active.serverId && a.accountId === status.active.accountId);
    return {
      generation: gen,
      available: status.available,
      locked: status.locked,
      active: active ? { serverId: active.serverId, server: active.server, accountId: active.accountId } : null,
      updateRequired: update.required,
      update: update.body,
    };
  }

  async function broadcast(reason) {
    const gen = generation;
    let state;
    try {
      state = await lifecycle();
    } catch {
      return;
    }
    // A later change already sent a newer state.
    if (gen !== generation) return;
    for (const contents of windows()) push(contents, PUSH.lifecycle, { ...state, reason });
  }

  function push(contents, channel, payload) {
    if (!contents || contents.isDestroyed?.()) return;
    try {
      contents.send(channel, payload);
    } catch {
      // The window went away mid-send.
    }
  }

  function closeStream(id, type, reason) {
    const s = streams.get(id);
    if (!s) return;
    streams.delete(id);
    s.controller.abort();
    push(s.contents, PUSH.event, { subscriptionId: id, generation: s.generation, type, ...(reason ? { reason } : {}) });
  }

  function markUpdate(body) {
    if (update.required && body === null) return;
    update = { required: true, body: body ?? update.body };
    void broadcast("update_required");
  }

  /**
   * Ends the generation at once: aborts every request and stream, tells each page its streams
   * closed, and sends the new lifecycle state. Runs before a session change and after it.
   */
  function reset(reason) {
    generation += 1;
    update = { required: false, body: null };
    for (const c of inflight) c.abort();
    inflight.clear();
    for (const id of [...streams.keys()]) closeStream(id, "closed", reason);
    void broadcast(reason);
    return generation;
  }

  /** A controller for one call, aborted by a reset or after `timeoutMs` while waiting for the answer. */
  function begin() {
    const controller = new AbortController();
    inflight.add(controller);
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    return {
      signal: controller.signal,
      controller,
      timedOut: () => timedOut,
      settle: () => clearTimeout(timer),
      end: () => {
        clearTimeout(timer);
        inflight.delete(controller);
      },
    };
  }

  async function credentials(gen) {
    const creds = await vault.tokenFor();
    if (gen !== generation) throw new Stale();
    if (creds) return creds;
    const status = await vault.status().catch(() => ({ locked: false }));
    return { refused: status.locked ? "locked" : "no_session" };
  }

  function headers(extra, token) {
    const h = { ...extra, [VERSION_HEADER]: PROTOCOL_VERSION };
    if (clientBuild) h[BUILD_HEADER] = clientBuild;
    if (token) h.Authorization = `Bearer ${token}`;
    return h;
  }

  /** One JSON request. `server` is set only for public discovery; everything else is the active session's. */
  async function exchange(gen, path, { method = "GET", body, server } = {}) {
    if (gen !== generation) return fail(gen, "session_changed");
    const call = begin();
    try {
      let base = server;
      let token = null;
      if (!base) {
        const creds = await credentials(gen);
        if (creds.refused) return fail(gen, creds.refused);
        base = creds.server;
        token = creds.token;
      }
      const extra = { Accept: "application/json" };
      if (body !== undefined) extra["Content-Type"] = "application/json";
      const init = { method, headers: headers(extra, SESSION_PATH.test(path) ? token : null), redirect: "error", signal: call.signal };
      if (body !== undefined) init.body = JSON.stringify(body);
      const res = await fetch(`${base}${path}`, init);
      const bytes = await readCapped(res, MAX_JSON_BYTES, call.signal);
      if (gen !== generation) return fail(gen, "session_changed");
      if (bytes === null) return fail(gen, "too_large");
      const parsed = parseBody(bytes);
      if (res.status === 426) markUpdate(parsed.json ? parsed.body : null);
      return { kind: "response", generation: gen, status: res.status, ...parsed };
    } catch (e) {
      if (gen !== generation || e instanceof Stale) return fail(gen, "session_changed");
      return fail(gen, call.timedOut() ? "timeout" : "network");
    } finally {
      call.end();
    }
  }

  /** Q21: interactive work waits for matching versions; the page sees the same 426 botd would send. */
  const gated = (gen) => (update.required ? { kind: "response", generation: gen, status: 426, json: update.body !== null, body: update.body, local: true } : null);

  async function subscribe(gen, { subscriptionId, cursor }, contents) {
    if (gen !== generation) return fail(gen, "session_changed");
    if (streams.has(subscriptionId)) return fail(gen, "invalid");
    if ([...streams.values()].filter((s) => s.contents === contents).length >= MAX_STREAMS_PER_WINDOW) return fail(gen, "busy");
    const call = begin();
    // Reserved now, so a reset while connecting closes it too.
    streams.set(subscriptionId, { controller: call.controller, contents, generation: gen, opening: true });
    if (contents && !watched.has(contents) && typeof contents.once === "function") {
      watched.add(contents);
      contents.once("destroyed", () => {
        for (const [id, s] of streams) if (s.contents === contents) closeStream(id, "closed", "window_closed");
      });
    }
    const release = () => {
      const s = streams.get(subscriptionId);
      if (s && s.controller === call.controller) streams.delete(subscriptionId);
    };
    let res;
    try {
      const creds = await credentials(gen);
      if (creds.refused) {
        release();
        call.end();
        return fail(gen, creds.refused);
      }
      res = await fetch(`${creds.server}/api/v1/events`, {
        method: "GET",
        headers: headers({ Accept: "text/event-stream", "Cache-Control": "no-cache", [LAST_EVENT_ID_HEADER]: cursor }, creds.token),
        redirect: "error",
        signal: call.signal,
      });
    } catch (e) {
      release();
      call.end();
      if (gen !== generation || e instanceof Stale) return fail(gen, "session_changed");
      return fail(gen, call.timedOut() ? "timeout" : "network");
    }
    if (gen !== generation || !streams.has(subscriptionId)) {
      call.end();
      return fail(gen, "session_changed");
    }
    const reader = res.status === 200 ? res.body?.getReader?.() : null;
    if (!reader) {
      try {
        const bytes = await readCapped(res, MAX_JSON_BYTES, call.signal);
        if (gen !== generation) return fail(gen, "session_changed");
        if (bytes === null) return fail(gen, "too_large");
        const parsed = parseBody(bytes);
        if (res.status === 426) markUpdate(parsed.json ? parsed.body : null);
        return { kind: "response", generation: gen, status: res.status, ...parsed };
      } catch {
        return fail(gen, gen !== generation ? "session_changed" : "network");
      } finally {
        release();
        call.end();
      }
    }
    // Open: the stream lives until it ends, the page closes it, or the session changes.
    call.settle();
    inflight.delete(call.controller);
    streams.get(subscriptionId).opening = false;
    void pump(subscriptionId, gen, reader, call.controller, contents);
    return { kind: "stream", generation: gen, subscriptionId, status: 200 };
  }

  async function pump(id, gen, reader, controller, contents) {
    const watch = updateWatcher();
    const live = () => gen === generation && streams.get(id)?.controller === controller && !controller.signal.aborted;
    controller.signal.addEventListener("abort", () => void Promise.resolve(reader.cancel?.()).catch(() => {}), { once: true });
    let end = "end";
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (!live()) return;
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        push(contents, PUSH.event, { subscriptionId: id, generation: gen, type: "data", chunk: new Uint8Array(value) });
        if (watch(value)) markUpdate(null);
      }
    } catch {
      if (!live()) return;
      end = "failed";
    }
    if (!live()) return;
    streams.delete(id);
    push(contents, PUSH.event, { subscriptionId: id, generation: gen, type: end });
  }

  const PATHS = {
    capabilities: () => "/api/v1/capabilities",
    snapshot: () => "/api/v1/snapshot",
    history: (id) => `/api/v1/history?token=${id}`,
    reply: (id) => `/api/v1/replies/${id}`,
    command: (id) => `/api/v1/commands/${id}`,
  };

  return {
    get generation() {
      return generation;
    },
    lifecycle,
    reset,
    /** `GET /api/protocol` on the active Server, or on `server` before signing in; no credentials. */
    async discover({ generation: gen, server }) {
      let base = server;
      if (!base) {
        if (gen !== generation) return fail(gen, "session_changed");
        const state = await lifecycle();
        if (!state.active) return fail(gen, state.locked ? "locked" : "no_session");
        base = state.active.server;
      }
      const res = await exchange(gen, "/api/protocol", { server: base });
      if (res.kind === "response" && res.status === 200 && res.json && !server) {
        const v = res.body?.protocolVersion;
        if (v === PROTOCOL_VERSION) {
          if (update.required) {
            update = { required: false, body: null };
            void broadcast("update_cleared");
          }
        } else if (typeof v === "string" && PATTERNS.ProtocolVersion.test(v)) {
          markUpdate(null);
        }
      }
      return res;
    },
    get: ({ generation: gen, resource, id }) => exchange(gen, PATHS[resource](id)),
    command: ({ generation: gen, command }) => gated(gen) ?? exchange(gen, "/api/v1/commands", { method: "POST", body: { ...command, protocolVersion: PROTOCOL_VERSION } }),
    challenge: ({ generation: gen, cardId, request }) =>
      gated(gen) ?? exchange(gen, `/api/v1/cards/${cardId}/challenges`, { method: "POST", body: { ...request, protocolVersion: PROTOCOL_VERSION } }),
    /** One Daily Briefing call (ADR 0390), on the active session, with a fixed method and path. */
    briefing: ({ generation: gen, call, ref, time, timezone }) => {
      const route = BRIEFING_CALLS[call];
      if (route.starts) {
        const held = gated(gen);
        if (held) return held;
      }
      const path = route.path.replace("{ref}", ref ?? "");
      return exchange(gen, path, { method: route.method, body: call === "setRoutine" ? { time, timezone } : undefined });
    },
    subscribe,
    /** Only the window that opened a stream may close it. */
    unsubscribe({ subscriptionId }, contents) {
      const s = streams.get(subscriptionId);
      if (s && s.contents === contents) closeStream(subscriptionId, "closed", "unsubscribed");
    },
    /** Open streams, for tests and diagnostics: IDs and generations, never a URL or token. */
    openStreams: () => [...streams.entries()].map(([id, s]) => ({ subscriptionId: id, generation: s.generation })),
  };
}

/**
 * Wraps ADR 0372's session calls so the transport follows them. Lock, switch, sign-out and
 * purge end the generation before they start, so nothing in flight outlives the decision,
 * and again once they're done, so a request that read the old state can't land either. A
 * sign-in or unlock ends it once it succeeds.
 */
export function withTransport(session, transport) {
  const around = (reason, fn) => async (...args) => {
    transport.reset(reason);
    try {
      return await fn(...args);
    } finally {
      transport.reset(reason);
    }
  };
  const after = (reason, fn) => async (...args) => {
    const out = await fn(...args);
    transport.reset(reason);
    return out;
  };
  return {
    ...session,
    signIn: after("sign_in", session.signIn),
    unlock: after("unlock", session.unlock),
    switchAccount: around("switch", session.switchAccount),
    lock: around("lock", session.lock),
    signOut: around("sign_out", session.signOut),
    purge: around("purge", session.purge),
  };
}
