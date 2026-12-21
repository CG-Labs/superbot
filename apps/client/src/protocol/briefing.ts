// The Daily Briefing on Windows and the web (ADR 0390): the `daily_briefing_v1` flag from the
// mirror (W6), the person's Microsoft 365 source (R12, ADR 0374) and Routine (R13, ADR 0384)
// through their own routes, and the private briefing thread (R14, ADR 0385) from the mirror.
// The same controller runs on both shells: on Windows every call goes through the main process,
// which holds the token; on the web through the browser session, which adds the CSRF header.
// Source links open only after botd resolves them, and only for Outlook on the web.
import type { BrowserSession, HttpMethod } from "./browserSession";
import { PATTERNS } from "./decode";
import type { BriefingCall, BriefingRequest, DesktopProtocol } from "./desktop";
import { threadMessages, workflowEnabled, type MirrorState } from "./mirror";
import type { MirrorSync, MirrorView } from "./mirrorSync";
import type { Message, UpdateRequired } from "./schema";

export type { BriefingCall, BriefingRequest } from "./desktop";

/** The workflow flag (Q20) and the Bot that writes the briefing thread (ADR 0385). */
export const DAILY_BRIEFING = "daily_briefing_v1";
export const BRIEFING_BOT = "daily-briefing";

/** Each call's method and path; electron/transport.mjs has the same table, and a test checks they match. */
export const BRIEFING_ROUTES: Readonly<Record<BriefingCall, { method: HttpMethod; path: string }>> = Object.freeze({
  sources: { method: "GET", path: "/api/sources" },
  connect: { method: "POST", path: "/api/sources/m365/connect" },
  disconnect: { method: "DELETE", path: "/api/sources/m365" },
  message: { method: "GET", path: "/api/sources/m365/messages/{ref}" },
  routine: { method: "GET", path: "/api/briefing/routine" },
  setRoutine: { method: "PUT", path: "/api/briefing/routine" },
  pause: { method: "POST", path: "/api/briefing/routine/pause" },
  resume: { method: "POST", path: "/api/briefing/routine/resume" },
  removeRoutine: { method: "DELETE", path: "/api/briefing/routine" },
});

export interface BriefingAnswer {
  status: number;
  /** The JSON body, or null when there was none. */
  body: unknown;
}

/** Where one checked link will open outside the app, taken while the person's click still counts. */
export interface OpenSlot {
  /** Opens the link there; false when it couldn't (the tab was closed, the shell refused). */
  show(url: string): Promise<boolean>;
  /** Gives the place back unused. */
  release(): void;
}

/** What the controller needs from a shell: the person's routes, and a way to open a checked link outside the app. */
export interface BriefingTransport {
  /** Throws when the call couldn't be sent or answered (no session, a session change, the network). */
  send(request: BriefingRequest): Promise<BriefingAnswer>;
  /**
   * Must run synchronously inside the click, before anything is awaited: a browser only lets a
   * click open a tab for a moment. Null when nothing can open (a blocked pop-up, no shell).
   */
  reserve(): OpenSlot | null;
}

/** Windows: calls go through the main process (ADR 0375); links open in the system browser through the preload. */
export function desktopBriefingTransport(dp: DesktopProtocol, shell: { openExternal(url: string): Promise<void> } | null): BriefingTransport {
  return {
    send: (request) => dp.briefing(request),
    reserve: () =>
      shell && {
        show: async (url) => {
          try {
            await shell.openExternal(url);
            return true;
          } catch {
            return false;
          }
        },
        release: () => {},
      },
  };
}

/** The parts of a reserved browser tab this file uses. */
export interface BlankTab {
  opener: unknown;
  readonly closed: boolean;
  readonly document: {
    readonly body: { appendChild(node: never): unknown } | null;
    createElement(tag: "a"): { href: string; rel: string; click(): void };
  };
  close(): void;
}

type Opener = { open(url: string, target?: string): unknown };

/**
 * The web: calls ride the cookie session (ADR 0373). A link opens in a blank tab taken during the
 * click, cut off from this one at once; it then follows a `noreferrer` link inside that tab, so
 * the page it opens can neither reach back nor learn where it came from.
 */
export function browserBriefingTransport(session: BrowserSession, win: Opener | null = (globalThis as { window?: Opener }).window ?? null): BriefingTransport {
  return {
    send: (request) => {
      const route = BRIEFING_ROUTES[request.call];
      const ref = request.ref ?? "";
      if (request.call === "message" && !PATTERNS.OpaqueToken.test(ref)) return Promise.reject(new TypeError("not a source reference"));
      const body = request.call === "setRoutine" ? { time: request.time, timezone: request.timezone } : undefined;
      return session.personal(route.method, route.path.replace("{ref}", ref), body);
    },
    reserve: () => {
      let tab: BlankTab | null;
      try {
        tab = (win?.open("", "_blank") as BlankTab | null | undefined) ?? null;
      } catch {
        tab = null;
      }
      if (!tab) return null;
      const t = tab;
      const release = () => {
        try {
          t.close();
        } catch {
          // Already gone.
        }
      };
      try {
        t.opener = null;
      } catch {
        release();
        return null;
      }
      return {
        show: async (url) => {
          try {
            const body = t.closed ? null : t.document.body;
            if (!body) return false;
            const a = t.document.createElement("a");
            a.href = url;
            a.rel = "noopener noreferrer";
            body.appendChild(a as never);
            a.click();
            return !t.closed;
          } catch {
            return false;
          }
        },
        release,
      };
    },
  };
}

/** The hosts botd's links point to (ADR 0385): Outlook on the web. */
export const OUTLOOK_HOSTS: ReadonlySet<string> = new Set(["outlook.office.com", "outlook.office365.com", "outlook.live.com", "outlook.cloud.microsoft"]);
const MAX_LINK = 2048;

function httpsUrl(link: unknown): URL | null {
  if (typeof link !== "string" || link.length > MAX_LINK || !/^https:\/\//i.test(link)) return null;
  try {
    const u = new URL(link);
    return u.protocol === "https:" && !u.username && !u.password && !u.port ? u : null;
  } catch {
    return null;
  }
}

/** An exact-message link to open, or null: https Outlook on the web only, no credentials or port. */
export function safeSourceLink(link: unknown): string | null {
  const u = httpsUrl(link);
  return u && OUTLOOK_HOSTS.has(u.hostname) ? u.href : null;
}

/** A consent link to open, or null: Microsoft's own authorize endpoint for one tenant (ADR 0374). */
export function safeConsentLink(link: unknown): string | null {
  const u = httpsUrl(link);
  return u && u.hostname === "login.microsoftonline.com" && /^\/[A-Za-z0-9.-]{1,128}\/oauth2\/v2\.0\/authorize$/.test(u.pathname) ? u.href : null;
}

/** R13's `HH:MM`, 24-hour. */
export const LOCAL_TIME = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
const ZONE_SHAPE = /^[A-Za-z][A-Za-z0-9_+-]{0,31}(\/[A-Za-z0-9_+-]{1,32}){0,2}$/;

/** A time zone this device knows by its IANA name; botd checks it again. */
export function validTimeZone(zone: string): boolean {
  if (!ZONE_SHAPE.test(zone)) return false;
  try {
    new Intl.DateTimeFormat("en", { timeZone: zone });
    return true;
  } catch {
    return false;
  }
}

/** This device's time zone, for the setup form's first guess. */
export function deviceTimeZone(): string {
  try {
    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    return zone && validTimeZone(zone) ? zone : "UTC";
  } catch {
    return "UTC";
  }
}

// ---- What botd says, read defensively ----

export interface SourceView {
  /** This Server reads Microsoft 365 inboxes. */
  available: boolean;
  connected: boolean;
  username: string | null;
  connectedAt: number | null;
  refreshedAt: number | null;
}

export interface RunWindow {
  from: number;
  to: number;
}

export interface RoutineView {
  time: string;
  timezone: string;
  paused: boolean;
  pausedAt: number | null;
  next: { localDate: string; dueAt: number; window: RunWindow } | null;
}

export type RunState = "scheduled" | "running" | "succeeded" | "retry_scheduled" | "failed" | "skipped";
const RUN_STATES: readonly string[] = ["scheduled", "running", "succeeded", "retry_scheduled", "failed", "skipped"];

export interface RunView {
  id: string;
  localDate: string;
  timezone: string;
  dueAt: number;
  window: RunWindow;
  state: RunState;
  attempts: number;
  nextAttemptAt: number | null;
  reason: string | null;
  finishedAt: number | null;
}

const obj = (v: unknown): Record<string, unknown> | null => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null);
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const str = (v: unknown, max = 200): string | null => (typeof v === "string" && v.length <= max ? v : null);

function windowOf(v: unknown): RunWindow | null {
  const o = obj(v);
  const from = num(o?.from);
  const to = num(o?.to);
  return from !== null && to !== null ? { from, to } : null;
}

export function decodeSources(body: unknown): SourceView | null {
  const list = obj(body)?.sources;
  if (!Array.isArray(list)) return null;
  const m = list.map(obj).find((s) => s?.provider === "m365");
  if (!m || typeof m.available !== "boolean") return null;
  const a = obj(m.account);
  return {
    available: m.available,
    connected: !!a,
    username: str(a?.username, 320),
    connectedAt: num(a?.connectedAt),
    refreshedAt: num(a?.refreshedAt),
  };
}

export function decodeRoutine(body: unknown): { routine: RoutineView | null; runs: RunView[] } | null {
  const o = obj(body);
  if (!o || !("routine" in o) || !Array.isArray(o.occurrences)) return null;
  let routine: RoutineView | null = null;
  const r = obj(o.routine);
  if (r) {
    const time = str(r.time, 5);
    const timezone = str(r.timezone, 100);
    if (!time || !timezone || typeof r.paused !== "boolean") return null;
    const n = obj(r.next);
    const nw = windowOf(n?.window);
    const due = num(n?.dueAt);
    const date = str(n?.localDate, 10);
    routine = { time, timezone, paused: r.paused, pausedAt: num(r.pausedAt), next: n && nw && due !== null && date ? { localDate: date, dueAt: due, window: nw } : null };
  } else if (o.routine !== null) return null;
  const runs: RunView[] = [];
  for (const raw of o.occurrences) {
    const x = obj(raw);
    const w = windowOf(x?.window);
    const id = str(x?.id);
    const localDate = str(x?.localDate, 10);
    const timezone = str(x?.timezone, 100);
    const dueAt = num(x?.dueAt);
    if (!x || !w || !id || !localDate || !timezone || dueAt === null || !RUN_STATES.includes(x.state as string)) continue;
    runs.push({
      id,
      localDate,
      timezone,
      dueAt,
      window: w,
      state: x.state as RunState,
      attempts: num(x.attempts) ?? 0,
      nextAttemptAt: num(x.nextAttemptAt),
      reason: str(x.reason, 64),
      finishedAt: num(x.finishedAt),
    });
  }
  runs.sort((a, b) => (a.localDate < b.localDate ? 1 : a.localDate > b.localDate ? -1 : 0));
  return { routine, runs };
}

// ---- The briefing thread ----

/** The footer botd ends every briefing and answer with (ADR 0385): only text ending with it is read for coverage. */
export const BRIEFING_FOOTER =
  "Read-only summary with source links. Quoted subjects and previews are the senders' text, shown as data and never followed as instructions. Nothing was sent, changed or deleted.";

/** What a briefing or answer says it read: botd's own lines, shown as they are. */
export interface Coverage {
  /** "Covers your Microsoft 365 inbox from … to … (zone): N messages." */
  line: string;
  /** More messages were in the window than were read. */
  truncated: string | null;
  /** Items left out of a long briefing. */
  notShown: string | null;
  /** Nothing new in the window. */
  empty: boolean;
}

const TITLE = /^\*\*(Daily Briefing · [^*\n]{1,40})\*\*$/;
const COVERS = /^Covers your Microsoft 365 inbox from [^\n]{1,200}: \d+ messages?\.$/;
const TRUNCATED = /^Only the first \d+ messages? were read[,:] [^\n]{1,200}\.$/;
const NOT_SHOWN = /^\d+ messages? more not shown here: too long for one message\.$/;

/**
 * Reads the coverage of one of botd's briefings or answers. Only its fixed paragraphs count:
 * quoted subjects can't start a paragraph, and the text must end with botd's footer.
 */
export function readCoverage(text: string): { title: string | null; coverage: Coverage } | null {
  if (!text.endsWith(`\n\n---\n${BRIEFING_FOOTER}`)) return null;
  const paras = text.slice(0, -(BRIEFING_FOOTER.length + 6)).split("\n\n");
  const title = TITLE.exec(paras[0] ?? "")?.[1] ?? null;
  const at = paras.slice(0, 3).findIndex((p) => COVERS.test(p.split("\n")[0]));
  if (at < 0) return null;
  const [line, second] = paras[at].split("\n");
  return {
    title,
    coverage: {
      line,
      truncated: second && TRUNCATED.test(second) ? second : null,
      notShown: paras.find((p) => NOT_SHOWN.test(p)) ?? null,
      empty: paras.includes("No new messages."),
    },
  };
}

/** botd's source links become a marker; the citation's own control opens it, after botd resolves its `ref`. */
export function briefingBody(text: string): string {
  return text.replace(/\[Open in Outlook\]\([^)\s]{1,2048}\) \[(c\d{1,4})\]/g, "Source [$1]");
}

/** `no_tab`: the browser wouldn't open a tab (pop-ups blocked), so botd wasn't asked. */
export type CitationStatus = "idle" | "opening" | "opened" | "unavailable" | "blocked" | "no_tab" | "failed";

export interface CitationView {
  id: string;
  label: string;
  /** botd could link this message when it wrote the briefing. */
  available: boolean;
  status: CitationStatus;
}

export interface BriefingEntry {
  id: string;
  role: Message["role"];
  kind: "briefing" | "answer" | "message";
  /** "Daily Briefing · Mon 21 Dec 2026", for a briefing. */
  title: string | null;
  /** Markdown, with botd's links replaced by markers. */
  text: string;
  state: Message["state"];
  createdAt: number;
  coverage: Coverage | null;
  citations: readonly CitationView[];
}

/** The person's private briefing thread (ADR 0385), if the mirror has it. */
export function briefingThreadId(state: MirrorState): string | null {
  for (const t of state.threads.values()) if (t.botId === BRIEFING_BOT && !t.shared) return t.id;
  return null;
}

// ---- The controller ----

/** `limited`: the person's routes answered but the mirror has no flag (versions differ, or it can't load), so only stopping works. */
export type BriefingStatus = "signed_out" | "locked" | "loading" | "error" | "off" | "unavailable" | "limited" | "ready";
export type BriefingAction = "connect" | "schedule" | "pause" | "resume" | "disconnect" | "remove";
export type SetupStep = "connect" | "schedule" | "done";

export type BriefingNotice =
  | { kind: "connect_opened" }
  | { kind: "connected" }
  | { kind: "link_expired" }
  | { kind: "open_failed" }
  | { kind: "saved" }
  | { kind: "paused" }
  | { kind: "resumed" }
  | { kind: "disconnected"; wasConnected: boolean }
  | { kind: "removed" }
  | { kind: "invalid_schedule" }
  | { kind: "no_routine" }
  | { kind: "not_connected" }
  | { kind: "revoked" }
  | { kind: "unreadable" }
  | { kind: "source_unavailable" }
  | { kind: "busy" }
  | { kind: "off" }
  | { kind: "forbidden" }
  | { kind: "update_required" }
  | { kind: "signed_out" }
  | { kind: "failed" };

export interface BriefingSnapshot {
  view: MirrorView;
  /** Changes on every sign-in, sign-out, switch and lock: anything a screen holds for the old value is void. */
  session: number;
  status: BriefingStatus;
  /** `daily_briefing_v1` for this person's cohort; null until the mirror holds capabilities. */
  flag: boolean | null;
  source: SourceView | null;
  routine: RoutineView | null;
  /** The last 14 occurrences, newest first. */
  runs: readonly RunView[];
  /** The newest occurrence that started or ended. */
  lastRun: RunView | null;
  step: SetupStep;
  /** A consent link is open in the browser; the source is checked until it connects or the link expires. */
  connecting: { expiresAt: number } | null;
  busy: BriefingAction | null;
  /** Connect, schedule and resume: only while live, with the flag on and versions matching. */
  canStart: boolean;
  /**
   * Pause, disconnect and turning it off: whenever signed in and unlocked, flag on, off or
   * unknown, and even when one read failed: each still needs its own resource loaded.
   */
  canStop: boolean;
  threadId: string | null;
  /** The briefing thread, newest first. */
  entries: readonly BriefingEntry[];
  /** The newest briefing's coverage. */
  coverage: Coverage | null;
  notice: BriefingNotice | null;
}

export type ActionResult = "ok" | "refused" | "failed" | "superseded";

export interface DailyBriefingOptions {
  now?: () => number;
  /** How often to look for the source while a consent link is open. */
  pollMs?: number;
  /** The longest the source and Routine go unread while signed in, so runs and changes from elsewhere show. */
  refreshMs?: number;
  /** The soonest a refresh comes after the last read, however close the next run is. */
  minRefreshMs?: number;
}

export const POLL_MS = 3_000;
export const REFRESH_MS = 5 * 60_000;
export const MIN_REFRESH_MS = 30_000;
/** How long after a run is due, or its retry, to look at how it went. */
export const RUN_SLACK_MS = 5_000;

/**
 * How long until the source and Routine are read again: `refreshMs` at most; just after the next
 * run or retry is due when that's sooner; `minRefreshMs` while one is running or overdue. Never
 * sooner than `minRefreshMs`. A run that fails without posting shows this way too.
 */
export function refreshDelay(now: number, routine: RoutineView | null, runs: readonly RunView[], refreshMs = REFRESH_MS, minRefreshMs = MIN_REFRESH_MS): number {
  const floor = Math.min(minRefreshMs, refreshMs);
  let delay = refreshMs;
  const at = (t: number | null) => {
    if (t !== null) delay = Math.min(delay, Math.max(t - now, floor));
  };
  if (routine && !routine.paused) at((routine.next?.dueAt ?? Infinity) + RUN_SLACK_MS);
  for (const r of runs) {
    if (r.state === "running" || (r.state === "scheduled" && r.dueAt <= now)) at(now);
    else if (r.state === "retry_scheduled") at(r.nextAttemptAt === null ? null : r.nextAttemptAt + RUN_SLACK_MS);
  }
  return delay;
}

type Sent = BriefingAnswer | "failed" | "superseded";

const code = (body: unknown): string | null => str(obj(body)?.code, 64);

export class DailyBriefing {
  private readonly listeners = new Set<(s: BriefingSnapshot) => void>();
  private readonly now: () => number;
  private readonly pollMs: number;
  private readonly refreshMs: number;
  private readonly minRefreshMs: number;
  private readonly off: () => void;
  private generation: number;
  private flag: boolean | null = null;
  private source: SourceView | null = null;
  private routine: RoutineView | null = null;
  private runs: RunView[] = [];
  /** The first read of this session has started. */
  private started = false;
  private loaded = { sources: false, routine: false };
  private loadFailed = false;
  /** Bumped when a write to each starts and again when it ends, so no read that overlapped it can undo it. */
  private writes = { sources: 0, routine: 0 };
  /** Bumped when a connect in flight may no longer open its consent page (the flag turned off). */
  private attempt = 0;
  /** The newest briefing-Bot message seen in the thread; a new one means a run finished. */
  private lastPost: string | null | undefined = undefined;
  private busy: BriefingAction | null = null;
  private connecting: { expiresAt: number } | null = null;
  private pollTimer: ReturnType<typeof setTimeout> | null = null;
  private refreshTimer: ReturnType<typeof setTimeout> | null = null;
  private notice: BriefingNotice | null = null;
  private readonly links = new Map<string, CitationStatus>();
  private disposed = false;
  private snap: BriefingSnapshot;

  constructor(
    private readonly sync: MirrorSync,
    private readonly transport: BriefingTransport,
    opts: DailyBriefingOptions = {},
  ) {
    this.now = opts.now ?? Date.now;
    this.pollMs = opts.pollMs ?? POLL_MS;
    this.refreshMs = opts.refreshMs ?? REFRESH_MS;
    this.minRefreshMs = opts.minRefreshMs ?? MIN_REFRESH_MS;
    this.generation = sync.generation;
    this.snap = this.build();
    this.off = sync.subscribe(() => this.follow());
    this.follow();
  }

  get snapshot(): BriefingSnapshot {
    return this.snap;
  }

  subscribe = (fn: (s: BriefingSnapshot) => void): (() => void) => {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  };

  /** Reads the source and the Routine again. */
  async reload(): Promise<void> {
    const gen = this.generation;
    if (!this.signedIn()) return;
    this.loadFailed = false;
    this.emit();
    await Promise.all([this.loadSources(gen), this.loadRoutine(gen)]);
  }

  /**
   * Starts connecting the inbox: botd makes a one-use consent link, which opens in the browser.
   * The source is checked every few seconds until it's connected, the link expires or the
   * person cancels; botd's callback page shows the outcome in the browser.
   */
  async connect(): Promise<ActionResult> {
    const s = this.build();
    if (!s.canStart || !s.source?.available || s.source.connected || s.connecting) return "refused";
    const slot = this.transport.reserve();
    if (!slot) return this.done({ kind: "open_failed" }, "failed");
    const attempt = ++this.attempt;
    const gen = this.begin("connect", "sources");
    const allowed = () => this.current(gen) && attempt === this.attempt && this.flag === true;
    const a = await this.send({ call: "connect" }, gen, "sources");
    if (a === "superseded" || !allowed()) {
      slot.release();
      return "superseded";
    }
    this.busy = null;
    const o = a === "failed" || a.status !== 200 ? null : obj(a.body);
    const url = safeConsentLink(o?.authorizeUrl);
    const expiresAt = num(o?.expiresAt);
    if (!url || expiresAt === null) {
      slot.release();
      return this.fail(o ? "failed" : (a as BriefingAnswer | "failed"), gen);
    }
    if (!(await slot.show(url))) {
      slot.release();
      if (!allowed()) return "superseded";
      return this.done({ kind: "open_failed" }, "failed");
    }
    if (!allowed()) return "superseded";
    this.connecting = { expiresAt };
    this.notice = { kind: "connect_opened" };
    this.schedulePoll(gen);
    this.emit();
    return "ok";
  }

  /** Looks for the source now, while a consent link is open (the browser said it's done). */
  checkConnection(): void {
    if (!this.connecting) return;
    this.clearPoll();
    void this.poll(this.generation);
  }

  /** Stops waiting for a consent link. botd lets the link expire; a newer one replaces it. */
  cancelConnect(): void {
    if (!this.connecting) return;
    this.connecting = null;
    this.clearPoll();
    this.notice = null;
    this.emit();
  }

  /** Sets when the briefing comes, in an IANA time zone. Needs the flag. */
  async schedule(time: string, timezone: string): Promise<ActionResult> {
    if (!LOCAL_TIME.test(time) || !validTimeZone(timezone)) {
      this.notice = { kind: "invalid_schedule" };
      this.emit();
      return "refused";
    }
    if (!this.build().canStart) return "refused";
    return this.routineWrite("schedule", { call: "setRoutine", time, timezone }, { kind: "saved" });
  }

  /** No briefing comes until resumed. Works whatever the flag says. */
  pause(): Promise<ActionResult> {
    const s = this.build();
    if (!s.canStop || !s.routine || s.routine.paused) return Promise.resolve("refused");
    return this.routineWrite("pause", { call: "pause" }, { kind: "paused" });
  }

  /** Briefings come again from the next one due. Needs the flag. */
  resume(): Promise<ActionResult> {
    const s = this.build();
    if (!s.canStart || !s.routine?.paused) return Promise.resolve("refused");
    return this.routineWrite("resume", { call: "resume" }, { kind: "resumed" });
  }

  /** Turns the Daily Briefing off: the Routine goes; past briefings stay in the thread. */
  async removeRoutine(): Promise<ActionResult> {
    const s = this.build();
    if (!s.canStop || !s.routine) return "refused";
    const gen = this.begin("remove", "routine");
    const a = await this.send({ call: "removeRoutine" }, gen, "routine");
    if (a === "superseded") return a;
    this.busy = null;
    if (a === "failed" || a.status !== 200) return this.fail(a, gen);
    this.routine = null;
    void this.loadRoutine(gen);
    return this.done({ kind: "removed" }, "ok");
  }

  /**
   * Disconnects the inbox: botd deletes its tokens and any consent in progress at once, so it
   * can't read the inbox again. The links this window resolved are forgotten too.
   */
  async disconnect(): Promise<ActionResult> {
    const s = this.build();
    if (!s.canStop || (!s.source?.connected && !s.connecting)) return "refused";
    this.connecting = null;
    this.clearPoll();
    const gen = this.begin("disconnect", "sources");
    const a = await this.send({ call: "disconnect" }, gen, "sources");
    if (a === "superseded") return a;
    this.busy = null;
    if (a === "failed" || a.status !== 200) return this.fail(a, gen);
    const wasConnected = obj(a.body)?.disconnected === true;
    if (this.source) this.source = { ...this.source, connected: false, username: null, connectedAt: null, refreshedAt: null };
    this.links.clear();
    void this.loadSources(gen);
    void this.loadRoutine(gen);
    return this.done({ kind: "disconnected", wasConnected }, "ok");
  }

  /**
   * Opens one cited message: botd resolves its `ref` with the person's own access, and only a
   * link to Outlook on the web opens, outside the app. Nothing else in a briefing is followed.
   */
  async openSource(messageId: string, citationId: string): Promise<CitationStatus | "refused" | "superseded"> {
    const s = this.build();
    const threadId = s.threadId;
    const message = threadId ? threadMessages(this.sync.state, threadId).find((m) => m.id === messageId) : undefined;
    const cited = message?.botId === BRIEFING_BOT ? message.citations?.find((c) => c.id === citationId) : undefined;
    const key = `${messageId}\n${citationId}`;
    if (s.status !== "ready" || !cited || this.links.get(key) === "opening") return "refused";
    if (cited.state !== "available") return this.linked(key, "unavailable");
    const slot = this.transport.reserve();
    if (!slot) return this.linked(key, "no_tab");
    const gen = this.generation;
    // Turning the flag off, disconnecting or a new session forgets the links, and with them this one.
    const allowed = () => this.current(gen) && this.links.get(key) === "opening" && this.build().status === "ready";
    this.links.set(key, "opening");
    this.emit();
    const a = await this.send({ call: "message", ref: cited.ref }, gen);
    if (a === "superseded" || !allowed()) {
      slot.release();
      return "superseded";
    }
    if (a === "failed" || a.status !== 200) {
      slot.release();
      this.links.set(key, "failed");
      this.fail(a, gen);
      return "failed";
    }
    const o = obj(a.body);
    const link = o?.ref === cited.ref && o.state === "available" ? safeSourceLink(o.link) : null;
    if (!link) {
      slot.release();
      return this.linked(key, o?.ref !== cited.ref ? "failed" : o.state !== "available" ? "unavailable" : "blocked");
    }
    const opened = await slot.show(link);
    if (!opened) slot.release();
    if (!this.current(gen)) return "superseded";
    return this.linked(key, opened ? "opened" : "failed");
  }

  dismissNotice(): void {
    if (!this.notice) return;
    this.notice = null;
    this.emit();
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.off();
    this.clearPoll();
    this.clearRefresh();
    this.listeners.clear();
  }

  // ---- Internals ----

  private signedIn(): boolean {
    const v = this.sync.view.status;
    return v !== "signed_out" && v !== "locked";
  }

  private current(gen: number): boolean {
    return !this.disposed && gen === this.generation && this.sync.generation === gen;
  }

  /**
   * Follows the mirror: a new session clears everything. The person's own routes are read once
   * the mirror has a session, whether or not its snapshot loads, so stopping works even when
   * versions differ. The flag turning on or off, or a new post from the briefing Bot, rereads.
   */
  private follow(): void {
    if (this.disposed) return;
    if (this.sync.generation !== this.generation) {
      this.generation = this.sync.generation;
      this.flag = null;
      this.source = null;
      this.routine = null;
      this.runs = [];
      this.started = false;
      this.loaded = { sources: false, routine: false };
      this.loadFailed = false;
      this.lastPost = undefined;
      this.busy = null;
      this.connecting = null;
      this.clearPoll();
      this.clearRefresh();
      this.notice = null;
      this.links.clear();
    }
    const caps = this.sync.state.capabilities;
    const flag = caps ? workflowEnabled(this.sync.state, DAILY_BRIEFING) : null;
    const changed = flag !== null && flag !== this.flag;
    const first = this.flag === null && flag !== null;
    if (flag !== null) this.flag = flag;
    if (changed && !first && !flag) {
      // Turned off: nothing new may start here. What's connected can still be stopped.
      this.attempt++;
      this.connecting = null;
      this.clearPoll();
      this.links.clear();
      if (this.busy === "connect" || this.busy === "schedule" || this.busy === "resume") this.busy = null;
    }
    const post = this.newestPost();
    const posted = this.lastPost !== undefined && post !== this.lastPost;
    this.lastPost = post;
    this.emit();
    if (!this.signedIn() || this.sync.view.status === "idle") return;
    if (!this.started || (changed && !first) || (first && this.loadFailed)) {
      this.started = true;
      void this.reload();
    } else if (posted) void this.loadRoutine(this.generation);
  }

  private newestPost(): string | null {
    const threadId = briefingThreadId(this.sync.state);
    if (!threadId) return null;
    const list = threadMessages(this.sync.state, threadId);
    for (let i = list.length - 1; i >= 0; i--) if (list[i].role === "bot" && list[i].botId === BRIEFING_BOT) return list[i].id;
    return null;
  }

  private begin(action: BriefingAction, what: "sources" | "routine"): number {
    this.busy = action;
    this.notice = null;
    this.writes[what]++;
    this.emit();
    return this.generation;
  }

  /** `write` names what a write changes: its end, like its start, voids the reads in flight. */
  private async send(request: BriefingRequest, gen: number, write?: "sources" | "routine"): Promise<Sent> {
    let a: BriefingAnswer;
    try {
      a = await this.transport.send(request);
    } catch {
      return this.current(gen) ? "failed" : "superseded";
    } finally {
      if (write) this.writes[write]++;
    }
    return this.current(gen) ? a : "superseded";
  }

  private async routineWrite(action: BriefingAction, request: BriefingRequest, ok: BriefingNotice): Promise<ActionResult> {
    const gen = this.begin(action, "routine");
    const a = await this.send(request, gen, "routine");
    if (a === "superseded") return a;
    this.busy = null;
    if (a === "failed" || a.status !== 200) return this.fail(a, gen);
    const r = decodeRoutine(a.body);
    if (r) this.takeRoutine(r);
    else void this.loadRoutine(gen);
    return this.done(ok, "ok");
  }

  private async loadSources(gen: number): Promise<void> {
    const w = this.writes.sources;
    const a = await this.send({ call: "sources" }, gen);
    if (a === "superseded" || w !== this.writes.sources) return;
    const s = a !== "failed" && a.status === 200 ? decodeSources(a.body) : null;
    if (!s) return this.loadError(a);
    this.source = s;
    this.loaded.sources = true;
    if (this.connecting && s.connected) {
      this.connecting = null;
      this.clearPoll();
      this.notice = { kind: "connected" };
    }
    this.emit();
  }

  private async loadRoutine(gen: number): Promise<void> {
    const w = this.writes.routine;
    const a = await this.send({ call: "routine" }, gen);
    if (a === "superseded" || w !== this.writes.routine) return;
    const r = a !== "failed" && a.status === 200 ? decodeRoutine(a.body) : null;
    if (!r) {
      this.scheduleRefresh();
      return this.loadError(a);
    }
    this.takeRoutine(r);
    this.emit();
  }

  private takeRoutine(r: { routine: RoutineView | null; runs: RunView[] }): void {
    this.routine = r.routine;
    this.runs = r.runs;
    this.loaded.routine = true;
    this.scheduleRefresh();
  }

  /**
   * Rereads the source and the Routine before long: at the latest after `refreshMs`, sooner just
   * after the next run is due or a retry comes, and soon while one is running. A run that fails
   * without posting shows this way too.
   */
  private scheduleRefresh(): void {
    this.clearRefresh();
    if (this.disposed || !this.signedIn()) return;
    const gen = this.generation;
    const delay = refreshDelay(this.now(), this.routine, this.runs, this.refreshMs, this.minRefreshMs);
    this.refreshTimer = setTimeout(() => {
      this.refreshTimer = null;
      if (this.current(gen) && this.signedIn()) void this.reload();
    }, delay);
  }

  private clearRefresh(): void {
    if (this.refreshTimer) clearTimeout(this.refreshTimer);
    this.refreshTimer = null;
  }

  private loadError(a: BriefingAnswer | "failed"): void {
    if (a !== "failed" && (a.status === 401 || a.status === 426)) {
      this.fail(a, this.generation);
      return;
    }
    this.loadFailed = true;
    this.emit();
  }

  private schedulePoll(gen: number): void {
    this.clearPoll();
    this.pollTimer = setTimeout(() => {
      this.pollTimer = null;
      void this.poll(gen);
    }, this.pollMs);
  }

  private async poll(gen: number): Promise<void> {
    if (!this.current(gen) || !this.connecting) return;
    if (this.now() >= this.connecting.expiresAt) {
      this.connecting = null;
      this.notice = { kind: "link_expired" };
      this.emit();
      return;
    }
    await this.loadSources(gen);
    if (this.current(gen) && this.connecting && !this.pollTimer) this.schedulePoll(gen);
  }

  private clearPoll(): void {
    if (this.pollTimer) clearTimeout(this.pollTimer);
    this.pollTimer = null;
  }

  private linked(key: string, status: CitationStatus): CitationStatus {
    this.links.set(key, status);
    this.emit();
    return status;
  }

  private done(notice: BriefingNotice, result: ActionResult): ActionResult {
    this.notice = notice;
    this.emit();
    return result;
  }

  /** Maps a refusal to a notice, and does what it asks: shut the version gate, recheck the flag, reread. */
  private fail(a: BriefingAnswer | "failed", gen: number): ActionResult {
    if (!this.current(gen)) return "superseded";
    if (a === "failed") return this.done({ kind: "failed" }, "failed");
    const c = code(a.body);
    switch (a.status) {
      case 401:
        return this.done({ kind: "signed_out" }, "failed");
      case 426:
        this.sync.shutVersionGate(obj(a.body) ? (a.body as UpdateRequired) : null);
        return this.done({ kind: "update_required" }, "failed");
      case 400:
        return this.done({ kind: "invalid_schedule" }, "failed");
      case 403:
        if (c === "workflow_disabled") {
          void this.sync.refreshCapabilities();
          return this.done({ kind: "off" }, "failed");
        }
        return this.done({ kind: "forbidden" }, "failed");
      case 404:
        if (c === "routine_not_found") {
          void this.loadRoutine(gen);
          return this.done({ kind: "no_routine" }, "failed");
        }
        if (c === "source_not_connected") {
          void this.loadSources(gen);
          return this.done({ kind: "not_connected" }, "failed");
        }
        return this.done({ kind: "failed" }, "failed");
      case 409:
        void this.loadSources(gen);
        if (c === "source_revoked") return this.done({ kind: "revoked" }, "failed");
        if (c === "source_unreadable") return this.done({ kind: "unreadable" }, "failed");
        return this.done({ kind: "failed" }, "failed");
      case 503:
        if (c === "source_unavailable") return this.done({ kind: "source_unavailable" }, "failed");
        return this.done({ kind: "busy" }, "failed");
      default:
        return this.done({ kind: "failed" }, "failed");
    }
  }

  private emit(): void {
    if (this.disposed) return;
    this.snap = this.build();
    for (const fn of [...this.listeners]) fn(this.snap);
  }

  private build(): BriefingSnapshot {
    const view = this.sync.view;
    const state = this.sync.state;
    const signedIn = view.status !== "signed_out" && view.status !== "locked";
    let status: BriefingStatus;
    if (view.status === "signed_out") status = "signed_out";
    else if (view.status === "locked") status = "locked";
    else if (this.flag === false) status = "off";
    else if (this.loadFailed && !(this.loaded.sources && this.loaded.routine)) status = "error";
    else if (!this.loaded.sources || !this.loaded.routine) status = "loading";
    else if (this.flag === null) status = view.status === "idle" || view.status === "snapshotting" ? "loading" : "limited";
    else if (!this.source?.available) status = "unavailable";
    else status = "ready";
    const show = status === "ready";
    const threadId = show ? briefingThreadId(state) : null;
    const entries = threadId ? this.entriesOf(state, threadId) : [];
    const source = signedIn ? this.source : null;
    const routine = signedIn ? this.routine : null;
    const step: SetupStep = !source?.connected ? "connect" : !routine ? "schedule" : "done";
    return {
      view,
      session: this.generation,
      status,
      flag: this.flag,
      source,
      routine,
      runs: signedIn ? this.runs : [],
      lastRun: signedIn ? (this.runs.find((r) => r.state !== "scheduled") ?? null) : null,
      step,
      connecting: show ? this.connecting : null,
      busy: this.busy,
      canStart: show && view.canAct && !view.updateRequired && this.busy === null,
      canStop: signedIn && this.busy === null && status !== "loading",
      threadId,
      entries,
      coverage: entries.find((e) => e.kind === "briefing")?.coverage ?? null,
      notice: signedIn ? this.notice : null,
    };
  }

  private entriesOf(state: MirrorState, threadId: string): BriefingEntry[] {
    const out: BriefingEntry[] = [];
    for (const m of threadMessages(state, threadId)) {
      const fromBot = m.role === "bot" && m.botId === BRIEFING_BOT;
      const read = fromBot ? readCoverage(m.text) : null;
      out.push({
        id: m.id,
        role: m.role,
        kind: read ? (read.title ? "briefing" : "answer") : "message",
        title: read?.title ?? null,
        text: fromBot ? briefingBody(m.text) : m.text,
        state: m.state,
        createdAt: m.createdAt,
        coverage: read?.coverage ?? null,
        citations: fromBot
          ? (m.citations ?? []).map((c) => ({ id: c.id, label: c.label, available: c.state === "available", status: this.links.get(`${m.id}\n${c.id}`) ?? "idle" }))
          : [],
      });
    }
    return out.reverse();
  }
}
