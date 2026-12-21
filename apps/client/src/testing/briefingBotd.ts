// A stand-in botd for the Daily Briefing tests (ADR 0390): the `daily_briefing_v1` flag in the
// mirror's capabilities, the person's Microsoft 365 source (R12) and Routine (R13) on their own
// routes, with R12/R13's refusals, and the private briefing thread (R14) in the snapshot and on
// the stream. It answers each window on either transport the same way.
import { BRIEFING_BOT, BRIEFING_FOOTER } from "../protocol/briefing";
import type { Message } from "../protocol/schema";
import { settle, type Answer, type Line, type Req, type Rig } from "./mirrorRigs";

type Json = Record<string, unknown>;

export const T0 = 1797724900000;
export const EPOCH = "ep_1";
export const THREAD = "th_brief";
export const CONSENT = "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?client_id=app&state=s1";
export const outlook = (id: string) => `https://outlook.office.com/mail/deeplink/read/${id}`;
const cursorAt = (seq: number) => `c_${EPOCH}_${seq}`;

function wire(records: Json[]): Uint8Array {
  return new TextEncoder().encode(records.map((r) => `event: ${r.event}\n${r.id ? `id: ${r.id}\n` : ""}data: ${JSON.stringify(r.data)}\n\n`).join(""));
}

export interface Item {
  subject: string;
  /** The exact Outlook link botd stored, or null when it had none. */
  link: string | null;
  ref?: string;
}

/** A briefing as R14's compose.rs writes it, and its citations. */
export function briefingText(opts: { date?: string; items?: Item[]; truncated?: boolean; notShown?: number; zone?: string }): { text: string; citations: NonNullable<Message["citations"]> } {
  const items = opts.items ?? [];
  const zone = opts.zone ?? "Europe/London";
  let text = `**Daily Briefing · ${opts.date ?? "Mon 21 Dec 2026"}**\n\nCovers your Microsoft 365 inbox from Sun 20 Dec 07:30 to Mon 21 Dec 07:30 (${zone}): ${items.length + (opts.notShown ?? 0)} messages.`;
  if (opts.truncated) text += `\nOnly the first ${items.length} messages were read: messages received after Sun 20 Dec 09:10 aren't in this briefing.`;
  if (!items.length && !opts.notShown) text += "\n\nNo new messages.";
  items.forEach((it, i) => {
    const n = i + 1;
    text += `\n\n${n}. **"${it.subject}"** · "Ana" · Sun 20 Dec 08:0${n}`;
    text += it.link ? `\n   [Open in Outlook](${it.link}) [c${n}]` : `\n   Original unavailable [c${n}]`;
  });
  if (opts.notShown) text += `\n\n${opts.notShown} messages more not shown here: too long for one message.`;
  text += `\n\n---\n${BRIEFING_FOOTER}`;
  const citations = items.map((it, i) => ({ id: `c${i + 1}`, label: it.subject, ref: it.ref ?? `ref_${i + 1}`, state: it.link ? ("available" as const) : ("unavailable" as const) }));
  return { text, citations };
}

interface Window {
  rig: Rig;
  line: Line | null;
}

export interface Account {
  username: string;
  connectedAt: number;
  refreshedAt: number;
}

export interface Routine {
  time: string;
  timezone: string;
  pausedAt: number | null;
}

export class BriefingBotd {
  seq = 100;
  now = T0;
  flag = true;
  capRevision = 1;
  /** Whose snapshot this is; a test switching accounts changes it, and the source and Routine with it. */
  accountId = "acct_ana";
  /** This Server reads Microsoft 365 inboxes (R12's app registration). */
  available = true;
  account: Account | null = null;
  routine: Routine | null = null;
  occurrences: Json[] = [];
  readonly messages: Message[] = [];
  /** What `GET /api/sources/m365/messages/{ref}` answers for each ref. */
  readonly sources = new Map<string, { state: "available" | "unavailable"; link: string | null }>();
  consents = 0;
  disconnects = 0;
  readonly log: Json[] = [];
  readonly windows = new Map<string, Window>();
  /** Answers a request before the store does, when it returns one. */
  override: ((window: string, req: Req) => Answer | Promise<Answer> | undefined) | null = null;

  attach(name: string, rig: Rig): Rig {
    this.windows.set(name, { rig, line: null });
    rig.handle(async (req) => (await this.override?.(name, req)) ?? this.route(name, req));
    return rig;
  }

  async commit(changes: Json[]): Promise<void> {
    this.seq++;
    const record = { event: "commit", id: cursorAt(this.seq), data: { epoch: EPOCH, seq: String(this.seq), prev: String(this.seq - 1), at: this.now, changes } };
    this.log.push(record);
    for (const w of this.windows.values()) if (w.line && !w.line.closed) w.line.push(wire([record]));
    await settle();
  }

  capabilities(): Json {
    return { revision: String(this.capRevision), workflows: [{ id: "daily_briefing_v1", revision: String(this.capRevision), cohort: "beta", enabled: this.flag }] };
  }

  /** An admin turns the flag on or off for this person's cohort. */
  async setFlag(on: boolean): Promise<void> {
    this.flag = on;
    this.capRevision++;
    await this.commit([{ kind: "capabilities.changed", capabilities: this.capabilities() }]);
  }

  /** The briefing Bot writes into the thread. */
  async post(id: string, text: string, citations?: Message["citations"], role: Message["role"] = "bot"): Promise<Message> {
    const m = this.message(id, text, citations, role);
    this.messages.push(m);
    await this.commit([{ kind: "message.created", message: m }]);
    return m;
  }

  message(id: string, text: string, citations?: Message["citations"], role: Message["role"] = "bot"): Message {
    const seq = this.messages.length + 1;
    return { id, threadId: THREAD, botId: BRIEFING_BOT, seq: String(seq), rev: "1", role, state: "final", text, ...(citations ? { citations } : {}), createdAt: T0 + seq * 60_000 } as Message;
  }

  /** The person finished consent in the browser: botd's callback stored the account. */
  consentDone(username = "ana@contoso.example"): void {
    this.account = { username, connectedAt: this.now, refreshedAt: this.now };
  }

  snapshot(): Json {
    return {
      protocolVersion: "1.0",
      scope: { serverId: "srv_rig", accountId: this.accountId },
      epoch: EPOCH,
      head: String(this.seq),
      cursor: cursorAt(this.seq),
      generatedAt: this.now,
      capabilities: this.capabilities(),
      bots: [{ id: BRIEFING_BOT, name: "Daily Briefing", rev: "1" }],
      arrangement: { rev: "1", order: [BRIEFING_BOT], pins: [] },
      threads: [{ id: THREAD, botId: BRIEFING_BOT, title: "Daily Briefing", rev: "1", shared: false, createdAt: T0 - 100_000 }],
      messages: this.messages,
      history: [],
      drafts: [],
      readMarkers: [],
      unread: { total: 0, threads: [], bots: [] },
      runs: [],
      steps: [],
      replies: [],
      cards: [],
    };
  }

  routineView(): Json {
    const r = this.routine;
    const next = r && !r.pausedAt ? { localDate: "2026-12-22", dueAt: T0 + 86_400_000, window: { from: T0, to: T0 + 86_400_000 } } : null;
    return {
      workflow: "daily_briefing_v1",
      routine: r ? { id: "rtn_1", time: r.time, timezone: r.timezone, paused: !!r.pausedAt, pausedAt: r.pausedAt, revision: 1, createdAt: T0, updatedAt: this.now, next } : null,
      occurrences: this.occurrences,
    };
  }

  private refuse(status: number, code: string, error = "Refused."): Answer {
    return { status, body: { code, error } };
  }

  private route(name: string, req: Req): Answer {
    const u = new URL(req.path, "https://botd.example.test");
    const p = u.pathname;
    const m = req.method;
    if (m === "GET" && p === "/api/v1/snapshot") return { status: 200, body: this.snapshot() };
    if (m === "GET" && p === "/api/v1/capabilities") return { status: 200, body: this.capabilities() };
    if (m === "GET" && p === "/api/v1/events") {
      const from = Number(req.cursor?.split("_").at(-1) ?? this.seq);
      setTimeout(() => {
        const w = this.windows.get(name)!;
        w.line = w.rig.lines.at(-1) ?? null;
        const replay = this.log.filter((r) => Number((r.data as Json).seq) > from);
        w.line?.push(wire([...replay, { event: "caught_up", data: { epoch: EPOCH, seq: String(this.seq) } }]));
      }, 0);
      return "stream";
    }
    if (m === "GET" && p === "/api/sources") {
      const a = this.account;
      return {
        status: 200,
        body: {
          sources: [
            {
              provider: "m365",
              available: this.available,
              workflow: "daily_briefing_v1",
              requestedScopes: ["Mail.Read"],
              account: a ? { id: "src_1", tenant: "contoso", username: a.username, scopes: ["Mail.Read"], connectedAt: a.connectedAt, refreshedAt: a.refreshedAt } : null,
            },
          ],
        },
      };
    }
    if (m === "POST" && p === "/api/sources/m365/connect") {
      if (!this.flag) return this.refuse(403, "workflow_disabled", "The Daily Briefing isn't on for you.");
      if (!this.available) return this.refuse(503, "source_unavailable", "This Server can't read Microsoft 365 yet.");
      this.consents++;
      return { status: 200, body: { authorizeUrl: CONSENT, expiresAt: this.now + 600_000 } };
    }
    if (m === "DELETE" && p === "/api/sources/m365") {
      this.disconnects++;
      const was = !!this.account;
      this.account = null;
      return { status: 200, body: { disconnected: was } };
    }
    let mm: RegExpMatchArray | null;
    if (m === "GET" && (mm = p.match(/^\/api\/sources\/m365\/messages\/([^/]+)$/))) {
      if (!this.account) return this.refuse(404, "source_not_connected", "Connect your inbox first.");
      const s = this.sources.get(mm[1]) ?? { state: "unavailable", link: null };
      return { status: 200, body: { ref: mm[1], state: s.state, link: s.link, ...(s.link ? { message: { subject: "x" } } : {}) } };
    }
    if (p === "/api/briefing/routine") {
      if (m === "GET") return { status: 200, body: this.routineView() };
      if (m === "PUT") {
        if (!this.flag) return this.refuse(403, "workflow_disabled");
        const b = req.body as Json;
        if (typeof b?.time !== "string" || !/^([01]\d|2[0-3]):[0-5]\d$/.test(b.time)) return this.refuse(400, "invalid_request", "time must be HH:MM, 24-hour");
        if (typeof b.timezone !== "string" || !b.timezone) return this.refuse(400, "invalid_request");
        this.routine = { time: b.time, timezone: b.timezone, pausedAt: this.routine?.pausedAt ?? null };
        return { status: 200, body: { ...this.routineView(), changed: true } };
      }
      if (m === "DELETE") {
        const was = !!this.routine;
        this.routine = null;
        return { status: 200, body: { removed: was } };
      }
    }
    if (m === "POST" && p === "/api/briefing/routine/pause") {
      if (!this.routine) return this.refuse(404, "routine_not_found");
      this.routine = { ...this.routine, pausedAt: this.now };
      return { status: 200, body: { ...this.routineView(), changed: true } };
    }
    if (m === "POST" && p === "/api/briefing/routine/resume") {
      if (!this.flag) return this.refuse(403, "workflow_disabled");
      if (!this.routine) return this.refuse(404, "routine_not_found");
      this.routine = { ...this.routine, pausedAt: null };
      return { status: 200, body: { ...this.routineView(), changed: true } };
    }
    throw new Error(`unexpected ${req.method} ${req.path}`);
  }
}
