// The Daily Briefing on Windows and the web (ADR 0390), over both platform transports: the
// `daily_briefing_v1` flag followed live from the mirror, connecting the Microsoft 365 inbox,
// the schedule, pause and resume, disconnecting, the briefing thread's coverage, and source
// links that open only after botd resolves them, and only for Outlook on the web.
import {
  BRIEFING_FOOTER,
  briefingBody,
  DailyBriefing,
  decodeRoutine,
  decodeSources,
  readCoverage,
  refreshDelay,
  safeConsentLink,
  safeSourceLink,
  validTimeZone,
} from "../protocol/briefing";
import { CSRF_HEADER } from "../protocol/browserSession";
import { BriefingBotd, briefingText, CONSENT, outlook, T0 } from "../testing/briefingBotd";
import type { RoutineView, RunView } from "../protocol/briefing";
import { makeRig, MODES, settle, type Answer, type Mode, type Req, type Rig } from "../testing/mirrorRigs";

const immediately = { sleep: async () => {}, random: () => 0.5 };

const rigs: Rig[] = [];
const briefings: DailyBriefing[] = [];
afterEach(() => {
  for (const b of briefings.splice(0)) b.dispose();
  for (const r of rigs.splice(0)) r.dispose();
});

async function windowOn(botd: BriefingBotd, mode: Mode, opts: { pollMs?: number; refreshMs?: number; minRefreshMs?: number } = {}) {
  const rig = await makeRig(mode, { sync: immediately });
  rigs.push(rig);
  botd.attach("w", rig);
  const b = new DailyBriefing(rig.sync, rig.briefing, { now: () => botd.now, pollMs: opts.pollMs ?? 1e9, refreshMs: opts.refreshMs, minRefreshMs: opts.minRefreshMs });
  briefings.push(b);
  rig.sync.start();
  await settle();
  return { rig, b };
}

async function until(check: () => boolean, what: string) {
  for (let i = 0; i < 200; i++) {
    if (check()) return;
    await settle(1);
  }
  throw new Error(`timed out waiting for ${what}`);
}

const calls = (rig: Rig, method: string, path: string) => rig.requests.filter((r) => r.method === method && r.path === path);
const header = (req: Req, name: string) => Object.entries(req.headers ?? {}).find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1];

/** The web: each link went into its own blank tab, cut off from this one, and followed with no referrer. */
function expectCutOffTabs(rig: Rig, urls: string[]) {
  if (rig.mode === "electron") return expect(rig.tabs).toEqual([]);
  expect(rig.tabs.map((t) => ({ url: t.url, target: t.target, opener: t.opener, rel: t.rel, closed: t.closed }))).toEqual(
    urls.map((url) => ({ url, target: "_blank", opener: null, rel: "noopener noreferrer", closed: false })),
  );
}

const UPDATE = { code: "update_required", error: "Update SuperBot.", serverVersion: "1.1", clientVersion: "1.0", direction: "client_older", action: "update_client", readOnlyFormats: [] };

function deferred() {
  let resolve!: (a: Answer) => void;
  const promise = new Promise<Answer>((r) => (resolve = r));
  return { promise, resolve };
}

for (const mode of MODES) {
  describe(`Daily Briefing, ${mode} (ADR 0390)`, () => {
    let botd: BriefingBotd;
    beforeEach(() => {
      botd = new BriefingBotd();
    });

    describe("the flag", () => {
      it("shows setup when on, and hides everything new the moment it turns off, without a reload", async () => {
        const { rig, b } = await windowOn(botd, mode);
        expect(b.snapshot).toMatchObject({ status: "ready", flag: true, step: "connect", canStart: true, canStop: true });
        const reads = calls(rig, "GET", "/api/sources").length;

        await botd.setFlag(false);
        await settle();
        expect(b.snapshot).toMatchObject({ status: "off", flag: false, canStart: false, entries: [], threadId: null });
        expect(calls(rig, "GET", "/api/sources").length).toBe(reads + 1);
        expect(await b.connect()).toBe("refused");
        expect(calls(rig, "POST", "/api/sources/m365/connect")).toHaveLength(0);

        await botd.setFlag(true);
        await settle();
        expect(b.snapshot).toMatchObject({ status: "ready", flag: true, canStart: true });
      });

      it("starts off when the snapshot says so, and appears when an admin turns it on", async () => {
        botd.flag = false;
        const { b } = await windowOn(botd, mode);
        expect(b.snapshot.status).toBe("off");
        await botd.setFlag(true);
        await settle();
        expect(b.snapshot).toMatchObject({ status: "ready", step: "connect" });
      });

      it("rechecks the flag when botd says it's off before the mirror heard", async () => {
        const { rig, b } = await windowOn(botd, mode);
        botd.flag = false;
        botd.capRevision++;
        expect(await b.connect()).toBe("failed");
        expect(b.snapshot.notice).toEqual({ kind: "off" });
        await settle();
        expect(calls(rig, "GET", "/api/v1/capabilities")).toHaveLength(1);
        expect(b.snapshot.status).toBe("off");
        expect(rig.opened).toEqual([]);
      });

      it("says so when this Server can't read Microsoft 365", async () => {
        botd.available = false;
        const { b } = await windowOn(botd, mode);
        expect(b.snapshot).toMatchObject({ status: "unavailable", canStart: false });
        expect(await b.connect()).toBe("refused");
      });
    });

    describe("setup", () => {
      it("opens Microsoft's consent page outside the app and waits until the inbox is connected", async () => {
        const { rig, b } = await windowOn(botd, mode);
        expect(await b.connect()).toBe("ok");
        expect(rig.opened).toEqual([{ url: CONSENT }]);
        expectCutOffTabs(rig, [CONSENT]);
        expect(b.snapshot).toMatchObject({ connecting: { expiresAt: T0 + 600_000 }, notice: { kind: "connect_opened" }, canStart: true });
        expect(await b.connect()).toBe("refused");

        b.checkConnection();
        await settle();
        expect(b.snapshot.connecting).not.toBeNull();

        botd.consentDone();
        b.checkConnection();
        await settle();
        expect(b.snapshot).toMatchObject({ connecting: null, notice: { kind: "connected" }, step: "schedule", source: { connected: true, username: "ana@contoso.example" } });
      });

      it("checks on its own every few seconds", async () => {
        const { b } = await windowOn(botd, mode, { pollMs: 5 });
        await b.connect();
        botd.consentDone();
        await until(() => b.snapshot.source?.connected === true, "the source to connect");
        expect(b.snapshot.notice).toEqual({ kind: "connected" });
      });

      it("stops waiting when the link expires or the person cancels", async () => {
        const { b } = await windowOn(botd, mode);
        await b.connect();
        botd.now += 600_001;
        b.checkConnection();
        await settle();
        expect(b.snapshot).toMatchObject({ connecting: null, notice: { kind: "link_expired" }, step: "connect" });

        await b.connect();
        b.cancelConnect();
        expect(b.snapshot).toMatchObject({ connecting: null, notice: null });
      });

      it("opens only Microsoft's own consent page", async () => {
        const { rig, b } = await windowOn(botd, mode);
        botd.override = (_w, req) =>
          req.path === "/api/sources/m365/connect" ? { status: 200, body: { authorizeUrl: "https://login.evil.example/organizations/oauth2/v2.0/authorize", expiresAt: T0 + 1000 } } : undefined;
        expect(await b.connect()).toBe("failed");
        expect(rig.opened).toEqual([]);
        expect(rig.tabs.every((t) => t.closed)).toBe(true);
        expect(b.snapshot).toMatchObject({ connecting: null, notice: { kind: "failed" } });
      });

      it("takes the tab during the click, and never says it opened when the browser blocks it", async () => {
        const { rig, b } = await windowOn(botd, mode);
        const connecting = b.connect();
        expect(rig.tabs).toHaveLength(mode === "browser" ? 1 : 0);
        expect(await connecting).toBe("ok");

        botd.now += 600_001;
        b.checkConnection();
        await settle();
        rig.popups = "blocked";
        expect(await b.connect()).toBe("failed");
        expect(botd.consents).toBe(1);
        expect(rig.opened).toEqual([{ url: CONSENT }]);
        expect(b.snapshot).toMatchObject({ connecting: null, notice: { kind: "open_failed" }, busy: null, canStart: true });
      });

      if (mode === "browser") {
        it("says it couldn't open when the person closed the tab before botd answered", async () => {
          const { rig, b } = await windowOn(botd, mode);
          const slow = deferred();
          botd.override = (_w, req) => (req.path === "/api/sources/m365/connect" ? slow.promise : undefined);
          const connecting = b.connect();
          await settle();
          rig.tabs[0].close();
          slow.resolve({ status: 200, body: { authorizeUrl: CONSENT, expiresAt: T0 + 600_000 } });
          expect(await connecting).toBe("failed");
          expect(rig.opened).toEqual([]);
          expect(b.snapshot).toMatchObject({ connecting: null, notice: { kind: "open_failed" } });
        });
      }

      it("drops a consent that comes back after the flag turned off", async () => {
        const { rig, b } = await windowOn(botd, mode, { pollMs: 5 });
        const slow = deferred();
        botd.override = (_w, req) => (req.path === "/api/sources/m365/connect" ? slow.promise : undefined);
        const connecting = b.connect();
        await settle();
        await botd.setFlag(false);
        await settle();
        slow.resolve({ status: 200, body: { authorizeUrl: CONSENT, expiresAt: T0 + 600_000 } });
        expect(await connecting).toBe("superseded");
        expect(rig.opened).toEqual([]);
        expect(rig.tabs.every((t) => t.closed)).toBe(true);
        const reads = calls(rig, "GET", "/api/sources").length;
        await settle(20);
        expect(calls(rig, "GET", "/api/sources")).toHaveLength(reads);

        await botd.setFlag(true);
        await settle();
        expect(b.snapshot).toMatchObject({ status: "ready", connecting: null, busy: null, canStart: true });
      });

      it("sets the time and time zone, after checking them", async () => {
        botd.consentDone();
        const { rig, b } = await windowOn(botd, mode);
        expect(b.snapshot.step).toBe("schedule");
        expect(await b.schedule("7:30", "Europe/London")).toBe("refused");
        expect(await b.schedule("07:30", "Mars/Olympus_Mons")).toBe("refused");
        expect(b.snapshot.notice).toEqual({ kind: "invalid_schedule" });
        expect(calls(rig, "PUT", "/api/briefing/routine")).toHaveLength(0);

        expect(await b.schedule("07:30", "Europe/London")).toBe("ok");
        expect(calls(rig, "PUT", "/api/briefing/routine")[0].body).toEqual({ time: "07:30", timezone: "Europe/London" });
        expect(b.snapshot).toMatchObject({ step: "done", notice: { kind: "saved" }, routine: { time: "07:30", timezone: "Europe/London", paused: false, next: { dueAt: T0 + 86_400_000 } } });
      });
    });

    describe("pause, resume and turning it off", () => {
      beforeEach(() => {
        botd.consentDone();
        botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
      });

      it("pauses and resumes", async () => {
        const { b } = await windowOn(botd, mode);
        expect(await b.resume()).toBe("refused");
        expect(await b.pause()).toBe("ok");
        expect(b.snapshot).toMatchObject({ routine: { paused: true, next: null }, notice: { kind: "paused" } });
        expect(await b.pause()).toBe("refused");
        expect(await b.resume()).toBe("ok");
        expect(b.snapshot).toMatchObject({ routine: { paused: false }, notice: { kind: "resumed" } });
      });

      it("still pauses and disconnects with the flag off, but won't resume", async () => {
        const { rig, b } = await windowOn(botd, mode);
        await botd.setFlag(false);
        await settle();
        expect(b.snapshot).toMatchObject({ status: "off", canStop: true, canStart: false });
        expect(await b.pause()).toBe("ok");
        expect(await b.resume()).toBe("refused");
        expect(calls(rig, "POST", "/api/briefing/routine/resume")).toHaveLength(0);
        expect(await b.disconnect()).toBe("ok");
        expect(b.snapshot.source?.connected).toBe(false);
      });

      it("turns it off: the Routine goes and past briefings stay", async () => {
        const { text, citations } = briefingText({ items: [{ subject: "Quarterly plan", link: outlook("m1") }] });
        await botd.post("msg_1", text, citations);
        const { b } = await windowOn(botd, mode);
        expect(await b.removeRoutine()).toBe("ok");
        expect(b.snapshot).toMatchObject({ routine: null, step: "schedule", notice: { kind: "removed" } });
        expect(b.snapshot.entries).toHaveLength(1);
      });

      it("keeps a read that overlapped a write from undoing it", async () => {
        const { b } = await windowOn(botd, mode);
        const before = botd.routineView();
        const pausing = deferred();
        const reading = deferred();
        botd.override = (_w, req) =>
          req.path === "/api/briefing/routine/pause" ? pausing.promise : req.method === "GET" && req.path === "/api/briefing/routine" ? reading.promise : undefined;
        const paused = b.pause();
        await settle();
        const reloading = b.reload();
        await settle();
        botd.routine = { ...botd.routine!, pausedAt: botd.now };
        pausing.resolve({ status: 200, body: { ...botd.routineView(), changed: true } });
        expect(await paused).toBe("ok");
        reading.resolve({ status: 200, body: before });
        await reloading;
        await settle();
        expect(b.snapshot.routine).toMatchObject({ paused: true, next: null });
      });

      it("reads the Routine again when botd says there's none", async () => {
        const { b } = await windowOn(botd, mode);
        botd.routine = null;
        expect(await b.pause()).toBe("failed");
        expect(b.snapshot.notice).toEqual({ kind: "no_routine" });
        await settle();
        expect(b.snapshot.routine).toBeNull();
      });
    });

    describe("disconnect", () => {
      it("revokes the source, forgets resolved links and goes back to step one", async () => {
        botd.consentDone();
        botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
        const { rig, b } = await windowOn(botd, mode);
        expect(b.snapshot.step).toBe("done");
        expect(await b.disconnect()).toBe("ok");
        expect(calls(rig, "DELETE", "/api/sources/m365")).toHaveLength(1);
        expect(b.snapshot).toMatchObject({ step: "connect", source: { connected: false, username: null }, notice: { kind: "disconnected", wasConnected: true } });
        expect(await b.disconnect()).toBe("refused");
      });

      it("ends a consent in progress too", async () => {
        const { b } = await windowOn(botd, mode);
        await b.connect();
        expect(await b.disconnect()).toBe("ok");
        expect(b.snapshot).toMatchObject({ connecting: null, notice: { kind: "disconnected", wasConnected: false } });
        expect(botd.disconnects).toBe(1);
      });

      it("keeps a read that started before it from bringing the source back", async () => {
        botd.consentDone();
        const { b } = await windowOn(botd, mode);
        const slow = deferred();
        let held = false;
        botd.override = (_w, req) => {
          if (held || req.path !== "/api/sources") return undefined;
          held = true;
          return slow.promise;
        };
        const reading = b.reload();
        await settle();
        expect(await b.disconnect()).toBe("ok");
        slow.resolve({ status: 200, body: { sources: [{ provider: "m365", available: true, account: { username: "ana@contoso.example", connectedAt: T0, refreshedAt: T0 } }] } });
        await reading;
        await settle();
        expect(b.snapshot.source?.connected).toBe(false);
      });
    });

    describe("the briefing thread", () => {
      it("shows each briefing's coverage, partial reads and what was left out, newest first", async () => {
        botd.consentDone();
        botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
        botd.occurrences = [
          { id: "occ_2", localDate: "2026-12-21", timezone: "Europe/London", dueAt: T0, window: { from: T0 - 86_400_000, to: T0 }, state: "succeeded", attempts: 1, nextAttemptAt: null, reason: null, finishedAt: T0 + 5000 },
          { id: "occ_1", localDate: "2026-12-20", timezone: "Europe/London", dueAt: T0 - 86_400_000, window: { from: T0 - 2 * 86_400_000, to: T0 - 86_400_000 }, state: "skipped", attempts: 0, nextAttemptAt: null, reason: "paused", finishedAt: null },
        ];
        const old = briefingText({ date: "Sun 20 Dec 2026", items: [] });
        await botd.post("msg_1", old.text, old.citations);
        const { b } = await windowOn(botd, mode);
        expect(b.snapshot.coverage).toMatchObject({ empty: true, truncated: null });
        expect(b.snapshot.lastRun).toMatchObject({ id: "occ_2", state: "succeeded" });

        const next = briefingText({ items: [{ subject: "Quarterly plan", link: outlook("m1") }, { subject: "Lunch", link: null }], truncated: true, notShown: 4 });
        await botd.post("msg_2", next.text, next.citations);
        await settle();
        const [newest, older] = b.snapshot.entries;
        expect(newest).toMatchObject({ id: "msg_2", kind: "briefing", title: "Daily Briefing · Mon 21 Dec 2026" });
        expect(older).toMatchObject({ id: "msg_1", title: "Daily Briefing · Sun 20 Dec 2026" });
        expect(b.snapshot.coverage).toEqual({
          line: "Covers your Microsoft 365 inbox from Sun 20 Dec 07:30 to Mon 21 Dec 07:30 (Europe/London): 6 messages.",
          truncated: "Only the first 2 messages were read: messages received after Sun 20 Dec 09:10 aren't in this briefing.",
          notShown: "4 messages more not shown here: too long for one message.",
          empty: false,
        });
        expect(newest.text).toContain("Source [c1]");
        expect(newest.text).not.toContain("outlook.office.com");
        expect(newest.citations).toEqual([
          { id: "c1", label: "Quarterly plan", available: true, status: "idle" },
          { id: "c2", label: "Lunch", available: false, status: "idle" },
        ]);
      });

      it("opens a source only after botd resolves it, outside the app", async () => {
        botd.consentDone();
        const { text, citations } = briefingText({ items: [{ subject: "Quarterly plan", link: outlook("m1") }] });
        await botd.post("msg_1", text, citations);
        botd.sources.set("ref_1", { state: "available", link: outlook("AAMkAD%3D%3D") });
        const { rig, b } = await windowOn(botd, mode);
        expect(await b.openSource("msg_1", "c1")).toBe("opened");
        expect(calls(rig, "GET", "/api/sources/m365/messages/ref_1")).toHaveLength(1);
        const url = outlook("AAMkAD%3D%3D");
        expect(rig.opened).toEqual([{ url }]);
        expectCutOffTabs(rig, [url]);
        expect(b.snapshot.entries[0].citations[0].status).toBe("opened");
      });

      it("never says a source opened when the browser blocks the tab", async () => {
        botd.consentDone();
        const { text, citations } = briefingText({ items: [{ subject: "Quarterly plan", link: outlook("m1") }] });
        await botd.post("msg_1", text, citations);
        botd.sources.set("ref_1", { state: "available", link: outlook("m1") });
        const { rig, b } = await windowOn(botd, mode);
        rig.popups = "blocked";
        expect(await b.openSource("msg_1", "c1")).toBe("no_tab");
        expect(calls(rig, "GET", "/api/sources/m365/messages/ref_1")).toHaveLength(0);
        expect(rig.opened).toEqual([]);
        expect(b.snapshot.entries[0].citations[0].status).toBe("no_tab");

        rig.popups = "allowed";
        expect(await b.openSource("msg_1", "c1")).toBe("opened");
      });

      it("drops a source link that comes back after the flag turned off or the inbox was disconnected", async () => {
        botd.consentDone();
        const { text, citations } = briefingText({ items: [{ subject: "Quarterly plan", link: outlook("m1") }] });
        await botd.post("msg_1", text, citations);
        botd.sources.set("ref_1", { state: "available", link: outlook("m1") });
        const { rig, b } = await windowOn(botd, mode);
        const answer = { status: 200, body: { ref: "ref_1", state: "available", link: outlook("m1") } };
        let slow = deferred();
        botd.override = (_w, req) => (req.path.startsWith("/api/sources/m365/messages/") ? slow.promise : undefined);
        let opening = b.openSource("msg_1", "c1");
        await settle();
        await botd.setFlag(false);
        await settle();
        slow.resolve(answer);
        expect(await opening).toBe("superseded");

        await botd.setFlag(true);
        await settle();
        slow = deferred();
        opening = b.openSource("msg_1", "c1");
        await settle();
        expect(await b.disconnect()).toBe("ok");
        slow.resolve(answer);
        expect(await opening).toBe("superseded");
        expect(rig.opened).toEqual([]);
        expect(rig.tabs.every((t) => t.closed)).toBe(true);
      });

      it("reads the Routine again when a briefing arrives, so the last run shows", async () => {
        botd.consentDone();
        botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
        const { rig, b } = await windowOn(botd, mode);
        expect(b.snapshot.lastRun).toBeNull();
        const reads = calls(rig, "GET", "/api/briefing/routine").length;
        botd.occurrences = [{ id: "occ_1", localDate: "2026-12-21", timezone: "Europe/London", dueAt: T0, window: { from: T0 - 86_400_000, to: T0 }, state: "succeeded", attempts: 1, nextAttemptAt: null, reason: null, finishedAt: T0 + 5000 }];
        const { text, citations } = briefingText({ items: [] });
        await botd.post("msg_1", text, citations);
        await settle();
        expect(calls(rig, "GET", "/api/briefing/routine")).toHaveLength(reads + 1);
        expect(b.snapshot.lastRun).toMatchObject({ id: "occ_1", state: "succeeded" });
      });

      it("rereads on its own, so a run that fails without posting, or a change from another window, shows", async () => {
        botd.consentDone();
        botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
        const { b } = await windowOn(botd, mode, { refreshMs: 10, minRefreshMs: 10 });
        botd.occurrences = [{ id: "occ_1", localDate: "2026-12-21", timezone: "Europe/London", dueAt: T0, window: { from: T0 - 86_400_000, to: T0 }, state: "failed", attempts: 3, nextAttemptAt: null, reason: "source_unreadable", finishedAt: T0 + 5000 }];
        botd.routine = { ...botd.routine, pausedAt: T0 };
        await until(() => b.snapshot.lastRun?.state === "failed", "the failed run to show");
        await until(() => b.snapshot.routine?.paused === true, "the pause from elsewhere to show");
        expect(b.snapshot.entries).toEqual([]);
      });

      it("never opens anything but an https Outlook link", async () => {
        botd.consentDone();
        const bad = [
          "https://evil.example/mail",
          "javascript:alert(1)",
          "http://outlook.office.com/mail/x",
          "https://outlook.office.com:8443/mail/x",
          "https://ana@outlook.office.com/mail/x",
          "https://outlook.office.com.evil.example/x",
          `https://outlook.office.com/${"a".repeat(2100)}`,
        ];
        const items = bad.map((_, i) => ({ subject: `s${i}`, link: outlook(`m${i}`) }));
        const { text, citations } = briefingText({ items });
        await botd.post("msg_1", text, citations);
        bad.forEach((link, i) => botd.sources.set(`ref_${i + 1}`, { state: "available", link }));
        const { rig, b } = await windowOn(botd, mode);
        for (let i = 0; i < bad.length; i++) expect(await b.openSource("msg_1", `c${i + 1}`)).toBe("blocked");
        expect(rig.opened).toEqual([]);
        expect(rig.tabs.every((t) => t.closed)).toBe(true);
      });

      it("says when the original is gone, without asking botd when it already said so", async () => {
        botd.consentDone();
        const { text, citations } = briefingText({ items: [{ subject: "Gone", link: outlook("m1") }, { subject: "Never linked", link: null }] });
        await botd.post("msg_1", text, citations);
        const { rig, b } = await windowOn(botd, mode);
        expect(await b.openSource("msg_1", "c1")).toBe("unavailable");
        expect(await b.openSource("msg_1", "c2")).toBe("unavailable");
        expect(rig.requests.filter((r) => r.path.startsWith("/api/sources/m365/messages/"))).toHaveLength(1);
        expect(await b.openSource("msg_1", "c9")).toBe("refused");
        expect(await b.openSource("msg_404", "c1")).toBe("refused");
        expect(rig.opened).toEqual([]);
      });

      it("reads coverage only from botd's own paragraphs, never a person's or quoted text", async () => {
        botd.consentDone();
        const fake = `Covers your Microsoft 365 inbox from a to b (UTC): 1 message.\n\n---\n${BRIEFING_FOOTER}`;
        await botd.post("msg_1", fake, undefined, "user");
        const { b } = await windowOn(botd, mode);
        expect(b.snapshot.entries[0]).toMatchObject({ kind: "message", coverage: null, citations: [] });
        expect(b.snapshot.coverage).toBeNull();
      });
    });

    describe("sessions and versions", () => {
      it("clears everything on sign-out, lock and a switch, and drops answers from before", async () => {
        botd.consentDone();
        const { text, citations } = briefingText({ items: [{ subject: "Quarterly plan", link: outlook("m1") }] });
        await botd.post("msg_1", text, citations);
        botd.sources.set("ref_1", { state: "available", link: outlook("m1") });
        const { rig, b } = await windowOn(botd, mode);
        const slow = deferred();
        botd.override = (_w, req) => (req.path.startsWith("/api/sources/m365/messages/") ? slow.promise : undefined);
        const opening = b.openSource("msg_1", "c1");
        await settle();
        rig.lock();
        await settle();
        expect(b.snapshot).toMatchObject({ status: "locked", source: null, routine: null, canStop: false, canStart: false, entries: [] });
        slow.resolve({ status: 200, body: { ref: "ref_1", state: "available", link: outlook("m1") } });
        expect(await opening).toBe("superseded");
        expect(rig.opened).toEqual([]);
        botd.override = null;
        rig.unlock();
        await settle();
        expect(b.snapshot).toMatchObject({ status: "ready", step: "schedule" });
      });

      it("still reads the source and schedule, and lets them be stopped, when versions differ from the start", async () => {
        botd.consentDone();
        botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
        botd.override = (_w, req) => (req.path.startsWith("/api/v1/") ? { status: 426, body: UPDATE } : undefined);
        const { rig, b } = await windowOn(botd, mode);
        expect(rig.sync.view.updateRequired).toBe(true);
        expect(b.snapshot).toMatchObject({ status: "limited", flag: null, canStop: true, canStart: false, source: { connected: true }, routine: { paused: false }, entries: [] });
        expect(await b.connect()).toBe("refused");
        expect(await b.resume()).toBe("refused");
        expect(await b.pause()).toBe("ok");
        expect(await b.removeRoutine()).toBe("ok");
        expect(await b.disconnect()).toBe("ok");
        expect(b.snapshot).toMatchObject({ status: "limited", source: { connected: false }, routine: null });
        expect(botd.disconnects).toBe(1);
      });

      it("keeps stopping what loaded when the other read fails", async () => {
        botd.consentDone();
        botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
        const broken = { status: 500, body: { code: "internal", error: "Broken." } };
        botd.override = (_w, req) => (req.method === "GET" && req.path === "/api/sources" ? broken : undefined);
        const first = await windowOn(botd, mode);
        expect(first.b.snapshot).toMatchObject({ status: "error", canStop: true, canStart: false, source: null, routine: { paused: false } });
        expect(await first.b.disconnect()).toBe("refused");
        expect(await first.b.pause()).toBe("ok");
        expect(await first.b.removeRoutine()).toBe("ok");
        expect(botd).toMatchObject({ disconnects: 0, routine: null });

        botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
        botd.override = (_w, req) => (req.method === "GET" && req.path === "/api/briefing/routine" ? broken : undefined);
        const second = await windowOn(botd, mode);
        expect(second.b.snapshot).toMatchObject({ status: "error", canStop: true, source: { connected: true }, routine: null });
        expect(await second.b.pause()).toBe("refused");
        expect(await second.b.removeRoutine()).toBe("refused");
        expect(await second.b.disconnect()).toBe("ok");
        expect(botd.disconnects).toBe(1);
      });

      it("names each session, so a screen can drop what it held for the last one", async () => {
        const { rig, b } = await windowOn(botd, mode);
        const seen = [b.snapshot.session];
        rig.lock();
        await settle();
        seen.push(b.snapshot.session);
        rig.unlock();
        await settle();
        seen.push(b.snapshot.session);
        botd.accountId = "acct_bob";
        await rig.switchAccount("acct_bob");
        await settle();
        seen.push(b.snapshot.session);
        expect(seen[1]).not.toBe(seen[0]);
        expect(seen[3]).not.toBe(seen[2]);
        expect(b.snapshot.status).toBe("ready");
      });

      it("shuts the version gate on a 426 so nothing new starts", async () => {
        const { b, rig } = await windowOn(botd, mode);
        botd.override = (_w, req) => (req.path === "/api/sources/m365/connect" ? { status: 426, body: UPDATE } : undefined);
        expect(await b.connect()).toBe("failed");
        expect(b.snapshot.notice).toEqual({ kind: "update_required" });
        expect(rig.sync.view.updateRequired).toBeTruthy();
        expect(b.snapshot.canStart).toBe(false);
        expect(rig.opened).toEqual([]);
      });
    });

    it(mode === "browser" ? "sends one CSRF header on writes and never a bearer token" : "sends no headers of its own: the main process adds the session", async () => {
      botd.consentDone();
      const { rig, b } = await windowOn(botd, mode);
      await b.schedule("07:30", "Europe/London");
      const put = calls(rig, "PUT", "/api/briefing/routine")[0];
      const get = calls(rig, "GET", "/api/sources")[0];
      if (mode === "browser") {
        expect(header(put, CSRF_HEADER)).toMatch(/^csrf_acct_ana/);
        expect(header(get, CSRF_HEADER)).toBeUndefined();
        expect(header(put, "Authorization")).toBeUndefined();
      } else {
        expect(put.headers).toBeUndefined();
      }
    });
  });
}

describe("when the Routine is read again", () => {
  const routine = (dueAt: number | null, paused = false): RoutineView => ({
    time: "07:30",
    timezone: "Europe/London",
    paused,
    pausedAt: paused ? T0 : null,
    next: dueAt === null ? null : { localDate: "2026-12-22", dueAt, window: { from: dueAt - 86_400_000, to: dueAt } },
  });
  const run = (state: RunView["state"], extra: Partial<RunView> = {}): RunView => ({
    id: "occ_1",
    localDate: "2026-12-21",
    timezone: "Europe/London",
    dueAt: T0,
    window: { from: T0 - 86_400_000, to: T0 },
    state,
    attempts: 1,
    nextAttemptAt: null,
    reason: null,
    finishedAt: null,
    ...extra,
  });

  it("waits at most the bound, and comes just after the next run is due when that's sooner", () => {
    expect(refreshDelay(T0, null, [], 300_000, 30_000)).toBe(300_000);
    expect(refreshDelay(T0, routine(T0 + 86_400_000), [], 300_000, 30_000)).toBe(300_000);
    expect(refreshDelay(T0, routine(T0 + 120_000), [], 300_000, 30_000)).toBe(125_000);
    expect(refreshDelay(T0, routine(T0 + 120_000, true), [], 300_000, 30_000)).toBe(300_000);
  });

  it("comes soon while a run is running, overdue or about to retry, but never sooner than the floor", () => {
    expect(refreshDelay(T0, routine(T0 + 1000), [], 300_000, 30_000)).toBe(30_000);
    expect(refreshDelay(T0, null, [run("running")], 300_000, 30_000)).toBe(30_000);
    expect(refreshDelay(T0 + 1, null, [run("scheduled")], 300_000, 30_000)).toBe(30_000);
    expect(refreshDelay(T0 - 600_000, null, [run("scheduled")], 300_000, 30_000)).toBe(300_000);
    expect(refreshDelay(T0, null, [run("retry_scheduled", { nextAttemptAt: T0 + 60_000 })], 300_000, 30_000)).toBe(65_000);
    expect(refreshDelay(T0, null, [run("failed"), run("succeeded"), run("skipped")], 300_000, 30_000)).toBe(300_000);
  });
});

describe("what botd says, read defensively", () => {
  it("accepts only Microsoft's consent page and Outlook on the web", () => {
    expect(safeConsentLink(CONSENT)).toBe(CONSENT);
    expect(safeConsentLink("https://login.microsoftonline.com/../oauth2/v2.0/authorize")).toBeNull();
    expect(safeConsentLink("https://login.microsoftonline.com/common/oauth2/v2.0/token")).toBeNull();
    expect(safeConsentLink("http://login.microsoftonline.com/common/oauth2/v2.0/authorize")).toBeNull();
    for (const host of ["outlook.office.com", "outlook.office365.com", "outlook.live.com", "outlook.cloud.microsoft"]) {
      expect(safeSourceLink(`https://${host}/mail/x`)).toBe(`https://${host}/mail/x`);
    }
    expect(safeSourceLink(null)).toBeNull();
    expect(safeSourceLink("https://outlook.office.com@evil.example/")).toBeNull();
  });

  it("checks time zones by name", () => {
    expect(validTimeZone("Europe/London")).toBe(true);
    expect(validTimeZone("America/Argentina/Buenos_Aires")).toBe(true);
    expect(validTimeZone("UTC")).toBe(true);
    expect(validTimeZone("Mars/Base")).toBe(false);
    expect(validTimeZone("../etc/passwd")).toBe(false);
  });

  it("refuses malformed sources and Routines", () => {
    expect(decodeSources({ sources: [] })).toBeNull();
    expect(decodeSources({ sources: [{ provider: "m365", available: "yes" }] })).toBeNull();
    expect(decodeSources({ sources: [{ provider: "m365", available: true, account: null }] })).toMatchObject({ connected: false });
    expect(decodeRoutine({ routine: null })).toBeNull();
    expect(decodeRoutine({ routine: { time: "07:30" }, occurrences: [] })).toBeNull();
    expect(decodeRoutine({ routine: null, occurrences: [{ id: "o", state: "exploded" }] })).toEqual({ routine: null, runs: [] });
  });

  it("needs botd's footer before it reads coverage, and replaces only botd's link lines", () => {
    const { text } = briefingText({ items: [{ subject: "x", link: outlook("m1") }] });
    expect(readCoverage(text)).not.toBeNull();
    expect(readCoverage(text.slice(0, -1))).toBeNull();
    expect(briefingBody("[Open in Outlook](https://outlook.office.com/x) [c1] and [Open in Outlook](javascript:x)")).toBe("Source [c1] and [Open in Outlook](javascript:x)");
  });
});
