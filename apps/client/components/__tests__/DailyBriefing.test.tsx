import React from "react";
import { act, render, screen, userEvent, within } from "@testing-library/react-native";
import { DailyBriefingPanel, runText } from "../DailyBriefing";
import { DailyBriefing } from "../../src/protocol/briefing";
import { BriefingBotd, briefingText, CONSENT, outlook, T0 } from "../../src/testing/briefingBotd";
import { makeRig, MODES, settle, type Mode, type Rig } from "../../src/testing/mirrorRigs";

const rigs: Rig[] = [];
const briefings: DailyBriefing[] = [];
afterEach(() => {
  for (const b of briefings.splice(0)) b.dispose();
  for (const r of rigs.splice(0)) r.dispose();
});

const flush = () =>
  act(async () => {
    await settle();
    for (let i = 0; i < 20; i++) await settle(1);
  });

async function windowOn(botd: BriefingBotd, mode: Mode) {
  const rig = await makeRig(mode, { sync: { sleep: async () => {}, random: () => 0.5 } });
  rigs.push(rig);
  botd.attach("w", rig);
  const briefing = new DailyBriefing(rig.sync, rig.briefing, { now: () => botd.now, pollMs: 1e9 });
  briefings.push(briefing);
  rig.sync.start();
  await render(<DailyBriefingPanel briefing={briefing} />);
  await flush();
  return { rig, briefing };
}

const button = (name: string | RegExp) => screen.getByRole("button", { name });
/** Containers aren't accessibility elements on native (their buttons stay reachable), so they're found by ID; the web tests check their roles in the DOM. */
const notice = (role: "status" | "alert") => {
  const n = screen.getByTestId("briefing-notice");
  expect(n).toHaveProp("role", role);
  return n;
};
const coverage = () => screen.getByTestId("briefing-coverage");
const dialog = () => screen.queryByTestId("briefing-confirm");
const noButton = (name: string | RegExp) => expect(screen.queryByRole("button", { name })).toBeNull();

for (const mode of MODES) {
  describe(`DailyBriefingPanel, ${mode} (ADR 0390)`, () => {
    let botd: BriefingBotd;
    beforeEach(() => {
      botd = new BriefingBotd();
    });

    it("walks through setup: connect the inbox, then choose the time", async () => {
      const user = userEvent.setup();
      const { rig } = await windowOn(botd, mode);
      expect(screen.getByTestId("daily-briefing")).toHaveProp("role", "region");
      expect(coverage()).toHaveProp("aria-label", "Coverage");
      expect(screen.getByText("After your inbox is connected.")).toBeOnTheScreen();

      await user.press(button("Connect inbox"));
      await flush();
      expect(rig.opened.map((o) => o.url)).toEqual([CONSENT]);
      expect(notice("status")).toHaveTextContent(/Finish connecting in your browser/);
      expect(screen.getByTestId("briefing-connecting")).toBeOnTheScreen();

      botd.consentDone();
      await user.press(button("I've finished"));
      await flush();
      expect(screen.getByTestId("briefing-connected")).toHaveTextContent("Connected as ana@contoso.example. SuperBot can only read mail.");

      const time = screen.getByLabelText("Time (24-hour, such as 08:00)");
      const zone = screen.getByLabelText("Time zone (such as Europe/Zurich)");
      await user.clear(time);
      await user.type(time, "7:5");
      await user.press(button("Start Daily Briefing"));
      await flush();
      expect(notice("alert")).toHaveTextContent(/Check the time/);

      await user.clear(time);
      await user.type(time, "07:30");
      await user.clear(zone);
      await user.type(zone, "Europe/London");
      await user.press(button("Start Daily Briefing"));
      await flush();
      expect(screen.getByTestId("briefing-schedule")).toHaveTextContent("Every day at 07:30 (Europe/London).");
      expect(screen.getByTestId("briefing-next")).toBeOnTheScreen();
      expect(notice("status")).toHaveTextContent("Schedule saved.", { exact: false });
    });

    it("says so when the browser blocks the tab, instead of waiting for a consent that never opened", async () => {
      const user = userEvent.setup();
      const { rig } = await windowOn(botd, mode);
      rig.popups = "blocked";
      await user.press(button("Connect inbox"));
      await flush();
      expect(notice("alert")).toHaveTextContent(/Couldn't open the page\. If pop-ups are blocked, allow them for SuperBot/);
      expect(screen.queryByTestId("briefing-connecting")).toBeNull();
      expect(button("Connect inbox")).toBeOnTheScreen();
      expect(rig.opened).toEqual([]);
    });

    it("keeps the way to stop when versions differ from the start", async () => {
      const user = userEvent.setup();
      botd.consentDone();
      botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
      botd.override = (_w, req) =>
        req.path.startsWith("/api/v1/")
          ? { status: 426, body: { code: "update_required", error: "Update SuperBot.", serverVersion: "1.1", clientVersion: "1.0", direction: "client_older", action: "update_client", readOnlyFormats: [] } }
          : undefined;
      await windowOn(botd, mode);
      expect(screen.queryByText("Loading…")).toBeNull();
      expect(screen.getByTestId("briefing-off")).toHaveTextContent("Update SuperBot to set up or change your Daily Briefing.");
      noButton("Change time");
      noButton("Connect inbox");
      await user.press(button("Pause"));
      await flush();
      expect(notice("status")).toHaveTextContent("Paused.", { exact: false });
      expect(botd.routine?.pausedAt).not.toBeNull();
      expect(button("Disconnect inbox")).toBeOnTheScreen();
      expect(button("Turn off")).toBeOnTheScreen();
    });

    it("cancels connecting, and says when the link expired", async () => {
      const user = userEvent.setup();
      await windowOn(botd, mode);
      await user.press(button("Connect inbox"));
      await flush();
      await user.press(button("Cancel connecting"));
      await flush();
      expect(button("Connect inbox")).toBeOnTheScreen();

      await user.press(button("Connect inbox"));
      await flush();
      botd.now += 600_001;
      await user.press(button("I've finished"));
      await flush();
      expect(notice("alert")).toHaveTextContent("The connection link expired. Start again.", { exact: false });
    });

    it("hides setup the moment the flag turns off, keeps the way to stop, and comes back when it's on", async () => {
      const user = userEvent.setup();
      botd.consentDone();
      botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
      await windowOn(botd, mode);
      expect(button("Change time")).toBeOnTheScreen();

      await act(() => botd.setFlag(false));
      await flush();
      expect(screen.getByTestId("briefing-off")).toHaveTextContent("The Daily Briefing isn't on for your team.");
      noButton("Change time");
      noButton("Connect inbox");
      expect(screen.queryByTestId("briefing-thread")).toBeNull();
      expect(button("Pause")).toBeOnTheScreen();
      await user.press(button("Pause"));
      await flush();
      expect(notice("status")).toHaveTextContent(/^Paused/);

      await act(() => botd.setFlag(true));
      await flush();
      expect(screen.queryByTestId("briefing-off")).toBeNull();
      expect(button("Resume")).toBeOnTheScreen();
    });

    it("shows coverage, the last run and partial-read notices", async () => {
      botd.consentDone();
      botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
      botd.occurrences = [
        { id: "occ_1", localDate: "2026-12-20", timezone: "Europe/London", dueAt: T0, window: { from: T0 - 1, to: T0 }, state: "skipped", attempts: 0, nextAttemptAt: null, reason: "paused", finishedAt: T0 },
      ];
      const b = briefingText({ items: [{ subject: "Quarterly plan", link: outlook("m1") }], truncated: true, notShown: 3 });
      await botd.post("msg_1", b.text, b.citations);
      await windowOn(botd, mode);
      expect(within(coverage()).getByText("Every day at 07:30, Europe/London time.")).toBeOnTheScreen();
      expect(screen.getByTestId("briefing-last-run")).toHaveTextContent("Last run: 2026-12-20: skipped: it was paused.");
      expect(screen.getByTestId("briefing-latest-coverage")).toHaveTextContent(/Covers your Microsoft 365 inbox from Sun 20 Dec 07:30 to Mon 21 Dec 07:30 \(Europe\/London\): 4 messages\./);
      expect(screen.getByTestId("briefing-truncated")).toHaveTextContent(/Partial: not every message was read\.Only the first 1 messages were read/);
      expect(screen.getByTestId("briefing-not-shown")).toHaveTextContent("3 messages more not shown here: too long for one message.");
    });

    it("pauses and resumes", async () => {
      const user = userEvent.setup();
      botd.consentDone();
      botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
      await windowOn(botd, mode);
      await user.press(button("Pause"));
      await flush();
      expect(within(coverage()).getByText(/^Paused since/)).toBeOnTheScreen();
      noButton("Pause");
      await user.press(button("Resume"));
      await flush();
      expect(button("Pause")).toBeOnTheScreen();
      expect(notice("status")).toHaveTextContent(/^Resumed/);
    });

    it("asks before disconnecting, and can be cancelled", async () => {
      const user = userEvent.setup();
      botd.consentDone();
      botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
      await windowOn(botd, mode);
      await user.press(button("Disconnect inbox"));
      expect(dialog()).toHaveProp("role", "alertdialog");
      expect(dialog()).toHaveProp("aria-label", "Disconnect your inbox?");
      await user.press(button("Cancel"));
      expect(dialog()).toBeNull();
      expect(botd.disconnects).toBe(0);

      await user.press(button("Disconnect inbox"));
      await user.press(button("Disconnect"));
      await flush();
      expect(botd.disconnects).toBe(1);
      expect(notice("status")).toHaveTextContent(/Your inbox is disconnected/);
      expect(button("Connect inbox")).toBeOnTheScreen();
    });

    it("keeps Pause and Turn off when the inbox couldn't be read", async () => {
      const user = userEvent.setup();
      botd.consentDone();
      botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
      botd.override = (_w, req) => (req.method === "GET" && req.path === "/api/sources" ? { status: 500, body: { code: "internal", error: "Broken." } } : undefined);
      await windowOn(botd, mode);
      expect(screen.getByText("Couldn't load your Daily Briefing.")).toBeOnTheScreen();
      expect(button("Try again")).toBeOnTheScreen();
      noButton("Disconnect inbox");
      await user.press(button("Pause"));
      await flush();
      expect(botd.routine?.pausedAt).not.toBeNull();
      await user.press(button("Turn off"));
      await user.press(within(dialog()!).getByRole("button", { name: "Turn off" }));
      await flush();
      expect(botd.routine).toBeNull();
    });

    describe("when another account takes over", () => {
      const toBob = async (rig: Rig, routine: BriefingBotd["routine"]) => {
        botd.accountId = "acct_bob";
        botd.consentDone("bob@contoso.example");
        botd.routine = routine;
        await act(() => rig.switchAccount("acct_bob"));
        await flush();
      };

      it("closes a confirmation opened for the last one, so it can't act on this one", async () => {
        const user = userEvent.setup();
        botd.consentDone();
        botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
        const { rig } = await windowOn(botd, mode);
        await user.press(button("Disconnect inbox"));
        expect(dialog()).not.toBeNull();
        await toBob(rig, { time: "06:00", timezone: "Europe/Zurich", pausedAt: null });
        expect(dialog()).toBeNull();
        noButton("Disconnect");
        expect(screen.getByTestId("briefing-connected")).toHaveTextContent("Connected as bob@contoso.example.", { exact: false });
        expect(botd.disconnects).toBe(0);
      });

      it("drops the last one's time editor and typed values", async () => {
        const user = userEvent.setup();
        botd.consentDone();
        botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
        const { rig } = await windowOn(botd, mode);
        await user.press(button("Change time"));
        const time = screen.getByLabelText("Time (24-hour, such as 08:00)");
        await user.clear(time);
        await user.type(time, "09:15");
        await toBob(rig, { time: "06:00", timezone: "Europe/Zurich", pausedAt: null });
        expect(screen.queryByLabelText("Time (24-hour, such as 08:00)")).toBeNull();
        expect(screen.getByTestId("briefing-schedule")).toHaveTextContent("Every day at 06:00 (Europe/Zurich).");
        await user.press(button("Change time"));
        expect(screen.getByLabelText("Time (24-hour, such as 08:00)")).toHaveProp("value", "06:00");
        expect(rig.requests.filter((r) => r.method === "PUT")).toEqual([]);
      });

      it("starts a new schedule from the defaults, not what the last one typed", async () => {
        const user = userEvent.setup();
        botd.consentDone();
        const { rig } = await windowOn(botd, mode);
        const time = screen.getByLabelText("Time (24-hour, such as 08:00)");
        await user.clear(time);
        await user.type(time, "09:15");
        await toBob(rig, null);
        expect(screen.getByLabelText("Time (24-hour, such as 08:00)")).toHaveProp("value", "08:00");
      });

      it("drops a disconnect still in flight from the last one", async () => {
        const user = userEvent.setup();
        botd.consentDone();
        botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
        const { rig } = await windowOn(botd, mode);
        let release!: () => void;
        const held = new Promise<void>((r) => (release = r));
        botd.override = (_w, req) => (req.method === "DELETE" ? held.then(() => ({ status: 200, body: { disconnected: true } })) : undefined);
        await user.press(button("Disconnect inbox"));
        await user.press(button("Disconnect"));
        await toBob(rig, { time: "06:00", timezone: "Europe/Zurich", pausedAt: null });
        release();
        await flush();
        expect(screen.queryByTestId("briefing-notice")).toBeNull();
        expect(dialog()).toBeNull();
        expect(screen.getByTestId("briefing-connected")).toHaveTextContent("Connected as bob@contoso.example.", { exact: false });
      });
    });

    it("turns the Daily Briefing off after asking", async () => {
      const user = userEvent.setup();
      botd.consentDone();
      botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
      await windowOn(botd, mode);
      await user.press(button("Turn off"));
      expect(dialog()).toHaveProp("aria-label", "Turn off the Daily Briefing?");
      await user.press(within(dialog()!).getByRole("button", { name: "Turn off" }));
      await flush();
      expect(botd.routine).toBeNull();
      expect(notice("status")).toHaveTextContent("The Daily Briefing is off. Past briefings stay below.", { exact: false });
    });

    it("lists briefings with their sources, opening only resolved Outlook links", async () => {
      const user = userEvent.setup();
      botd.consentDone();
      const b = briefingText({ items: [{ subject: "Quarterly plan", link: outlook("m1") }, { subject: "Lunch", link: null }, { subject: "Phish", link: outlook("m3") }] });
      await botd.post("msg_1", b.text, b.citations);
      botd.sources.set("ref_1", { state: "available", link: outlook("m1") });
      botd.sources.set("ref_3", { state: "available", link: "https://evil.example/login" });
      const { rig } = await windowOn(botd, mode);
      const entry = screen.getByTestId("briefing-entry-msg_1");
      expect(entry).toHaveProp("role", "listitem");
      expect(within(entry).getByRole("heading", { name: "Daily Briefing · Mon 21 Dec 2026" })).toBeOnTheScreen();
      expect(screen.queryByText(/outlook\.office\.com/)).toBeNull();

      await user.press(button("Open c1 in Outlook: Quarterly plan"));
      await flush();
      expect(rig.opened.map((o) => o.url)).toEqual([outlook("m1")]);
      expect(screen.getByText("Opened in your browser.")).toBeOnTheScreen();

      noButton(/Open c2/);
      expect(screen.getByText("Original unavailable")).toBeOnTheScreen();

      await user.press(button("Open c3 in Outlook: Phish"));
      await flush();
      expect(rig.opened).toHaveLength(1);
      expect(screen.getByText("Not opened: the link isn't Outlook on the web.")).toBeOnTheScreen();

      rig.popups = "blocked";
      await user.press(button("Open c1 in Outlook: Quarterly plan"));
      await flush();
      expect(rig.opened).toHaveLength(1);
      expect(screen.queryByText("Opened in your browser.")).toBeNull();
      expect(screen.getByText("Couldn't open a new tab. If pop-ups are blocked, allow them for SuperBot, then try again.")).toBeOnTheScreen();
    });

    it("shows the latest three briefings, and the rest on request", async () => {
      const user = userEvent.setup();
      botd.consentDone();
      for (let i = 1; i <= 5; i++) {
        const b = briefingText({ date: `Day ${i}` });
        await botd.post(`msg_${i}`, b.text, b.citations);
      }
      await windowOn(botd, mode);
      expect(screen.getAllByRole("heading", { name: /^Daily Briefing · Day/ }).map((h) => h.props.children)).toEqual(["Daily Briefing · Day 5", "Daily Briefing · Day 4", "Daily Briefing · Day 3"]);
      await user.press(button("Show 2 earlier"));
      expect(screen.getAllByRole("heading", { name: /^Daily Briefing · Day/ })).toHaveLength(5);
      expect(button("Show fewer")).toBeOnTheScreen();
    });

    it("asks to unlock or sign in rather than showing anything", async () => {
      botd.consentDone();
      const { rig } = await windowOn(botd, mode);
      await act(async () => rig.lock());
      await flush();
      expect(screen.getByText("Unlock SuperBot to see your Daily Briefing.")).toBeOnTheScreen();
      expect(screen.queryAllByRole("button")).toHaveLength(0);
    });
  });
}

describe("runText", () => {
  const run = { id: "o", localDate: "2026-12-21", timezone: "UTC", dueAt: T0, window: { from: 0, to: T0 }, attempts: 1, nextAttemptAt: null, finishedAt: null };
  it("says why a run failed or was skipped, in plain words", () => {
    expect(runText({ ...run, state: "failed", reason: "source_revoked" })).toBe("2026-12-21: failed: Microsoft no longer lets SuperBot read your inbox.");
    expect(runText({ ...run, state: "skipped", reason: "missed" })).toBe("2026-12-21: skipped: the Server was down at that time.");
    expect(runText({ ...run, state: "skipped", reason: "something_new" })).toBe("2026-12-21: skipped.");
    expect(runText({ ...run, state: "running", reason: null })).toBe("2026-12-21: being written now.");
  });
});
