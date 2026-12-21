// Keyboard-only use of the Daily Briefing in a real DOM (ADR 0390), as React Native Web renders it
// for Electron and the browser: tab order, Enter and Space on every button, Escape on
// confirmations, where focus goes after each step, and the ARIA roles and names.
import React from "react";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { DailyBriefingPanel } from "../DailyBriefing";
import { DailyBriefing } from "../../src/protocol/briefing";
import { BriefingBotd, briefingText, CONSENT, outlook } from "../../src/testing/briefingBotd";
import { makeRig, MODES, settle, type Mode, type Rig } from "../../src/testing/mirrorRigs";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const rigs: Rig[] = [];
const briefings: DailyBriefing[] = [];
const roots: { root: Root; el: HTMLElement }[] = [];
afterEach(() => {
  for (const { root, el } of roots.splice(0)) {
    act(() => root.unmount());
    el.remove();
  }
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
  const el = document.createElement("div");
  document.body.appendChild(el);
  const root = createRoot(el);
  roots.push({ root, el });
  await act(async () => root.render(<DailyBriefingPanel briefing={briefing} />));
  await flush();
  return { rig, briefing };
}

const nameOf = (el: Element) => el.getAttribute("aria-label") ?? el.textContent ?? "";

/** What Tab visits, in order: enabled controls with a tab stop. */
function tabStops(): HTMLElement[] {
  return [...document.querySelectorAll<HTMLElement>("button, input, textarea, a[href], [tabindex]")].filter(
    (el) => el.tabIndex >= 0 && !(el as HTMLButtonElement).disabled && el.getAttribute("aria-disabled") !== "true",
  );
}
const tabNames = () => tabStops().map(nameOf);
const focused = () => nameOf(document.activeElement!);

function control(name: string): HTMLElement {
  const el = tabStops().find((e) => nameOf(e) === name);
  if (!el) throw new Error(`no control "${name}" in ${JSON.stringify(tabNames())}`);
  return el;
}

/** Tab from the focused control to the next stop, as the browser would. */
async function tab() {
  const stops = tabStops();
  const next = stops[stops.indexOf(document.activeElement as HTMLElement) + 1] ?? stops[0];
  await act(async () => next.focus());
}

async function focus(name: string) {
  const el = control(name);
  await act(async () => el.focus());
  expect(document.activeElement).toBe(el);
}

/** A key on the focused element. A button activates as browsers do: a click after Enter, or after Space is let go. */
async function key(k: "Enter" | " " | "Escape") {
  const el = document.activeElement as HTMLElement;
  await act(async () => {
    const down = new KeyboardEvent("keydown", { key: k, bubbles: true, cancelable: true });
    el.dispatchEvent(down);
    const button = el.tagName === "BUTTON";
    if (button && k === "Enter" && !down.defaultPrevented) el.click();
    el.dispatchEvent(new KeyboardEvent("keyup", { key: k, bubbles: true, cancelable: true }));
    if (button && k === " " && !down.defaultPrevented) el.click();
  });
  await flush();
}

/** Types into the focused field, replacing what's there. */
async function type(text: string) {
  const input = document.activeElement as HTMLInputElement;
  expect(input.tagName).toBe("INPUT");
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
  await act(async () => {
    set.call(input, text);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

const notice = () => document.querySelector<HTMLElement>('[data-testid="briefing-notice"]');

for (const mode of MODES) {
  describe(`Daily Briefing by keyboard, ${mode} (ADR 0390)`, () => {
    let botd: BriefingBotd;
    beforeEach(() => {
      botd = new BriefingBotd();
    });

    it("sets up with the keyboard alone, focus moving to each next step", async () => {
      const { rig } = await windowOn(botd, mode);
      const region = document.querySelector('[role="region"][aria-label="Daily Briefing"]');
      expect(region).not.toBeNull();
      expect(region!.querySelector('[role="heading"]')?.textContent).toBe("Daily Briefing");
      expect(document.querySelector('[role="group"][aria-label="Set up"]')).not.toBeNull();
      expect(tabNames()).toEqual(["Connect inbox"]);

      await focus("Connect inbox");
      await key("Enter");
      expect(rig.opened.map((o) => o.url)).toEqual([CONSENT]);
      expect(notice()?.getAttribute("role")).toBe("status");
      expect(notice()?.getAttribute("aria-live")).toBe("polite");
      expect(focused()).toBe("I've finished");
      expect(tabNames()).toEqual(["Dismiss notice", "I've finished", "Cancel connecting", "Disconnect inbox"]);

      botd.consentDone();
      await key(" ");
      expect(document.querySelector('[data-testid="briefing-connected"]')?.textContent).toMatch(/^Connected as ana@contoso\.example/);
      expect(focused()).toBe("Time (24-hour, such as 08:00)");

      await type("07:30");
      await tab();
      expect(focused()).toBe("Time zone (such as Europe/Zurich)");
      await type("Europe/London");
      await key("Enter");
      expect(document.querySelector('[data-testid="briefing-schedule"]')?.textContent).toBe("Every day at 07:30 (Europe/London).");
      expect(focused()).toBe("Pause");
      expect(tabNames()).toEqual(["Dismiss notice", "Change time", "Pause", "Disconnect inbox", "Turn off"]);
    });

    it("says by an alert when the browser blocks the tab, and keeps focus on Connect", async () => {
      const { rig } = await windowOn(botd, mode);
      rig.popups = "blocked";
      await focus("Connect inbox");
      await key("Enter");
      expect(notice()?.getAttribute("role")).toBe("alert");
      expect(notice()?.textContent).toMatch(/If pop-ups are blocked, allow them for SuperBot/);
      expect(tabNames()).toEqual(["Dismiss notice", "Connect inbox"]);
      expect(focused()).toBe("Connect inbox");
      expect(rig.opened).toEqual([]);
    });

    it("goes back to Connect when connecting is cancelled", async () => {
      await windowOn(botd, mode);
      await focus("Connect inbox");
      await key(" ");
      expect(focused()).toBe("I've finished");
      await tab();
      expect(focused()).toBe("Cancel connecting");
      await key("Enter");
      expect(focused()).toBe("Connect inbox");
    });

    describe("with the inbox connected and a schedule", () => {
      beforeEach(() => {
        botd.consentDone();
        botd.routine = { time: "07:30", timezone: "Europe/London", pausedAt: null };
      });

      it("opens a confirmation that takes focus, closes on Escape, and gives focus back", async () => {
        await windowOn(botd, mode);
        expect(tabNames()).toEqual(["Change time", "Pause", "Disconnect inbox", "Turn off"]);
        await focus("Disconnect inbox");
        await key("Enter");
        const dialog = document.querySelector('[role="alertdialog"]');
        expect(dialog?.getAttribute("aria-label")).toBe("Disconnect your inbox?");
        expect(focused()).toBe("Cancel");
        expect(tabNames()).toEqual(["Change time", "Pause", "Disconnect", "Cancel"]);

        await key("Escape");
        expect(document.querySelector('[role="alertdialog"]')).toBeNull();
        expect(focused()).toBe("Disconnect inbox");
        expect(botd.disconnects).toBe(0);

        await focus("Turn off");
        await key(" ");
        expect(document.querySelector('[role="alertdialog"]')?.getAttribute("aria-label")).toBe("Turn off the Daily Briefing?");
        await key("Enter");
        expect(focused()).toBe("Turn off");
        expect(botd.routine).not.toBeNull();
      });

      it("keeps the stop controls in the tab order when versions differ from the start", async () => {
        botd.override = (_w, req) =>
          req.path.startsWith("/api/v1/")
            ? { status: 426, body: { code: "update_required", error: "Update SuperBot.", serverVersion: "1.1", clientVersion: "1.0", direction: "client_older", action: "update_client", readOnlyFormats: [] } }
            : undefined;
        await windowOn(botd, mode);
        expect(document.querySelector('[role="region"]')?.getAttribute("aria-busy")).not.toBe("true");
        expect(tabNames()).toEqual(["Pause", "Disconnect inbox", "Turn off"]);
        await focus("Pause");
        await key("Enter");
        expect(botd.routine?.pausedAt).not.toBeNull();
        expect(notice()?.getAttribute("role")).toBe("status");
      });

      it("keeps Pause and Turn off in the tab order when the inbox couldn't be read", async () => {
        botd.override = (_w, req) => (req.method === "GET" && req.path === "/api/sources" ? { status: 500, body: { code: "internal", error: "Broken." } } : undefined);
        await windowOn(botd, mode);
        expect(document.querySelector('[role="region"] [role="alert"]')?.textContent).toMatch(/^Couldn't load your Daily Briefing\./);
        expect(tabNames()).toEqual(["Try again", "Pause", "Turn off"]);
        await focus("Turn off");
        await key("Enter");
        expect(focused()).toBe("Cancel");
        await key("Escape");
        expect(focused()).toBe("Turn off");
      });

      it("closes a confirmation when another account takes over, and Escape no longer reaches it", async () => {
        const { rig } = await windowOn(botd, mode);
        await focus("Disconnect inbox");
        await key("Enter");
        expect(document.querySelector('[role="alertdialog"]')).not.toBeNull();
        botd.accountId = "acct_bob";
        botd.consentDone("bob@contoso.example");
        await act(() => rig.switchAccount("acct_bob"));
        await flush();
        expect(document.querySelector('[role="alertdialog"]')).toBeNull();
        expect(tabNames()).toEqual(["Change time", "Pause", "Disconnect inbox", "Turn off"]);
        await focus("Pause");
        await key("Escape");
        expect(focused()).toBe("Pause");
        expect(botd.disconnects).toBe(0);
      });

      it("disconnects by keyboard, and focus lands on Connect", async () => {
        await windowOn(botd, mode);
        await focus("Disconnect inbox");
        await key("Enter");
        await focus("Disconnect");
        await key("Enter");
        expect(botd.disconnects).toBe(1);
        expect(focused()).toBe("Connect inbox");
        expect(notice()?.textContent).toMatch(/Your inbox is disconnected/);
      });

      it("turns it off by keyboard, and focus lands on the notice", async () => {
        await windowOn(botd, mode);
        await focus("Turn off");
        await key("Enter");
        const confirm = [...document.querySelectorAll<HTMLElement>('[role="alertdialog"] button')].find((b) => nameOf(b) === "Turn off")!;
        await act(async () => confirm.focus());
        await key(" ");
        expect(botd.routine).toBeNull();
        expect(document.activeElement).toBe(notice());
        expect(notice()?.textContent).toMatch(/^The Daily Briefing is off/);
      });

      it("pauses and resumes, focus following the button that replaces the last", async () => {
        await windowOn(botd, mode);
        await focus("Pause");
        await key("Enter");
        expect(botd.routine?.pausedAt).not.toBeNull();
        expect(focused()).toBe("Resume");
        await key(" ");
        expect(botd.routine?.pausedAt).toBeNull();
        expect(focused()).toBe("Pause");
      });

      it("changes the time, and Escape leaves it as it was", async () => {
        await windowOn(botd, mode);
        await focus("Change time");
        await key("Enter");
        expect(focused()).toBe("Time (24-hour, such as 08:00)");
        expect((document.activeElement as HTMLInputElement).value).toBe("07:30");
        await type("09:15");
        await key("Escape");
        expect(focused()).toBe("Change time");
        expect(botd.routine?.time).toBe("07:30");

        await key("Enter");
        await type("09:15");
        await key("Enter");
        expect(botd.routine?.time).toBe("09:15");
        expect(focused()).toBe("Change time");
      });
    });

    it("opens sources by keyboard, and never renders botd's links as links", async () => {
      botd.consentDone();
      const b = briefingText({ items: [{ subject: "Quarterly plan", link: outlook("m1") }, { subject: "Lunch", link: null }], truncated: true });
      await botd.post("msg_1", b.text, b.citations);
      botd.sources.set("ref_1", { state: "available", link: outlook("m1") });
      const { rig } = await windowOn(botd, mode);
      expect(document.querySelector('[role="region"][aria-label="Briefings"] [role="list"][aria-label="Briefings, newest first"] [role="listitem"]')).not.toBeNull();
      expect(document.querySelector('[role="list"][aria-label="Sources: Daily Briefing · Mon 21 Dec 2026"]')).not.toBeNull();
      expect(document.querySelector('[data-testid="briefing-truncated"]')?.getAttribute("role")).toBe("note");
      expect(document.querySelectorAll("a[href]")).toHaveLength(0);
      expect(tabNames()).toContain("Open c1 in Outlook: Quarterly plan");
      expect(tabNames().some((n) => n.includes("c2"))).toBe(false);

      await focus("Open c1 in Outlook: Quarterly plan");
      await key(" ");
      expect(rig.opened.map((o) => o.url)).toEqual([outlook("m1")]);
      const status = [...document.querySelectorAll('[aria-live="polite"]')].map((e) => e.textContent);
      expect(status).toContain("Opened in your browser.");
    });

    it("drops setup controls from the tab order when the flag turns off", async () => {
      await windowOn(botd, mode);
      expect(tabNames()).toEqual(["Connect inbox"]);
      await act(() => botd.setFlag(false));
      await flush();
      expect(tabNames()).toEqual([]);
      expect(document.querySelector('[data-testid="briefing-off"]')?.textContent).toBe("The Daily Briefing isn't on for your team.");
      await act(() => botd.setFlag(true));
      await flush();
      expect(tabNames()).toEqual(["Connect inbox"]);
    });
  });
}
