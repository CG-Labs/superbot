import React from "react";
import { act, render, screen, userEvent } from "@testing-library/react-native";
import { ReviewCards } from "../ReviewCards";
import { CardReview } from "../../src/protocol/review";
import type { Card } from "../../src/protocol/schema";
import { makeRig, MODES, settle, type Mode, type Rig } from "../../src/testing/mirrorRigs";
import { approval, ReviewBotd, T0 } from "../../src/testing/reviewBotd";

const rigs: Rig[] = [];
const reviews: CardReview[] = [];
afterEach(() => {
  for (const r of reviews.splice(0)) r.dispose();
  for (const r of rigs.splice(0)) r.dispose();
});

const flush = () =>
  act(async () => {
    await settle();
    for (let i = 0; i < 50; i++) await settle(1);
  });

async function windowOn(botd: ReviewBotd, name: string, mode: Mode, opts: { held?: boolean; now?: () => number } = {}) {
  const rig = await makeRig(mode, { sync: { sleep: async () => {}, random: () => 0.5 } });
  rigs.push(rig);
  botd.attach(name, rig);
  if (opts.held) botd.hold(name);
  let k = 0;
  const review = new CardReview(rig.sync, { now: opts.now ?? (() => botd.now), newCommandId: () => `cmd_${name}_${String(++k).padStart(4, "0")}` });
  reviews.push(review);
  rig.sync.start();
  return { rig, review };
}

const TITLE = "Send the Q4 expense report";
const approveButton = () => screen.queryByRole("button", { name: `Approve: ${TITLE}` });
const denyButton = () => screen.queryByRole("button", { name: `Deny: ${TITLE}` });
const status = () => screen.getByTestId("review-status-card_rpt");

for (const mode of MODES) {
  describe(`ReviewCards, ${mode} (ADR 0387)`, () => {
    let botd: ReviewBotd;
    let card: Card;
    beforeEach(async () => {
      card = await approval("card_rpt", { rev: "6" });
      botd = new ReviewBotd([card]);
    });

    it("shows the full card, and its choices only after an unlock", async () => {
      const user = userEvent.setup();
      const w = await windowOn(botd, "web", mode);
      await render(<ReviewCards review={w.review} now={() => T0} lockWhenHidden={false} />);
      await flush();
      expect(screen.getByRole("heading", { name: TITLE })).toBeOnTheScreen();
      expect(screen.getByText("Ops")).toBeOnTheScreen();
      expect(screen.getByText("in Expenses")).toBeOnTheScreen();
      expect(screen.getByText("finance@example.com")).toBeOnTheScreen();
      expect(screen.getByText("€1,240.00")).toBeOnTheScreen();
      expect(status()).toHaveTextContent("Waiting for you");
      expect(screen.getByText("Closes in 60 minutes")).toBeOnTheScreen();
      expect(approveButton()).toBeNull();
      expect(denyButton()).toBeNull();

      await user.press(screen.getByRole("button", { name: "Unlock to decide" }));
      await flush();
      expect(approveButton()).toBeOnTheScreen();
      expect(denyButton()).toBeOnTheScreen();
      expect(screen.getByText("Your review holds for under a minute.")).toBeOnTheScreen();

      await user.press(screen.getByRole("button", { name: "Lock" }));
      expect(approveButton()).toBeNull();
      expect(screen.getByRole("button", { name: "Unlock to decide" })).toBeOnTheScreen();
    });

    it("approves, and shows the outcome with no choices left", async () => {
      const user = userEvent.setup();
      const w = await windowOn(botd, "web", mode);
      await render(<ReviewCards review={w.review} now={() => T0} lockWhenHidden={false} />);
      await flush();
      await user.press(screen.getByRole("button", { name: "Unlock to decide" }));
      await flush();
      await user.press(approveButton()!);
      await flush();
      expect(status()).toHaveTextContent("Approved");
      expect(screen.getByText("On this device.")).toBeOnTheScreen();
      expect(approveButton()).toBeNull();
      expect(denyButton()).toBeNull();
      expect(screen.queryByRole("button", { name: "Unlock to decide" })).toBeNull();
      await user.press(screen.getByRole("button", { name: "Dismiss" }));
      expect(screen.getByText("You're all caught up")).toBeOnTheScreen();
    });

    it("closes at once when another window decides first", async () => {
      const user = userEvent.setup();
      const here = await windowOn(botd, "here", mode);
      const there = await windowOn(botd, "there", mode);
      await render(<ReviewCards review={here.review} now={() => T0} lockWhenHidden={false} />);
      await flush();
      await user.press(screen.getByRole("button", { name: "Unlock to decide" }));
      await flush();
      expect(denyButton()).toBeOnTheScreen();
      await act(async () => {
        await there.review.unlock("card_rpt");
        await there.review.decide("card_rpt", "approve");
      });
      await flush();
      expect(status()).toHaveTextContent("Approved");
      expect(screen.getByText("On another device.")).toBeOnTheScreen();
      expect(denyButton()).toBeNull();
      expect(approveButton()).toBeNull();
    });

    it("explains a lost race when its own stream lagged", async () => {
      const user = userEvent.setup();
      const here = await windowOn(botd, "here", mode);
      const there = await windowOn(botd, "there", mode);
      await render(<ReviewCards review={here.review} now={() => T0} lockWhenHidden={false} />);
      await flush();
      await user.press(screen.getByRole("button", { name: "Unlock to decide" }));
      await flush();
      botd.hold("here");
      await act(async () => {
        await there.review.unlock("card_rpt");
        await there.review.decide("card_rpt", "approve");
      });
      await user.press(denyButton()!);
      await flush();
      expect(status()).toHaveTextContent("Approved");
      expect(screen.getByText("Already approved on another device. Your answer didn't count.")).toBeOnTheScreen();
      expect(denyButton()).toBeNull();
      await act(() => botd.release("here"));
      await flush();
      expect(status()).toHaveTextContent("Approved");
      expect(denyButton()).toBeNull();
    });

    it("marks a card that changed, and asks for a fresh review", async () => {
      const user = userEvent.setup();
      const w = await windowOn(botd, "web", mode);
      await render(<ReviewCards review={w.review} now={() => T0} lockWhenHidden={false} />);
      await flush();
      await user.press(screen.getByRole("button", { name: "Unlock to decide" }));
      await flush();
      await act(async () => {
        await botd.revise("card_rpt", { terms: [{ label: "Total", value: "€12,400.00" }] });
      });
      await flush();
      expect(status()).toHaveTextContent("Changed");
      expect(screen.getByText("€12,400.00")).toBeOnTheScreen();
      expect(screen.getByText("The card changed. Review it again.")).toBeOnTheScreen();
      expect(approveButton()).toBeNull();
      expect(screen.getByRole("button", { name: "Unlock to decide" })).toBeOnTheScreen();
    });

    it("moves the countdown on at each minute, with nothing else happening", async () => {
      let now = T0 + 59_980;
      const w = await windowOn(botd, "web", mode, { now: () => now });
      await render(<ReviewCards review={w.review} now={() => now} lockWhenHidden={false} />);
      await flush();
      expect(screen.getByText("Closes in 60 minutes")).toBeOnTheScreen();
      const requests = w.rig.requests.length;
      now = T0 + 60_001;
      await act(() => new Promise<void>((r) => setTimeout(r, 60)));
      expect(screen.getByText("Closes in 59 minutes")).toBeOnTheScreen();
      expect(w.rig.requests.length).toBe(requests);
    });

    it("locks out an expired card", async () => {
      let now = T0;
      const w = await windowOn(botd, "web", mode, { now: () => now });
      await render(<ReviewCards review={w.review} now={() => now} lockWhenHidden={false} />);
      await flush();
      now = card.expiresAt;
      await act(async () => w.review.refresh());
      expect(status()).toHaveTextContent("Expired");
      expect(screen.getByText("No one answered in time.")).toBeOnTheScreen();
      expect(screen.queryByRole("button", { name: "Unlock to decide" })).toBeNull();
    });

    it("waits for the stream before offering a review", async () => {
      const w = await windowOn(botd, "web", mode, { held: true });
      await render(<ReviewCards review={w.review} now={() => T0} lockWhenHidden={false} />);
      await flush();
      expect(screen.getByText("Catching up with the Server. You can decide once it's done.")).toBeOnTheScreen();
      expect(screen.queryByRole("button", { name: "Unlock to decide" })).toBeNull();
      await act(() => botd.release("web"));
      await flush();
      expect(screen.getByRole("button", { name: "Unlock to decide" })).toBeOnTheScreen();
    });

    it("refuses a card whose details don't match its digest", async () => {
      botd.cards.set("card_rpt", { ...card, terms: [{ label: "To", value: "someone-else@example.com" }] });
      const w = await windowOn(botd, "web", mode);
      await render(<ReviewCards review={w.review} now={() => T0} lockWhenHidden={false} />);
      await flush();
      expect(screen.getByText("This card's details don't match what the Server sent, so it can't be decided here.")).toBeOnTheScreen();
      expect(screen.queryByRole("button", { name: "Unlock to decide" })).toBeNull();
    });
  });
}
