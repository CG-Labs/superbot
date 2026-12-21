import React, { useEffect, useReducer, useSyncExternalStore } from "react";
import { Pressable, StyleSheet, Text, View } from "react-native";
import { useAnnounce } from "../src/announce";
import { lockReviewWhenHidden, type Blocked, type CardReview, type CardStatus, type Notice, type ReviewCardView, type ReviewSnapshot } from "../src/protocol/review";
import { themedStyles, type } from "../src/theme";
import { EmptyState } from "./EmptyState";
import { kit, PillButton, useUi } from "./ui";

/** The review's cards, kept current as the mirror and botd's answers arrive (ADR 0387). */
export function useCardReview(review: CardReview): ReviewSnapshot {
  return useSyncExternalStore(review.subscribe, () => review.snapshot);
}

const BADGE: Record<CardStatus, string> = {
  pending: "Waiting for you",
  approved: "Approved",
  denied: "Denied",
  expired: "Expired",
  cancelled: "Cancelled",
  chosen: "Chosen",
  claimed: "Claimed",
};

const BLOCKED: Record<Blocked, string> = {
  signed_out: "Sign in to decide.",
  locked: "Unlock SuperBot to decide.",
  update_required: "Update SuperBot to decide.",
  connecting: "Catching up with the Server. You can decide once it's done.",
  not_decidable: "This card can't be decided here.",
  verifying: "Checking the card…",
  unverified: "This card's details don't match what the Server sent, so it can't be decided here.",
  changing: "The card changed. Waiting for the new version…",
};

export function noticeText(n: Notice): string {
  switch (n.kind) {
    case "decided_elsewhere":
      return `Already ${n.outcome} on another device. Your answer didn't count.`;
    case "changed":
      return "The card changed. Review it again.";
    case "review_expired":
      return "Your review timed out. Unlock to review it again.";
    case "pending":
      return "Sent. Waiting for the Server to confirm.";
    case "unconfirmed":
      return "Couldn't confirm your answer. Checking again never sends it twice.";
    case "forbidden":
      return "You can't decide this card.";
    case "unavailable":
      return "This card isn't available anymore.";
    case "signed_out":
      return "Your session ended. Sign in again to decide.";
    case "update_required":
      return "Update SuperBot to decide.";
    case "failed":
      return "Couldn't send your answer. Try again.";
  }
}

/** Who closed the card, when it's closed. */
export function closedBy(c: ReviewCardView): string | null {
  const r = c.resolution;
  if (!r) return c.status === "expired" ? "No one answered in time." : null;
  if (r.by === "timeout") return "No one answered in time.";
  if (r.by === "server") return "Closed by the Server.";
  if (c.decidedHere === true) return "On this device.";
  if (c.decidedHere === false) return "On another device.";
  return null;
}

/**
 * Re-renders when the next shown minute count changes for any deadline, so a countdown never
 * goes stale on a quiet connection. Paused while the page is hidden; caught up when it's shown.
 */
export function useMinuteTick(deadlines: readonly number[], now: () => number): void {
  const [tick, bump] = useReducer((n: number) => n + 1, 0);
  const key = deadlines.join(",");
  useEffect(() => {
    const doc = (globalThis as { document?: Pick<Document, "visibilityState" | "addEventListener" | "removeEventListener"> }).document;
    const t = now();
    const ahead = deadlines.filter((d) => d > t).map((d) => (d - t) % 60_000 || 60_000);
    let timer: ReturnType<typeof setTimeout> | null = null;
    if (ahead.length && doc?.visibilityState !== "hidden") timer = setTimeout(bump, Math.min(...ahead) + 1);
    const onShow = () => {
      if (doc?.visibilityState === "visible") bump();
    };
    doc?.addEventListener?.("visibilitychange", onShow);
    return () => {
      if (timer) clearTimeout(timer);
      doc?.removeEventListener?.("visibilitychange", onShow);
    };
  }, [key, tick, now]);
}

function timeLeft(until: number, now: number): string {
  const m = Math.max(0, Math.ceil((until - now) / 60000));
  return m <= 1 ? "under a minute" : `${m} minutes`;
}

export function ReviewCard({ review, card: c, now = Date.now }: { review: CardReview; card: ReviewCardView; now?: () => number }) {
  const styles = useStyles();
  const ui = useUi();
  const pending = c.status === "pending";
  const changed = pending && (c.notice?.kind === "changed" || c.blocked === "changing");
  const badge = changed ? "Changed" : BADGE[c.status];
  const tone = changed ? ui.tagAccent : c.status === "approved" ? ui.tagGood : c.status === "denied" ? ui.tagDanger : pending ? ui.tagWarn : null;
  const who = closedBy(c);
  const notice = c.notice ? noticeText(c.notice) : null;
  const blocked = c.blocked ? BLOCKED[c.blocked] : null;
  const decisive = c.options.filter((o) => o.effect === "approve" || o.effect === "deny");
  useAnnounce(pending ? notice : `${c.title}: ${badge}. ${who ?? ""}`.trim());

  return (
    <View style={[styles.card, !pending && styles.closed]} testID={`review-card-${c.id}`}>
      <View style={styles.head}>
        <Text style={styles.who}>{c.botName ?? "A Bot"}</Text>
        {c.threadTitle ? <Text style={styles.dim}>in {c.threadTitle}</Text> : null}
        <View style={{ flex: 1 }} />
        <Text style={[ui.tag, tone]} testID={`review-status-${c.id}`} aria-live="polite" accessibilityLiveRegion="polite">
          {badge}
        </Text>
      </View>
      <Text style={styles.title} role="heading">
        {c.title}
      </Text>
      <View style={styles.terms}>
        {c.terms.map((t, i) => (
          <View key={`${t.label}-${i}`} style={styles.term}>
            <Text style={styles.label}>{t.label}</Text>
            <Text style={styles.value} selectable>
              {t.value}
            </Text>
          </View>
        ))}
      </View>
      {pending ? <Text style={styles.faint}>Closes in {timeLeft(c.expiresAt, now())}</Text> : who ? <Text style={styles.faint}>{who}</Text> : null}
      {notice ? (
        <Text style={styles.notice} role="alert" aria-live="assertive">
          {notice}
        </Text>
      ) : null}
      {pending && blocked ? <Text style={styles.faint}>{blocked}</Text> : null}
      <View style={styles.actions}>
        {c.canUnlock ? (
          <PillButton label="Unlock to decide" tone="primary" onPress={() => void review.unlock(c.id)} hint="Confirms you've read this card, then shows its choices." />
        ) : null}
        {c.phase === "unlocking" && pending ? <PillButton label="Unlocking…" busy busyLabel="Unlocking…" onPress={() => {}} /> : null}
        {c.canDecide
          ? decisive.map((o) => (
              <Pressable
                key={o.id}
                role="button"
                aria-label={`${o.label}: ${c.title}`}
                onPress={() => void review.decide(c.id, o.id)}
                style={({ pressed }) => [ui.btn, o.effect === "approve" && ui.primary, pressed && ui.btnPressed]}
              >
                <Text style={[ui.btnText, o.effect === "approve" && ui.primaryText]}>{o.label}</Text>
              </Pressable>
            ))
          : null}
        {c.canDecide ? <PillButton label="Lock" small onPress={() => review.relockCard(c.id)} hint="Hides the choices until you review the card again." /> : null}
        {c.phase === "submitting" ? <PillButton label="Sending…" busy busyLabel="Sending…" onPress={() => {}} /> : null}
        {c.phase === "unknown" ? <PillButton label="Check again" onPress={() => void review.recover(c.id)} /> : null}
        {!pending && c.phase === "done" ? <PillButton label="Dismiss" small onPress={() => review.dismiss(c.id)} /> : null}
      </View>
      {c.canDecide && c.reviewExpiresAt ? <Text style={styles.faint}>Your review holds for {timeLeft(c.reviewExpiresAt, now())}.</Text> : null}
    </View>
  );
}

/**
 * Review cards for Windows and the web (ADR 0387). The list locks its reviews whenever the page
 * is hidden, so nothing is decided from a window no one is looking at.
 */
export function ReviewCards({ review, now, lockWhenHidden = true }: { review: CardReview; now?: () => number; lockWhenHidden?: boolean }) {
  const { cards } = useCardReview(review);
  const styles = useStyles();
  const clock = now ?? Date.now;
  useMinuteTick(
    cards.flatMap((c) => (c.status === "pending" ? [c.expiresAt, ...(c.reviewExpiresAt ? [c.reviewExpiresAt] : [])] : [])),
    clock,
  );
  useEffect(() => (lockWhenHidden ? lockReviewWhenHidden(review) : undefined), [review, lockWhenHidden]);
  if (!cards.length) return <EmptyState compact glyph="✓" title="You're all caught up" message="Nothing is waiting for you. Bots ask here before risky actions." />;
  return (
    <View style={styles.list} testID="review-cards">
      {cards.map((c) => (
        <ReviewCard key={c.id} review={review} card={c} now={clock} />
      ))}
    </View>
  );
}

const useStyles = themedStyles((t) => {
  const k = kit(t);
  return StyleSheet.create({
    list: { gap: t.space.md },
    card: {
      minWidth: 0,
      backgroundColor: t.c.raised,
      borderRadius: t.radius.lg,
      borderWidth: 1,
      borderColor: t.c.border,
      borderLeftWidth: 3,
      borderLeftColor: t.c.warning,
      padding: t.space.lg,
      gap: t.space.sm,
      boxShadow: t.shadow.card,
    },
    closed: { borderLeftColor: t.c.border },
    head: { flexDirection: "row", alignItems: "center", gap: t.space.sm },
    who: { color: t.c.text, ...type(t, "md"), fontWeight: t.font.weight.semibold },
    dim: { color: t.c.textMuted, ...type(t, "md") },
    title: { color: t.c.text, ...type(t, "lg"), fontWeight: t.font.weight.semibold },
    terms: { gap: t.space.xs },
    term: { flexDirection: "row", gap: t.space.md },
    label: { color: t.c.textMuted, ...type(t, "md"), minWidth: 72 },
    value: { color: t.c.text, ...type(t, "md"), flexShrink: 1 },
    faint: k.dim,
    notice: { color: t.c.text, ...type(t, "md"), backgroundColor: t.c.warningSoft, borderRadius: t.radius.md, padding: t.space.sm },
    actions: { flexDirection: "row", flexWrap: "wrap", alignItems: "center", gap: t.space.sm },
  });
});
