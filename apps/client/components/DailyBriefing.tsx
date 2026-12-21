import React, { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { StyleSheet, Text, TextInput, View } from "react-native";
import { useAnnounce } from "../src/announce";
import {
  deviceTimeZone,
  type BriefingEntry,
  type BriefingNotice,
  type BriefingSnapshot,
  type CitationStatus,
  type CitationView,
  type Coverage,
  type DailyBriefing,
  type RunView,
} from "../src/protocol/briefing";
import { themedStyles, type } from "../src/theme";
import { Markdown } from "./Markdown";
import { PillButton, usePlaceholder, useUi } from "./ui";

/** The Daily Briefing's state, kept current as the mirror and botd's answers arrive (ADR 0390). */
export function useDailyBriefing(briefing: DailyBriefing): BriefingSnapshot {
  return useSyncExternalStore(briefing.subscribe, () => briefing.snapshot);
}

const ALERTS = new Set<BriefingNotice["kind"]>([
  "link_expired",
  "open_failed",
  "invalid_schedule",
  "no_routine",
  "not_connected",
  "revoked",
  "unreadable",
  "source_unavailable",
  "busy",
  "off",
  "forbidden",
  "update_required",
  "signed_out",
  "failed",
]);

export function noticeText(n: BriefingNotice): string {
  switch (n.kind) {
    case "connect_opened":
      return "Finish connecting in your browser. This updates by itself when you're done.";
    case "connected":
      return "Your inbox is connected.";
    case "link_expired":
      return "The connection link expired. Start again.";
    case "open_failed":
      return "Couldn't open the page. If pop-ups are blocked, allow them for SuperBot, then try again.";
    case "saved":
      return "Schedule saved.";
    case "paused":
      return "Paused. No briefings come until you resume.";
    case "resumed":
      return "Resumed. Your next briefing comes at the usual time.";
    case "disconnected":
      return n.wasConnected
        ? "Your inbox is disconnected. SuperBot deleted its access at once. To remove the consent at Microsoft too, remove SuperBot from My Apps."
        : "Nothing was connected.";
    case "removed":
      return "The Daily Briefing is off. Past briefings stay below.";
    case "invalid_schedule":
      return "Check the time (24-hour, such as 08:00) and the time zone (such as Europe/Zurich).";
    case "no_routine":
      return "There's no schedule to change.";
    case "not_connected":
      return "Connect your inbox first.";
    case "revoked":
      return "Microsoft no longer lets SuperBot read your inbox. Connect it again.";
    case "unreadable":
      return "SuperBot can't use the saved connection. Disconnect, then connect again.";
    case "source_unavailable":
      return "This Server can't read Microsoft 365 inboxes right now.";
    case "busy":
      return "Microsoft 365 is busy. Try again shortly.";
    case "off":
      return "The Daily Briefing was turned off for your team.";
    case "forbidden":
      return "You can't do that here.";
    case "update_required":
      return "Update SuperBot to change your Daily Briefing.";
    case "signed_out":
      return "Your session ended. Sign in again.";
    case "failed":
      return "Something went wrong. Try again.";
  }
}

const CITATION: Record<CitationStatus, string | null> = {
  idle: null,
  opening: "Opening…",
  opened: "Opened in your browser.",
  unavailable: "This message isn't available anymore.",
  blocked: "Not opened: the link isn't Outlook on the web.",
  no_tab: "Couldn't open a new tab. If pop-ups are blocked, allow them for SuperBot, then try again.",
  failed: "Couldn't open it. Try again.",
};

const SKIPPED: Record<string, string> = {
  removed: "the Daily Briefing was off",
  paused: "it was paused",
  not_active: "your account wasn't active",
  workflow_disabled: "the Daily Briefing was off for your team",
  source_not_connected: "your inbox wasn't connected",
  briefing_unavailable: "the briefing couldn't be written",
  missed: "the Server was down at that time",
  rescheduled: "the time changed",
};

const FAILED: Record<string, string> = {
  source_revoked: "Microsoft no longer lets SuperBot read your inbox",
  source_unreadable: "the saved connection can't be used",
  source_unavailable: "this Server can't read Microsoft 365 inboxes",
};

/** A time in the Routine's zone, so coverage reads the same wherever the window is. */
export function when(ms: number, zone: string | undefined): string {
  try {
    return new Intl.DateTimeFormat(undefined, { timeZone: zone, weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(ms);
  } catch {
    return new Date(ms).toISOString();
  }
}

export function runText(r: RunView): string {
  const date = r.localDate;
  switch (r.state) {
    case "succeeded":
      return `${date}: delivered${r.finishedAt !== null ? ` ${when(r.finishedAt, r.timezone)}` : ""}.`;
    case "running":
      return `${date}: being written now.`;
    case "retry_scheduled":
      return `${date}: couldn't read the inbox yet. Trying again${r.nextAttemptAt !== null ? ` ${when(r.nextAttemptAt, r.timezone)}` : " soon"}.`;
    case "failed":
      return `${date}: failed${r.reason && FAILED[r.reason] ? `: ${FAILED[r.reason]}` : ""}.`;
    case "skipped":
      return `${date}: skipped${r.reason && SKIPPED[r.reason] ? `: ${SKIPPED[r.reason]}` : ""}.`;
    case "scheduled":
      return `${date}: due ${when(r.dueAt, r.timezone)}.`;
  }
}

/**
 * Calls `onEscape` on Escape while `active`, wherever focus is in the page. Web and Electron only.
 * It listens while the event goes down, because React Native Web's text fields stop keys rising.
 */
function useEscape(active: boolean, onEscape: () => void): void {
  const latest = useRef(onEscape);
  useEffect(() => {
    latest.current = onEscape;
  });
  useEffect(() => {
    const doc = (globalThis as { document?: Pick<Document, "addEventListener" | "removeEventListener"> }).document;
    if (!active || !doc?.addEventListener) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" && e.key !== "Esc") return;
      e.preventDefault();
      latest.current();
    };
    doc.addEventListener("keydown", onKey, true);
    return () => doc.removeEventListener("keydown", onKey, true);
  }, [active]);
}

type ViewHandle = React.ComponentRef<typeof View>;
type InputHandle = React.ComponentRef<typeof TextInput>;
type FocusTarget = "connect" | "finished" | "time" | "change" | "pause" | "resume" | "disconnect" | "remove" | "cancel" | "notice";
type Confirm = "disconnect" | "remove" | null;

/** How many entries show before "Show earlier"; keeps the tab order short. */
export const RECENT = 3;

const ids = new WeakMap<DailyBriefing, number>();
let lastId = 0;
function idOf(briefing: DailyBriefing): number {
  let id = ids.get(briefing);
  if (id === undefined) ids.set(briefing, (id = ++lastId));
  return id;
}

/**
 * The Daily Briefing for Windows and the web (ADR 0390): setup, coverage, pause and resume,
 * disconnect, and the briefing thread with its source links. Every control is a button or a
 * field in reading order; confirmations take focus and close with Escape, and focus returns to
 * what opened them. Notices are live regions. A new session (sign-in, switch, lock) or
 * controller starts the panel afresh, so nothing opened for one account acts on another.
 */
export function DailyBriefingPanel({ briefing }: { briefing: DailyBriefing }) {
  const { session, status } = useDailyBriefing(briefing);
  const away = status === "locked" || status === "signed_out";
  return <SessionPanel key={`${idOf(briefing)}:${session}:${away ? "away" : "here"}`} briefing={briefing} session={session} />;
}

function SessionPanel({ briefing, session }: { briefing: DailyBriefing; session: number }) {
  const s = useDailyBriefing(briefing);
  const styles = useStyles();
  const ui = useUi();
  const placeholder = usePlaceholder();
  const [confirm, setConfirm] = useState<Confirm>(null);
  const [editing, setEditing] = useState(false);
  const [time, setTime] = useState("08:00");
  const [zone, setZone] = useState(deviceTimeZone);
  const [showAll, setShowAll] = useState(false);
  const refs = {
    connect: useRef<ViewHandle>(null),
    finished: useRef<ViewHandle>(null),
    time: useRef<InputHandle>(null),
    change: useRef<ViewHandle>(null),
    pause: useRef<ViewHandle>(null),
    resume: useRef<ViewHandle>(null),
    disconnect: useRef<ViewHandle>(null),
    remove: useRef<ViewHandle>(null),
    cancel: useRef<ViewHandle>(null),
    notice: useRef<ViewHandle>(null),
  };
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  /** A press or a reply from before the session changed is dropped. */
  const live = () => alive.current && briefing.snapshot.session === session;
  const guarded = (fn: () => unknown) => () => {
    if (live()) void fn();
  };
  const want = useRef<FocusTarget | null>(null);
  const [, rerender] = useState(0);
  const focusNext = (target: FocusTarget) => {
    want.current = target;
    rerender((n) => n + 1);
  };

  // A control that had focus can give way to another (Connect to "I've finished", Pause to
  // Resume); focus follows to it rather than falling back to the page.
  const shape = { step: s.step, connecting: !!s.connecting, paused: s.routine ? s.routine.paused : null };
  const was = useRef(shape);
  const p = was.current;
  if (p.step !== shape.step || p.connecting !== shape.connecting || p.paused !== shape.paused) {
    if (!want.current) {
      if (p.step === "connect" && shape.step === "schedule") want.current = "time";
      else if (!p.connecting && shape.connecting) want.current = "finished";
      else if (p.connecting && !shape.connecting && shape.step === "connect") want.current = "connect";
      else if (p.paused === false && shape.paused === true) want.current = "resume";
      else if (p.paused === true && shape.paused === false) want.current = "pause";
    }
    was.current = shape;
  }
  useEffect(() => {
    const target = want.current;
    if (!target) return;
    want.current = null;
    const r: { focus?: () => void } | null = refs[target].current ?? refs.notice.current;
    r?.focus?.();
  });

  const notice = s.notice ? noticeText(s.notice) : null;
  useAnnounce(notice);

  const close = (target: FocusTarget) => {
    want.current = target;
    setConfirm(null);
  };
  useEscape(confirm !== null, () => close(confirm === "remove" ? "remove" : "disconnect"));
  useEscape(editing && confirm === null, () => {
    want.current = "change";
    setEditing(false);
  });

  const ask = (kind: Exclude<Confirm, null>) => {
    want.current = "cancel";
    setConfirm(kind);
  };
  const confirmed = async () => {
    const kind = confirm;
    if (!live()) return;
    const ok = kind === "disconnect" ? await briefing.disconnect() : await briefing.removeRoutine();
    if (!live()) return;
    want.current = ok === "ok" ? (kind === "disconnect" ? "connect" : "notice") : kind === "remove" ? "remove" : "disconnect";
    setConfirm(null);
  };
  const openEditor = () => {
    setTime(s.routine?.time ?? "08:00");
    setZone(s.routine?.timezone ?? deviceTimeZone());
    want.current = "time";
    setEditing(true);
  };
  const save = async () => {
    if (!live()) return;
    const ok = await briefing.schedule(time.trim(), zone.trim());
    if (!live()) return;
    if (ok === "ok" && editing) {
      want.current = "change";
      setEditing(false);
    } else if (ok === "ok") focusNext("pause");
  };

  const noticeBox = notice ? (
    <View
      ref={refs.notice}
      tabIndex={-1}
      style={[styles.notice, s.notice && ALERTS.has(s.notice.kind) ? ui.noticeWarn : ui.noticeInfo]}
      role={s.notice && ALERTS.has(s.notice.kind) ? "alert" : "status"}
      aria-live={s.notice && ALERTS.has(s.notice.kind) ? "assertive" : "polite"}
      testID="briefing-notice"
    >
      <Text style={ui.text}>{notice}</Text>
      <PillButton label="Dismiss" small name="Dismiss notice" onPress={guarded(() => briefing.dismissNotice())} />
    </View>
  ) : null;

  const confirmBox = confirm ? (
    <View style={[styles.confirm, ui.noticeError]} role="alertdialog" aria-label={confirm === "disconnect" ? "Disconnect your inbox?" : "Turn off the Daily Briefing?"} testID="briefing-confirm">
      <Text style={ui.strong}>{confirm === "disconnect" ? "Disconnect your inbox?" : "Turn off the Daily Briefing?"}</Text>
      <Text style={ui.text}>
        {confirm === "disconnect"
          ? "SuperBot deletes its access to your inbox at once and can't read it again until you reconnect. Briefings stop until then."
          : "No more briefings come. Past briefings stay. You can set it up again later."}
      </Text>
      <View style={ui.actions}>
        <PillButton
          label={confirm === "disconnect" ? "Disconnect" : "Turn off"}
          tone="danger"
          busy={s.busy === "disconnect" || s.busy === "remove"}
          busyLabel={confirm === "disconnect" ? "Disconnecting…" : "Turning off…"}
          onPress={() => void confirmed()}
        />
        <PillButton ref={refs.cancel} label="Cancel" hint="Or press Escape." onPress={() => close(confirm === "remove" ? "remove" : "disconnect")} />
      </View>
    </View>
  ) : null;

  const stops = (
    <View style={ui.actions} role="group" aria-label="Stop the Daily Briefing">
      {s.routine && !s.routine.paused ? (
        <PillButton ref={refs.pause} label="Pause" disabled={!s.canStop} busy={s.busy === "pause"} busyLabel="Pausing…" onPress={guarded(() => briefing.pause())} hint="No briefings come until you resume." />
      ) : null}
      {s.source?.connected || s.connecting ? (
        <PillButton ref={refs.disconnect} label="Disconnect inbox" disabled={!s.canStop || confirm !== null} onPress={() => ask("disconnect")} hint="Asks before deleting SuperBot's access to your inbox." />
      ) : null}
      {s.routine ? (
        <PillButton ref={refs.remove} label="Turn off" disabled={!s.canStop || confirm !== null} onPress={() => ask("remove")} hint="Asks before stopping all briefings." />
      ) : null}
    </View>
  );

  const header = (
    <View style={styles.head}>
      <Text style={styles.title} role="heading">
        Daily Briefing
      </Text>
      <Text style={ui.dim}>A read-only summary of your Microsoft 365 inbox, with a link to each message. SuperBot never sends, moves or deletes mail.</Text>
    </View>
  );

  if (s.status === "signed_out" || s.status === "locked") {
    return (
      <View style={styles.root} role="region" aria-label="Daily Briefing" testID="daily-briefing">
        {header}
        <Text style={ui.dim}>{s.status === "locked" ? "Unlock SuperBot to see your Daily Briefing." : "Sign in to see your Daily Briefing."}</Text>
      </View>
    );
  }

  if (s.status === "loading" || s.status === "error") {
    return (
      <View style={styles.root} role="region" aria-label="Daily Briefing" aria-busy={s.status === "loading"} testID="daily-briefing">
        {header}
        {s.status === "loading" ? (
          <Text style={ui.dim}>Loading…</Text>
        ) : (
          <View style={[styles.notice, ui.noticeWarn]} role="alert">
            <Text style={ui.text}>Couldn't load your Daily Briefing.</Text>
            <PillButton label="Try again" onPress={guarded(() => briefing.reload())} />
          </View>
        )}
        {noticeBox}
        {s.status === "error" && (s.source?.connected || s.routine) ? (
          <>
            <Text style={ui.dim}>You can still stop what did load.</Text>
            {stops}
            {confirmBox}
          </>
        ) : null}
      </View>
    );
  }

  if (s.status === "off" || s.status === "unavailable" || s.status === "limited") {
    const leftover = !!(s.source?.connected || s.routine);
    return (
      <View style={styles.root} role="region" aria-label="Daily Briefing" testID="daily-briefing">
        {header}
        <Text style={ui.text} testID="briefing-off">
          {s.status === "off"
            ? "The Daily Briefing isn't on for your team."
            : s.status === "limited"
              ? s.view.updateRequired
                ? "Update SuperBot to set up or change your Daily Briefing."
                : "SuperBot can't load your Daily Briefing right now, so it can't be set up or changed."
              : "This Server isn't set up to read Microsoft 365 inboxes. Ask your administrator."}
        </Text>
        {noticeBox}
        {leftover ? (
          <>
            <Text style={ui.dim}>{s.source?.connected ? "Your inbox is still connected. You can disconnect it." : "Your schedule is still saved. You can turn it off."}</Text>
            {stops}
            {confirmBox}
          </>
        ) : null}
      </View>
    );
  }

  const zoneOf = s.routine?.timezone;
  const shown = showAll ? s.entries : s.entries.slice(0, RECENT);

  return (
    <View style={styles.root} role="region" aria-label="Daily Briefing" testID="daily-briefing">
      {header}
      {noticeBox}

      <View style={[ui.card, styles.section]} role="group" aria-label="Set up">
        <Text style={ui.cardTitle} role="heading">
          Set up
        </Text>
        <View style={styles.step}>
          <Text style={ui.strong}>1. Connect your Microsoft 365 inbox</Text>
          {s.source?.connected ? (
            <Text style={ui.good} testID="briefing-connected">
              Connected{s.source.username ? ` as ${s.source.username}` : ""}. SuperBot can only read mail.
            </Text>
          ) : s.connecting ? (
            <View style={styles.step} testID="briefing-connecting">
              <Text style={ui.text}>Finish in your browser. The link works until {when(s.connecting.expiresAt, undefined)}.</Text>
              <View style={ui.actions}>
                <PillButton ref={refs.finished} label="I've finished" tone="primary" onPress={guarded(() => briefing.checkConnection())} hint="Checks now instead of waiting." />
                <PillButton label="Cancel" name="Cancel connecting" onPress={guarded(() => briefing.cancelConnect())} />
              </View>
            </View>
          ) : (
            <View style={styles.step}>
              <Text style={ui.dim}>
                Opens Microsoft in your browser to let SuperBot read your own inbox (Mail.Read). It's separate from signing in, and you can disconnect at any time.
              </Text>
              <View style={ui.actions}>
                <PillButton
                  ref={refs.connect}
                  label="Connect inbox"
                  tone="primary"
                  disabled={!s.canStart}
                  busy={s.busy === "connect"}
                  busyLabel="Opening…"
                  onPress={guarded(() => briefing.connect())}
                />
              </View>
              {!s.view.canAct ? <Text style={ui.faint}>{s.view.updateRequired ? "Update SuperBot to connect." : "Catching up with the Server…"}</Text> : null}
            </View>
          )}
        </View>

        <View style={styles.step}>
          <Text style={ui.strong}>2. Choose when it comes</Text>
          {s.step === "done" && !editing ? (
            <View style={styles.step}>
              <Text style={ui.text} testID="briefing-schedule">
                Every day at {s.routine!.time} ({s.routine!.timezone}){s.routine!.paused ? ". Paused" : ""}.
              </Text>
              <View style={ui.actions}>
                <PillButton ref={refs.change} label="Change time" disabled={!s.canStart} onPress={openEditor} />
              </View>
            </View>
          ) : s.step === "connect" ? (
            <Text style={ui.dim}>After your inbox is connected.</Text>
          ) : (
            <View style={styles.form} role="group" aria-label="Schedule">
              <View style={styles.field}>
                <Text style={ui.label}>
                  Time (24-hour)
                </Text>
                <TextInput
                  ref={refs.time}
                  style={[ui.input, styles.short]}
                  value={time}
                  onChangeText={setTime}
                  placeholder="08:00"
                  placeholderTextColor={placeholder}
                  aria-label="Time (24-hour, such as 08:00)"
                  maxLength={5}
                  autoCorrect={false}
                  autoCapitalize="none"
                  returnKeyType="done"
                  onSubmitEditing={() => void save()}
                  editable={s.busy !== "schedule"}
                />
              </View>
              <View style={styles.field}>
                <Text style={ui.label}>
                  Time zone
                </Text>
                <TextInput
                  style={ui.input}
                  value={zone}
                  onChangeText={setZone}
                  placeholder="Europe/Zurich"
                  placeholderTextColor={placeholder}
                  aria-label="Time zone (such as Europe/Zurich)"
                  maxLength={100}
                  autoCorrect={false}
                  autoCapitalize="none"
                  returnKeyType="done"
                  onSubmitEditing={() => void save()}
                  editable={s.busy !== "schedule"}
                />
              </View>
              <View style={ui.actions}>
                <PillButton
                  label={editing ? "Save" : "Start Daily Briefing"}
                  name={editing ? "Save schedule" : "Start Daily Briefing"}
                  tone="primary"
                  disabled={!s.canStart}
                  busy={s.busy === "schedule"}
                  busyLabel="Saving…"
                  onPress={() => void save()}
                />
                {editing ? (
                  <PillButton
                    label="Cancel"
                    name="Cancel changing the time"
                    hint="Or press Escape."
                    onPress={() => {
                      want.current = "change";
                      setEditing(false);
                    }}
                  />
                ) : null}
              </View>
            </View>
          )}
        </View>
      </View>

      <View style={[ui.card, styles.section]} role="region" aria-label="Coverage" testID="briefing-coverage">
        <Text style={ui.cardTitle} role="heading">
          Coverage
        </Text>
        {s.routine ? (
          <>
            <Text style={ui.text}>
              {s.routine.paused
                ? `Paused${s.routine.pausedAt !== null ? ` since ${when(s.routine.pausedAt, zoneOf)}` : ""}. No briefings come until you resume.`
                : `Every day at ${s.routine.time}, ${s.routine.timezone} time.`}
            </Text>
            {s.routine.next ? (
              <Text style={ui.text} testID="briefing-next">
                Next briefing {when(s.routine.next.dueAt, zoneOf)}, covering mail since {when(s.routine.next.window.from, zoneOf)}.
              </Text>
            ) : null}
          </>
        ) : (
          <Text style={ui.dim}>No schedule yet.</Text>
        )}
        <Text style={ui.text} testID="briefing-last-run">
          {s.lastRun ? `Last run: ${runText(s.lastRun)}` : "No briefing has run yet."}
        </Text>
        {s.coverage ? <CoverageNotes coverage={s.coverage} /> : null}
        {s.routine?.paused ? (
          <View style={ui.actions}>
            <PillButton ref={refs.resume} label="Resume" tone="primary" disabled={!s.canStart} busy={s.busy === "resume"} busyLabel="Resuming…" onPress={guarded(() => briefing.resume())} />
          </View>
        ) : null}
        {stops}
        {confirmBox}
      </View>

      <View style={styles.section} role="region" aria-label="Briefings" testID="briefing-thread">
        <Text style={ui.cardTitle} role="heading">
          Briefings
        </Text>
        {s.entries.length === 0 ? (
          <Text style={ui.dim}>Your first briefing appears here after its time.</Text>
        ) : (
          <View role="list" aria-label="Briefings, newest first" style={styles.list}>
            {shown.map((e) => (
              <Entry key={e.id} entry={e} zone={zoneOf} onOpen={(c) => guarded(() => briefing.openSource(e.id, c.id))()} />
            ))}
          </View>
        )}
        {s.entries.length > RECENT ? (
          <View style={ui.actions}>
            <PillButton
              label={showAll ? "Show fewer" : `Show ${s.entries.length - RECENT} earlier`}
              expanded={showAll}
              onPress={() => setShowAll((v) => !v)}
            />
          </View>
        ) : null}
      </View>
    </View>
  );
}

function CoverageNotes({ coverage }: { coverage: Coverage }) {
  const ui = useUi();
  return (
    <View style={{ gap: 6 }} testID="briefing-latest-coverage">
      <Text style={ui.text}>Latest briefing: {coverage.line}</Text>
      {coverage.empty ? <Text style={ui.dim}>No new messages in that window.</Text> : null}
      {coverage.truncated ? (
        <View style={ui.noticeWarn} role="note" aria-label="Partial coverage" testID="briefing-truncated">
          <Text style={ui.strong}>Partial: not every message was read.</Text>
          <Text style={ui.text}>{coverage.truncated}</Text>
        </View>
      ) : null}
      {coverage.notShown ? (
        <View style={ui.noticeWarn} role="note" aria-label="Not all shown" testID="briefing-not-shown">
          <Text style={ui.text}>{coverage.notShown}</Text>
        </View>
      ) : null}
    </View>
  );
}

function entryHeading(e: BriefingEntry): string {
  if (e.title) return e.title;
  if (e.role === "user") return "You asked";
  return e.kind === "answer" ? "Answer" : "Daily Briefing";
}

function Entry({ entry: e, zone, onOpen }: { entry: BriefingEntry; zone: string | undefined; onOpen: (c: CitationView) => void }) {
  const styles = useStyles();
  const ui = useUi();
  const heading = entryHeading(e);
  return (
    <View role="listitem" style={[ui.card, styles.entry]} testID={`briefing-entry-${e.id}`}>
      <Text style={ui.strong} role="heading">
        {heading}
      </Text>
      <Text style={ui.faint}>{when(e.createdAt, zone)}</Text>
      <Markdown>{e.text}</Markdown>
      {e.coverage?.truncated ? (
        <Text style={ui.warn} role="note">
          Partial: {e.coverage.truncated}
        </Text>
      ) : null}
      {e.citations.length ? (
        <View role="list" aria-label={`Sources: ${heading}`} style={styles.sources}>
          {e.citations.map((c) => (
            <View key={c.id} role="listitem" style={styles.source}>
              <Text style={[ui.text, styles.sourceLabel]} selectable>
                [{c.id}] {c.label}
              </Text>
              {c.available ? (
                <PillButton
                  label="Open in Outlook"
                  small
                  name={`Open ${c.id} in Outlook: ${c.label}`}
                  busy={c.status === "opening"}
                  busyLabel="Opening…"
                  onPress={() => onOpen(c)}
                />
              ) : (
                <Text style={ui.dim}>Original unavailable</Text>
              )}
              {CITATION[c.status] && c.status !== "opening" ? (
                <Text style={c.status === "opened" ? ui.good : ui.warn} aria-live="polite">
                  {CITATION[c.status]}
                </Text>
              ) : null}
            </View>
          ))}
        </View>
      ) : null}
    </View>
  );
}

const useStyles = themedStyles((t) =>
  StyleSheet.create({
    root: { gap: t.space.lg },
    head: { gap: t.space.xs },
    title: { color: t.c.text, ...type(t, "xl"), fontWeight: t.font.weight.semibold },
    section: { gap: t.space.md },
    step: { gap: t.space.sm },
    form: { gap: t.space.md },
    field: { gap: t.space.xs },
    short: { maxWidth: 120 },
    notice: { gap: t.space.sm },
    confirm: { gap: t.space.sm },
    list: { gap: t.space.md },
    entry: { gap: t.space.sm },
    sources: { gap: t.space.xs, paddingTop: t.space.sm, borderTopWidth: 1, borderTopColor: t.c.border },
    source: { flexDirection: "row", flexWrap: "wrap", alignItems: "center", gap: t.space.sm },
    sourceLabel: { flexShrink: 1 },
  }),
);
