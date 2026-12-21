# 0384: The Daily Briefing Routine

## Status

Accepted (21 Dec 2026). Slice R13 of the [product plan](../product-plan.md#4-phase-1-slices), for the Daily Briefing pilot ([Q10](../product-decisions.md), [Q27](../product-decisions.md)). Builds on [ADR 0366](0366-cohort-workflow-flags.md) (cohort workflow flags) and [ADR 0374](0374-microsoft-365-inbox-source.md) (the Microsoft 365 inbox source), and keeps [ADR 0363](0363-protocol-v1-ordered-log.md)'s rule that a change and its record commit together. Terms are the [glossary](../GLOSSARY.md)'s. The protocol contract is unchanged.

## Context

The pilot's reader confirms a daily Routine with its time and time zone, and with the apps closed the hosted service reads the interval since the previous scheduled boundary: "one occurrence per Routine and local date, even across clock changes or restarts" (product plan, section 3). botd's existing Routines (`cron.rs`) are cron expressions in the server's local time that fire at most once per matching minute in memory: they can't follow a reader's own zone, a daylight-saving gap skips them, a repeated hour fires them twice, and two botd processes would both fire. R14 (Briefing) needs a durable occurrence to hang the briefing, its one notice and its retries on.

## Decision

1. **A module of its own.** `server/src/daily_routine/` holds the store, scheduler, occurrence engine and routes; `zoned.rs` the time arithmetic. Its tables (`daily_routines`, `daily_routine_occurrences`) are made on first use, like the cohort and source tables, so the parallel Phase 1 slices don't all edit botd's migration list. A Server where nobody set a Routine has no tables, and the scheduler does nothing there. Erasure deletes a person's rows in its transaction.
2. **A Routine is a local time in an IANA zone, per person.** `HH:MM` (24-hour) and a zone name from the IANA database (`Europe/Zurich`, `America/New_York`), bundled into botd by `chrono-tz` so the answer never depends on the host's `tzdata`. One Routine per person.
3. **Each local date has exactly one instant.** A time that happens twice when the clocks go back is its first (`01:30` in London on 31 October 2027 is `00:30Z`, never also `01:30Z`). A time that never happens when they go forward is read with the offset from before the change, as RFC 5545 does (`02:30` in Zurich on 28 March 2027 is `03:30` summer time). An occurrence's window is `[previous date's instant, this date's instant)`, so consecutive windows meet exactly; across a change a window is 23 or 25 hours.
4. **The database enforces one occurrence per person, Routine and local date.** `UNIQUE (user_id, routine, local_date)`, inserted with `ON CONFLICT DO NOTHING`, so any number of ticks, restarts or botd processes make at most one. The key is the Routine kind, not the row: removing and setting a Routine again the same day never brings a second briefing for that date.
5. **A clean state machine.** `scheduled` → `running` → `succeeded` | `retry_scheduled` | `failed` | `skipped`. Claiming an attempt is a compare-and-set on the state and attempt count inside a `BEGIN IMMEDIATE` transaction, with a 15-minute lease; settling compares the lease, so an attempt that outlived its lease and was taken over changes nothing. A crashed attempt's lease expires and counts as one attempt.
6. **Every attempt rechecks its gates in the claiming transaction.** The Routine still exists and isn't paused; the person is active and not erased; `daily_briefing_v1` is on for their cohort ([ADR 0366](0366-cohort-workflow-flags.md)'s `enabled_in`); and their Microsoft 365 inbox is connected (`source::connected_in`). A failed gate settles the occurrence `skipped` with the reason (`removed`, `paused`, `not_active`, `workflow_disabled`, `source_not_connected`) and never reaches the briefing, so no token is read.
7. **Bounded retries.** A transient failure (Microsoft busy, the network) is retried after 1, 2, 4, 8 minutes (doubling, at most 30), or Microsoft's `Retry-After` if longer (never shortened), up to 5 attempts in all. A permanent failure (the grant revoked, tokens unreadable) is `failed` at once. Retries spent, an attempt starting more than 24 hours after it was due, or a crashed fifth attempt are `failed` too. Each failure commits with its `briefing.occurrence_failed` event, by the system, in one transaction.
8. **No late or surprise briefings.** Each tick looks at the local date of now and the one before in the Routine's zone. An occurrence is made only once its instant has passed, and never for an instant before the Routine was made, resumed or rescheduled (`active_from`): setting `07:30` at noon starts tomorrow, and resuming never briefs for a date missed while paused. Rescheduling drops an occurrence made for the old time but never started, and a claim skips one due before `active_from` as `rescheduled`. One first reached more than 6 hours late, after botd was down, is `skipped` as `missed`.
9. **A hook for R14.** `daily_routine::Briefer` takes the `Occurrence` (person, local date, zone, window, attempt) and returns `Delivered`, `Retry`, `Fail` or `Skip`. R14 installs it with `app.routines.set_briefer`; until then occurrences are `skipped` as `briefing_unavailable`. A briefer must use only that person's access and be safe to call again for a retry.
10. **Routes, version-independent.** Like R12's, outside `/api/v1/`; only a signed-in person (never a Bot, service account or API key):
    - `GET /api/briefing/routine`: the Routine (or null), its next occurrence, and the last 14.
    - `PUT /api/briefing/routine {time, timezone}`: sets it; needs `daily_briefing_v1`.
    - `POST /api/briefing/routine/pause` and `/resume`: resume needs the flag.
    - `DELETE /api/briefing/routine` → `{removed}`.

    Seeing, pausing and removing never need the flag, so turning it off never leaves anyone unable to stop their briefing. Each change and its audit event (`briefing.routine_set`, `briefing.routine_paused`, `briefing.routine_resumed`, `briefing.routine_removed`) commit together through `Db::record_with`; a request that changes nothing records nothing. Pausing or removing skips any occurrence waiting for an attempt.
11. **A 30-second loop.** `daily_routine::start` makes and claims due occurrences, runs each attempt on its own task, and prunes finished occurrences after 60 days. Tests drive the same code through `daily_routine::tick` with the clock in hand.

## Alternatives considered

- **Extend `cron.rs`.** Cron in the server's zone, fired from memory once per minute, can't promise one occurrence per local date across daylight saving, restarts or two processes; rewriting it would change every existing Routine.
- **The host's `tzdata`.** Containers often lack it or carry an old one; a bundled database answers the same everywhere and in tests.
- **Fire a missing time at the first minute after the gap (`03:00`).** RFC 5545's rule is what calendars do and keeps the window a whole day since yesterday's.
- **Fire a repeated time at its second instance.** Either is once; the first is the earlier briefing and the one calendars choose.
- **Backfill every date missed while botd was down or paused.** Yesterday's briefing hours late is noise; the next day's window starts at the previous scheduled boundary either way.
- **Key occurrences by the Routine row.** Removing and setting it again would allow a second briefing the same day.
- **Put the routes in `openapi.yaml`.** As with R12, it would bump the contract for one slice before A8 and W9 use it.

## Consequences

- R14 implements `Briefer`: read the window through R12, write the cited briefing to the reader's private chat and send one notice per occurrence, mapping R12's `source_revoked` and `source_unreadable` to `Fail` and `source_busy` and `source_error` to `Retry`.
- A8 and W9 build setup, coverage, pause and disconnect on these routes.
- A Routine's time is per minute; seconds and weekday rules wait for Routines with events.
- Changing the time takes effect from now: a time already past today waits for tomorrow, and a date that has had its occurrence gets no second.
