//! The scheduler and occurrence engine on a real database, with the clock driven by hand:
//! daylight saving in real IANA zones, one occurrence per local date across concurrent
//! schedulers and restarts, retries with backoff, permanent failures, and every gate.

use super::*;
use crate::rbac::Role;
use std::collections::VecDeque;
use std::sync::Mutex;

/// A briefing that answers from a script (then `Delivered`), noting each attempt.
#[derive(Default)]
struct Script {
    answers: Mutex<VecDeque<Outcome>>,
    calls: Mutex<Vec<Occurrence>>,
}

impl Script {
    fn answering(answers: impl IntoIterator<Item = Outcome>) -> Arc<Script> {
        Arc::new(Script { answers: Mutex::new(answers.into_iter().collect()), ..Default::default() })
    }

    fn calls(&self) -> Vec<Occurrence> {
        self.calls.lock().unwrap().clone()
    }
}

impl Briefer for Script {
    fn brief(&self, _app: Arc<App>, o: Occurrence) -> BoxFuture<'static, Outcome> {
        self.calls.lock().unwrap().push(o);
        let next = self.answers.lock().unwrap().pop_front().unwrap_or(Outcome::Delivered);
        Box::pin(async move { next })
    }
}

fn utc(s: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(s).unwrap().timestamp_millis()
}

fn retry(reason: &str) -> Outcome {
    Outcome::Retry { reason: reason.into(), after: None }
}

/// A person in the pilot: an active member, in a cohort with `daily_briefing_v1` on, with an
/// inbox connected.
fn reader(app: &App, name: &str) -> String {
    let id = app.db.create_user(None, Some(&format!("{name}@example.com")), name, Role::Member).unwrap().id;
    join_pilot(app, &id);
    connect(app, &id);
    id
}

fn join_pilot(app: &App, user: &str) {
    app.db
        .with_conn(|c| {
            cohort::enabled_in(app, c, user, DAILY_BRIEFING)?;
            c.execute("INSERT OR REPLACE INTO protocol_cohort_members (account, cohort, revision, changed_at) VALUES (?, 'pilot', 1, 0)", [user])?;
            c.execute("INSERT OR REPLACE INTO protocol_cohort_flags (workflow, cohort, enabled, revision, changed_at) VALUES (?, 'pilot', 1, 1, 0)", [DAILY_BRIEFING])
        })
        .unwrap();
}

fn set_flag(app: &App, on: bool) {
    app.db.with_conn(|c| c.execute("UPDATE protocol_cohort_flags SET enabled = ? WHERE workflow = ?", params![on, DAILY_BRIEFING])).unwrap();
}

pub(super) fn connect(app: &App, user: &str) {
    app.db
        .with_conn(|c| {
            crate::source::connected_in(app, c, user)?;
            c.execute(
                "INSERT INTO source_accounts (id, user_id, provider, tenant, subject, username, scopes, tokens, access_expires_at, generation, connected_at)
                 VALUES (?1, ?2, 'm365', 't', ?2, NULL, 'Mail.Read', 'sealed', 0, 1, 0)",
                params![format!("src_{user}"), user],
            )
        })
        .unwrap();
}

fn disconnect(app: &App, user: &str) {
    app.db.with_conn(|c| c.execute("DELETE FROM source_accounts WHERE user_id = ?", [user])).unwrap();
}

/// Sets the person's Routine as the route does, active from `from`.
fn routine(app: &App, user: &str, time: &str, zone: &str, from: i64) {
    with(app, |c| {
        c.execute(
            "INSERT INTO daily_routines (id, user_id, routine, local_time, timezone, active_from, revision, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?6, ?6)",
            params![new_id("rtn"), user, ROUTINE, time, zone, from],
        )
    })
    .unwrap();
}

#[derive(Debug, Clone, PartialEq)]
struct Seen {
    local_date: String,
    due_at: i64,
    window: (i64, i64),
    state: String,
    attempts: i64,
    next_attempt_at: Option<i64>,
    reason: Option<String>,
}

fn occurrences(app: &App, user: &str) -> Vec<Seen> {
    with(app, |c| {
        let mut s = c.prepare(
            "SELECT local_date, due_at, window_from, window_to, state, attempts, next_attempt_at, reason FROM daily_routine_occurrences WHERE user_id = ? ORDER BY local_date",
        )?;
        s.query_map([user], |r| {
            Ok(Seen {
                local_date: r.get(0)?,
                due_at: r.get(1)?,
                window: (r.get(2)?, r.get(3)?),
                state: r.get(4)?,
                attempts: r.get(5)?,
                next_attempt_at: r.get(6)?,
                reason: r.get(7)?,
            })
        })?
        .collect()
    })
    .unwrap()
}

/// Ticks every `step` from `from` to `to` inclusive, as botd's loop would.
async fn ticks(app: &Arc<App>, from: i64, to: i64, step: i64) -> usize {
    let mut runs = 0;
    let mut now = from;
    while now <= to {
        runs += tick(app, now).await.unwrap().len();
        now += step;
    }
    runs
}

fn app_with(script: &Arc<Script>) -> Arc<App> {
    let app = crate::runner::test_app();
    app.routines.set_briefer(script.clone());
    app
}

#[tokio::test]
async fn clocks_going_back_still_brief_exactly_once() {
    // Each repeated hour: the routine's time happens twice that morning, the briefing once,
    // at the first.
    for (zone, time, date, first) in [
        ("Europe/London", "01:30", "2027-10-31", "2027-10-31T00:30:00Z"),
        ("Europe/Zurich", "02:30", "2027-10-31", "2027-10-31T00:30:00Z"),
        ("America/New_York", "01:30", "2027-11-07", "2027-11-07T05:30:00Z"),
    ] {
        let script = Script::answering([]);
        let app = app_with(&script);
        let ana = reader(&app, "ana");
        let first = utc(first);
        routine(&app, &ana, time, zone, first - HOUR);
        let runs = ticks(&app, first - 2 * HOUR, first + 4 * HOUR, MINUTE).await;
        assert_eq!(runs, 1, "{zone}: one briefing across both {time}s");
        let calls = script.calls();
        assert_eq!(calls.len(), 1, "{zone}");
        assert_eq!((calls[0].local_date.as_str(), calls[0].due_at), (date, first), "{zone}");
        let seen = occurrences(&app, &ana);
        assert_eq!(seen.len(), 1, "{zone}: {seen:?}");
        assert_eq!(seen[0].state, "succeeded");
        // The next day's window starts exactly where this one ended.
        let next = ticks(&app, first + 23 * HOUR, first + 26 * HOUR, 5 * MINUTE).await;
        assert_eq!(next, 1, "{zone}");
        let seen = occurrences(&app, &ana);
        assert_eq!(seen[1].window.0, seen[0].window.1, "{zone}: windows meet");
        assert_eq!(seen[1].window.1 - seen[1].window.0, 25 * HOUR, "{zone}: the day after the change is 25 hours");
    }
}

#[tokio::test]
async fn a_time_lost_to_clocks_going_forward_briefs_once_just_after() {
    for (zone, time, date, due) in [
        ("Europe/Zurich", "02:30", "2027-03-28", "2027-03-28T01:30:00Z"),
        ("Europe/London", "01:30", "2027-03-28", "2027-03-28T01:30:00Z"),
        ("America/New_York", "02:30", "2027-03-14", "2027-03-14T07:30:00Z"),
    ] {
        let script = Script::answering([]);
        let app = app_with(&script);
        let ana = reader(&app, "ana");
        let due = utc(due);
        routine(&app, &ana, time, zone, due - HOUR);
        assert_eq!(ticks(&app, due - 3 * HOUR, due - MINUTE, MINUTE).await, 0, "{zone}: nothing before");
        assert_eq!(ticks(&app, due, due + 3 * HOUR, MINUTE).await, 1, "{zone}");
        let seen = occurrences(&app, &ana);
        assert_eq!((seen.len(), seen[0].local_date.as_str(), seen[0].due_at), (1, date, due), "{zone}");
        assert_eq!(seen[0].window.1 - seen[0].window.0, 24 * HOUR, "{zone}: moved forward by the gap, so still a whole day since yesterday's");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_schedulers_and_restarts_never_make_a_second_occurrence() {
    let dir = crate::db::temp_path("routine-race");
    let (s1, s2) = (Script::answering([]), Script::answering([]));
    let a1 = crate::runner::test_app_in(dir.clone());
    a1.routines.set_briefer(s1.clone());
    let a2 = crate::runner::test_app_in(dir.clone());
    a2.routines.set_briefer(s2.clone());
    let ana = reader(&a1, "ana");
    let due = utc("2027-01-15T06:30:00Z");
    routine(&a1, &ana, "07:30", "Europe/Zurich", due - HOUR);

    // Two botd processes on one database, each ticking four times at once.
    let mut tasks = Vec::new();
    for i in 0..8 {
        let app = if i % 2 == 0 { a1.clone() } else { a2.clone() };
        tasks.push(tokio::spawn(async move { tick(&app, due + MINUTE).await.unwrap().len() }));
    }
    let mut runs = 0;
    for t in tasks {
        runs += t.await.unwrap();
    }
    assert_eq!(runs, 1);
    assert_eq!(s1.calls().len() + s2.calls().len(), 1);
    assert_eq!(occurrences(&a1, &ana).len(), 1);

    // After a restart, the same date is still done.
    let a3 = crate::runner::test_app_in(dir.clone());
    let s3 = Script::answering([]);
    a3.routines.set_briefer(s3.clone());
    assert_eq!(ticks(&a3, due + 2 * MINUTE, due + 2 * HOUR, 10 * MINUTE).await, 0);
    assert!(s3.calls().is_empty());
    assert_eq!(occurrences(&a3, &ana).len(), 1);
}

#[tokio::test]
async fn a_crashed_attempt_is_taken_over_once_its_lease_ends() {
    let dir = crate::db::temp_path("routine-crash");
    let a1 = crate::runner::test_app_in(dir.clone());
    let ana = reader(&a1, "ana");
    let due = utc("2027-01-15T06:30:00Z");
    routine(&a1, &ana, "07:30", "Europe/Zurich", due - HOUR);
    schedule(&a1, due).unwrap();
    let claimed = claim_due(&a1, due).unwrap();
    assert_eq!(claimed.len(), 1);
    let (stale, stale_lease) = claimed[0].clone();
    assert!(claim_due(&a1, due).unwrap().is_empty(), "claimed once");
    // a1 dies mid-attempt. The restarted botd waits out the lease, then runs attempt 2.
    let script = Script::answering([]);
    let a2 = crate::runner::test_app_in(dir.clone());
    a2.routines.set_briefer(script.clone());
    assert_eq!(tick(&a2, due + LEASE - MINUTE).await.unwrap().len(), 0, "still leased");
    assert_eq!(tick(&a2, due + LEASE).await.unwrap(), vec![Outcome::Delivered]);
    assert_eq!(script.calls()[0].attempt, 2);
    // The first attempt, waking late, changes nothing.
    assert!(!settle(&a1, &stale, &stale_lease, &Outcome::Fail { reason: "late".into() }, due + LEASE + MINUTE).unwrap());
    let seen = occurrences(&a2, &ana);
    assert_eq!((seen[0].state.as_str(), seen[0].attempts), ("succeeded", 2));
}

#[tokio::test]
async fn transient_failures_retry_with_exponential_backoff() {
    let script = Script::answering([retry("busy"), retry("busy"), Outcome::Retry { reason: "busy".into(), after: Some(10 * MINUTE) }, retry("network")]);
    let app = app_with(&script);
    let ana = reader(&app, "ana");
    let due = utc("2027-01-15T06:30:00Z");
    routine(&app, &ana, "07:30", "Europe/Zurich", due - HOUR);

    assert_eq!(tick(&app, due).await.unwrap().len(), 1);
    let s = &occurrences(&app, &ana)[0];
    assert_eq!((s.state.as_str(), s.attempts, s.next_attempt_at, s.reason.as_deref()), ("retry_scheduled", 1, Some(due + MINUTE), Some("busy")));
    assert_eq!(tick(&app, due + MINUTE - 1).await.unwrap().len(), 0, "not before the backoff");
    assert_eq!(tick(&app, due + MINUTE).await.unwrap().len(), 1);
    assert_eq!(occurrences(&app, &ana)[0].next_attempt_at, Some(due + 3 * MINUTE), "2 minutes");
    assert_eq!(tick(&app, due + 3 * MINUTE).await.unwrap().len(), 1);
    assert_eq!(occurrences(&app, &ana)[0].next_attempt_at, Some(due + 13 * MINUTE), "Retry-After beats 4 minutes");
    assert_eq!(tick(&app, due + 13 * MINUTE).await.unwrap().len(), 1);
    assert_eq!(occurrences(&app, &ana)[0].next_attempt_at, Some(due + 21 * MINUTE), "8 minutes");
    assert_eq!(tick(&app, due + 21 * MINUTE).await.unwrap(), vec![Outcome::Delivered]);
    let s = &occurrences(&app, &ana)[0];
    assert_eq!((s.state.as_str(), s.attempts, s.next_attempt_at), ("succeeded", 5, None));
    assert_eq!(script.calls().iter().map(|c| c.attempt).collect::<Vec<_>>(), vec![1, 2, 3, 4, 5]);
    assert_eq!((backoff(1), backoff(5), backoff(9), backoff(64)), (MINUTE, 16 * MINUTE, MAX_BACKOFF, MAX_BACKOFF));
}

#[tokio::test]
async fn retries_stop_at_the_most_attempts_and_fail() {
    let script = Script::answering((0..10).map(|_| retry("busy")));
    let app = app_with(&script);
    let ana = reader(&app, "ana");
    let due = utc("2027-01-15T06:30:00Z");
    routine(&app, &ana, "07:30", "Europe/Zurich", due - HOUR);
    ticks(&app, due, due + 3 * HOUR, MINUTE).await;
    assert_eq!(script.calls().len() as i64, MAX_ATTEMPTS);
    let s = &occurrences(&app, &ana)[0];
    assert_eq!((s.state.as_str(), s.attempts, s.reason.as_deref()), ("failed", MAX_ATTEMPTS, Some("busy")));
    let events = app.db.audit_events(&crate::audit::Filter { actions: vec!["briefing.occurrence_failed".into()], ..Default::default() }, 10, true);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].details["reason"], "busy");
}

#[tokio::test]
async fn a_permanent_failure_is_never_retried() {
    let script = Script::answering([Outcome::Fail { reason: "source_revoked".into() }]);
    let app = app_with(&script);
    let ana = reader(&app, "ana");
    let due = utc("2027-01-15T06:30:00Z");
    routine(&app, &ana, "07:30", "Europe/Zurich", due - HOUR);
    assert_eq!(ticks(&app, due, due + 6 * HOUR, MINUTE).await, 1);
    let s = &occurrences(&app, &ana)[0];
    assert_eq!((s.state.as_str(), s.attempts, s.reason.as_deref()), ("failed", 1, Some("source_revoked")));
}

#[tokio::test]
async fn a_paused_routine_makes_and_starts_nothing() {
    let script = Script::answering([retry("busy")]);
    let app = app_with(&script);
    let ana = reader(&app, "ana");
    let due = utc("2027-01-15T06:30:00Z");
    routine(&app, &ana, "07:30", "Europe/Zurich", due - HOUR);
    with(&app, |c| c.execute("UPDATE daily_routines SET paused_at = 1", [])).unwrap();
    assert_eq!(ticks(&app, due - HOUR, due + 2 * HOUR, MINUTE).await, 0);
    assert!(occurrences(&app, &ana).is_empty(), "paused: no occurrence at all");

    // Paused while waiting for a retry: the retry never starts.
    let tomorrow = due + 24 * HOUR;
    with(&app, |c| c.execute("UPDATE daily_routines SET paused_at = NULL, active_from = ?", [tomorrow - HOUR])).unwrap();
    assert_eq!(tick(&app, tomorrow).await.unwrap().len(), 1);
    with(&app, |c| c.execute("UPDATE daily_routines SET paused_at = ?", [tomorrow])).unwrap();
    assert_eq!(ticks(&app, tomorrow + MINUTE, tomorrow + HOUR, MINUTE).await, 0);
    let s = occurrences(&app, &ana);
    assert_eq!((s.len(), s[0].state.as_str(), s[0].reason.as_deref()), (1, "skipped", Some("paused")));
    assert_eq!(script.calls().len(), 1);
}

#[tokio::test]
async fn nothing_runs_without_the_flag_an_active_person_or_an_inbox() {
    let script = Script::answering([]);
    let app = app_with(&script);
    let due = utc("2027-01-15T06:30:00Z");
    let outsider = app.db.create_user(None, Some("out@example.com"), "out", Role::Member).unwrap().id;
    connect(&app, &outsider);
    let unplugged = app.db.create_user(None, Some("cy@example.com"), "cy", Role::Member).unwrap().id;
    join_pilot(&app, &unplugged);
    let gone = reader(&app, "bo");
    app.db.with_conn(|c| c.execute("UPDATE users SET status = 'disabled' WHERE id = ?", [&gone])).unwrap();
    for u in [&outsider, &unplugged, &gone] {
        routine(&app, u, "07:30", "Europe/Zurich", due - HOUR);
    }
    assert_eq!(ticks(&app, due, due + HOUR, 5 * MINUTE).await, 0);
    assert!(script.calls().is_empty());
    for (u, why) in [(&outsider, "workflow_disabled"), (&unplugged, "source_not_connected"), (&gone, "not_active")] {
        let s = occurrences(&app, u);
        assert_eq!((s.len(), s[0].state.as_str(), s[0].reason.as_deref()), (1, "skipped", Some(why)));
    }

    // The flag turned off for the cohort, or the inbox disconnected, between retries.
    let script = Script::answering([retry("busy"), retry("busy")]);
    let app = app_with(&script);
    let (ana, dy) = (reader(&app, "ana"), reader(&app, "dy"));
    routine(&app, &ana, "07:30", "Europe/Zurich", due - HOUR);
    assert_eq!(tick(&app, due).await.unwrap().len(), 1);
    set_flag(&app, false);
    assert_eq!(ticks(&app, due + MINUTE, due + HOUR, MINUTE).await, 0);
    assert_eq!(occurrences(&app, &ana)[0].reason.as_deref(), Some("workflow_disabled"));
    set_flag(&app, true);
    routine(&app, &dy, "09:00", "Europe/Zurich", due - HOUR);
    let due9 = utc("2027-01-15T08:00:00Z");
    assert_eq!(tick(&app, due9).await.unwrap().len(), 1);
    disconnect(&app, &dy);
    assert_eq!(ticks(&app, due9 + MINUTE, due9 + HOUR, MINUTE).await, 0);
    assert_eq!(occurrences(&app, &dy)[0].reason.as_deref(), Some("source_not_connected"));
    assert_eq!(script.calls().len(), 2);
}

#[tokio::test]
async fn late_or_new_routines_never_brief_for_a_time_already_past() {
    let script = Script::answering([]);
    let app = app_with(&script);
    let (ana, bo, cy) = (reader(&app, "ana"), reader(&app, "bo"), reader(&app, "cy"));
    let due = utc("2027-01-15T06:30:00Z");
    // Made after today's time: tomorrow is the first.
    routine(&app, &ana, "07:30", "Europe/Zurich", due + HOUR);
    routine(&app, &bo, "07:30", "Europe/Zurich", due - HOUR);
    routine(&app, &cy, "07:30", "Europe/Zurich", due - HOUR);
    // botd was down: back within the grace period, bo and cy still get today's.
    assert_eq!(tick(&app, due + 2 * HOUR).await.unwrap().len(), 2);
    assert!(occurrences(&app, &ana).is_empty());
    // Down past the grace period: skipped as missed, never briefed.
    let tomorrow = due + 24 * HOUR;
    assert_eq!(tick(&app, tomorrow + GRACE + MINUTE).await.unwrap().len(), 0);
    for u in [&ana, &bo, &cy] {
        let s = occurrences(&app, u);
        let last = s.last().unwrap();
        assert_eq!((last.local_date.as_str(), last.state.as_str(), last.reason.as_deref()), ("2027-01-16", "skipped", Some("missed")));
    }
    assert_eq!(script.calls().len(), 2);
}

#[tokio::test]
async fn without_a_briefer_occurrences_are_skipped() {
    let app = crate::runner::test_app();
    let ana = reader(&app, "ana");
    let due = utc("2027-01-15T06:30:00Z");
    routine(&app, &ana, "07:30", "Europe/Zurich", due - HOUR);
    assert_eq!(tick(&app, due).await.unwrap(), vec![Outcome::Skip { reason: "briefing_unavailable".into() }]);
    assert_eq!(occurrences(&app, &ana)[0].state, "skipped");
}

#[tokio::test]
async fn erasure_deletes_the_routine_and_its_occurrences() {
    let script = Script::answering([]);
    let app = app_with(&script);
    let (ana, bo) = (reader(&app, "ana"), reader(&app, "bo"));
    let due = utc("2027-01-15T06:30:00Z");
    routine(&app, &ana, "07:30", "Europe/Zurich", due - HOUR);
    routine(&app, &bo, "07:30", "Europe/Zurich", due - HOUR);
    assert_eq!(tick(&app, due).await.unwrap().len(), 2);
    app.db.erase_user(&ana, "erased-1", None, &[]).unwrap();
    assert!(occurrences(&app, &ana).is_empty());
    assert!(with(&app, |c| routine_of(c, &ana)).unwrap().is_none());
    assert_eq!(occurrences(&app, &bo).len(), 1, "others keep theirs");
    assert_eq!(tick(&app, due + 24 * HOUR).await.unwrap().len(), 1, "only bo's");
}

#[tokio::test]
async fn a_server_without_routines_has_no_tables() {
    let app = crate::runner::test_app();
    assert!(tick(&app, utc("2027-01-15T06:30:00Z")).await.unwrap().is_empty());
    assert!(!app.db.with_conn(|c| table(c, "daily_routines")).unwrap());
    let id = app.db.create_user(None, Some("ana@example.com"), "ana", Role::Member).unwrap().id;
    app.db.erase_user(&id, "erased-1", None, &[]).unwrap();
}

#[tokio::test]
async fn microsofts_longer_wait_is_kept_up_to_the_deadline() {
    let script = Script::answering([Outcome::Retry { reason: "busy".into(), after: Some(2 * HOUR) }, Outcome::Retry { reason: "busy".into(), after: Some(30 * HOUR) }]);
    let app = app_with(&script);
    let ana = reader(&app, "ana");
    let due = utc("2027-01-15T06:30:00Z");
    routine(&app, &ana, "07:30", "Europe/Zurich", due - HOUR);
    tick(&app, due).await.unwrap();
    assert_eq!(occurrences(&app, &ana)[0].next_attempt_at, Some(due + 2 * HOUR), "never sooner than Retry-After");
    assert_eq!(ticks(&app, due + MINUTE, due + 2 * HOUR - MINUTE, 10 * MINUTE).await, 0);
    tick(&app, due + 2 * HOUR).await.unwrap();
    let s = &occurrences(&app, &ana)[0];
    assert_eq!((s.state.as_str(), s.attempts), ("failed", 2), "a wait past the deadline fails now");
}

#[tokio::test]
async fn a_rescheduled_occurrence_never_started_does_not_start() {
    let script = Script::answering([]);
    let app = app_with(&script);
    let ana = reader(&app, "ana");
    let due = utc("2027-01-15T06:30:00Z");
    routine(&app, &ana, "07:30", "Europe/Zurich", due - HOUR);
    assert_eq!(schedule(&app, due).unwrap(), 1);
    // Rescheduled before any scheduler claimed it.
    with(&app, |c| c.execute("UPDATE daily_routines SET local_time = '07:00', active_from = ?, revision = revision + 1", [due + MINUTE])).unwrap();
    assert_eq!(tick(&app, due + 2 * MINUTE).await.unwrap().len(), 0);
    let s = &occurrences(&app, &ana)[0];
    assert_eq!((s.state.as_str(), s.reason.as_deref()), ("skipped", Some("rescheduled")));
    assert!(script.calls().is_empty());
}

#[tokio::test]
async fn a_fifth_attempt_that_crashed_fails_with_its_audit_event() {
    let app = crate::runner::test_app();
    let ana = reader(&app, "ana");
    let due = utc("2027-01-15T06:30:00Z");
    routine(&app, &ana, "07:30", "Europe/Zurich", due - HOUR);
    schedule(&app, due).unwrap();
    with(&app, |c| c.execute("UPDATE daily_routine_occurrences SET state = 'running', attempts = ?, lease = 'gone', lease_until = ?", params![MAX_ATTEMPTS, due + HOUR])).unwrap();
    assert!(claim_due(&app, due + HOUR).unwrap().is_empty());
    let s = &occurrences(&app, &ana)[0];
    assert_eq!((s.state.as_str(), s.reason.as_deref()), ("failed", Some("interrupted")));
    let events = app.db.audit_events(&crate::audit::Filter { actions: vec!["briefing.occurrence_failed".into()], ..Default::default() }, 10, true);
    assert_eq!((events.len(), events[0].details["reason"].as_str()), (1, Some("interrupted")));
    assert!(claim_due(&app, due + 2 * HOUR).unwrap().is_empty());
    assert_eq!(app.db.audit_events(&crate::audit::Filter { actions: vec!["briefing.occurrence_failed".into()], ..Default::default() }, 10, true).len(), 1, "once");
}
