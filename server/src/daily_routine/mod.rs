//! The Daily Briefing Routine (ADR 0384): when each reader's briefing starts. A Routine is a
//! local time of day in an IANA zone, per person; it starts work and grants no authority.
//!
//! Each Routine has at most one occurrence per local date, enforced by the database, however
//! many schedulers tick, restart or race. An occurrence moves `scheduled` -> `running` ->
//! `succeeded`, `retry_scheduled` (transient failures, bounded exponential backoff), `failed`
//! (a permanent failure, or retries spent) or `skipped` (paused, removed, the person inactive,
//! the `daily_briefing_v1` flag off, no inbox connected, or missed while botd was down). Every
//! attempt rechecks those conditions in the transaction that claims it.
//!
//! The briefing itself is a [`Briefer`], which R14 installs; until then each occurrence is
//! skipped as `briefing_unavailable`. The tables are this module's own, made on first use.

pub mod zoned;

use crate::AppState;
use crate::audit::{Outcome as AuditOutcome, Who};
use crate::protocol::cohort::{self, DAILY_BRIEFING};
use crate::runner::App;
use crate::users::Caller;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Days, NaiveDate};
use chrono_tz::Tz;
use futures_util::future::BoxFuture;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

/// The only Routine so far: one Daily Briefing per person per local date.
pub const ROUTINE: &str = "daily_briefing";
const SECOND: i64 = 1_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;
/// Attempts per occurrence, the first included.
pub const MAX_ATTEMPTS: i64 = 5;
/// The wait before the second attempt; it doubles after each one, up to [`MAX_BACKOFF`].
pub const BASE_BACKOFF: i64 = MINUTE;
pub const MAX_BACKOFF: i64 = 30 * MINUTE;
/// How long one attempt may run before another scheduler may take it over.
pub const LEASE: i64 = 15 * MINUTE;
/// An occurrence first reached later than this after it was due is skipped as `missed`: a
/// briefing hours late, after botd was down, isn't the morning's briefing.
pub const GRACE: i64 = 6 * HOUR;
/// No attempt starts later than this after the occurrence was due.
pub const DEADLINE: i64 = 24 * HOUR;
/// Finished occurrences are kept this long, for the reader's history.
const KEEP: i64 = 60 * 24 * HOUR;
/// How often botd looks for due occurrences.
const TICK: std::time::Duration = std::time::Duration::from_secs(30);
/// Occurrences claimed per tick.
const BATCH: usize = 50;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS daily_routines (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  routine TEXT NOT NULL,
  local_time TEXT NOT NULL,
  timezone TEXT NOT NULL,
  paused_at INTEGER,
  active_from INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (user_id, routine)
);
CREATE TABLE IF NOT EXISTS daily_routine_occurrences (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  routine TEXT NOT NULL,
  routine_id TEXT NOT NULL,
  routine_revision INTEGER NOT NULL,
  local_date TEXT NOT NULL,
  timezone TEXT NOT NULL,
  due_at INTEGER NOT NULL,
  window_from INTEGER NOT NULL,
  window_to INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('scheduled', 'running', 'retry_scheduled', 'succeeded', 'failed', 'skipped')),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_attempt_at INTEGER,
  lease TEXT,
  lease_until INTEGER,
  reason TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  finished_at INTEGER,
  UNIQUE (user_id, routine, local_date)
);
CREATE INDEX IF NOT EXISTS daily_routine_occurrences_due ON daily_routine_occurrences(state, next_attempt_at);
CREATE INDEX IF NOT EXISTS daily_routine_occurrences_lease ON daily_routine_occurrences(state, lease_until);
";

// ---- The briefing hook ----

/// One attempt at one occurrence, as the [`Briefer`] gets it: whose, which local date, and
/// the inbox window to read (`[window_from, window_to)`, unix ms).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Occurrence {
    pub id: String,
    pub user_id: String,
    pub routine_id: String,
    pub routine_revision: i64,
    pub local_date: String,
    pub timezone: String,
    pub due_at: i64,
    pub window_from: i64,
    pub window_to: i64,
    /// This attempt's number, from 1.
    pub attempt: i64,
}

/// How an attempt ended.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub enum Outcome {
    /// The briefing was delivered.
    Delivered,
    /// A transient failure (Microsoft busy, the network): try again after the backoff, or
    /// after `after` ms if that is longer (Microsoft's `Retry-After`), up to [`MAX_BACKOFF`].
    Retry { reason: String, after: Option<i64> },
    /// A permanent failure (the grant revoked, the tokens unreadable): never retried.
    Fail { reason: String },
    /// Nothing to do this time, for `reason`.
    Skip { reason: String },
}

/// Runs the briefing for one attempt. R14 implements it; it must use only the occurrence's
/// person's own access, and be safe to call again for a retry of the same occurrence.
pub trait Briefer: Send + Sync {
    fn brief(&self, app: Arc<App>, occurrence: Occurrence) -> BoxFuture<'static, Outcome>;
}

/// The Routines' state, held by the App: whether the tables exist, and the briefer.
#[derive(Default)]
pub struct Routines {
    tables: AtomicBool,
    briefer: OnceLock<Arc<dyn Briefer>>,
}

impl Routines {
    /// Installs the briefing. Once, at startup (tests: per App).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_briefer(&self, b: Arc<dyn Briefer>) {
        let _ = self.briefer.set(b);
    }

    fn install(&self, c: &Connection) -> rusqlite::Result<()> {
        if !self.tables.load(Ordering::Acquire) {
            c.execute_batch(SCHEMA)?;
            self.tables.store(true, Ordering::Release);
        }
        Ok(())
    }
}

fn with<T>(app: &App, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    app.db.with_conn(|c| {
        app.routines.install(c)?;
        f(c)
    })
}

fn table(c: &Connection, name: &str) -> rusqlite::Result<bool> {
    c.query_row("SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?)", [name], |r| r.get(0))
}

/// Erasing a person deletes their Routine and its occurrences, in the erasure's transaction
/// (ADR 0102). Nothing to do before the tables exist.
pub fn erase(c: &Connection, user: &str) -> rusqlite::Result<()> {
    if table(c, "daily_routine_occurrences")? {
        c.execute("DELETE FROM daily_routine_occurrences WHERE user_id = ?", [user])?;
    }
    if table(c, "daily_routines")? {
        c.execute("DELETE FROM daily_routines WHERE user_id = ?", [user])?;
    }
    Ok(())
}

fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", crate::random_hex(12))
}

// ---- Routines ----

/// A person's Routine, as stored.
#[derive(Clone, Debug)]
struct Routine {
    id: String,
    user_id: String,
    local_time: String,
    timezone: String,
    paused_at: Option<i64>,
    active_from: i64,
    revision: i64,
    created_at: i64,
    updated_at: i64,
}

const ROUTINE_COLUMNS: &str = "id, user_id, local_time, timezone, paused_at, active_from, revision, created_at, updated_at";

fn routine_row(r: &rusqlite::Row) -> rusqlite::Result<Routine> {
    Ok(Routine {
        id: r.get(0)?,
        user_id: r.get(1)?,
        local_time: r.get(2)?,
        timezone: r.get(3)?,
        paused_at: r.get(4)?,
        active_from: r.get(5)?,
        revision: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

fn routine_of(c: &Connection, user: &str) -> rusqlite::Result<Option<Routine>> {
    c.query_row(&format!("SELECT {ROUTINE_COLUMNS} FROM daily_routines WHERE user_id = ? AND routine = ?"), [user, ROUTINE], routine_row).optional()
}

impl Routine {
    fn schedule(&self) -> Option<(Tz, chrono::NaiveTime)> {
        Some((zoned::zone(&self.timezone)?, zoned::time(&self.local_time)?))
    }
}

// ---- The scheduler ----

/// Makes the occurrences that are due at `now` for every Routine not paused: the local date
/// before and the one of `now` in the Routine's zone, each once, and none due before the
/// Routine was made, resumed or rescheduled. Returns how many it made.
pub fn schedule(app: &App, now: i64) -> rusqlite::Result<usize> {
    let routines = with(app, |c| {
        let mut s = c.prepare(&format!("SELECT {ROUTINE_COLUMNS} FROM daily_routines WHERE routine = ? AND paused_at IS NULL"))?;
        s.query_map([ROUTINE], routine_row)?.collect::<rusqlite::Result<Vec<_>>>()
    })?;
    let mut made = 0;
    for r in routines {
        let Some((tz, time)) = r.schedule() else { continue };
        let today = zoned::local_date(tz, now);
        for date in [today.checked_sub_days(Days::new(1)), Some(today)].into_iter().flatten() {
            let (from, due) = zoned::window(tz, date, time);
            if due > now || due < r.active_from {
                continue;
            }
            made += with(app, |c| insert_occurrence(c, &r, date, due, from, now))?;
        }
    }
    Ok(made)
}

/// The occurrence for `date`, unless it exists: the unique `(user, routine, local date)`
/// makes a second one, from another tick or scheduler, a no-op.
fn insert_occurrence(c: &Connection, r: &Routine, date: NaiveDate, due: i64, from: i64, now: i64) -> rusqlite::Result<usize> {
    c.execute(
        "INSERT INTO daily_routine_occurrences
           (id, user_id, routine, routine_id, routine_revision, local_date, timezone, due_at, window_from, window_to, state, attempts, next_attempt_at, created_at, updated_at)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?8, 'scheduled', 0, ?8, ?10, ?10
         WHERE EXISTS (SELECT 1 FROM daily_routines WHERE id = ?4 AND revision = ?5 AND paused_at IS NULL)
         ON CONFLICT (user_id, routine, local_date) DO NOTHING",
        params![new_id("occ"), r.user_id, ROUTINE, r.id, r.revision, date.to_string(), r.timezone, due, from, now],
    )
}

/// An occurrence row, as the claim reads it.
struct Row {
    occurrence: Occurrence,
    state: String,
    attempts: i64,
}

fn claimable(c: &Connection, now: i64, limit: usize) -> rusqlite::Result<Vec<Row>> {
    let mut s = c.prepare(
        "SELECT id, user_id, routine_id, routine_revision, local_date, timezone, due_at, window_from, window_to, state, attempts
         FROM daily_routine_occurrences
         WHERE (state IN ('scheduled', 'retry_scheduled') AND next_attempt_at <= ?1) OR (state = 'running' AND lease_until <= ?1)
         ORDER BY due_at, id LIMIT ?2",
    )?;
    s.query_map(params![now, limit as i64], |r| {
        let attempts: i64 = r.get(10)?;
        Ok(Row {
            occurrence: Occurrence {
                id: r.get(0)?,
                user_id: r.get(1)?,
                routine_id: r.get(2)?,
                routine_revision: r.get(3)?,
                local_date: r.get(4)?,
                timezone: r.get(5)?,
                due_at: r.get(6)?,
                window_from: r.get(7)?,
                window_to: r.get(8)?,
                attempt: attempts + 1,
            },
            state: r.get(9)?,
            attempts,
        })
    })?
    .collect()
}

/// What claiming found.
enum Claimed {
    Run(Occurrence, String),
    Settled,
    Lost,
}

/// Why an occurrence can't run now, if it can't: checked in the claim's transaction.
fn blocked(app: &App, c: &Connection, row: &Row, now: i64) -> rusqlite::Result<Option<(&'static str, &'static str)>> {
    let o = &row.occurrence;
    if row.state == "running" && row.attempts >= MAX_ATTEMPTS {
        return Ok(Some(("failed", "interrupted")));
    }
    if row.state == "scheduled" && row.attempts == 0 && now > o.due_at + GRACE {
        return Ok(Some(("skipped", "missed")));
    }
    if now > o.due_at + DEADLINE {
        return Ok(Some(("failed", "expired")));
    }
    let Some(r) = routine_of(c, &o.user_id)?.filter(|r| r.id == o.routine_id) else {
        return Ok(Some(("skipped", "removed")));
    };
    if r.paused_at.is_some() {
        return Ok(Some(("skipped", "paused")));
    }
    if row.attempts == 0 && o.due_at < r.active_from {
        return Ok(Some(("skipped", "rescheduled")));
    }
    let active: bool = c.query_row("SELECT status = 'active' AND erased_at IS NULL FROM users WHERE id = ?", [&o.user_id], |r| r.get(0)).optional()?.unwrap_or(false);
    if !active {
        return Ok(Some(("skipped", "not_active")));
    }
    if !cohort::enabled_in(app, c, &o.user_id, DAILY_BRIEFING)? {
        return Ok(Some(("skipped", "workflow_disabled")));
    }
    if !crate::source::connected_in(app, c, &o.user_id)? {
        return Ok(Some(("skipped", "source_not_connected")));
    }
    Ok(None)
}

/// Claims one occurrence for an attempt, if it is still where `row` saw it: compare and set
/// on its state and attempts, in one immediate transaction, so two schedulers never both run
/// the same attempt. A crashed attempt's lease expires and counts as one attempt.
fn claim(app: &App, row: &Row, now: i64) -> rusqlite::Result<Claimed> {
    let mut failed = None;
    let res = with(app, |c| {
        // The gates' tables, made outside the transaction: one that rolls back would take them
        // with it.
        cohort::enabled_in(app, c, &row.occurrence.user_id, DAILY_BRIEFING)?;
        crate::source::connected_in(app, c, &row.occurrence.user_id)?;
        let tx = Transaction::new_unchecked(c, TransactionBehavior::Immediate)?;
        let o = &row.occurrence;
        let still: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM daily_routine_occurrences WHERE id = ? AND state = ? AND attempts = ?)",
            params![o.id, row.state, row.attempts],
            |r| r.get(0),
        )?;
        if !still {
            return Ok(Claimed::Lost);
        }
        if let Some((state, reason)) = blocked(app, &tx, row, now)? {
            if state == "failed" {
                // Settled with its audit event below, in a transaction of their own.
                failed = Some(reason);
            } else {
                finish(&tx, &o.id, state, reason, now)?;
                tx.commit()?;
            }
            return Ok(Claimed::Settled);
        }
        let lease = crate::random_hex(16);
        tx.execute(
            "UPDATE daily_routine_occurrences SET state = 'running', attempts = attempts + 1, lease = ?2, lease_until = ?3, next_attempt_at = NULL, updated_at = ?4 WHERE id = ?1",
            params![o.id, lease, now + LEASE, now],
        )?;
        tx.commit()?;
        Ok(Claimed::Run(o.clone(), lease))
    })?;
    if let Some(reason) = failed {
        fail(app, &row.occurrence, Guard::Seen(&row.state, row.attempts), reason, row.attempts, now)?;
    }
    Ok(res)
}

fn finish(c: &Connection, id: &str, state: &str, reason: &str, now: i64) -> rusqlite::Result<usize> {
    c.execute(
        "UPDATE daily_routine_occurrences SET state = ?2, reason = ?3, lease = NULL, lease_until = NULL, next_attempt_at = NULL, updated_at = ?4, finished_at = ?4 WHERE id = ?1",
        params![id, state, reason, now],
    )
}

/// Which occurrence row a settle may change: one still in the state and attempt count a claim
/// saw, or one still running under a lease.
enum Guard<'a> {
    Seen(&'a str, i64),
    Lease(&'a str),
}

/// Settles an occurrence `failed`, with its `briefing.occurrence_failed` event in the same
/// transaction, if `guard` still holds. Answers whether it did.
fn fail(app: &App, o: &Occurrence, guard: Guard, reason: &str, attempts: i64, now: i64) -> rusqlite::Result<bool> {
    let e = Who::system("routines").event("briefing.occurrence_failed").target("user", &o.user_id).outcome(AuditOutcome::Failure);
    let set = "UPDATE daily_routine_occurrences SET state = 'failed', reason = ?2, lease = NULL, lease_until = NULL, next_attempt_at = NULL, updated_at = ?3, finished_at = ?3 WHERE id = ?1";
    let res = app.db.record_with(&e, |c, _, _| {
        let n = match guard {
            Guard::Seen(state, seen) => c.execute(&format!("{set} AND state = ?4 AND attempts = ?5"), params![o.id, reason, now, state, seen])?,
            Guard::Lease(lease) => c.execute(&format!("{set} AND state = 'running' AND lease = ?4"), params![o.id, reason, now, lease])?,
        };
        if n == 0 {
            return Err(abort(Abort::Unchanged));
        }
        Ok(json!({ "routine": ROUTINE, "occurrence": o.id, "localDate": o.local_date, "reason": reason, "attempts": attempts }))
    });
    match res {
        Ok(_) => Ok(true),
        Err(rusqlite::Error::ToSqlConversionFailure(e)) if e.is::<Abort>() => Ok(false),
        Err(e) => Err(e),
    }
}

/// The wait after attempt `n` (from 1) failed: 1, 2, 4, 8 ... minutes, at most [`MAX_BACKOFF`].
pub fn backoff(n: i64) -> i64 {
    BASE_BACKOFF.saturating_mul(1_i64 << (n - 1).clamp(0, 20)).min(MAX_BACKOFF)
}

/// Records how an attempt ended, if its lease is still the one held: an attempt that
/// outlived its lease and was taken over changes nothing.
pub fn settle(app: &App, o: &Occurrence, lease: &str, outcome: &Outcome, now: i64) -> rusqlite::Result<bool> {
    let (state, reason, next) = match outcome {
        Outcome::Delivered => ("succeeded", None, None),
        Outcome::Skip { reason } => ("skipped", Some(reason.as_str()), None),
        Outcome::Fail { reason } => ("failed", Some(reason.as_str()), None),
        Outcome::Retry { reason, after } => {
            // Microsoft's own wait is never shortened; the deadline bounds a very long one.
            let next = now.saturating_add(backoff(o.attempt).max(after.unwrap_or(0).max(0)));
            if o.attempt >= MAX_ATTEMPTS || next > o.due_at + DEADLINE {
                ("failed", Some(reason.as_str()), None)
            } else {
                ("retry_scheduled", Some(reason.as_str()), Some(next))
            }
        }
    };
    let reason = reason.map(|r| r.chars().take(200).collect::<String>());
    if state == "failed" {
        return fail(app, o, Guard::Lease(lease), reason.as_deref().unwrap_or(""), o.attempt, now);
    }
    let n = with(app, |c| {
        let finished = (next.is_none()).then_some(now);
        c.execute(
            "UPDATE daily_routine_occurrences SET state = ?3, reason = ?4, next_attempt_at = ?5, lease = NULL, lease_until = NULL, updated_at = ?6, finished_at = ?7
             WHERE id = ?1 AND lease = ?2 AND state = 'running'",
            params![o.id, lease, state, reason, next, now, finished],
        )
    })?;
    Ok(n == 1)
}

/// Claims the occurrences due at `now`, settling at once those that can't run. Returns the
/// attempts to run, each with its lease.
pub fn claim_due(app: &App, now: i64) -> rusqlite::Result<Vec<(Occurrence, String)>> {
    let rows = with(app, |c| claimable(c, now, BATCH))?;
    let mut out = Vec::new();
    for row in rows {
        if let Claimed::Run(o, lease) = claim(app, &row, now)? {
            out.push((o, lease));
        }
    }
    Ok(out)
}

/// Runs one claimed attempt with the installed [`Briefer`] and settles it at `clock()`.
pub async fn run(app: Arc<App>, o: Occurrence, lease: String, clock: impl Fn() -> i64 + Send + 'static) -> Outcome {
    let outcome = match app.routines.briefer.get().cloned() {
        Some(b) => b.brief(app.clone(), o.clone()).await,
        None => Outcome::Skip { reason: "briefing_unavailable".into() },
    };
    if let Err(e) = settle(&app, &o, &lease, &outcome, clock()) {
        crate::obs::log::log_warn!("routines: settling {}: {e}", o.id);
    }
    outcome
}

fn prune(app: &App, now: i64) -> rusqlite::Result<usize> {
    with(app, |c| c.execute("DELETE FROM daily_routine_occurrences WHERE finished_at IS NOT NULL AND finished_at < ?", [now - KEEP]))
}

/// One pass at `now`: make what is due, claim it, and run each attempt to its end. Tests
/// drive the clock through here; botd's loop is [`start`].
#[cfg_attr(not(test), allow(dead_code))]
pub async fn tick(app: &Arc<App>, now: i64) -> rusqlite::Result<Vec<Outcome>> {
    if !app.db.with_conn(|c| table(c, "daily_routines"))? {
        return Ok(Vec::new());
    }
    schedule(app, now)?;
    let claimed = claim_due(app, now)?;
    let mut out = Vec::new();
    for (o, lease) in claimed {
        out.push(run(app.clone(), o, lease, move || now).await);
    }
    Ok(out)
}

/// botd's scheduler: every 30 seconds, makes and claims due occurrences, and runs each
/// attempt on its own task so a slow briefing holds up no one else's.
pub fn start(app: Arc<App>) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(TICK);
        let mut last_prune = 0;
        loop {
            every.tick().await;
            let now = crate::db::now();
            let has_tables = app.db.with_conn(|c| table(c, "daily_routines")).unwrap_or(false);
            if !has_tables {
                continue;
            }
            let claimed = schedule(&app, now).and_then(|_| claim_due(&app, now));
            match claimed {
                Ok(claimed) => {
                    for (o, lease) in claimed {
                        tokio::spawn(run(app.clone(), o, lease, crate::db::now));
                    }
                }
                Err(e) => crate::obs::log::log_warn!("routines: {e}"),
            }
            if now - last_prune > HOUR {
                last_prune = now;
                if let Err(e) = prune(&app, now) {
                    crate::obs::log::log_warn!("routines: pruning: {e}");
                }
            }
        }
    });
}

// ---- Routes ----

/// Why a Routine request was refused. Each answers `{code, error}`, never cached.
#[derive(Debug)]
enum Refusal {
    NotAPerson,
    Disabled(cohort::WorkflowDisabled),
    Invalid(String),
    NotFound,
    Internal,
}

impl From<rusqlite::Error> for Refusal {
    fn from(e: rusqlite::Error) -> Refusal {
        crate::obs::log::log_warn!("routines: {e}");
        Refusal::Internal
    }
}

fn no_store(mut res: Response) -> Response {
    res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let (status, code, error) = match self {
            Refusal::Disabled(off) => return off.into_response(),
            Refusal::NotAPerson => (StatusCode::FORBIDDEN, "forbidden", "Only a person sets their own Daily Briefing.".to_string()),
            Refusal::Invalid(e) => (StatusCode::BAD_REQUEST, "invalid_request", e),
            Refusal::NotFound => (StatusCode::NOT_FOUND, "routine_not_found", "You have no Daily Briefing Routine. Set one first.".into()),
            Refusal::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal", "Couldn't read or save the Routine.".into()),
        };
        no_store((status, Json(json!({ "code": code, "error": error }))).into_response())
    }
}

type Out = Result<Response, Refusal>;

fn ok(v: Value) -> Out {
    Ok(no_store(Json(v).into_response()))
}

/// The signed-in person: Bots, service accounts and API keys never set a Routine.
fn person(caller: &Caller) -> Result<&crate::db::User, Refusal> {
    match (&caller.principal, &caller.user) {
        (crate::rbac::Principal::User(_), Some(u)) if caller.service.is_none() && caller.api_key.is_none() => Ok(u),
        _ => Err(Refusal::NotAPerson),
    }
}

fn flag_on(app: &App, user: &str) -> Result<(), Refusal> {
    cohort::require(app, Some(user), DAILY_BRIEFING).map_err(Refusal::Disabled)
}

/// Mounted under `/api`; every route is the signed-in person's own.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/briefing/routine", get(show).put(set).delete(remove))
        .route("/briefing/routine/pause", post(pause))
        .route("/briefing/routine/resume", post(resume))
}

/// The next occurrence a Routine will make, if it isn't paused: the first local date from
/// today whose time is still ahead, not before the Routine became active, and not taken.
fn next(c: &Connection, r: &Routine, now: i64) -> rusqlite::Result<Value> {
    let Some((tz, time)) = r.schedule().filter(|_| r.paused_at.is_none()) else { return Ok(Value::Null) };
    let today = zoned::local_date(tz, now);
    for d in 0..3 {
        let Some(date) = today.checked_add_days(Days::new(d)) else { break };
        let (from, due) = zoned::window(tz, date, time);
        if due < now || due < r.active_from {
            continue;
        }
        let taken: bool = c.query_row(
            "SELECT EXISTS (SELECT 1 FROM daily_routine_occurrences WHERE user_id = ? AND routine = ? AND local_date = ?)",
            params![r.user_id, ROUTINE, date.to_string()],
            |x| x.get(0),
        )?;
        if !taken {
            return Ok(json!({ "localDate": date.to_string(), "dueAt": due, "window": { "from": from, "to": due } }));
        }
    }
    Ok(Value::Null)
}

fn routine_json(c: &Connection, r: &Routine, now: i64) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.id,
        "time": r.local_time,
        "timezone": r.timezone,
        "paused": r.paused_at.is_some(),
        "pausedAt": r.paused_at,
        "revision": r.revision,
        "createdAt": r.created_at,
        "updatedAt": r.updated_at,
        "next": next(c, r, now)?,
    }))
}

fn occurrences_json(c: &Connection, user: &str) -> rusqlite::Result<Vec<Value>> {
    let mut s = c.prepare(
        "SELECT id, local_date, timezone, due_at, window_from, window_to, state, attempts, next_attempt_at, reason, finished_at
         FROM daily_routine_occurrences WHERE user_id = ? AND routine = ? ORDER BY local_date DESC LIMIT 14",
    )?;
    s.query_map([user, ROUTINE], |r| {
        Ok(json!({
            "id": r.get::<_, String>(0)?,
            "localDate": r.get::<_, String>(1)?,
            "timezone": r.get::<_, String>(2)?,
            "dueAt": r.get::<_, i64>(3)?,
            "window": { "from": r.get::<_, i64>(4)?, "to": r.get::<_, i64>(5)? },
            "state": r.get::<_, String>(6)?,
            "attempts": r.get::<_, i64>(7)?,
            "nextAttemptAt": r.get::<_, Option<i64>>(8)?,
            "reason": r.get::<_, Option<String>>(9)?,
            "finishedAt": r.get::<_, Option<i64>>(10)?,
        }))
    })?
    .collect()
}

fn view(app: &App, user: &str) -> rusqlite::Result<Value> {
    let now = crate::db::now();
    with(app, |c| {
        let routine = routine_of(c, user)?.map(|r| routine_json(c, &r, now)).transpose()?;
        Ok(json!({ "workflow": DAILY_BRIEFING, "routine": routine, "occurrences": occurrences_json(c, user)? }))
    })
}

/// `GET /api/briefing/routine`: the caller's Routine (or null), its next occurrence, and the
/// last 14. Works whatever the flag says.
async fn show(State(app): State<AppState>, Extension(caller): Extension<Caller>) -> Out {
    let user = person(&caller)?;
    ok(view(&app, &user.id)?)
}

/// Raised inside a change's transaction to roll it back with nothing recorded.
#[derive(Debug)]
enum Abort {
    Unchanged,
    Missing,
}

impl std::fmt::Display for Abort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Abort::Unchanged => "unchanged",
            Abort::Missing => "missing",
        })
    }
}

impl std::error::Error for Abort {}

fn abort(a: Abort) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(a))
}

/// Makes one change to the person's Routine and records `action` in the same transaction,
/// under the audit log's write lock. `f` returns the event's details, or aborts. Answers
/// whether anything changed.
fn change(app: &App, by: &Who, action: &str, user: &str, f: impl FnOnce(&Connection, Option<Routine>, i64) -> rusqlite::Result<Value>) -> Result<bool, Refusal> {
    // Outside the transaction: one that rolls back would take the new tables with it.
    with(app, |_| Ok(()))?;
    let now = crate::db::now();
    let res = app.db.record_with(&by.event(action).target("user", user), |c, _, _| {
        let r = routine_of(c, user)?;
        f(c, r, now)
    });
    match res {
        Ok(_) => Ok(true),
        Err(rusqlite::Error::ToSqlConversionFailure(e)) => match e.downcast_ref::<Abort>() {
            Some(Abort::Unchanged) => Ok(false),
            Some(Abort::Missing) => Err(Refusal::NotFound),
            None => Err(Refusal::Internal),
        },
        Err(e) => Err(e.into()),
    }
}

/// Settles the Routine's occurrences waiting for an attempt as `skipped`, for `reason`. One
/// already running finishes.
fn skip_waiting(c: &Connection, user: &str, reason: &str, now: i64) -> rusqlite::Result<usize> {
    c.execute(
        "UPDATE daily_routine_occurrences SET state = 'skipped', reason = ?3, next_attempt_at = NULL, updated_at = ?4, finished_at = ?4
         WHERE user_id = ?1 AND routine = ?2 AND state IN ('scheduled', 'retry_scheduled')",
        params![user, ROUTINE, reason, now],
    )
}

/// `PUT /api/briefing/routine {time: "HH:MM", timezone: IANA}`: sets the caller's Routine,
/// audited `briefing.routine_set`. Needs `daily_briefing_v1`. A changed time takes effect from
/// now: a time already past today waits for tomorrow, and a date that has had its occurrence
/// never gets a second.
async fn set(State(app): State<AppState>, Extension(caller): Extension<Caller>, Extension(by): Extension<Who>, body: Result<Json<Value>, JsonRejection>) -> Out {
    let user = person(&caller)?;
    flag_on(&app, &user.id)?;
    let Json(v) = body.map_err(|_| Refusal::Invalid("send a JSON object".into()))?;
    let time = v.get("time").and_then(Value::as_str).filter(|t| zoned::time(t).is_some());
    let time = time.ok_or_else(|| Refusal::Invalid("time must be HH:MM, 24-hour".into()))?.to_string();
    let timezone = v.get("timezone").and_then(Value::as_str).filter(|z| zoned::zone(z).is_some());
    let timezone = timezone.ok_or_else(|| Refusal::Invalid("timezone must be an IANA time zone, such as Europe/Zurich".into()))?.to_string();
    let changed = change(&app, &by, "briefing.routine_set", &user.id, |c, r, now| match r {
        Some(r) if r.local_time == time && r.timezone == timezone => Err(abort(Abort::Unchanged)),
        Some(r) => {
            c.execute(
                "UPDATE daily_routines SET local_time = ?2, timezone = ?3, active_from = ?4, revision = revision + 1, updated_at = ?4 WHERE id = ?1",
                params![r.id, time, timezone, now],
            )?;
            // One made for the old time but never started: nothing was briefed, so the new
            // time may still have that date.
            c.execute("DELETE FROM daily_routine_occurrences WHERE user_id = ? AND routine = ? AND state = 'scheduled' AND attempts = 0", params![r.user_id, ROUTINE])?;
            Ok(json!({ "routine": r.id, "time": time, "timezone": timezone, "from": { "time": r.local_time, "timezone": r.timezone }, "created": false }))
        }
        None => {
            let id = new_id("rtn");
            c.execute(
                "INSERT INTO daily_routines (id, user_id, routine, local_time, timezone, active_from, revision, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?6, ?6)",
                params![id, user.id, ROUTINE, time, timezone, now],
            )?;
            Ok(json!({ "routine": id, "time": time, "timezone": timezone, "created": true }))
        }
    })?;
    let mut v = view(&app, &user.id)?;
    v["changed"] = json!(changed);
    ok(v)
}

/// `POST /api/briefing/routine/pause`: no occurrence starts until resumed; one waiting for a
/// retry is skipped. Audited `briefing.routine_paused`. Works whatever the flag says.
async fn pause(State(app): State<AppState>, Extension(caller): Extension<Caller>, Extension(by): Extension<Who>) -> Out {
    let user = person(&caller)?;
    let changed = change(&app, &by, "briefing.routine_paused", &user.id, |c, r, now| {
        let r = r.ok_or_else(|| abort(Abort::Missing))?;
        if r.paused_at.is_some() {
            return Err(abort(Abort::Unchanged));
        }
        c.execute("UPDATE daily_routines SET paused_at = ?2, revision = revision + 1, updated_at = ?2 WHERE id = ?1", params![r.id, now])?;
        let skipped = skip_waiting(c, &r.user_id, "paused", now)?;
        Ok(json!({ "routine": r.id, "skipped": skipped }))
    })?;
    let mut v = view(&app, &user.id)?;
    v["changed"] = json!(changed);
    ok(v)
}

/// `POST /api/briefing/routine/resume`: occurrences start again from the next one due after
/// now; none missed while paused. Needs `daily_briefing_v1`. Audited `briefing.routine_resumed`.
async fn resume(State(app): State<AppState>, Extension(caller): Extension<Caller>, Extension(by): Extension<Who>) -> Out {
    let user = person(&caller)?;
    flag_on(&app, &user.id)?;
    let changed = change(&app, &by, "briefing.routine_resumed", &user.id, |c, r, now| {
        let r = r.ok_or_else(|| abort(Abort::Missing))?;
        if r.paused_at.is_none() {
            return Err(abort(Abort::Unchanged));
        }
        c.execute("UPDATE daily_routines SET paused_at = NULL, active_from = ?2, revision = revision + 1, updated_at = ?2 WHERE id = ?1", params![r.id, now])?;
        Ok(json!({ "routine": r.id }))
    })?;
    let mut v = view(&app, &user.id)?;
    v["changed"] = json!(changed);
    ok(v)
}

/// `DELETE /api/briefing/routine` → `{removed}`: turns the caller's Daily Briefing off.
/// Waiting occurrences are skipped; the history stays, so setting it again the same day
/// never brings a second briefing for that date. Audited `briefing.routine_removed`.
async fn remove(State(app): State<AppState>, Extension(caller): Extension<Caller>, Extension(by): Extension<Who>) -> Out {
    let user = person(&caller)?;
    let res = change(&app, &by, "briefing.routine_removed", &user.id, |c, r, now| {
        let r = r.ok_or_else(|| abort(Abort::Unchanged))?;
        c.execute("DELETE FROM daily_routines WHERE id = ?", [&r.id])?;
        let skipped = skip_waiting(c, &r.user_id, "removed", now)?;
        Ok(json!({ "routine": r.id, "skipped": skipped }))
    })?;
    ok(json!({ "removed": res }))
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod http_tests;
