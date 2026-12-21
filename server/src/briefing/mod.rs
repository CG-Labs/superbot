//! The Daily Briefing (ADR 0385, slice R14): each due occurrence of a person's Routine
//! (R13, ADR 0384) reads their own Microsoft 365 inbox window (R12, ADR 0374), and commits
//! one cited message to their private briefing thread through the ordered log (R7), which
//! counts it unread (R9). Then at most one push (R11) says only that it is ready.
//!
//! The briefing thread is botd's own, one per person, with them as its only member. Nothing
//! else answers it: a follow-up asked there is answered here, read-only, from the same
//! window read again. There is no model and no tool, so nothing an email says can send,
//! change, approve or fetch anything; see [`compose`] for how its text is kept inert.
//!
//! `briefing_deliveries` keeps one row per occurrence, written in the same transaction as
//! the message, so a retry or restart never posts twice, and its push state moves
//! `pending` to `sending` once, so it never pushes twice either.

pub mod compose;

use crate::audit::{Outcome as AuditOutcome, Who};
use crate::daily_routine::{Briefer, Occurrence, Outcome};
use crate::db::PushKind;
use crate::protocol::cohort::{self, DAILY_BRIEFING};
use crate::protocol_chat::{self as chat, Op, RunState};
use crate::protocol_log::{self as log, Abort};
use crate::runner::App;
use crate::source::{self, ReadFailure};
use compose::Coverage;
use futures_util::future::BoxFuture;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// The briefing thread's Bot: botd itself, never a hosted Bot or harness.
pub const BOT: &str = "daily-briefing";
pub const TITLE: &str = "Daily Briefing";
/// What a push says, whatever was in the inbox.
pub const PUSH_TITLE: &str = "Daily Briefing";
pub const PUSH_BODY: &str = "Your Daily Briefing is ready.";
/// The most messages one briefing or answer reads.
pub const MAX_MESSAGES: usize = 100;
/// How long delivery rows are kept.
const KEEP: i64 = 60 * 24 * 3_600_000;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS briefing_deliveries (
  occurrence_id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  local_date TEXT NOT NULL,
  timezone TEXT NOT NULL,
  thread_id TEXT NOT NULL,
  message_id TEXT NOT NULL UNIQUE,
  source_id TEXT NOT NULL,
  window_from INTEGER NOT NULL,
  window_to INTEGER NOT NULL,
  messages INTEGER NOT NULL,
  truncated INTEGER NOT NULL,
  notice TEXT NOT NULL CHECK (notice IN ('pending', 'sending', 'sent', 'failed', 'none')),
  notice_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS briefing_deliveries_user ON briefing_deliveries(user_id, window_to);

CREATE TABLE IF NOT EXISTS briefing_claims (
  run_id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  owner TEXT NOT NULL,
  until INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS briefing_claims_user ON briefing_claims(user_id);
";

fn install(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch(SCHEMA)
}

fn with<T>(app: &App, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    app.db.with_conn(|c| {
        install(c)?;
        f(c)
    })
}

fn digest(s: &str) -> String {
    Sha256::digest(s.as_bytes())[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// The person's briefing thread: the same ID every time, theirs alone.
pub fn thread_id(user: &str) -> String {
    format!("brf_{}", digest(&format!("superbot.briefing/{user}")))
}

/// The message an occurrence posts: one per occurrence, whichever attempt posts it.
fn message_id(occurrence: &str) -> String {
    format!("msg_brf_{}", digest(&format!("superbot.briefing.message/{occurrence}")))
}

/// Erasing a person deletes their briefing thread and delivery records, in the erasure's
/// transaction (ADR 0102).
pub fn erase(c: &Connection, user: &str) -> rusqlite::Result<()> {
    chat::erase_thread(c, &thread_id(user))?;
    let exists: bool = c.query_row("SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'briefing_deliveries')", [], |r| r.get(0))?;
    if exists {
        c.execute("DELETE FROM briefing_deliveries WHERE user_id = ?", [user])?;
    }
    let claims: bool = c.query_row("SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'briefing_claims')", [], |r| r.get(0))?;
    if claims {
        c.execute("DELETE FROM briefing_claims WHERE user_id = ?", [user])?;
    }
    Ok(())
}

/// Whether the person is active and in the pilot, read in the caller's transaction.
fn allowed(app: &App, c: &Connection, user: &str) -> rusqlite::Result<bool> {
    let active: bool = c.query_row("SELECT status = 'active' AND erased_at IS NULL FROM users WHERE id = ?", [user], |r| r.get(0)).optional()?.unwrap_or(false);
    Ok(active && cohort::enabled_in(app, c, user, DAILY_BRIEFING)?)
}

/// Opens the person's briefing thread if it isn't there yet, and only while they're still
/// allowed one: an erasure or a flag turned off during the inbox read leaves nothing.
fn ensure_thread(app: &App, server: &str, user: &str, at: i64) -> log::Result<String> {
    let id = thread_id(user);
    let exists: bool = app.db.with_conn(|c| c.query_row("SELECT EXISTS (SELECT 1 FROM protocol_chat_threads WHERE id = ?)", [&id], |r| r.get(0)))?;
    if !exists {
        let guard = |c: &Connection| -> Result<(), Abort> { if allowed(app, c, user)? { Ok(()) } else { Err(Abort::Failed(OFF.into())) } };
        match app.db.with_conn(|c| chat::open_thread_with(c, server, at, &id, BOT, TITLE, &[user], guard)) {
            Ok(_) => {}
            // Another attempt opened it first.
            Err(log::Error::Failed(m)) if m.ends_with("already exists") => {}
            Err(e) => return Err(e),
        }
    }
    Ok(id)
}

const DUPLICATE: &str = "briefing: already delivered";
const OFF: &str = "briefing: not allowed";
const DISCONNECTED: &str = "briefing: not connected";
const RECONNECTED: &str = "briefing: reconnected during the read";
const LOST: &str = "briefing: claim lost";

fn read_outcome(f: ReadFailure) -> Outcome {
    match f {
        ReadFailure::NotConnected => Outcome::Skip { reason: "source_not_connected".into() },
        ReadFailure::Revoked => Outcome::Fail { reason: "source_revoked".into() },
        ReadFailure::Unreadable => Outcome::Fail { reason: "source_unreadable".into() },
        ReadFailure::Unconfigured => Outcome::Fail { reason: "source_unavailable".into() },
        ReadFailure::Busy(after) => Outcome::Retry { reason: "source_busy".into(), after: after.map(|s| s.min(3600) as i64 * 1000) },
        ReadFailure::Upstream => Outcome::Retry { reason: "source_error".into(), after: None },
        ReadFailure::Changed => Outcome::Retry { reason: "source_changed".into(), after: None },
        ReadFailure::Internal => Outcome::Retry { reason: "internal".into(), after: None },
    }
}

/// The R13 briefer botd installs at startup.
pub struct DailyBriefing;

impl Briefer for DailyBriefing {
    fn brief(&self, app: Arc<App>, o: Occurrence) -> BoxFuture<'static, Outcome> {
        Box::pin(async move { deliver(&app, &o).await })
    }
}

async fn deliver(app: &Arc<App>, o: &Occurrence) -> Outcome {
    let retry = |e: &dyn std::fmt::Display| {
        crate::obs::log::log_warn!("briefing {}: {e}", o.id);
        Outcome::Retry { reason: "internal".into(), after: None }
    };
    let done = match with(app, |c| c.query_row("SELECT EXISTS (SELECT 1 FROM briefing_deliveries WHERE occurrence_id = ?)", [&o.id], |r| r.get::<_, bool>(0))) {
        Ok(d) => d,
        Err(e) => return retry(&e),
    };
    if !done {
        if let Err(e) = prune(app, crate::db::now()) {
            crate::obs::log::log_warn!("briefing: pruning: {e}");
        }
        let read = match source::read_window(app, &o.user_id, source::m365::Window { from: o.window_from, to: o.window_to }, MAX_MESSAGES).await {
            Ok(r) => r,
            Err(f) => return read_outcome(f),
        };
        let cov = Coverage { from: o.window_from, to: o.window_to, truncated: read.truncated };
        let composed = compose::briefing(&read.messages, cov, &o.timezone);
        let server = app.protocol.server_id(&app.db).to_string();
        let at = crate::db::now();
        let thread = match ensure_thread(app, &server, &o.user_id, at) {
            Ok(t) => t,
            Err(log::Error::Failed(m)) if m == OFF => return Outcome::Skip { reason: "workflow_disabled".into() },
            Err(e) => return retry(&e),
        };
        let id = message_id(&o.id);
        let guard = |c: &Connection| -> Result<(), Abort> {
            install(c)?;
            let have: bool = c.query_row("SELECT EXISTS (SELECT 1 FROM briefing_deliveries WHERE occurrence_id = ?)", [&o.id], |r| r.get(0))?;
            if have {
                return Err(Abort::Failed(DUPLICATE.into()));
            }
            if !allowed(app, c, &o.user_id)? {
                return Err(Abort::Failed(OFF.into()));
            }
            match source::current_in(app, c, &o.user_id)? {
                None => return Err(Abort::Failed(OFF.into())),
                // Reconnected during the read: these citations name the old connection.
                Some(s) if s != read.source => return Err(Abort::Failed(RECONNECTED.into())),
                Some(_) => {}
            }
            c.execute(
                "INSERT INTO briefing_deliveries (occurrence_id, user_id, local_date, timezone, thread_id, message_id, source_id, window_from, window_to, messages, truncated, notice, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'pending', ?12)",
                params![o.id, o.user_id, o.local_date, o.timezone, thread, id, read.source, o.window_from, o.window_to, read.messages.len() as i64, read.truncated, at],
            )?;
            Ok(())
        };
        let ops = vec![Op::Cited { id: id.clone(), text: composed.text, run_id: None, citations: composed.citations }];
        match app.db.with_conn(|c| chat::commit_with(c, &server, &thread, at, guard, ops)) {
            Ok(_) => {
                let e = Who::system("briefing").event("briefing.delivered").target("user", &o.user_id).outcome(AuditOutcome::Success);
                app.db.record(&e.details(json!({
                    "occurrence": o.id, "localDate": o.local_date, "thread": thread, "message": id,
                    "window": { "from": o.window_from, "to": o.window_to }, "messages": read.messages.len(), "truncated": read.truncated,
                })));
            }
            Err(log::Error::Failed(m)) if m == DUPLICATE => {}
            Err(log::Error::Failed(m)) if m == OFF => return Outcome::Skip { reason: "workflow_disabled".into() },
            Err(log::Error::Failed(m)) if m == RECONNECTED => return Outcome::Retry { reason: "source_changed".into(), after: None },
            Err(e) => return retry(&e),
        }
    }
    notify(app, &o.id, &o.user_id).await;
    Outcome::Delivered
}

/// The one push for an occurrence, if it hasn't been tried: whoever moves its notice from
/// `pending` to `sending` sends it, once. A crash after that leaves it `sending`, unsent.
async fn notify(app: &App, occurrence: &str, user: &str) {
    let set = |state: &str, from: &str| with(app, |c| c.execute("UPDATE briefing_deliveries SET notice = ?1, notice_at = ?2 WHERE occurrence_id = ?3 AND notice = ?4", params![state, crate::db::now(), occurrence, from]));
    let push = app.notifier.get().and_then(|n| n.push.clone());
    let devices = push.as_ref().map(|p| p.devices(&app.db, &[user.to_string()], PushKind::Routines)).unwrap_or_default();
    let (Some(push), false) = (push, devices.is_empty()) else {
        let _ = set("none", "pending");
        return;
    };
    match set("sending", "pending") {
        Ok(1) => {}
        Ok(_) => return,
        Err(e) => {
            crate::obs::log::log_warn!("briefing {occurrence}: {e}");
            return;
        }
    }
    let sent = push.send(&devices, PUSH_TITLE, PUSH_BODY, &json!({ "type": "briefing", "url": "/home" })).await;
    crate::notify::push::forget_gone(&app.db, &sent.gone);
    let ok = sent.delivered > 0;
    let _ = set(if ok { "sent" } else { "failed" }, "sending");
    let e = Who::system("briefing").event("briefing.notified").target("user", user).outcome(if ok { AuditOutcome::Success } else { AuditOutcome::Failure });
    app.db.record(&e.details(json!({ "occurrence": occurrence, "devices": devices.len(), "delivered": sent.delivered, "failed": sent.failed })));
}

/// Deletes delivery rows older than [`KEEP`].
fn prune(app: &App, now: i64) -> rusqlite::Result<usize> {
    with(app, |c| c.execute("DELETE FROM briefing_deliveries WHERE created_at < ?", [now - KEEP]))
}

// ---- Follow-ups ----

/// One worker per person per running botd. Keyed by the `App` too, so a botd started again
/// on the same database (a restart, in tests) never waits on one that is gone.
type Locks = Mutex<HashMap<(usize, String), Arc<tokio::sync::Mutex<()>>>>;

fn locks() -> &'static Locks {
    static LOCKS: OnceLock<Locks> = OnceLock::new();
    LOCKS.get_or_init(Default::default)
}

/// After a `message.send` to the sender's briefing thread: answers its queued Runs.
pub fn follow_up(app: Arc<App>, user: String) {
    tokio::spawn(async move {
        if let Err(e) = answer_queued(&app, &user).await {
            crate::obs::log::log_warn!("briefing follow-up: {e}");
        }
    });
}

/// At startup: answers the follow-ups a stopped botd left queued, or claimed and never
/// finished.
pub fn resume(app: Arc<App>) {
    let users = app.db.with_conn(|c| {
        let mut s = c.prepare(
            "SELECT DISTINCT m.account_id FROM protocol_chat_runs r JOIN protocol_chat_threads t ON t.id = r.thread_id
             JOIN protocol_chat_members m ON m.thread_id = t.id WHERE t.bot_id = ?1 AND r.state IN ('queued', 'running')",
        )?;
        s.query_map([BOT], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()
    });
    match users {
        Ok(users) => {
            for user in users {
                follow_up(app.clone(), user);
            }
        }
        Err(e) => crate::obs::log::log_warn!("briefing: resuming follow-ups: {e}"),
    }
}

/// How long a worker's claim on a follow-up holds before another botd on the same database
/// may take it over: far longer than one Microsoft read.
const LEASE: i64 = 5 * 60_000;
/// How many times an answer is read again when the inbox is reconnected during the read.
const REREADS: usize = 3;

/// The person's oldest unfinished follow-up, if a worker should take it: queued, or claimed
/// by a worker whose lease ran out. Otherwise, when its live lease ends.
enum Next {
    Take { run: String, queued: bool, asked: Option<String> },
    Wait(i64),
    Done,
}

fn next(app: &App, thread: &str, now: i64) -> rusqlite::Result<Next> {
    with(app, |c| {
        let mut s = c.prepare(
            "SELECT r.id, r.state, r.message_id, k.until FROM protocol_chat_runs r JOIN protocol_chat_threads t ON t.id = r.thread_id
             LEFT JOIN briefing_claims k ON k.run_id = r.id
             WHERE r.thread_id = ?1 AND t.bot_id = ?2 AND r.state IN ('queued', 'running') ORDER BY r.created_at, r.rowid",
        )?;
        let mut rows = s.query_map(params![thread, BOT], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<i64>>(3)?)))?;
        // Only the oldest unfinished one: answers keep the order of their questions, so a
        // later one waits while another worker still holds an earlier one.
        let Some(row) = rows.next() else { return Ok(Next::Done) };
        let (run, state, asked, until) = row?;
        Ok(match until {
            Some(u) if u > now => Next::Wait(u),
            _ => Next::Take { run, queued: state == "queued", asked },
        })
    })
}

/// Answers each queued Run in the person's briefing thread, oldest first, one person at a
/// time. Each is claimed in the database for [`LEASE`]: a `running` one is taken over only
/// once its lease has run out (its worker, here or on another botd, is gone), and an answer
/// commits only while its worker still holds the claim, with the Run's end, so none is
/// answered twice.
pub async fn answer_queued(app: &App, user: &str) -> log::Result<()> {
    let key = (std::ptr::from_ref(app) as usize, user.to_string());
    let lock = locks().lock().unwrap_or_else(|e| e.into_inner()).entry(key).or_default().clone();
    let _held = lock.lock().await;
    let thread = thread_id(user);
    let server = app.protocol.server_id(&app.db).to_string();
    let owner = chat::new_id("clm");
    loop {
        let now = crate::db::now();
        let (run, queued, asked) = match next(app, &thread, now)? {
            Next::Take { run, queued, asked } => (run, queued, asked),
            Next::Wait(until) => {
                tokio::time::sleep(std::time::Duration::from_millis((until - now).clamp(0, LEASE) as u64 + 20)).await;
                continue;
            }
            Next::Done => return Ok(()),
        };
        // Takes the claim if it is free or its lease ran out, in the caller's transaction.
        let take = |c: &Connection, now: i64| -> rusqlite::Result<bool> {
            install(c)?;
            let n = c.execute(
                "INSERT INTO briefing_claims (run_id, user_id, owner, until) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (run_id) DO UPDATE SET owner = excluded.owner, until = excluded.until WHERE briefing_claims.until <= ?5",
                params![run, user, owner, now + LEASE, now],
            )?;
            Ok(n == 1)
        };
        let at = crate::db::now();
        let claimed = if queued {
            let claim = |c: &Connection| -> Result<(), Abort> {
                let state: Option<String> = c.query_row("SELECT state FROM protocol_chat_runs WHERE id = ?", [&run], |r| r.get(0)).optional()?;
                if state.as_deref() != Some("queued") {
                    return Err(Abort::Failed(LOST.into()));
                }
                if take(c, at)? { Ok(()) } else { Err(Abort::Failed(LOST.into())) }
            };
            let running = vec![Op::Run { id: run.clone(), state: RunState::Running, waiting_reason: None }];
            app.db.with_conn(|c| chat::commit_with(c, &server, &thread, at, claim, running)).map(|_| ())
        } else {
            app.db.with_conn(|c| {
                let tx = rusqlite::Transaction::new_unchecked(c, rusqlite::TransactionBehavior::Immediate)?;
                let live: bool = tx.query_row("SELECT EXISTS (SELECT 1 FROM protocol_chat_runs WHERE id = ? AND state = 'running')", [&run], |r| r.get(0))?;
                if live && take(&tx, at)? {
                    tx.commit()?;
                    Ok(())
                } else {
                    Err(log::Error::Failed(LOST.into()))
                }
            })
        };
        match claimed {
            Ok(()) => {}
            Err(log::Error::Failed(m)) if m == LOST => continue,
            Err(e) => return Err(e),
        }
        answer_claimed(app, user, &server, &thread, &run, asked.as_deref(), &owner).await?;
    }
}

/// Answers a Run this worker (`owner`) holds, committing only while it still does.
async fn answer_claimed(app: &App, user: &str, server: &str, thread: &str, run: &str, asked: Option<&str>, owner: &str) -> log::Result<()> {
    let ops = |text: String, citations, state| {
        vec![
            Op::Cited { id: chat::new_id("msg"), text, run_id: Some(run.to_string()), citations },
            Op::Run { id: run.to_string(), state, waiting_reason: None },
        ]
    };
    let mine = |c: &Connection| -> Result<(), Abort> {
        let held: Option<String> = c.query_row("SELECT owner FROM briefing_claims WHERE run_id = ?", [run], |r| r.get(0)).optional()?;
        if held.as_deref() != Some(owner) {
            return Err(Abort::Failed(LOST.into()));
        }
        c.execute("DELETE FROM briefing_claims WHERE run_id = ?", [run])?;
        Ok(())
    };
    let mut refusal = RECONNECTED_AGAIN;
    for _ in 0..REREADS {
        let (text, citations, state, read) = answer_one(app, user, thread, asked).await;
        // Access and the connection are read again as the answer commits: either may have
        // changed during the read, and citations name the connection that was read.
        let still = |c: &Connection| -> Result<(), Abort> {
            mine(c)?;
            if !allowed(app, c, user)? {
                return Err(Abort::Failed(OFF.into()));
            }
            match (source::current_in(app, c, user)?, read.as_deref()) {
                (None, _) => Err(Abort::Failed(DISCONNECTED.into())),
                (Some(now), Some(was)) if now != was => Err(Abort::Failed(RECONNECTED.into())),
                _ => Ok(()),
            }
        };
        refusal = match app.db.with_conn(|c| chat::commit_with(c, server, thread, crate::db::now(), still, ops(text, citations, state))) {
            Ok(_) => return Ok(()),
            Err(log::Error::Failed(m)) if m == LOST => return Ok(()),
            Err(log::Error::Failed(m)) if m == OFF => TURNED_OFF,
            Err(log::Error::Failed(m)) if m == DISCONNECTED => NOT_CONNECTED,
            Err(log::Error::Failed(m)) if m == RECONNECTED => continue,
            Err(e) => return Err(e),
        };
        break;
    }
    match app.db.with_conn(|c| chat::commit_with(c, server, thread, crate::db::now(), mine, ops(refusal.into(), Vec::new(), RunState::Failed))) {
        Ok(_) => Ok(()),
        Err(log::Error::Failed(m)) if m == LOST => Ok(()),
        Err(e) => Err(e),
    }
}

const RECONNECTED_AGAIN: &str = "Your Microsoft 365 inbox was reconnected while I was reading it. Ask again in a moment.";
const TURNED_OFF: &str = "The Daily Briefing is turned off for you, so I can't read your inbox.";
const NOT_CONNECTED: &str = "Your Microsoft 365 inbox isn't connected. Connect it in Settings, then ask again.";

/// The answer to the person's message `asked` (the one that started the Run): text,
/// citations, how the Run ends, and the connection it read, if it read one.
async fn answer_one(app: &App, user: &str, thread: &str, asked: Option<&str>) -> (String, Vec<serde_json::Value>, RunState, Option<String>) {
    let refuse = |text: &str| (text.to_string(), Vec::new(), RunState::Failed, None);
    let looked = with(app, |c| {
        let question: Option<String> = match asked {
            Some(id) => c
                .query_row(
                    "SELECT text FROM protocol_chat_messages WHERE id = ?1 AND thread_id = ?2 AND role = 'user' AND author_id = ?3",
                    params![id, thread, user],
                    |r| r.get(0),
                )
                .optional()?,
            None => None,
        };
        let last: Option<(i64, i64, String)> = c
            .query_row("SELECT window_from, window_to, timezone FROM briefing_deliveries WHERE user_id = ? ORDER BY window_to DESC LIMIT 1", [user], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        Ok((question, last, allowed(app, c, user)?, source::connected_in(app, c, user)?))
    });
    let (question, last, allowed, connected) = match looked {
        Ok(v) => v,
        Err(e) => {
            crate::obs::log::log_warn!("briefing follow-up: {e}");
            return refuse("I couldn't read this thread. Ask again in a moment.");
        }
    };
    if !allowed {
        return refuse(TURNED_OFF);
    }
    if !connected {
        return refuse(NOT_CONNECTED);
    }
    let Some((from, to, zone)) = last else {
        return refuse("There's no briefing yet. Ask again after your first Daily Briefing arrives.");
    };
    let question = question.unwrap_or_default();
    match source::read_window(app, user, source::m365::Window { from, to }, MAX_MESSAGES).await {
        Ok(read) => {
            let c = compose::answer(&question, &read.messages, Coverage { from, to, truncated: read.truncated }, &zone);
            (c.text, c.citations, RunState::Succeeded, Some(read.source))
        }
        Err(ReadFailure::Revoked | ReadFailure::Unreadable | ReadFailure::NotConnected) => {
            refuse("Microsoft no longer lets SuperBot read your inbox. Connect it again in Settings.")
        }
        Err(_) => refuse("Microsoft 365 didn't answer just now. Ask again in a moment."),
    }
}

#[cfg(test)]
mod tests;
