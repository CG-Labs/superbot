//! Read Markers and unread counts (ADR 0377, slice R9): the furthest committed message an
//! Account has viewed in each thread, shared by all its windows, and the counts the Server
//! derives from them (M3).
//!
//! A marker only moves forward. `read.advance` runs inside the ordered log's transaction
//! (ADR 0363): it checks the named message is this Account's, in that thread, at that
//! sequence, then either commits `read.advanced` (with `unread.updated` when the counts
//! moved) or, when the marker is already at or past it, answers a no-op naming the commit
//! that set the marker. SQLite refuses any write that would move a marker back or point it
//! at a message the Account can't see, so no path can regress one.
//!
//! Counts come from a per-Account index of committed messages. The slice that commits a
//! message to an Account's stream (R7) calls [`index`] in the same transaction and commits
//! the change it returns beside `message.created`; until then tests commit messages this way.

use crate::protocol_log::{Abort, Append, Ctx, Decision, Scope, is_id};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const V1: &str = "
CREATE TABLE protocol_read_messages (
  server_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  message_id TEXT NOT NULL,
  thread_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  seq INTEGER NOT NULL CHECK (seq >= 1),
  counts INTEGER NOT NULL CHECK (counts IN (0, 1)),
  PRIMARY KEY (server_id, account_id, message_id)
) WITHOUT ROWID;
CREATE INDEX protocol_read_messages_thread ON protocol_read_messages(server_id, account_id, thread_id, seq);

CREATE TABLE protocol_read_markers (
  server_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  thread_id TEXT NOT NULL,
  seq INTEGER NOT NULL CHECK (seq >= 1),
  message_id TEXT NOT NULL,
  epoch TEXT NOT NULL,
  at_seq INTEGER NOT NULL CHECK (at_seq >= 1),
  PRIMARY KEY (server_id, account_id, thread_id)
) WITHOUT ROWID;

CREATE TRIGGER protocol_read_markers_visible_insert BEFORE INSERT ON protocol_read_markers
WHEN NOT EXISTS (
  SELECT 1 FROM protocol_read_messages m
  WHERE m.server_id = NEW.server_id AND m.account_id = NEW.account_id
    AND m.message_id = NEW.message_id AND m.thread_id = NEW.thread_id AND m.seq = NEW.seq
)
BEGIN SELECT RAISE(ABORT, 'read markers: not a message this Account has in this thread'); END;

CREATE TRIGGER protocol_read_markers_forward BEFORE UPDATE ON protocol_read_markers
WHEN NEW.seq <= OLD.seq OR NEW.server_id <> OLD.server_id OR NEW.account_id <> OLD.account_id OR NEW.thread_id <> OLD.thread_id
  OR NOT EXISTS (
    SELECT 1 FROM protocol_read_messages m
    WHERE m.server_id = NEW.server_id AND m.account_id = NEW.account_id
      AND m.message_id = NEW.message_id AND m.thread_id = NEW.thread_id AND m.seq = NEW.seq
  )
BEGIN SELECT RAISE(ABORT, 'read markers: a marker only moves forward, to a message this Account has'); END;
";

/// The key of these tables' version in the ordered log's `protocol_log_meta`.
const META_KEY: &str = "read_markers";
const VERSION: i64 = 1;

/// Creates the tables on this connection's database, after the ordered log's. Safe on every start.
pub fn install(c: &Connection) -> rusqlite::Result<()> {
    let tx = Transaction::new_unchecked(c, TransactionBehavior::Immediate)?;
    let have: i64 = tx.query_row("SELECT value FROM protocol_log_meta WHERE key = ?1", [META_KEY], |r| r.get(0)).optional()?.unwrap_or(0);
    if have > VERSION {
        return Err(rusqlite::Error::InvalidParameterName(format!("read marker schema {have} is newer than this botd's {VERSION}")));
    }
    if have < 1 {
        tx.execute_batch(V1)?;
    }
    tx.execute("INSERT INTO protocol_log_meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value", params![META_KEY, VERSION])?;
    tx.commit()
}

/// A `read.advance` command, checked against `ReadAdvanceCommand`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advance {
    pub thread_id: String,
    pub message_id: String,
    pub seq: u64,
}

/// The contract's `Counter`: `^(0|[1-9][0-9]{0,18})$`.
fn counter(s: &str) -> Option<u64> {
    let ok = !s.is_empty() && s.len() <= 19 && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    ok.then(|| s.parse().ok()).flatten()
}

impl Advance {
    /// The command, or why its body isn't a `ReadAdvanceCommand` for this Protocol Version
    /// (`400 invalid_request`). The command ID is the ordered log's to check.
    pub fn parse(body: &Value, version: &str) -> Result<Advance, &'static str> {
        const KEYS: [&str; 6] = ["protocolVersion", "commandId", "kind", "threadId", "messageId", "seq"];
        let Some(o) = body.as_object() else {
            return Err("A command is one JSON object.");
        };
        if o.len() != KEYS.len() || !KEYS.iter().all(|k| o.get(*k).is_some_and(Value::is_string)) {
            return Err("read.advance takes protocolVersion, commandId, kind, threadId, messageId and seq, each a string.");
        }
        let text = |k: &str| o[k].as_str().unwrap_or_default();
        if text("protocolVersion") != version {
            return Err("The body's protocolVersion doesn't match this Server's.");
        }
        let (thread_id, message_id) = (text("threadId"), text("messageId"));
        if !is_id(thread_id) || !is_id(message_id) {
            return Err("threadId and messageId must be Ids.");
        }
        let seq = counter(text("seq")).ok_or("seq must be a Counter.")?;
        Ok(Advance { thread_id: thread_id.into(), message_id: message_id.into(), seq })
    }
}

fn invalid_target(error: String) -> Abort {
    Abort::Refuse { status: 422, body: json!({ "code": "invalid_target", "error": error }) }
}

/// A marker and the commit that set it.
struct Marker {
    seq: u64,
    epoch: String,
    at_seq: u64,
}

fn marker(c: &Connection, scope: &Scope, thread_id: &str) -> rusqlite::Result<Option<Marker>> {
    c.query_row(
        "SELECT seq, epoch, at_seq FROM protocol_read_markers WHERE server_id = ?1 AND account_id = ?2 AND thread_id = ?3",
        params![scope.server_id, scope.account_id, thread_id],
        |r| Ok(Marker { seq: r.get::<_, i64>(0)? as u64, epoch: r.get(1)?, at_seq: r.get::<_, i64>(2)? as u64 }),
    )
    .optional()
}

/// Runs `read.advance` for the sender, inside `protocol_log::submit`. botd takes the
/// maximum with the current marker: reading what the marker already covers is a no-op
/// naming the commit that set it. A message that isn't the Account's, or not at exactly
/// this thread and sequence, is refused with `422` and leaves no record.
pub fn advance(ctx: &Ctx<'_>, cmd: &Advance) -> Result<Decision, Abort> {
    let (c, scope) = (ctx.conn, ctx.scope);
    let found: Option<(String, i64)> = c
        .query_row(
            "SELECT thread_id, seq FROM protocol_read_messages WHERE server_id = ?1 AND account_id = ?2 AND message_id = ?3",
            params![scope.server_id, scope.account_id, cmd.message_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match found {
        Some((thread, seq)) if thread == cmd.thread_id && u64::try_from(seq).ok() == Some(cmd.seq) => {}
        Some((thread, _)) if thread == cmd.thread_id => return Err(invalid_target(format!("{} is at a different sequence.", cmd.message_id))),
        _ => return Err(invalid_target(format!("No message {} in thread {}.", cmd.message_id, cmd.thread_id))),
    }
    if let Some(m) = marker(c, scope, &cmd.thread_id)?
        && m.seq >= cmd.seq
    {
        return Ok(Decision::Noop { epoch: m.epoch, seq: m.at_seq, entity: None });
    }
    let before = unread(c, scope)?;
    let at_seq = ctx.next_seq(scope)?;
    c.execute(
        "INSERT INTO protocol_read_markers (server_id, account_id, thread_id, seq, message_id, epoch, at_seq) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (server_id, account_id, thread_id) DO UPDATE SET seq = excluded.seq, message_id = excluded.message_id, epoch = excluded.epoch, at_seq = excluded.at_seq",
        params![scope.server_id, scope.account_id, cmd.thread_id, cmd.seq as i64, cmd.message_id, ctx.head.epoch, at_seq as i64],
    )?;
    let mut changes = vec![json!({
        "kind": "read.advanced",
        "marker": { "threadId": cmd.thread_id, "seq": cmd.seq.to_string(), "messageId": cmd.message_id },
    })];
    let after = unread(c, scope)?;
    if after != before {
        changes.push(unread_change(after));
    }
    Ok(Decision::Commit { appends: vec![Append { scope: scope.clone(), changes }], entity: None, decision_id: None })
}

/// The Account's markers, as the snapshot's `readMarkers`, by thread.
pub fn markers(c: &Connection, scope: &Scope) -> rusqlite::Result<Vec<Value>> {
    let mut st = c.prepare("SELECT thread_id, seq, message_id FROM protocol_read_markers WHERE server_id = ?1 AND account_id = ?2 ORDER BY thread_id")?;
    st.query_map(params![scope.server_id, scope.account_id], |r| {
        Ok(json!({ "threadId": r.get::<_, String>(0)?, "seq": r.get::<_, i64>(1)?.to_string(), "messageId": r.get::<_, String>(2)? }))
    })?
    .collect()
}

/// The Account's `UnreadCounts`: incoming final messages past each thread's marker, by
/// thread and by Bot, leaving out threads and Bots with none.
pub fn unread(c: &Connection, scope: &Scope) -> rusqlite::Result<Value> {
    let mut st = c.prepare(
        "SELECT m.thread_id, m.bot_id, count(*) FROM protocol_read_messages m
         LEFT JOIN protocol_read_markers r ON r.server_id = m.server_id AND r.account_id = m.account_id AND r.thread_id = m.thread_id
         WHERE m.server_id = ?1 AND m.account_id = ?2 AND m.counts = 1 AND m.seq > coalesce(r.seq, 0)
         GROUP BY m.thread_id, m.bot_id",
    )?;
    let (mut threads, mut bots, mut total) = (BTreeMap::<String, u64>::new(), BTreeMap::<String, u64>::new(), 0u64);
    let rows = st.query_map(params![scope.server_id, scope.account_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)? as u64)))?;
    for row in rows {
        let (thread, bot, n) = row?;
        *threads.entry(thread).or_default() += n;
        *bots.entry(bot).or_default() += n;
        total += n;
    }
    Ok(json!({
        "total": total,
        "threads": threads.into_iter().map(|(t, n)| json!({ "threadId": t, "count": n })).collect::<Vec<_>>(),
        "bots": bots.into_iter().map(|(b, n)| json!({ "botId": b, "count": n })).collect::<Vec<_>>(),
    }))
}

fn unread_change(unread: Value) -> Value {
    json!({ "kind": "unread.updated", "unread": unread })
}

/// Indexes a committed message (the contract's `Message`) in `scope`'s stream, or updates
/// it, and returns the `unread.updated` change to commit beside it when the counts moved.
/// Call it inside the log transaction that commits the message to `scope`. It counts when
/// it is final and incoming: a Bot's, or a person's from another Account.
#[cfg_attr(not(test), allow(dead_code))]
pub fn index(c: &Connection, scope: &Scope, message: &Value) -> Result<Option<Value>, Abort> {
    let text = |k: &str| message.get(k).and_then(Value::as_str);
    let (Some(id), Some(thread), Some(bot), Some(seq)) = (text("id"), text("threadId"), text("botId"), text("seq").and_then(counter)) else {
        return Err(Abort::Failed("read markers: a message needs id, threadId, botId and seq".into()));
    };
    if seq == 0 || seq > i64::MAX as u64 || ![id, thread, bot].into_iter().all(is_id) {
        return Err(Abort::Failed(format!("read markers: bad message {id:?} at {seq}")));
    }
    let own = text("role") == Some("user") && text("authorId").is_none_or(|a| a == scope.account_id);
    let counts = text("state") == Some("final") && !own;
    let before = unread(c, scope)?;
    c.execute(
        "INSERT INTO protocol_read_messages (server_id, account_id, message_id, thread_id, bot_id, seq, counts) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (server_id, account_id, message_id) DO UPDATE SET thread_id = excluded.thread_id, bot_id = excluded.bot_id, seq = excluded.seq, counts = excluded.counts",
        params![scope.server_id, scope.account_id, id, thread, bot, seq as i64, counts],
    )?;
    let after = unread(c, scope)?;
    Ok((after != before).then(|| unread_change(after)))
}

/// Drops a deleted message from `scope`'s index, returning `unread.updated` when the counts
/// moved. A marker that names it stays where it is.
#[cfg_attr(not(test), allow(dead_code))]
pub fn forget(c: &Connection, scope: &Scope, message_id: &str) -> Result<Option<Value>, Abort> {
    let before = unread(c, scope)?;
    c.execute(
        "DELETE FROM protocol_read_messages WHERE server_id = ?1 AND account_id = ?2 AND message_id = ?3",
        params![scope.server_id, scope.account_id, message_id],
    )?;
    let after = unread(c, scope)?;
    Ok((after != before).then(|| unread_change(after)))
}

/// Deletes the Account's markers and index (erasure), beside `protocol_log::purge`.
#[cfg_attr(not(test), allow(dead_code))]
pub fn purge(c: &Connection, scope: &Scope) -> rusqlite::Result<()> {
    let p = params![scope.server_id, scope.account_id];
    c.execute("DELETE FROM protocol_read_markers WHERE server_id = ?1 AND account_id = ?2", p)?;
    c.execute("DELETE FROM protocol_read_messages WHERE server_id = ?1 AND account_id = ?2", p)?;
    Ok(())
}

#[cfg(test)]
mod tests;
