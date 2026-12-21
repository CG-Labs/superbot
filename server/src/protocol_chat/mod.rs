//! Chat events of protocol v1 (ADR 0376, slice R7): threads, messages, Runs, tool Steps and
//! streaming replies, committed through the ordered log (ADR 0363) and read by snapshots and
//! the event stream (ADR 0369).
//!
//! A thread's members are the Accounts its changes reach. Every chat change is one write
//! transaction holding the domain rows and one commit per member, each at that member's own
//! sequence; nothing reaches an Account that isn't a member. A message's `seq` is the
//! sequence of the commit that brought it to that Account, so it differs per member.
//!
//! A reply's text streams outside the log, as provisional chunks: botd gives each its UTF-8
//! byte offset (the reply's length before it), so offsets are contiguous and every reader
//! sees the same ones. The commit that closes a reply carries the final message, whose text
//! starts with every byte streamed, and fences the reply's later deltas.
//!
//! `message.send` (`send`) runs inside `log::submit`, so a retried command ID gets its
//! stored receipt and is applied at most once. `draft.save` (slice R8, ADR 0381) is in
//! [`drafts`].

pub mod drafts;
pub mod schema;
#[cfg(test)]
mod tests;

use crate::protocol::read;
use crate::protocol_log::{self as log, Abort, Append, Committed, Ctx, Decision, EntityRef, Scope};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

pub use schema::install;

pub type Result<T> = std::result::Result<T, log::Error>;

/// The contract's `maxLength` of message, Draft and reply text, in characters.
const MAX_TEXT: usize = 100_000;
const MAX_TITLE: usize = 500;
const MAX_TOOL: usize = 128;
const MAX_DETAIL: usize = 2000;

/// A new protocol `Id` such as `msg_<32 hex>`.
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", crate::random_hex(16))
}

/// The contract's `Counter`: `^(0|[1-9][0-9]{0,18})$`.
fn counter(s: &str) -> Option<u64> {
    let ok = !s.is_empty()
        && s.len() <= 19
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    ok.then(|| s.parse().ok()).flatten()
}

fn chars_within(s: &str, max: usize) -> bool {
    s.chars().nth(max).is_none()
}

macro_rules! states {
    ($name:ident { $($v:ident => $s:literal),+ $(,)? } ended [$($e:ident),*]) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($v),+ }

        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $($name::$v => $s),+ }
            }

            fn parse(s: &str) -> Option<$name> {
                match s { $($s => Some($name::$v),)+ _ => None }
            }

            #[allow(dead_code)]
            fn ended(self) -> bool {
                #[allow(unreachable_patterns)]
                match self { $($name::$e => true,)* _ => false }
            }
        }
    };
}

states!(RunState { Queued => "queued", Running => "running", Waiting => "waiting", Succeeded => "succeeded", Failed => "failed", Cancelled => "cancelled", Interrupted => "interrupted" } ended [Succeeded, Failed, Cancelled, Interrupted]);
states!(StepState { Running => "running", Waiting => "waiting", Succeeded => "succeeded", Failed => "failed", Cancelled => "cancelled" } ended [Succeeded, Failed, Cancelled]);
states!(Outcome { Final => "final", Cancelled => "cancelled", Failed => "failed", Interrupted => "interrupted" } ended []);

/// One change a Bot's work makes to a thread. `commit` applies a list of them as one commit.
#[derive(Clone, Debug, PartialEq)]
pub enum Op {
    /// A Run of the thread moves to `state`. An ended Run doesn't move again.
    Run {
        id: String,
        state: RunState,
        waiting_reason: Option<String>,
    },
    /// A tool Step of one of the thread's live Runs starts (its first write) or moves.
    /// Only a safe summary: `tool`, `title` and `detail`, never raw tool output.
    Step {
        id: String,
        run_id: String,
        parent_id: Option<String>,
        tool: String,
        title: String,
        state: StepState,
        detail: Option<String>,
    },
    /// A reply of a live Run starts streaming, at generation 1.
    OpenReply { id: String, run_id: String },
    /// A streaming reply ends. Its message holds `text`, which must start with every byte
    /// streamed, or the streamed text itself when None. A final reply always has a message;
    /// another outcome has one only when it has text.
    CloseReply {
        id: String,
        outcome: Outcome,
        text: Option<String>,
    },
    /// A Bot's message that never streamed.
    Post {
        text: String,
        run_id: Option<String>,
    },
    /// A Bot's message with `id` and links to exact source messages: the contract's
    /// `Citation`s (`{id, label, ref, state}`), checked here (ADR 0385).
    Cited {
        id: String,
        text: String,
        run_id: Option<String>,
        citations: Vec<Value>,
    },
}

const MAX_CITATIONS: usize = 500;
const MAX_LABEL: usize = 500;

/// The contract's `OpaqueToken`: `^[A-Za-z0-9_.~-]{1,1024}$`.
pub fn is_opaque(s: &str) -> bool {
    (1..=1024).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.~-".contains(&b))
}

/// Whether `v` is one `Citation` exactly as the contract has it, nothing more.
fn citation_ok(v: &Value) -> bool {
    let Some(o) = v.as_object() else { return false };
    let s = |k: &str| o.get(k).and_then(Value::as_str);
    o.len() == 4
        && s("id").is_some_and(log::is_id)
        && s("label").is_some_and(|l| chars_within(l, MAX_LABEL))
        && s("ref").is_some_and(is_opaque)
        && matches!(s("state"), Some("available" | "unavailable"))
}

fn fail(m: impl Into<String>) -> Abort {
    Abort::Failed(m.into())
}

fn refuse(status: u16, code: &str, error: &str) -> Abort {
    Abort::Refuse {
        status,
        body: json!({ "code": code, "error": error }),
    }
}

struct Thread {
    id: String,
    bot_id: String,
    title: String,
    rev: i64,
    shared: bool,
    created_at: i64,
}

impl Thread {
    const COLUMNS: &str = "t.id, t.bot_id, t.title, t.rev, t.shared, t.created_at";

    fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Thread> {
        Ok(Thread {
            id: r.get(0)?,
            bot_id: r.get(1)?,
            title: r.get(2)?,
            rev: r.get(3)?,
            shared: r.get(4)?,
            created_at: r.get(5)?,
        })
    }

    fn json(&self) -> Value {
        json!({ "id": self.id, "botId": self.bot_id, "title": self.title, "rev": self.rev.to_string(), "shared": self.shared, "createdAt": self.created_at })
    }
}

fn thread(c: &Connection, id: &str) -> rusqlite::Result<Option<Thread>> {
    c.query_row(
        &format!(
            "SELECT {} FROM protocol_chat_threads t WHERE t.id = ?1",
            Thread::COLUMNS
        ),
        [id],
        Thread::row,
    )
    .optional()
}

/// The thread, only when `account` is one of its members.
fn visible_thread(c: &Connection, account: &str, id: &str) -> rusqlite::Result<Option<Thread>> {
    c.query_row(
        &format!("SELECT {} FROM protocol_chat_threads t JOIN protocol_chat_members m ON m.thread_id = t.id AND m.account_id = ?1 WHERE t.id = ?2", Thread::COLUMNS),
        params![account, id],
        Thread::row,
    )
    .optional()
}

#[derive(Clone)]
struct Message {
    id: String,
    thread_id: String,
    bot_id: String,
    rev: i64,
    role: &'static str,
    author_id: Option<String>,
    state: &'static str,
    text: String,
    run_id: Option<String>,
    reply_id: Option<String>,
    /// The contract's `Citation`s, when the message has any.
    citations: Option<Vec<Value>>,
    created_at: i64,
}

impl Message {
    fn insert(&self, c: &Connection) -> rusqlite::Result<()> {
        let citations = self.citations.as_ref().map(|c| Value::from(c.clone()).to_string());
        c.execute(
            "INSERT INTO protocol_chat_messages (id, thread_id, bot_id, rev, role, author_id, state, text, run_id, reply_id, created_at, citations) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![self.id, self.thread_id, self.bot_id, self.rev, self.role, self.author_id, self.state, self.text, self.run_id, self.reply_id, self.created_at, citations],
        )?;
        Ok(())
    }

    fn json(&self, seq: u64) -> Value {
        let mut m = json!({
            "id": self.id, "threadId": self.thread_id, "botId": self.bot_id, "seq": seq.to_string(), "rev": self.rev.to_string(),
            "role": self.role, "state": self.state, "text": self.text, "createdAt": self.created_at,
        });
        for (k, v) in [
            ("authorId", &self.author_id),
            ("runId", &self.run_id),
            ("replyId", &self.reply_id),
        ] {
            if let Some(v) = v {
                m[k] = json!(v);
            }
        }
        if let Some(c) = &self.citations {
            m["citations"] = json!(c);
        }
        m
    }
}

struct Run {
    id: String,
    job_id: String,
    thread_id: String,
    bot_id: String,
    attempt: i64,
    rev: i64,
    state: RunState,
    waiting_reason: Option<String>,
    started_at: Option<i64>,
    ended_at: Option<i64>,
}

impl Run {
    const COLUMNS: &str = "r.id, r.job_id, r.thread_id, r.bot_id, r.attempt, r.rev, r.state, r.waiting_reason, r.started_at, r.ended_at";

    fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Run> {
        let state: String = r.get(6)?;
        Ok(Run {
            id: r.get(0)?,
            job_id: r.get(1)?,
            thread_id: r.get(2)?,
            bot_id: r.get(3)?,
            attempt: r.get(4)?,
            rev: r.get(5)?,
            state: RunState::parse(&state).ok_or_else(|| {
                rusqlite::Error::InvalidColumnType(6, state, rusqlite::types::Type::Text)
            })?,
            waiting_reason: r.get(7)?,
            started_at: r.get(8)?,
            ended_at: r.get(9)?,
        })
    }

    fn json(&self) -> Value {
        let mut v = json!({
            "id": self.id, "jobId": self.job_id, "threadId": self.thread_id, "botId": self.bot_id,
            "attempt": self.attempt, "rev": self.rev.to_string(), "state": self.state.as_str(),
        });
        if let Some(w) = &self.waiting_reason {
            v["waitingReason"] = json!(w);
        }
        for (k, t) in [("startedAt", self.started_at), ("endedAt", self.ended_at)] {
            if let Some(t) = t {
                v[k] = json!(t);
            }
        }
        v
    }

    fn change(&self) -> Value {
        json!({ "kind": "run.updated", "run": self.json() })
    }
}

/// The thread's Run, still live.
fn live_run(c: &Connection, thread_id: &str, id: &str) -> std::result::Result<Run, Abort> {
    let run = c
        .query_row(
            &format!(
                "SELECT {} FROM protocol_chat_runs r WHERE r.id = ?1 AND r.thread_id = ?2",
                Run::COLUMNS
            ),
            params![id, thread_id],
            Run::row,
        )
        .optional()?;
    match run {
        None => Err(fail(format!("no Run {id} in thread {thread_id}"))),
        Some(r) if r.state.ended() => {
            Err(fail(format!("Run {id} already ended {}", r.state.as_str())))
        }
        Some(r) => Ok(r),
    }
}

struct Step {
    id: String,
    run_id: String,
    parent_id: Option<String>,
    tool: String,
    title: String,
    rev: i64,
    state: StepState,
    detail: Option<String>,
}

impl Step {
    const COLUMNS: &str = "s.id, s.run_id, s.parent_id, s.tool, s.title, s.rev, s.state, s.detail";

    fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Step> {
        let state: String = r.get(6)?;
        Ok(Step {
            id: r.get(0)?,
            run_id: r.get(1)?,
            parent_id: r.get(2)?,
            tool: r.get(3)?,
            title: r.get(4)?,
            rev: r.get(5)?,
            state: StepState::parse(&state).ok_or_else(|| {
                rusqlite::Error::InvalidColumnType(6, state, rusqlite::types::Type::Text)
            })?,
            detail: r.get(7)?,
        })
    }

    fn json(&self) -> Value {
        let mut v = json!({ "id": self.id, "runId": self.run_id, "tool": self.tool, "title": self.title, "rev": self.rev.to_string(), "state": self.state.as_str() });
        if let Some(p) = &self.parent_id {
            v["parentId"] = json!(p);
        }
        if let Some(d) = &self.detail {
            v["detail"] = json!(d);
        }
        v
    }
}

struct Reply {
    id: String,
    run_id: String,
    thread_id: String,
    generation: i64,
    streaming: bool,
    text: String,
    outcome: Option<String>,
    message_id: Option<String>,
}

impl Reply {
    const COLUMNS: &str =
        "p.id, p.run_id, p.thread_id, p.generation, p.state, p.text, p.outcome, p.message_id";

    fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Reply> {
        Ok(Reply {
            id: r.get(0)?,
            run_id: r.get(1)?,
            thread_id: r.get(2)?,
            generation: r.get(3)?,
            streaming: r.get::<_, String>(4)? == "streaming",
            text: r.get(5)?,
            outcome: r.get(6)?,
            message_id: r.get(7)?,
        })
    }

    /// The contract's `ReplyState`.
    fn json(&self) -> Value {
        let mut v = json!({
            "id": self.id, "runId": self.run_id, "threadId": self.thread_id, "generation": self.generation,
            "state": if self.streaming { "streaming" } else { "closed" }, "text": self.text, "nextOffset": self.text.len(),
        });
        if let Some(o) = &self.outcome {
            v["outcome"] = json!(o);
        }
        if let Some(m) = &self.message_id {
            v["messageId"] = json!(m);
        }
        v
    }

    fn delta(&self, offset: usize, text: &str) -> Value {
        json!({ "replyId": self.id, "runId": self.run_id, "threadId": self.thread_id, "generation": self.generation, "offset": offset, "text": text })
    }
}

fn reply(c: &Connection, id: &str) -> rusqlite::Result<Option<Reply>> {
    c.query_row(
        &format!(
            "SELECT {} FROM protocol_chat_replies p WHERE p.id = ?1",
            Reply::COLUMNS
        ),
        [id],
        Reply::row,
    )
    .optional()
}

struct Draft {
    thread_id: String,
    rev: i64,
    text: String,
    sent: Option<(i64, String)>,
    updated_at: i64,
}

impl Draft {
    fn json(&self) -> Value {
        let mut v = json!({ "threadId": self.thread_id, "rev": self.rev.to_string(), "text": self.text, "updatedAt": self.updated_at });
        if let Some((rev, id)) = &self.sent {
            v["sent"] = json!({ "rev": rev.to_string(), "messageId": id });
        }
        v
    }
}

fn draft_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Draft> {
    let sent = match (r.get::<_, Option<i64>>(3)?, r.get::<_, Option<String>>(4)?) {
        (Some(rev), Some(id)) => Some((rev, id)),
        _ => None,
    };
    Ok(Draft {
        thread_id: r.get(0)?,
        rev: r.get(1)?,
        text: r.get(2)?,
        sent,
        updated_at: r.get(5)?,
    })
}

fn draft(c: &Connection, account: &str, thread_id: &str) -> rusqlite::Result<Option<Draft>> {
    c.query_row(
        "SELECT thread_id, rev, text, sent_rev, sent_message_id, updated_at FROM protocol_chat_drafts WHERE account_id = ?1 AND thread_id = ?2",
        params![account, thread_id],
        draft_row,
    )
    .optional()
}

/// What one change of a commit sends, and to whom.
enum Out {
    /// The same change to every member.
    All(Value),
    /// `message.created`, at each member's own sequence.
    Message(Message),
    /// Only to this Account, such as its own Draft.
    Only(String, Value),
}

/// One `Append` per member of the thread, each in the order of `outs`, and every member's
/// sequence for each new message.
fn appends(
    c: &Connection,
    server_id: &str,
    thread_id: &str,
    at: i64,
    outs: &[Out],
) -> std::result::Result<Vec<Append>, Abort> {
    let members: Vec<String> = {
        let mut st = c.prepare(
            "SELECT account_id FROM protocol_chat_members WHERE thread_id = ?1 ORDER BY account_id",
        )?;
        st.query_map([thread_id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let mut out = Vec::with_capacity(members.len());
    for account in members {
        let scope = Scope::new(server_id, &account).map_err(|e| fail(e.to_string()))?;
        let (epoch, seq) = log::next_position(c, &scope, at)?;
        let mut changes = Vec::with_capacity(outs.len() + 1);
        let mut unread = None;
        for o in outs {
            match o {
                Out::All(v) => changes.push(v.clone()),
                Out::Message(m) => {
                    c.execute(
                        "INSERT INTO protocol_chat_message_seqs (account_id, message_id, epoch, seq, pos) VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![account, m.id, epoch, seq as i64, changes.len() as i64],
                    )?;
                    let message = m.json(seq);
                    if let Some(u) = read::index(c, &scope, &message)? {
                        unread = Some(u);
                    }
                    changes.push(json!({ "kind": "message.created", "message": message }));
                }
                Out::Only(who, v) if *who == account => changes.push(v.clone()),
                Out::Only(..) => {}
            }
        }
        // The counts after the commit's last message, once.
        changes.extend(unread);
        if !changes.is_empty() {
            out.push(Append { scope, changes });
        }
    }
    Ok(out)
}

fn check_id(id: &str, what: &str) -> std::result::Result<(), Abort> {
    if log::is_id(id) {
        Ok(())
    } else {
        Err(fail(format!("{what} {id:?} is not a protocol Id")))
    }
}

/// Starts a thread of `bot_id` whose changes reach exactly `members`. It is `shared` when
/// more than one Account is a member. Each member's partition gets `thread.upserted`.
pub fn open_thread(
    c: &Connection,
    server_id: &str,
    at: i64,
    id: &str,
    bot_id: &str,
    title: &str,
    members: &[&str],
) -> Result<Vec<Committed>> {
    open_thread_with(c, server_id, at, id, bot_id, title, members, |_| Ok(()))
}

/// [`open_thread`], with `guard` run first in the same transaction: an `Err` from it keeps
/// nothing (ADR 0385: a Daily Briefing thread opens only for someone still allowed one).
#[allow(clippy::too_many_arguments)]
pub fn open_thread_with(
    c: &Connection,
    server_id: &str,
    at: i64,
    id: &str,
    bot_id: &str,
    title: &str,
    members: &[&str],
    guard: impl FnOnce(&Connection) -> std::result::Result<(), Abort>,
) -> Result<Vec<Committed>> {
    let mut sorted = members.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.is_empty() || sorted.len() != members.len() {
        return Err(log::Error::Invalid(
            "a thread needs distinct members".into(),
        ));
    }
    if !chars_within(title, MAX_TITLE) {
        return Err(log::Error::Invalid(
            "a thread's title is at most 500 characters".into(),
        ));
    }
    log::append(c, at, |tx| {
        check_id(id, "thread")?;
        check_id(bot_id, "Bot")?;
        guard(tx)?;
        if thread(tx, id)?.is_some() {
            return Err(fail(format!("thread {id} already exists")));
        }
        let t = Thread {
            id: id.into(),
            bot_id: bot_id.into(),
            title: title.into(),
            rev: 1,
            shared: members.len() > 1,
            created_at: at,
        };
        tx.execute(
            "INSERT INTO protocol_chat_threads (id, bot_id, title, rev, shared, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![t.id, t.bot_id, t.title, t.rev, t.shared, t.created_at],
        )?;
        for m in &sorted {
            check_id(m, "Account")?;
            tx.execute(
                "INSERT INTO protocol_chat_members (thread_id, account_id) VALUES (?1, ?2)",
                params![id, m],
            )?;
        }
        appends(
            tx,
            server_id,
            id,
            at,
            &[Out::All(
                json!({ "kind": "thread.upserted", "thread": t.json() }),
            )],
        )
    })
}

/// Applies `ops` to the thread as one commit to each of its members, in order.
pub fn commit(
    c: &Connection,
    server_id: &str,
    thread_id: &str,
    at: i64,
    ops: Vec<Op>,
) -> Result<Vec<Committed>> {
    commit_with(c, server_id, thread_id, at, |_| Ok(()), ops)
}

/// [`commit`], with `guard` run first in the same transaction: its own rows commit with
/// the thread's changes, and an `Err` from it keeps nothing (ADR 0385: the Daily
/// Briefing's delivery record, and claiming a follow-up's Run).
pub fn commit_with(
    c: &Connection,
    server_id: &str,
    thread_id: &str,
    at: i64,
    guard: impl FnOnce(&Connection) -> std::result::Result<(), Abort>,
    ops: Vec<Op>,
) -> Result<Vec<Committed>> {
    if ops.is_empty() {
        return Err(log::Error::Invalid(
            "a commit needs at least one change".into(),
        ));
    }
    log::append(c, at, |tx| {
        let t = thread(tx, thread_id)?.ok_or_else(|| fail(format!("no thread {thread_id}")))?;
        guard(tx)?;
        let mut outs = Vec::new();
        for op in ops {
            outs.extend(apply(tx, &t, at, op)?);
        }
        appends(tx, server_id, thread_id, at, &outs)
    })
}

/// Deletes a thread and everything in it: messages, Runs, Steps, replies, Drafts and the
/// read index, inside the caller's transaction. For a private thread whose one member is
/// erased (ADR 0385); their partition's commits go with `protocol_log::erase`.
pub fn erase_thread(c: &Connection, thread_id: &str) -> rusqlite::Result<()> {
    for sql in [
        "DELETE FROM protocol_chat_chunks WHERE reply_id IN (SELECT id FROM protocol_chat_replies WHERE thread_id = ?1)",
        "DELETE FROM protocol_chat_replies WHERE thread_id = ?1",
        "DELETE FROM protocol_chat_steps WHERE run_id IN (SELECT id FROM protocol_chat_runs WHERE thread_id = ?1)",
        "DELETE FROM protocol_chat_runs WHERE thread_id = ?1",
        "DELETE FROM protocol_chat_drafts WHERE thread_id = ?1",
        "DELETE FROM protocol_chat_message_seqs WHERE message_id IN (SELECT id FROM protocol_chat_messages WHERE thread_id = ?1)",
        "DELETE FROM protocol_chat_messages WHERE thread_id = ?1",
        "DELETE FROM protocol_read_markers WHERE thread_id = ?1",
        "DELETE FROM protocol_read_messages WHERE thread_id = ?1",
        "DELETE FROM protocol_chat_members WHERE thread_id = ?1",
        "DELETE FROM protocol_chat_threads WHERE id = ?1",
    ] {
        c.execute(sql, [thread_id])?;
    }
    Ok(())
}

fn apply(c: &Connection, t: &Thread, at: i64, op: Op) -> std::result::Result<Vec<Out>, Abort> {
    match op {
        Op::Run {
            id,
            state,
            waiting_reason,
        } => {
            let mut run = live_run(c, &t.id, &id)?;
            if waiting_reason.is_some() && state != RunState::Waiting {
                return Err(fail("only a waiting Run has a reason"));
            }
            if waiting_reason
                .as_deref()
                .is_some_and(|w| !chars_within(w, MAX_TITLE))
            {
                return Err(fail("a waiting reason is at most 500 characters"));
            }
            run.rev += 1;
            run.state = state;
            run.waiting_reason = waiting_reason;
            if state == RunState::Running && run.started_at.is_none() {
                run.started_at = Some(at);
            }
            if state.ended() {
                run.ended_at = Some(at);
            }
            c.execute(
                "UPDATE protocol_chat_runs SET rev = ?1, state = ?2, waiting_reason = ?3, started_at = ?4, ended_at = ?5 WHERE id = ?6",
                params![run.rev, state.as_str(), run.waiting_reason, run.started_at, run.ended_at, run.id],
            )?;
            Ok(vec![Out::All(run.change())])
        }
        Op::Step {
            id,
            run_id,
            parent_id,
            tool,
            title,
            state,
            detail,
        } => {
            check_id(&id, "step")?;
            live_run(c, &t.id, &run_id)?;
            if tool.is_empty()
                || !chars_within(&tool, MAX_TOOL)
                || !chars_within(&title, MAX_TITLE)
                || detail
                    .as_deref()
                    .is_some_and(|d| !chars_within(d, MAX_DETAIL))
            {
                return Err(fail(
                    "a Step's tool is 1 to 128 characters, its title at most 500 and its detail at most 2000",
                ));
            }
            let have = c
                .query_row(
                    &format!(
                        "SELECT {} FROM protocol_chat_steps s WHERE s.id = ?1",
                        Step::COLUMNS
                    ),
                    [&id],
                    Step::row,
                )
                .optional()?;
            let step = match have {
                Some(old) => {
                    if old.run_id != run_id || old.tool != tool || old.parent_id != parent_id {
                        return Err(fail(format!("Step {id} keeps its Run, tool and parent")));
                    }
                    if old.state.ended() {
                        return Err(fail(format!(
                            "Step {id} already ended {}",
                            old.state.as_str()
                        )));
                    }
                    let s = Step {
                        rev: old.rev + 1,
                        title,
                        state,
                        detail,
                        ..old
                    };
                    c.execute("UPDATE protocol_chat_steps SET rev = ?1, title = ?2, state = ?3, detail = ?4 WHERE id = ?5", params![s.rev, s.title, state.as_str(), s.detail, s.id])?;
                    s
                }
                None => {
                    if let Some(p) = &parent_id {
                        let same: bool = c.query_row("SELECT EXISTS (SELECT 1 FROM protocol_chat_steps WHERE id = ?1 AND run_id = ?2)", params![p, run_id], |r| r.get(0))?;
                        if !same {
                            return Err(fail(format!(
                                "Step {id}'s parent {p} isn't a Step of its Run"
                            )));
                        }
                    }
                    let s = Step {
                        id,
                        run_id,
                        parent_id,
                        tool,
                        title,
                        rev: 1,
                        state,
                        detail,
                    };
                    c.execute(
                        "INSERT INTO protocol_chat_steps (id, run_id, parent_id, tool, title, rev, state, detail) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7)",
                        params![s.id, s.run_id, s.parent_id, s.tool, s.title, state.as_str(), s.detail],
                    )?;
                    s
                }
            };
            Ok(vec![Out::All(
                json!({ "kind": "step.updated", "step": step.json() }),
            )])
        }
        Op::OpenReply { id, run_id } => {
            check_id(&id, "reply")?;
            live_run(c, &t.id, &run_id)?;
            if reply(c, &id)?.is_some() {
                return Err(fail(format!("reply {id} already exists")));
            }
            c.execute("INSERT INTO protocol_chat_replies (id, run_id, thread_id, generation, state, text) VALUES (?1, ?2, ?3, 1, 'streaming', '')", params![id, run_id, t.id])?;
            Ok(vec![Out::All(
                json!({ "kind": "reply.opened", "replyId": id, "runId": run_id, "threadId": t.id, "generation": 1 }),
            )])
        }
        Op::CloseReply { id, outcome, text } => {
            let r = reply(c, &id)?
                .filter(|r| r.thread_id == t.id && r.streaming)
                .ok_or_else(|| fail(format!("no streaming reply {id} in thread {}", t.id)))?;
            let text = match text {
                None => r.text.clone(),
                Some(full) if full.starts_with(&r.text) => full,
                Some(_) => {
                    return Err(fail(format!(
                        "reply {id}'s message must start with the text it streamed"
                    )));
                }
            };
            if !chars_within(&text, MAX_TEXT) {
                return Err(fail("a message is at most 100000 characters"));
            }
            let message = (outcome == Outcome::Final || !text.is_empty()).then(|| Message {
                id: new_id("msg"),
                thread_id: t.id.clone(),
                bot_id: t.bot_id.clone(),
                rev: 1,
                role: "bot",
                author_id: None,
                state: outcome.as_str(),
                text,
                run_id: Some(r.run_id.clone()),
                reply_id: Some(id.clone()),
                citations: None,
                created_at: at,
            });
            if let Some(m) = &message {
                m.insert(c)?;
            }
            let message_id = message.as_ref().map(|m| m.id.clone());
            c.execute(
                "UPDATE protocol_chat_replies SET state = 'closed', text = '', outcome = ?1, message_id = ?2 WHERE id = ?3",
                params![outcome.as_str(), message_id, id],
            )?;
            c.execute(
                "DELETE FROM protocol_chat_chunks WHERE reply_id = ?1",
                [&id],
            )?;
            let mut closed = json!({ "kind": "reply.closed", "replyId": id, "generation": r.generation, "outcome": outcome.as_str() });
            if let Some(m) = &message_id {
                closed["messageId"] = json!(m);
            }
            Ok(message
                .map(Out::Message)
                .into_iter()
                .chain([Out::All(closed)])
                .collect())
        }
        Op::Post { text, run_id } => {
            if let Some(r) = &run_id {
                live_run(c, &t.id, r)?;
            }
            if !chars_within(&text, MAX_TEXT) {
                return Err(fail("a message is at most 100000 characters"));
            }
            let m = Message {
                id: new_id("msg"),
                thread_id: t.id.clone(),
                bot_id: t.bot_id.clone(),
                rev: 1,
                role: "bot",
                author_id: None,
                state: "final",
                text,
                run_id,
                reply_id: None,
                citations: None,
                created_at: at,
            };
            m.insert(c)?;
            Ok(vec![Out::Message(m)])
        }
        Op::Cited { id, text, run_id, citations } => {
            check_id(&id, "message")?;
            if let Some(r) = &run_id {
                live_run(c, &t.id, r)?;
            }
            if !chars_within(&text, MAX_TEXT) {
                return Err(fail("a message is at most 100000 characters"));
            }
            if citations.len() > MAX_CITATIONS || !citations.iter().all(citation_ok) {
                return Err(fail("citations are at most 500 of the contract's Citation"));
            }
            let exists: bool = c.query_row("SELECT EXISTS (SELECT 1 FROM protocol_chat_messages WHERE id = ?1)", [&id], |r| r.get(0))?;
            if exists {
                return Err(fail(format!("message {id} already exists")));
            }
            let m = Message {
                id,
                thread_id: t.id.clone(),
                bot_id: t.bot_id.clone(),
                rev: 1,
                role: "bot",
                author_id: None,
                state: "final",
                text,
                run_id,
                reply_id: None,
                citations: (!citations.is_empty()).then_some(citations),
                created_at: at,
            };
            m.insert(c)?;
            Ok(vec![Out::Message(m)])
        }
    }
}

/// Streams `text` onto the reply at its current end, and wakes open streams. Returns the
/// `ReplyDelta` every member's stream will send: its offset is the reply's UTF-8 byte
/// length before it, assigned here, so offsets are contiguous and the same for everyone.
pub fn append_delta(c: &Connection, reply_id: &str, text: &str) -> Result<Value> {
    if text.is_empty() {
        return Err(log::Error::Invalid(
            "a delta carries at least one byte".into(),
        ));
    }
    let tx = Transaction::new_unchecked(c, TransactionBehavior::Immediate)?;
    let r =
        reply(&tx, reply_id)?.ok_or_else(|| log::Error::Invalid(format!("no reply {reply_id}")))?;
    if !r.streaming {
        return Err(log::Error::Invalid(format!("reply {reply_id} is closed")));
    }
    if !chars_within(&format!("{}{text}", r.text), MAX_TEXT) {
        return Err(log::Error::Invalid(
            "a reply is at most 100000 characters".into(),
        ));
    }
    let offset = r.text.len();
    tx.execute("INSERT INTO protocol_chat_chunks (reply_id, generation, pos, text) VALUES (?1, ?2, ?3, ?4)", params![r.id, r.generation, offset as i64, text])?;
    tx.execute(
        "UPDATE protocol_chat_replies SET text = text || ?1 WHERE id = ?2",
        params![text, r.id],
    )?;
    tx.commit()?;
    log::wake();
    Ok(r.delta(offset, text))
}

/// The snapshot's chat sections for `account`, read on the snapshot's connection so they
/// share its cut: its threads, every message of them at its own sequence (oldest first),
/// its Drafts, their Runs and Steps, and the replies still streaming with their prefix.
pub fn sections(c: &Connection, account: &str) -> rusqlite::Result<Map<String, Value>> {
    let mut out = Map::new();
    let threads: Vec<Value> = {
        let mut st = c.prepare(&format!(
            "SELECT {} FROM protocol_chat_threads t JOIN protocol_chat_members m ON m.thread_id = t.id AND m.account_id = ?1 ORDER BY t.created_at, t.id",
            Thread::COLUMNS
        ))?;
        st.query_map([account], Thread::row)?
            .map(|t| t.map(|t| t.json()))
            .collect::<rusqlite::Result<_>>()?
    };
    let messages: Vec<Value> = {
        let mut st = c.prepare(
            "SELECT g.id, g.thread_id, g.bot_id, g.rev, g.role, g.author_id, g.state, g.text, g.run_id, g.reply_id, g.created_at, s.seq, g.citations
             FROM protocol_chat_messages g
             JOIN protocol_chat_message_seqs s ON s.message_id = g.id AND s.account_id = ?1
             JOIN protocol_chat_members m ON m.thread_id = g.thread_id AND m.account_id = ?1
             ORDER BY s.seq, s.pos",
        )?;
        st.query_map([account], |r| {
            let role: String = r.get(4)?;
            let state: String = r.get(6)?;
            let m = Message {
                id: r.get(0)?,
                thread_id: r.get(1)?,
                bot_id: r.get(2)?,
                rev: r.get(3)?,
                role: if role == "user" { "user" } else { "bot" },
                author_id: r.get(5)?,
                state: Outcome::parse(&state).map_or("final", Outcome::as_str),
                text: r.get(7)?,
                run_id: r.get(8)?,
                reply_id: r.get(9)?,
                citations: r.get::<_, Option<String>>(12)?.and_then(|c| serde_json::from_str(&c).ok()),
                created_at: r.get(10)?,
            };
            Ok(m.json(r.get::<_, i64>(11)? as u64))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    let drafts: Vec<Value> = {
        let mut st = c.prepare(
            "SELECT d.thread_id, d.rev, d.text, d.sent_rev, d.sent_message_id, d.updated_at FROM protocol_chat_drafts d
             JOIN protocol_chat_members m ON m.thread_id = d.thread_id AND m.account_id = d.account_id
             WHERE d.account_id = ?1 ORDER BY d.thread_id",
        )?;
        st.query_map([account], draft_row)?
            .map(|d| d.map(|d| d.json()))
            .collect::<rusqlite::Result<_>>()?
    };
    let runs: Vec<Value> = {
        let mut st = c.prepare(&format!(
            "SELECT {} FROM protocol_chat_runs r JOIN protocol_chat_members m ON m.thread_id = r.thread_id AND m.account_id = ?1 ORDER BY r.rowid",
            Run::COLUMNS
        ))?;
        st.query_map([account], Run::row)?
            .map(|r| r.map(|r| r.json()))
            .collect::<rusqlite::Result<_>>()?
    };
    let steps: Vec<Value> = {
        let mut st = c.prepare(&format!(
            "SELECT {} FROM protocol_chat_steps s JOIN protocol_chat_runs r ON r.id = s.run_id
             JOIN protocol_chat_members m ON m.thread_id = r.thread_id AND m.account_id = ?1 ORDER BY s.rowid",
            Step::COLUMNS
        ))?;
        st.query_map([account], Step::row)?
            .map(|s| s.map(|s| s.json()))
            .collect::<rusqlite::Result<_>>()?
    };
    let replies: Vec<Value> = streaming(c, account)?.iter().map(Reply::json).collect();
    out.insert("threads".into(), threads.into());
    out.insert("messages".into(), messages.into());
    // Every message is in `messages`, so no thread has older ones to page.
    out.insert("history".into(), json!([]));
    out.insert("drafts".into(), drafts.into());
    out.insert("runs".into(), runs.into());
    out.insert("steps".into(), steps.into());
    out.insert("replies".into(), replies.into());
    Ok(out)
}

/// The replies streaming in `account`'s threads, oldest first.
fn streaming(c: &Connection, account: &str) -> rusqlite::Result<Vec<Reply>> {
    let mut st = c.prepare(&format!(
        "SELECT {} FROM protocol_chat_replies p JOIN protocol_chat_members m ON m.thread_id = p.thread_id AND m.account_id = ?1
         WHERE p.state = 'streaming' ORDER BY p.rowid",
        Reply::COLUMNS
    ))?;
    st.query_map([account], Reply::row)?.collect()
}

/// `GET /api/v1/replies/{id}`: the reply's `ReplyState`, only when it is in one of
/// `account`'s threads.
pub fn reply_state(
    c: &Connection,
    account: &str,
    reply_id: &str,
) -> rusqlite::Result<Option<Value>> {
    let Some(r) = reply(c, reply_id)? else {
        return Ok(None);
    };
    Ok(visible_thread(c, account, &r.thread_id)?.map(|_| r.json()))
}

/// Where one stream is in each streaming reply: the generation and the offset the next
/// chunk it sends starts at.
pub type Sent = HashMap<String, (i64, usize)>;

/// The chunks a stream sends next: for each reply streaming in `account`'s threads, in the
/// order they opened, every chunk from where `sent` says the stream is (from the start for
/// a reply it hasn't sent, or another generation), oldest first. Returns them as
/// `ReplyDelta`s and where the stream then is.
///
/// A window that holds a prefix (from a snapshot, a refetch or an earlier connection) sees
/// the chunks it holds as exact repeats, which the contract says to ignore, and the rest
/// starting exactly at its length: nothing is missing and nothing is applied twice.
pub fn deltas(c: &Connection, account: &str, sent: &Sent) -> rusqlite::Result<(Vec<Value>, Sent)> {
    let mut out = Vec::new();
    let mut now = Sent::new();
    let mut st = c.prepare("SELECT pos, text FROM protocol_chat_chunks WHERE reply_id = ?1 AND generation = ?2 AND pos >= ?3 ORDER BY pos")?;
    for r in streaming(c, account)? {
        let from = sent
            .get(&r.id)
            .filter(|(g, _)| *g == r.generation)
            .map_or(0, |(_, o)| *o);
        let rows = st.query_map(params![r.id, r.generation, from as i64], |row| {
            Ok((row.get::<_, i64>(0)? as usize, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (offset, text) = row?;
            out.push(r.delta(offset, &text));
        }
        now.insert(r.id.clone(), (r.generation, r.text.len()));
    }
    Ok((out, now))
}

/// `message.send`, inside `log::submit`: creates the sender's message with exactly the
/// command's text, consumes Draft revision `draftRev` with a newer empty one whose `sent`
/// names both, and, in a thread only the sender is in, starts the thread's Bot's Run, all in
/// one commit. Every member gets the message at its own sequence; only the sender gets the
/// Draft. A `draftRev` that isn't the current revision is a stored `revision_conflict`.
pub fn send(ctx: &Ctx<'_>, version: &str, body: &Value) -> std::result::Result<Decision, Abort> {
    const KEYS: [&str; 6] = [
        "protocolVersion",
        "commandId",
        "kind",
        "threadId",
        "draftRev",
        "text",
    ];
    let invalid = |error: &str| refuse(400, "invalid_request", error);
    let o = body
        .as_object()
        .ok_or_else(|| invalid("A command is a JSON object."))?;
    if o.len() != KEYS.len() || !KEYS.iter().all(|k| o.contains_key(*k)) {
        return Err(invalid(
            "A message.send has exactly protocolVersion, commandId, kind, threadId, draftRev and text.",
        ));
    }
    if o["protocolVersion"].as_str() != Some(version) {
        return Err(invalid("The command names another Protocol Version."));
    }
    let thread_id = o["threadId"]
        .as_str()
        .filter(|t| log::is_id(t))
        .ok_or_else(|| invalid("The threadId isn't valid."))?;
    let draft_rev = o["draftRev"]
        .as_str()
        .and_then(counter)
        .ok_or_else(|| invalid("The draftRev isn't a revision."))?;
    let text = o["text"]
        .as_str()
        .filter(|t| !t.is_empty() && chars_within(t, MAX_TEXT))
        .ok_or_else(|| invalid("A message is 1 to 100000 characters."))?;
    let account = ctx.scope.account_id.as_str();
    let t = visible_thread(ctx.conn, account, thread_id)?
        .ok_or_else(|| refuse(422, "invalid_target", "No such thread."))?;

    let current = draft(ctx.conn, account, thread_id)?;
    let current_rev = current.as_ref().map_or(0, |d| d.rev);
    if draft_rev != current_rev as u64 {
        return Ok(drafts::conflict(thread_id, current));
    }

    let message = Message {
        id: new_id("msg"),
        thread_id: t.id.clone(),
        bot_id: t.bot_id.clone(),
        rev: 1,
        role: "user",
        author_id: Some(account.into()),
        state: "final",
        text: text.into(),
        run_id: None,
        reply_id: None,
        citations: None,
        created_at: ctx.at,
    };
    message.insert(ctx.conn)?;
    let consumed = Draft {
        thread_id: t.id.clone(),
        rev: current_rev + 1,
        text: String::new(),
        sent: Some((current_rev, message.id.clone())),
        updated_at: ctx.at,
    };
    // This commit reaches the sender's partition once, so it takes the sender's next sequence.
    let (epoch, seq) = log::next_position(ctx.conn, ctx.scope, ctx.at)?;
    drafts::put(ctx.conn, account, &consumed, &epoch, seq)?;
    let entity = EntityRef {
        kind: "message".into(),
        id: message.id.clone(),
        rev: 1,
    };
    let mut outs = vec![
        Out::Message(message),
        Out::Only(
            account.into(),
            json!({ "kind": "draft.updated", "draft": consumed.json() }),
        ),
    ];
    if !t.shared {
        let run = Run {
            id: new_id("run"),
            job_id: new_id("job"),
            thread_id: t.id.clone(),
            bot_id: t.bot_id.clone(),
            attempt: 1,
            rev: 1,
            state: RunState::Queued,
            waiting_reason: None,
            started_at: None,
            ended_at: None,
        };
        ctx.conn.execute(
            "INSERT INTO protocol_chat_runs (id, job_id, thread_id, bot_id, attempt, rev, state, created_at, message_id) VALUES (?1, ?2, ?3, ?4, 1, 1, 'queued', ?5, ?6)",
            params![run.id, run.job_id, run.thread_id, run.bot_id, ctx.at, entity.id],
        )?;
        outs.push(Out::All(run.change()));
    }
    let appends = appends(ctx.conn, &ctx.scope.server_id, &t.id, ctx.at, &outs)?;
    Ok(Decision::Commit {
        appends,
        entity: Some(entity),
        decision_id: None,
    })
}

/// Sets `account`'s Draft of the thread to revision `rev` (newer than its current one) with
/// `text`, committing `draft.updated` to its partition, as `draft.save` does without a
/// command. For tests and seeding.
#[cfg(test)]
pub fn put_draft(
    c: &Connection,
    server_id: &str,
    account: &str,
    thread_id: &str,
    rev: u64,
    text: &str,
    at: i64,
) -> Result<Vec<Committed>> {
    log::append(c, at, |tx| {
        visible_thread(tx, account, thread_id)?.ok_or_else(|| fail("not a member"))?;
        let d = Draft {
            thread_id: thread_id.into(),
            rev: rev as i64,
            text: text.into(),
            sent: None,
            updated_at: at,
        };
        let scope = Scope::new(server_id, account).map_err(|e| fail(e.to_string()))?;
        let (epoch, seq) = log::next_position(tx, &scope, at)?;
        drafts::put(tx, account, &d, &epoch, seq)?;
        Ok(vec![Append {
            scope,
            changes: vec![json!({ "kind": "draft.updated", "draft": d.json() })],
        }])
    })
}
