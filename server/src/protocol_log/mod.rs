//! The Ordered Log of protocol v1 (ADR 0363, slice R5 of the product plan): one durable,
//! contiguous sequence of commits per (Server, Account, epoch), and the receipts of the
//! commands that made them (ADR 0354, ADR 0360).
//!
//! A command runs in one SQLite write transaction that holds, or loses together, four
//! things: its domain change (made by the caller's closure), the next sequence of every
//! Account the change reaches with `prev` linking each to the one before, the durable
//! `commit` records, and the receipt under the Account's command ID. Only `200`, `202` and
//! `409` answers are kept; a refusal (`400`, `403`, `422`) or a failure leaves nothing, so
//! the same request is judged again. A retry with the same ID and the same canonical body
//! gets the stored answer without running again; another body gets `command_id_reused`.
//!
//! Reading takes a consistent snapshot with its head cursor, or the commits strictly after
//! a cursor. A cursor the log can't resume names why (`Resnapshot`), for the stream to
//! answer `410 resnapshot_required`.
//!
//! The atomic unit is one SQLite database: every partition a commit reaches must be in the
//! connection's main database. `/api/v1/snapshot` and `/api/v1/events` read it (slice R6,
//! ADR 0369); every write that changes it bumps `watch`, so open streams read on at once.

pub(crate) mod canonical;
mod cursor;
pub mod schema;
#[cfg(test)]
mod tests;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};
use std::sync::LazyLock;
use tokio::sync::watch;

/// Bumped after every transaction that changed a log in this process, whichever database
/// and partition. Readers re-read their own partition from their cursor, so a bump for
/// someone else's costs one indexed read and a missed one only a delay.
static CHANGED: LazyLock<watch::Sender<u64>> = LazyLock::new(|| watch::Sender::new(0));

/// Wakes when a log may have changed. Mark it seen before reading, so no commit slips between.
pub fn watch() -> watch::Receiver<u64> {
    CHANGED.subscribe()
}

fn changed() {
    CHANGED.send_modify(|n| *n = n.wrapping_add(1));
}

/// Wakes open streams for a change that is not a commit, such as a provisional reply that
/// grew (ADR 0376). Call it after the write's transaction commits.
pub fn wake() {
    changed();
}


/// Creates or upgrades the log's tables on this connection's database (`schema`).
pub fn install(c: &Connection) -> rusqlite::Result<()> {
    schema::install(c)
}

/// Every partition, cursor and receipt belongs to one (Server, Account).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Scope {
    pub server_id: String,
    pub account_id: String,
}

impl Scope {
    pub fn new(server_id: &str, account_id: &str) -> Result<Scope> {
        for id in [server_id, account_id] {
            if !is_id(id) {
                return Err(Error::Invalid(format!("{id:?} is not a protocol Id")));
            }
        }
        Ok(Scope { server_id: server_id.to_string(), account_id: account_id.to_string() })
    }

    pub fn cursor(&self, epoch: &str, seq: u64) -> String {
        cursor::encode(self, epoch, seq)
    }
}

/// The live epoch of a partition and its last sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub epoch: String,
    pub seq: u64,
    pub cursor: String,
}

/// One durable commit, as the stream sends it: SSE `id` is `cursor`, `data` is `envelope()`.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub epoch: String,
    pub seq: u64,
    pub prev: u64,
    pub at: i64,
    pub command_id: Option<String>,
    pub changes: Vec<Value>,
    pub cursor: String,
}

impl Event {
    pub fn envelope(&self) -> Value {
        let mut e = json!({
            "epoch": self.epoch,
            "seq": self.seq.to_string(),
            "prev": self.prev.to_string(),
            "at": self.at,
            "changes": self.changes,
        });
        if let Some(id) = &self.command_id {
            e["commandId"] = json!(id);
        }
        e
    }
}

/// A commit in one partition, as made by `submit`, `settle` or `append`.
#[derive(Clone, Debug, PartialEq)]
pub struct Committed {
    pub scope: Scope,
    pub event: Event,
}

/// The changes one partition gets from a commit. A commit reaches each partition once.
#[derive(Clone, Debug, PartialEq)]
pub struct Append {
    pub scope: Scope,
    pub changes: Vec<Value>,
}

/// What a receipt names as changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityRef {
    pub kind: String,
    pub id: String,
    pub rev: u64,
}

impl EntityRef {
    fn json(&self) -> Value {
        json!({"kind": self.kind, "id": self.id, "rev": self.rev.to_string()})
    }
}

/// What a command's closure decided, inside the transaction.
#[derive(Clone, Debug, PartialEq)]
pub enum Decision {
    /// Committed now: one envelope per partition reached, one of them the sender's.
    Commit { appends: Vec<Append>, entity: Option<EntityRef>, decision_id: Option<String> },
    /// Nothing changed: `(epoch, seq)` is the sender's existing commit that already
    /// satisfies it, which may be in an ended epoch, so domain state that remembers a
    /// sequence must remember its epoch too. Any change the closure made is rolled back.
    Noop { epoch: String, seq: u64, entity: Option<EntityRef> },
    /// Accepted, to commit later through `settle`. The closure's changes are kept.
    Pending,
    /// A `409` with a stable code: `revision_conflict`, `already_resolved`, `stale_review`
    /// or `challenge_invalid`, and the current state. Any change the closure made is
    /// rolled back; the rejection is kept as the command's answer.
    Reject(Value),
}

/// Why a closure stopped without a decision. Nothing is kept, so a retry is judged again.
#[derive(Debug)]
pub enum Abort {
    /// A refusal before the mutation boundary: `400`, `403` or `422`, with its body.
    Refuse { status: u16, body: Value },
    /// A database failure, such as a busy or full disk.
    Sql(rusqlite::Error),
    /// Any other failure.
    Failed(String),
}

impl From<rusqlite::Error> for Abort {
    fn from(e: rusqlite::Error) -> Abort {
        Abort::Sql(e)
    }
}

/// What the closure sees: the transaction and the sender's head before the command.
pub struct Ctx<'a> {
    pub conn: &'a Connection,
    pub scope: &'a Scope,
    pub head: &'a Head,
    pub at: i64,
}

impl Ctx<'_> {
    /// The sequence the next commit to `scope` in this transaction will take, such as a
    /// message's `seq` in each Account's stream.
    pub fn next_seq(&self, scope: &Scope) -> rusqlite::Result<u64> {
        next_seq(self.conn, scope, self.at)
    }
}

/// The sequence the next commit to `scope` will take, inside a write transaction (a
/// `submit`, `settle` or `append` closure), where no other writer can take it first.
pub fn next_seq(c: &Connection, scope: &Scope, at: i64) -> rusqlite::Result<u64> {
    Ok(ensure(c, scope, at)?.head + 1)
}

/// The epoch and sequence the next commit to `scope` will take, inside a write transaction.
pub fn next_position(c: &Connection, scope: &Scope, at: i64) -> rusqlite::Result<(String, u64)> {
    let p = ensure(c, scope, at)?;
    Ok((p.epoch, p.head + 1))
}

/// The HTTP answer to a command.
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub body: Value,
    /// The stored answer of an earlier request with this ID and body.
    pub replay: bool,
    /// The commits this request made, for the stream to send.
    pub committed: Vec<Committed>,
}

impl Answer {
    fn new(status: u16, body: Value) -> Answer {
        Answer { status, body, replay: false, committed: Vec::new() }
    }
}

/// Why a cursor can't be resumed: the `reason` of `410 resnapshot_required`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resnapshot {
    /// The commits after it were compacted away.
    CursorExpired,
    /// Malformed, unknown here, or ahead of the log.
    CursorInvalid,
    /// Another Account's or Server's.
    ForeignCursor,
    /// The partition moved to a new epoch.
    EpochChanged,
    /// The partition moved to a new epoch because the Account's access changed.
    AccessChanged,
}

impl Resnapshot {
    pub fn reason(self) -> &'static str {
        match self {
            Resnapshot::CursorExpired => "cursor_expired",
            Resnapshot::CursorInvalid => "cursor_invalid",
            Resnapshot::ForeignCursor => "foreign_cursor",
            Resnapshot::EpochChanged => "epoch_changed",
            Resnapshot::AccessChanged => "access_changed",
        }
    }

    /// The `ResnapshotRequired` body.
    pub fn body(self) -> Value {
        let error = match self {
            Resnapshot::CursorExpired => "This cursor has expired.",
            Resnapshot::CursorInvalid => "This cursor can't be resumed.",
            Resnapshot::ForeignCursor => "This cursor belongs to another Account.",
            Resnapshot::EpochChanged => "The log started a new epoch.",
            Resnapshot::AccessChanged => "Your access changed.",
        };
        json!({"code": "resnapshot_required", "error": error, "reason": self.reason()})
    }
}

/// Why a partition starts a new epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochEnd {
    AccessChanged,
    Reset,
}

/// Commits strictly after a cursor, oldest first, and the head they were read at. More
/// remain when the last one is below `head.seq`.
#[derive(Clone, Debug, PartialEq)]
pub struct Page {
    pub events: Vec<Event>,
    pub head: Head,
}

#[derive(Debug)]
pub enum Error {
    Sql(rusqlite::Error),
    /// A caller's mistake: a bad Id, change, decision or settlement. Nothing was kept.
    Invalid(String),
    /// The closure failed. Nothing was kept.
    Failed(String),
    /// `settle` on a command with no receipt.
    UnknownCommand,
    /// `settle` on a command that already settled.
    NotPending,
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Error {
        Error::Sql(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Sql(e) => write!(f, "protocol log: {e}"),
            Error::Invalid(m) => write!(f, "protocol log: invalid: {m}"),
            Error::Failed(m) => write!(f, "protocol log: failed: {m}"),
            Error::UnknownCommand => f.write_str("protocol log: no such command"),
            Error::NotPending => f.write_str("protocol log: the command already settled"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

const COMMAND_KINDS: [&str; 5] = ["draft.save", "message.send", "read.advance", "card.decide", "bots.arrange"];
const CHANGE_KINDS: [&str; 15] = [
    "bots.arranged",
    "thread.upserted",
    "message.created",
    "message.updated",
    "message.deleted",
    "run.updated",
    "step.updated",
    "reply.opened",
    "reply.closed",
    "draft.updated",
    "read.advanced",
    "unread.updated",
    "card.upserted",
    "card.closed",
    "capabilities.changed",
];
const STORED_REJECTIONS: [&str; 4] = ["revision_conflict", "already_resolved", "stale_review", "challenge_invalid"];
const ENTITY_KINDS: [&str; 5] = ["draft", "message", "read_marker", "card", "bots"];

/// The contract's `Id`: `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`.
pub fn is_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 128 && b[0].is_ascii_alphanumeric() && b[1..].iter().all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(c))
}

/// The contract's `CommandId`: `^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$`.
fn is_command_id(s: &str) -> bool {
    let b = s.as_bytes();
    (8..=128).contains(&b.len()) && b[0].is_ascii_alphanumeric() && b[1..].iter().all(|c| c.is_ascii_alphanumeric() || b"_-".contains(c))
}

fn invalid_request(error: &str) -> Answer {
    Answer::new(400, json!({"code": "invalid_request", "error": error}))
}

fn write_tx(c: &Connection) -> rusqlite::Result<Transaction<'_>> {
    Transaction::new_unchecked(c, TransactionBehavior::Immediate)
}

fn read_tx(c: &Connection) -> rusqlite::Result<Transaction<'_>> {
    Transaction::new_unchecked(c, TransactionBehavior::Deferred)
}

fn new_epoch_id() -> String {
    format!("ep_{}", crate::random_hex(16))
}

struct Partition {
    epoch: String,
    head: u64,
    floor: u64,
}

fn partition(c: &Connection, scope: &Scope) -> rusqlite::Result<Option<Partition>> {
    c.query_row(
        "SELECT epoch, head, floor FROM protocol_partitions WHERE server_id = ?1 AND account_id = ?2",
        params![scope.server_id, scope.account_id],
        |r| Ok(Partition { epoch: r.get(0)?, head: r.get::<_, i64>(1)? as u64, floor: r.get::<_, i64>(2)? as u64 }),
    )
    .optional()
}

/// The partition, made with a first epoch at sequence 0 when it has none.
fn ensure(c: &Connection, scope: &Scope, at: i64) -> rusqlite::Result<Partition> {
    if let Some(p) = partition(c, scope)? {
        return Ok(p);
    }
    let epoch = new_epoch_id();
    c.execute(
        "INSERT INTO protocol_epochs (epoch, server_id, account_id, started_at) VALUES (?1, ?2, ?3, ?4)",
        params![epoch, scope.server_id, scope.account_id, at],
    )?;
    c.execute(
        "INSERT INTO protocol_partitions (server_id, account_id, epoch, head, floor) VALUES (?1, ?2, ?3, 0, 0)",
        params![scope.server_id, scope.account_id, epoch],
    )?;
    Ok(Partition { epoch, head: 0, floor: 0 })
}

fn head_of(scope: &Scope, p: &Partition) -> Head {
    Head { epoch: p.epoch.clone(), seq: p.head, cursor: scope.cursor(&p.epoch, p.head) }
}

fn check_changes(changes: &[Value]) -> Result<()> {
    if changes.is_empty() {
        return Err(Error::Invalid("a commit needs at least one change".into()));
    }
    for ch in changes {
        let kind = ch.get("kind").and_then(Value::as_str).unwrap_or_default();
        if !ch.is_object() || !CHANGE_KINDS.contains(&kind) {
            return Err(Error::Invalid(format!("unknown change {kind:?}")));
        }
    }
    Ok(())
}

/// Writes one commit at the partition's next sequence.
fn push(c: &Connection, scope: &Scope, at: i64, command_id: Option<&str>, changes: Vec<Value>) -> Result<Event> {
    let p = ensure(c, scope, at)?;
    let (prev, seq) = (p.head, p.head + 1);
    let text = serde_json::to_string(&changes).map_err(|e| Error::Invalid(e.to_string()))?;
    c.execute(
        "INSERT INTO protocol_events (epoch, seq, prev, server_id, account_id, at, command_id, changes) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![p.epoch, seq as i64, prev as i64, scope.server_id, scope.account_id, at, command_id, text],
    )?;
    let moved = c.execute(
        "UPDATE protocol_partitions SET head = ?1 WHERE server_id = ?2 AND account_id = ?3 AND epoch = ?4 AND head = ?5",
        params![seq as i64, scope.server_id, scope.account_id, p.epoch, prev as i64],
    )?;
    if moved != 1 {
        return Err(Error::Invalid("the partition's head moved under its write lock".into()));
    }
    Ok(Event { cursor: scope.cursor(&p.epoch, seq), epoch: p.epoch, seq, prev, at, command_id: command_id.map(str::to_string), changes })
}

/// Writes every append of one commit; the sender's (if any) carries the command ID.
fn push_all(c: &Connection, sender: Option<(&Scope, &str)>, appends: Vec<Append>, at: i64) -> Result<Vec<Committed>> {
    let mut seen = std::collections::HashSet::new();
    for a in &appends {
        check_changes(&a.changes)?;
        if !seen.insert(a.scope.clone()) {
            return Err(Error::Invalid("a commit reaches each partition once".into()));
        }
    }
    if let Some((scope, _)) = sender
        && !seen.contains(scope)
    {
        return Err(Error::Invalid("a command's commit must reach its sender's partition".into()));
    }
    let mut out = Vec::with_capacity(appends.len());
    for a in appends {
        let id = sender.filter(|(s, _)| *s == &a.scope).map(|(_, id)| id);
        let event = push(c, &a.scope, at, id, a.changes)?;
        fault::hit(fault::Point::AfterEvent)?;
        out.push(Committed { scope: a.scope, event });
    }
    Ok(out)
}

fn json_column<T: serde::de::DeserializeOwned>(r: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<T> {
    let text: String = r.get(i)?;
    serde_json::from_str(&text).map_err(|e| rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, Box::new(e)))
}

struct Stored {
    kind: String,
    digest: String,
    status: u16,
    body: Value,
}

fn stored(c: &Connection, scope: &Scope, command_id: &str) -> rusqlite::Result<Option<Stored>> {
    c.query_row(
        "SELECT kind, digest, status, body FROM protocol_receipts WHERE server_id = ?1 AND account_id = ?2 AND command_id = ?3",
        params![scope.server_id, scope.account_id, command_id],
        |r| {
            Ok(Stored { kind: r.get(0)?, digest: r.get(1)?, status: r.get::<_, i64>(2)? as u16, body: json_column(r, 3)? })
        },
    )
    .optional()
}

fn reused(command_id: &str) -> Answer {
    Answer::new(409, json!({"code": "command_id_reused", "error": "This command ID already names a different request.", "commandId": command_id}))
}

fn committed_body(command_id: &str, kind: &str, epoch: &str, seq: u64, noop: bool, entity: Option<&EntityRef>, decision_id: Option<&str>) -> Value {
    let mut b = json!({"commandId": command_id, "kind": kind, "state": "committed", "epoch": epoch, "seq": seq.to_string()});
    if noop {
        b["noop"] = json!(true);
    }
    if let Some(e) = entity {
        b["entity"] = e.json();
    }
    if let Some(d) = decision_id {
        b["decisionId"] = json!(d);
    }
    b
}

fn check_entity(entity: Option<&EntityRef>) -> Result<()> {
    match entity {
        Some(e) if !ENTITY_KINDS.contains(&e.kind.as_str()) || !is_id(&e.id) => Err(Error::Invalid(format!("bad entity {e:?}"))),
        _ => Ok(()),
    }
}

fn check_rejection(mut r: Value, command_id: &str) -> Result<Value> {
    let code = r.get("code").and_then(Value::as_str).unwrap_or_default();
    if !STORED_REJECTIONS.contains(&code) || !r.get("error").is_some_and(Value::is_string) {
        return Err(Error::Invalid(format!("not a stored rejection: {code:?}")));
    }
    r["commandId"] = json!(command_id);
    Ok(r)
}

/// Writes a decision's commits and its receipt (or updates the pending one).
#[allow(clippy::too_many_arguments)]
fn record(c: &Connection, scope: &Scope, command_id: &str, kind: &str, digest: &str, decision: Decision, at: i64, settling: bool) -> Result<Answer> {
    let (status, body, epoch, seq, noop, committed) = match decision {
        Decision::Commit { appends, entity, decision_id } => {
            check_entity(entity.as_ref())?;
            if decision_id.as_deref().is_some_and(|d| !is_id(d)) {
                return Err(Error::Invalid("bad decision ID".into()));
            }
            let committed = push_all(c, Some((scope, command_id)), appends, at)?;
            let own = &committed.iter().find(|x| &x.scope == scope).expect("checked by push_all").event;
            let body = committed_body(command_id, kind, &own.epoch, own.seq, false, entity.as_ref(), decision_id.as_deref());
            (200, body, Some(own.epoch.clone()), Some(own.seq), false, committed)
        }
        Decision::Noop { epoch, seq, entity } => {
            check_entity(entity.as_ref())?;
            let p = ensure(c, scope, at)?;
            let last: Option<u64> = if epoch == p.epoch {
                Some(p.head)
            } else {
                c.query_row(
                    "SELECT final_head FROM protocol_epochs WHERE epoch = ?1 AND server_id = ?2 AND account_id = ?3 AND ended_at IS NOT NULL",
                    params![epoch, scope.server_id, scope.account_id],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
                .map(|h| h as u64)
            };
            match last {
                None => return Err(Error::Invalid(format!("a no-op names {epoch}, not one of this partition's epochs"))),
                Some(head) if seq > head => return Err(Error::Invalid(format!("a no-op names sequence {seq} past {epoch}'s head {head}"))),
                Some(_) => {}
            }
            (200, committed_body(command_id, kind, &epoch, seq, true, entity.as_ref(), None), Some(epoch), Some(seq), true, Vec::new())
        }
        Decision::Pending if settling => return Err(Error::Invalid("a settlement can't stay pending".into())),
        Decision::Pending => (202, json!({"commandId": command_id, "kind": kind, "state": "pending"}), None, None, false, Vec::new()),
        Decision::Reject(r) => (409, check_rejection(r, command_id)?, None, None, false, Vec::new()),
    };
    let text = body.to_string();
    if settling {
        c.execute(
            "UPDATE protocol_receipts SET status = ?1, epoch = ?2, seq = ?3, noop = ?4, body = ?5, settled_at = ?6
             WHERE server_id = ?7 AND account_id = ?8 AND command_id = ?9 AND status = 202",
            params![status, epoch, seq.map(|s| s as i64), noop, text, at, scope.server_id, scope.account_id, command_id],
        )?;
    } else {
        c.execute(
            "INSERT INTO protocol_receipts (server_id, account_id, command_id, kind, digest, status, epoch, seq, noop, body, created_at, settled_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, CASE WHEN ?6 = 202 THEN NULL ELSE ?11 END)",
            params![scope.server_id, scope.account_id, command_id, kind, digest, status, epoch, seq.map(|s| s as i64), noop, text, at],
        )?;
    }
    fault::hit(fault::Point::AfterReceipt)?;
    Ok(Answer { status, body, replay: false, committed })
}

/// Runs the closure in a savepoint, keeping its changes only for a commit or a pending
/// command. A refusal or failure rolls the whole transaction back.
fn decide<F>(tx: &mut Transaction<'_>, scope: &Scope, head: &Head, at: i64, f: F) -> Result<std::result::Result<Decision, Answer>>
where
    F: FnOnce(&Ctx<'_>) -> std::result::Result<Decision, Abort>,
{
    let sp = tx.savepoint()?;
    let out = f(&Ctx { conn: &sp, scope, head, at });
    fault::hit(fault::Point::AfterApply)?;
    match out {
        Ok(d @ (Decision::Commit { .. } | Decision::Pending)) => {
            sp.commit()?;
            Ok(Ok(d))
        }
        Ok(d) => {
            drop(sp);
            Ok(Ok(d))
        }
        Err(Abort::Refuse { status, body }) if matches!(status, 400 | 403 | 422) => Ok(Err(Answer::new(status, body))),
        Err(Abort::Refuse { status, .. }) => Err(Error::Invalid(format!("a refusal is 400, 403 or 422, not {status}"))),
        Err(Abort::Sql(e)) => Err(Error::Sql(e)),
        Err(Abort::Failed(m)) => Err(Error::Failed(m)),
    }
}

/// Submits one command from `scope`, with the body as the client sent it.
///
/// Runs `f` at most once per (scope, command ID): a retry with the same canonical body
/// gets the stored answer and `f` doesn't run; another body gets `409 command_id_reused`
/// and changes nothing. `Err` means nothing was kept: map it to a `5xx` and let the
/// client retry with the same ID.
pub fn submit<F>(c: &Connection, scope: &Scope, body: &Value, at: i64, f: F) -> Result<Answer>
where
    F: FnOnce(&Ctx<'_>) -> std::result::Result<Decision, Abort>,
{
    let (Some(command_id), Some(kind)) = (body.get("commandId").and_then(Value::as_str), body.get("kind").and_then(Value::as_str)) else {
        return Ok(invalid_request("A command needs a commandId and a kind."));
    };
    if !is_command_id(command_id) {
        return Ok(invalid_request("The commandId isn't valid."));
    }
    if !COMMAND_KINDS.contains(&kind) {
        return Ok(invalid_request("Unknown command kind."));
    }
    let Some(digest) = body.is_object().then(|| canonical::digest(body)).flatten() else {
        return Ok(invalid_request("A command is a JSON object without fractional numbers."));
    };

    let mut tx = write_tx(c)?;
    if let Some(s) = stored(&tx, scope, command_id)? {
        tx.commit()?;
        if s.digest != digest {
            return Ok(reused(command_id));
        }
        return Ok(Answer { status: s.status, body: s.body, replay: true, committed: Vec::new() });
    }
    let p = ensure(&tx, scope, at)?;
    let head = head_of(scope, &p);
    let decision = match decide(&mut tx, scope, &head, at, f)? {
        Ok(d) => d,
        Err(refusal) => return Ok(refusal),
    };
    let answer = record(&tx, scope, command_id, kind, &digest, decision, at, false)?;
    fault::hit(fault::Point::BeforeCommit)?;
    tx.commit()?;
    if !answer.committed.is_empty() {
        changed();
    }
    Ok(answer)
}

/// Settles a pending (`202`) command: commits it, finds it a no-op, or rejects it, in one
/// transaction with its receipt. A retry or lookup gets the settled answer from then on.
pub fn settle<F>(c: &Connection, scope: &Scope, command_id: &str, at: i64, f: F) -> Result<Answer>
where
    F: FnOnce(&Ctx<'_>) -> std::result::Result<Decision, Abort>,
{
    let mut tx = write_tx(c)?;
    let s = stored(&tx, scope, command_id)?.ok_or(Error::UnknownCommand)?;
    if s.status != 202 {
        return Err(Error::NotPending);
    }
    let p = ensure(&tx, scope, at)?;
    let head = head_of(scope, &p);
    let decision = match decide(&mut tx, scope, &head, at, f)? {
        Ok(d) => d,
        Err(_) => return Err(Error::Invalid("a pending command can't be refused; reject it".into())),
    };
    let answer = record(&tx, scope, command_id, &s.kind, &s.digest, decision, at, true)?;
    fault::hit(fault::Point::BeforeCommit)?;
    tx.commit()?;
    if !answer.committed.is_empty() {
        changed();
    }
    Ok(answer)
}

/// Commits a change no command asked for (a Bot's reply, a Run's progress, a flag), in one
/// transaction with the domain change `f` makes.
pub fn append<F>(c: &Connection, at: i64, f: F) -> Result<Vec<Committed>>
where
    F: FnOnce(&Connection) -> std::result::Result<Vec<Append>, Abort>,
{
    let tx = write_tx(c)?;
    let appends = match f(&tx) {
        Ok(a) => a,
        Err(Abort::Refuse { status, .. }) => return Err(Error::Invalid(format!("an append can't be refused ({status})"))),
        Err(Abort::Sql(e)) => return Err(Error::Sql(e)),
        Err(Abort::Failed(m)) => return Err(Error::Failed(m)),
    };
    fault::hit(fault::Point::AfterApply)?;
    let committed = push_all(&tx, None, appends, at)?;
    fault::hit(fault::Point::BeforeCommit)?;
    tx.commit()?;
    changed();
    Ok(committed)
}

/// The command's answer for `GET /api/v1/commands/{id}`, or None (`404`). Only the
/// sender's scope finds it.
pub fn lookup(c: &Connection, scope: &Scope, command_id: &str) -> Result<Option<Value>> {
    Ok(stored(c, scope, command_id)?.map(|s| match s.status {
        409 => json!({"commandId": command_id, "kind": s.kind, "state": "rejected", "rejection": s.body}),
        _ => s.body,
    }))
}

/// The partition's head, starting its first epoch if it has none.
pub fn head(c: &Connection, scope: &Scope, at: i64) -> Result<Head> {
    if let Some(p) = partition(c, scope)? {
        return Ok(head_of(scope, &p));
    }
    let tx = write_tx(c)?;
    let p = ensure(&tx, scope, at)?;
    tx.commit()?;
    Ok(head_of(scope, &p))
}

/// Reads a snapshot with `read` in one consistent cut, and the head it is at: everything
/// committed at or below `head.seq`, nothing after. Resume the stream from `head.cursor`.
pub fn snapshot<T, F>(c: &Connection, scope: &Scope, at: i64, read: F) -> Result<(Head, T)>
where
    F: FnOnce(&Connection, &Head) -> rusqlite::Result<T>,
{
    head(c, scope, at)?;
    let tx = read_tx(c)?;
    let p = partition(&tx, scope)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    let head = head_of(scope, &p);
    let out = read(&tx, &head)?;
    tx.commit()?;
    Ok((head, out))
}

/// Up to `limit` commits strictly after `cursor`, or why the cursor can't be resumed.
pub fn events_after(c: &Connection, scope: &Scope, cursor: &str, limit: usize) -> Result<std::result::Result<Page, Resnapshot>> {
    Ok(events_after_with(c, scope, cursor, limit, |_, _| Ok(()))?.map(|(page, ())| page))
}

/// `events_after`, with `read` run on the page in the same consistent cut: what the stream
/// sends beside the commits, such as streaming replies' text (ADR 0376).
pub fn events_after_with<T, F>(c: &Connection, scope: &Scope, cursor: &str, limit: usize, read: F) -> Result<std::result::Result<(Page, T), Resnapshot>>
where
    F: FnOnce(&Connection, &Page) -> rusqlite::Result<T>,
{
    let Some(cur) = cursor::decode(cursor) else {
        return Ok(Err(Resnapshot::CursorInvalid));
    };
    if cur.tag != cursor::tag(scope) {
        return Ok(Err(Resnapshot::ForeignCursor));
    }
    let tx = read_tx(c)?;
    let owner: Option<(String, String, Option<String>)> = tx
        .query_row("SELECT server_id, account_id, ended_reason FROM protocol_epochs WHERE epoch = ?1", [&cur.epoch], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let verdict = match owner {
        None => Some(Resnapshot::CursorInvalid),
        Some((server, account, _)) if server != scope.server_id || account != scope.account_id => Some(Resnapshot::ForeignCursor),
        Some((_, _, Some(reason))) => Some(if reason == "access_changed" { Resnapshot::AccessChanged } else { Resnapshot::EpochChanged }),
        Some(_) => None,
    };
    if let Some(v) = verdict {
        return Ok(Err(v));
    }
    let p = partition(&tx, scope)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    if p.epoch != cur.epoch || cur.seq > p.head {
        return Ok(Err(Resnapshot::CursorInvalid));
    }
    if cur.seq < p.floor {
        return Ok(Err(Resnapshot::CursorExpired));
    }
    let limit = limit.min(i64::MAX as usize) as i64;
    let events = {
        let mut st = tx.prepare("SELECT seq, prev, at, command_id, changes FROM protocol_events WHERE epoch = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3")?;
        st.query_map(params![cur.epoch, cur.seq as i64, limit], |r| {
            let seq = r.get::<_, i64>(0)? as u64;
            Ok(Event {
                epoch: cur.epoch.clone(),
                seq,
                prev: r.get::<_, i64>(1)? as u64,
                at: r.get(2)?,
                command_id: r.get(3)?,
                changes: json_column(r, 4)?,
                cursor: scope.cursor(&cur.epoch, seq),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let page = Page { events, head: head_of(scope, &p) };
    let extra = read(&tx, &page)?;
    tx.commit()?;
    Ok(Ok((page, extra)))
}

/// Ends the partition's epoch and starts a new one at sequence 0, dropping the old
/// epoch's commits: every cursor in it now gets `epoch_changed` or `access_changed`.
/// Receipts stay, so a retry still gets its original answer.
pub fn new_epoch(c: &Connection, scope: &Scope, why: EpochEnd, at: i64) -> Result<Head> {
    let tx = write_tx(c)?;
    let old = ensure(&tx, scope, at)?;
    let reason = match why {
        EpochEnd::AccessChanged => "access_changed",
        EpochEnd::Reset => "epoch_changed",
    };
    tx.execute(
        "UPDATE protocol_epochs SET ended_at = ?1, ended_reason = ?2, final_head = ?3 WHERE epoch = ?4",
        params![at, reason, old.head as i64, old.epoch],
    )?;
    let epoch = new_epoch_id();
    tx.execute(
        "INSERT INTO protocol_epochs (epoch, server_id, account_id, started_at) VALUES (?1, ?2, ?3, ?4)",
        params![epoch, scope.server_id, scope.account_id, at],
    )?;
    tx.execute(
        "UPDATE protocol_partitions SET epoch = ?1, head = 0, floor = 0 WHERE server_id = ?2 AND account_id = ?3",
        params![epoch, scope.server_id, scope.account_id],
    )?;
    tx.execute("DELETE FROM protocol_events WHERE epoch = ?1", [&old.epoch])?;
    tx.commit()?;
    changed();
    Ok(Head { cursor: scope.cursor(&epoch, 0), epoch, seq: 0 })
}

/// Drops the live epoch's commits at or below `through` (at most the head). Cursors below
/// it get `cursor_expired`. Returns the new floor.
pub fn compact(c: &Connection, scope: &Scope, through: u64, at: i64) -> Result<u64> {
    let tx = write_tx(c)?;
    let p = ensure(&tx, scope, at)?;
    let floor = through.min(p.head).max(p.floor);
    tx.execute("DELETE FROM protocol_events WHERE epoch = ?1 AND seq <= ?2", params![p.epoch, floor as i64])?;
    tx.execute("UPDATE protocol_partitions SET floor = ?1 WHERE server_id = ?2 AND account_id = ?3", params![floor as i64, scope.server_id, scope.account_id])?;
    tx.commit()?;
    changed();
    Ok(floor)
}

/// Deletes everything the log holds for the scope (erasure): its commits, receipts and
/// epochs, cards and challenges. Its old cursors then get `cursor_invalid`.
pub fn purge(c: &Connection, scope: &Scope) -> Result<()> {
    let tx = write_tx(c)?;
    forget(&tx, "server_id = ?1 AND account_id = ?2", params![scope.server_id, scope.account_id])?;
    tx.commit()?;
    changed();
    Ok(())
}

/// Deletes every partition of `account` on any Server ID, inside the caller's transaction
/// (`Db::erase_user`, ADR 0102): cards and events carry the person's approval text.
pub fn erase(c: &Connection, account: &str) -> rusqlite::Result<()> {
    forget(c, "account_id = ?1", params![account])
}

const TABLES: [&str; 6] = ["protocol_challenges", "protocol_cards", "protocol_events", "protocol_receipts", "protocol_partitions", "protocol_epochs"];

fn forget(c: &Connection, filter: &str, p: impl rusqlite::Params + Copy) -> rusqlite::Result<()> {
    for t in TABLES {
        c.execute(&format!("DELETE FROM {t} WHERE {filter}"), p)?;
    }
    Ok(())
}

/// Every broken rule in the scope's partition, in one consistent read; empty when sound.
/// Checks the live epoch is contiguous from its floor to its head with each `prev` linked,
/// that every commit naming a command has that command's committed receipt at its
/// sequence, and that every committed receipt has its commit (unless compacted or in an
/// ended epoch) and no pending or rejected one has any.
pub fn verify(c: &Connection, scope: &Scope) -> Result<Vec<String>> {
    let tx = read_tx(c)?;
    let mut bad = Vec::new();
    let Some(p) = partition(&tx, scope)? else {
        let n: i64 = tx.query_row(
            "SELECT (SELECT count(*) FROM protocol_events WHERE server_id = ?1 AND account_id = ?2) + (SELECT count(*) FROM protocol_receipts WHERE server_id = ?1 AND account_id = ?2 AND status = 200 AND noop = 0)",
            params![scope.server_id, scope.account_id],
            |r| r.get(0),
        )?;
        if n > 0 {
            bad.push(format!("{n} commits or committed receipts without a partition"));
        }
        return Ok(bad);
    };
    let live: i64 = tx.query_row("SELECT count(*) FROM protocol_epochs WHERE server_id = ?1 AND account_id = ?2 AND ended_at IS NULL", params![scope.server_id, scope.account_id], |r| r.get(0))?;
    if live != 1 {
        bad.push(format!("{live} live epochs"));
    }
    let mut expect = p.floor;
    {
        let mut st = tx.prepare("SELECT epoch, seq, prev, command_id FROM protocol_events WHERE server_id = ?1 AND account_id = ?2 ORDER BY epoch, seq")?;
        let rows = st.query_map(params![scope.server_id, scope.account_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64, r.get::<_, Option<String>>(3)?)))?;
        for row in rows {
            let (epoch, seq, prev, command) = row?;
            if epoch != p.epoch {
                bad.push(format!("commit {seq} in ended epoch {epoch}"));
                continue;
            }
            if seq != expect + 1 || prev != expect {
                bad.push(format!("commit {seq} (prev {prev}) after {expect}"));
            }
            expect = seq;
            if let Some(id) = command {
                let r: Option<(i64, Option<String>, Option<i64>, i64)> = tx
                    .query_row(
                        "SELECT status, epoch, seq, noop FROM protocol_receipts WHERE server_id = ?1 AND account_id = ?2 AND command_id = ?3",
                        params![scope.server_id, scope.account_id, id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                if r != Some((200, Some(epoch.clone()), Some(seq as i64), 0)) {
                    bad.push(format!("commit {seq} names command {id} whose receipt is {r:?}"));
                }
            }
        }
    }
    if expect != p.head {
        bad.push(format!("head {} but the last commit is {expect}", p.head));
    }
    let mut st = tx.prepare("SELECT command_id, status, epoch, seq, noop FROM protocol_receipts WHERE server_id = ?1 AND account_id = ?2")?;
    let rows = st.query_map(params![scope.server_id, scope.account_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<i64>>(3)?, r.get::<_, bool>(4)?))
    })?;
    for row in rows {
        let (id, status, epoch, seq, noop) = row?;
        let commits: i64 = tx.query_row(
            "SELECT count(*) FROM protocol_events WHERE server_id = ?1 AND account_id = ?2 AND command_id = ?3",
            params![scope.server_id, scope.account_id, id],
            |r| r.get(0),
        )?;
        match (status, noop) {
            (200, false) if epoch.as_deref() == Some(p.epoch.as_str()) && seq.is_some_and(|s| s as u64 > p.floor) && commits != 1 => {
                bad.push(format!("receipt {id} at {seq:?} without its commit"));
            }
            (200, true) if commits != 0 || (epoch.as_deref() == Some(p.epoch.as_str()) && seq.is_some_and(|s| s as u64 > p.head)) => {
                bad.push(format!("no-op receipt {id} with a commit or past the head"));
            }
            (202 | 409, _) if commits != 0 => bad.push(format!("{status} receipt {id} with a commit")),
            _ => {}
        }
    }
    drop(st);
    tx.commit()?;
    Ok(bad)
}

/// Fault points for the crash tests: a panic, a process abort or an error at a chosen step
/// of a write, on this thread only. Compiled out of botd.
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::Cell;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Point {
        /// The domain change is made; nothing of the log yet.
        AfterApply,
        /// After each commit record and head move.
        AfterEvent,
        /// The receipt is written.
        AfterReceipt,
        /// Everything is written; COMMIT is next.
        BeforeCommit,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Action {
        Panic,
        Abort,
        Fail,
    }

    thread_local! {
        static ARMED: Cell<Option<(Point, Action)>> = const { Cell::new(None) };
    }

    pub fn arm(point: Point, action: Action) {
        ARMED.with(|a| a.set(Some((point, action))));
    }

    pub fn disarm() {
        ARMED.with(|a| a.set(None));
    }

    pub fn hit(point: Point) -> super::Result<()> {
        match ARMED.with(|a| a.get()) {
            Some((p, action)) if p == point => {
                disarm();
                match action {
                    Action::Panic => panic!("injected panic at {point:?}"),
                    Action::Abort => std::process::abort(),
                    Action::Fail => Err(super::Error::Failed(format!("injected failure at {point:?}"))),
                }
            }
            _ => Ok(()),
        }
    }
}

#[cfg(not(test))]
mod fault {
    pub enum Point {
        AfterApply,
        AfterEvent,
        AfterReceipt,
        BeforeCommit,
    }

    #[inline(always)]
    pub fn hit(_: Point) -> super::Result<()> {
        Ok(())
    }
}
