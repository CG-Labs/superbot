//! Drafts of protocol v1 (ADR 0381, slice R8): one private Draft per Account and thread,
//! with revisions, shared by all of that Account's windows (M2).
//!
//! `draft.save` runs inside `log::submit`, so its revision check, the new revision, its
//! `draft.updated` commit (to the saver's partition only) and its receipt are one
//! transaction. A save names the revision it edits (`baseRev`); any other base is a stored
//! `409 revision_conflict` carrying the Draft as it is, which a retry gets again and which a
//! client never resends on its own. A save that wouldn't change the text is a no-op naming
//! the commit that set the revision. `message.send` consumes a revision the same way
//! ([`super::send`]), so a revision is either saved over or sent, never both.

use super::{Draft, MAX_TEXT, chars_within, counter, draft, refuse, visible_thread};
use crate::protocol_log::{Abort, Append, Ctx, Decision, EntityRef, is_id};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

/// A `draft.save` command, checked against `DraftSaveCommand`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Save {
    pub thread_id: String,
    pub base_rev: u64,
    pub text: String,
}

impl Save {
    /// The command, or why its body isn't a `DraftSaveCommand` for this Protocol Version
    /// (`400 invalid_request`). The command ID is the ordered log's to check.
    pub fn parse(body: &Value, version: &str) -> Result<Save, &'static str> {
        const KEYS: [&str; 6] = ["protocolVersion", "commandId", "kind", "threadId", "baseRev", "text"];
        let Some(o) = body.as_object() else {
            return Err("A command is one JSON object.");
        };
        if o.len() != KEYS.len() || !KEYS.iter().all(|k| o.get(*k).is_some_and(Value::is_string)) {
            return Err("draft.save takes protocolVersion, commandId, kind, threadId, baseRev and text, each a string.");
        }
        let text = |k: &str| o[k].as_str().unwrap_or_default();
        if text("protocolVersion") != version {
            return Err("The body's protocolVersion doesn't match this Server's.");
        }
        if !is_id(text("threadId")) {
            return Err("threadId must be an Id.");
        }
        let base_rev = counter(text("baseRev")).ok_or("baseRev must be a Counter.")?;
        if !chars_within(text("text"), MAX_TEXT) {
            return Err("A Draft is at most 100000 characters.");
        }
        Ok(Save { thread_id: text("threadId").into(), base_rev, text: text("text").into() })
    }
}

fn entity(thread_id: &str, rev: i64) -> EntityRef {
    EntityRef { kind: "draft".into(), id: thread_id.into(), rev: rev as u64 }
}

/// The stored `409 revision_conflict` for a command over a revision that isn't `current`'s:
/// the Draft as it is, or an empty revision 0 when the Account has none.
pub(super) fn conflict(thread_id: &str, current: Option<Draft>) -> Decision {
    let rev = current.as_ref().map_or(0, |d| d.rev);
    let shown = match current {
        Some(d) => d.json(),
        None => json!({ "threadId": thread_id, "rev": "0", "text": "" }),
    };
    Decision::Reject(json!({
        "code": "revision_conflict",
        "error": "The Draft changed on another device.",
        "entity": { "kind": "draft", "id": thread_id, "rev": rev.to_string() },
        "draft": shown,
    }))
}

/// The epoch and sequence of the commit that set the Account's current revision.
fn set_by(c: &Connection, account: &str, thread_id: &str) -> rusqlite::Result<Option<(String, u64)>> {
    let at: Option<(Option<String>, Option<i64>)> = c
        .query_row("SELECT epoch, at_seq FROM protocol_chat_drafts WHERE account_id = ?1 AND thread_id = ?2", params![account, thread_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(match at {
        Some((Some(epoch), Some(seq))) if seq >= 1 => Some((epoch, seq as u64)),
        _ => None,
    })
}

/// Writes `d` as the Account's Draft of its thread, set by the commit at `(epoch, seq)`.
/// SQLite refuses a revision that isn't newer, and a Draft of a thread the Account isn't in.
pub(super) fn put(c: &Connection, account: &str, d: &Draft, epoch: &str, seq: u64) -> rusqlite::Result<()> {
    let (sent_rev, sent_message) = match &d.sent {
        Some((rev, id)) => (Some(*rev), Some(id.as_str())),
        None => (None, None),
    };
    c.execute(
        "INSERT INTO protocol_chat_drafts (account_id, thread_id, rev, text, sent_rev, sent_message_id, updated_at, epoch, at_seq) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT (account_id, thread_id) DO UPDATE SET rev = excluded.rev, text = excluded.text, sent_rev = excluded.sent_rev,
           sent_message_id = excluded.sent_message_id, updated_at = excluded.updated_at, epoch = excluded.epoch, at_seq = excluded.at_seq",
        params![account, d.thread_id, d.rev, d.text, sent_rev, sent_message, d.updated_at, epoch, seq as i64],
    )?;
    Ok(())
}

/// Runs `draft.save` for the sender, inside `protocol_log::submit`.
///
/// Over the current revision (0 when there is none yet), a new text commits the next
/// revision, with no `sent`, as `draft.updated` to the sender's partition only; the same
/// text is a no-op naming the commit that set the revision, when that commit is in the live
/// epoch. Over any other revision it is a stored `revision_conflict` with the current Draft.
/// A thread the sender isn't a member of is `422 invalid_target`, the same as one that
/// doesn't exist, and leaves no record.
pub fn save(ctx: &Ctx<'_>, cmd: &Save) -> Result<Decision, Abort> {
    let (c, scope) = (ctx.conn, ctx.scope);
    let account = scope.account_id.as_str();
    visible_thread(c, account, &cmd.thread_id)?.ok_or_else(|| refuse(422, "invalid_target", "No such thread."))?;
    let current = draft(c, account, &cmd.thread_id)?;
    let rev = current.as_ref().map_or(0, |d| d.rev);
    if u64::try_from(rev).ok() != Some(cmd.base_rev) {
        return Ok(conflict(&cmd.thread_id, current));
    }
    if current.as_ref().is_some_and(|d| d.text == cmd.text)
        && let Some((epoch, seq)) = set_by(c, account, &cmd.thread_id)?
        && epoch == ctx.head.epoch
        && seq <= ctx.head.seq
    {
        return Ok(Decision::Noop { epoch, seq, entity: Some(entity(&cmd.thread_id, rev)) });
    }
    let next = Draft { thread_id: cmd.thread_id.clone(), rev: rev + 1, text: cmd.text.clone(), sent: None, updated_at: ctx.at };
    let (epoch, seq) = (ctx.head.epoch.as_str(), ctx.next_seq(scope)?);
    put(c, account, &next, epoch, seq)?;
    Ok(Decision::Commit {
        appends: vec![Append { scope: scope.clone(), changes: vec![json!({ "kind": "draft.updated", "draft": next.json() })] }],
        entity: Some(entity(&cmd.thread_id, next.rev)),
        decision_id: None,
    })
}

/// Deletes every Draft of `account` (erasure, ADR 0102), inside the caller's transaction:
/// a Draft is the person's own unsent text.
pub fn erase(c: &Connection, account: &str) -> rusqlite::Result<()> {
    c.execute("DELETE FROM protocol_chat_drafts WHERE account_id = ?1", [account])?;
    Ok(())
}

#[cfg(test)]
mod tests;
