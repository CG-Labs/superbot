//! The ordered log against a small domain of its own: Drafts with revisions (M2), messages
//! in a thread shared between Accounts (M5) and forward-only Read Markers (M3), each kept
//! in its own table beside the log, so every test can check state, sequence, commits and
//! receipts agree.

mod atomicity;
mod concurrency;
mod contract;
mod idempotency;
mod isolation;

use super::*;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub const AT: i64 = 1_797_724_900_000;

pub fn scope(server: &str, account: &str) -> Scope {
    Scope::new(server, account).unwrap()
}

pub fn alice() -> Scope {
    scope("srv_alpha", "acct_alice")
}

pub fn bob() -> Scope {
    scope("srv_alpha", "acct_bob")
}

pub fn alice_on_beta() -> Scope {
    scope("srv_beta", "acct_alice")
}

/// A fresh database file of its own, so tests can reopen it and share it across threads.
pub fn temp_db(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("superbot-protocol-log-{tag}-{}", crate::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("log.sqlite")
}

/// A connection set up as botd's are: WAL, foreign keys on, and a wait for the write lock.
pub fn open(path: &Path) -> Connection {
    let c = Connection::open(path).unwrap();
    c.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 30000;").unwrap();
    install(&c).unwrap();
    toy_install(&c);
    c
}

pub fn fresh(tag: &str) -> (PathBuf, Connection) {
    let path = temp_db(tag);
    let c = open(&path);
    (path, c)
}

pub fn toy_install(c: &Connection) {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS toy_drafts (server_id TEXT, account_id TEXT, thread_id TEXT, rev INTEGER NOT NULL, text TEXT NOT NULL, PRIMARY KEY (server_id, account_id, thread_id));
         CREATE TABLE IF NOT EXISTS toy_messages (id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, author TEXT NOT NULL, text TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS toy_reads (server_id TEXT, account_id TEXT, thread_id TEXT, seq INTEGER NOT NULL, at_epoch TEXT NOT NULL, at_seq INTEGER NOT NULL, PRIMARY KEY (server_id, account_id, thread_id));",
    )
    .unwrap();
}

pub fn save(command_id: &str, thread: &str, base: u64, text: &str) -> Value {
    json!({"protocolVersion": "1.0", "commandId": command_id, "kind": "draft.save", "threadId": thread, "baseRev": base.to_string(), "text": text})
}

pub fn send(command_id: &str, thread: &str, draft_rev: u64, text: &str) -> Value {
    json!({"protocolVersion": "1.0", "commandId": command_id, "kind": "message.send", "threadId": thread, "draftRev": draft_rev.to_string(), "text": text})
}

pub fn read(command_id: &str, thread: &str, message: &str, seq: u64) -> Value {
    json!({"protocolVersion": "1.0", "commandId": command_id, "kind": "read.advance", "threadId": thread, "messageId": message, "seq": seq.to_string()})
}

pub fn draft(c: &Connection, s: &Scope, thread: &str) -> (u64, String) {
    c.query_row(
        "SELECT rev, text FROM toy_drafts WHERE server_id = ?1 AND account_id = ?2 AND thread_id = ?3",
        params![s.server_id, s.account_id, thread],
        |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)),
    )
    .optional()
    .unwrap()
    .unwrap_or((0, String::new()))
}

fn put_draft(c: &Connection, s: &Scope, thread: &str, rev: u64, text: &str) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO toy_drafts (server_id, account_id, thread_id, rev, text) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT DO UPDATE SET rev = excluded.rev, text = excluded.text",
        params![s.server_id, s.account_id, thread, rev as i64, text],
    )?;
    Ok(())
}

fn draft_json(thread: &str, rev: u64, text: &str, at: i64) -> Value {
    json!({"threadId": thread, "rev": rev.to_string(), "text": text, "updatedAt": at})
}

/// `draft.save` over a base revision; a stale base gets `revision_conflict`.
pub fn draft_save(ctx: &Ctx<'_>, body: &Value) -> std::result::Result<Decision, Abort> {
    let thread = body["threadId"].as_str().unwrap();
    let base: u64 = body["baseRev"].as_str().unwrap().parse().unwrap();
    let text = body["text"].as_str().unwrap();
    let (rev, current) = draft(ctx.conn, ctx.scope, thread);
    if base != rev {
        return Ok(Decision::Reject(json!({
            "code": "revision_conflict",
            "error": "The Draft changed on another device.",
            "entity": {"kind": "draft", "id": thread, "rev": rev.to_string()},
            "draft": draft_json(thread, rev, &current, ctx.at),
        })));
    }
    put_draft(ctx.conn, ctx.scope, thread, rev + 1, text)?;
    Ok(Decision::Commit {
        appends: vec![Append { scope: ctx.scope.clone(), changes: vec![json!({"kind": "draft.updated", "draft": draft_json(thread, rev + 1, text, ctx.at)})] }],
        entity: Some(EntityRef { kind: "draft".into(), id: thread.into(), rev: rev + 1 }),
        decision_id: None,
    })
}

/// `message.send` into a thread shared with `others`: the message reaches every Account's
/// log at its own sequence, and only the sender's commit consumes their Draft.
pub fn message_send(ctx: &Ctx<'_>, body: &Value, message_id: &str, others: &[Scope]) -> std::result::Result<Decision, Abort> {
    let thread = body["threadId"].as_str().unwrap();
    let draft_rev: u64 = body["draftRev"].as_str().unwrap().parse().unwrap();
    let text = body["text"].as_str().unwrap();
    let (rev, current) = draft(ctx.conn, ctx.scope, thread);
    if draft_rev != rev {
        return Ok(Decision::Reject(json!({
            "code": "revision_conflict",
            "error": "The Draft changed on another device.",
            "entity": {"kind": "draft", "id": thread, "rev": rev.to_string()},
            "draft": draft_json(thread, rev, &current, ctx.at),
        })));
    }
    ctx.conn.execute("INSERT INTO toy_messages (id, thread_id, author, text) VALUES (?1, ?2, ?3, ?4)", params![message_id, thread, ctx.scope.account_id, text])?;
    put_draft(ctx.conn, ctx.scope, thread, rev + 1, "")?;
    let message = |seq: u64| {
        json!({"id": message_id, "threadId": thread, "botId": "bot_team", "seq": seq.to_string(), "rev": "1", "role": "user",
               "authorId": ctx.scope.account_id, "state": "final", "text": text, "createdAt": ctx.at})
    };
    let mut sent = draft_json(thread, rev + 1, "", ctx.at);
    sent["sent"] = json!({"rev": rev.to_string(), "messageId": message_id});
    let mut appends = vec![Append {
        scope: ctx.scope.clone(),
        changes: vec![json!({"kind": "message.created", "message": message(ctx.head.seq + 1)}), json!({"kind": "draft.updated", "draft": sent})],
    }];
    for other in others {
        let seq = ctx.next_seq(other)?;
        appends.push(Append {
            scope: other.clone(),
            changes: vec![
                json!({"kind": "message.created", "message": message(seq)}),
                json!({"kind": "unread.updated", "unread": {"total": 1, "threads": [{"threadId": thread, "count": 1}], "bots": [{"botId": "bot_team", "count": 1}]}}),
            ],
        });
    }
    Ok(Decision::Commit { appends, entity: Some(EntityRef { kind: "message".into(), id: message_id.into(), rev: 1 }), decision_id: None })
}

/// `read.advance`: the marker only moves forward; an older read names the commit that
/// already covers it.
pub fn read_advance(ctx: &Ctx<'_>, body: &Value) -> std::result::Result<Decision, Abort> {
    let thread = body["threadId"].as_str().unwrap();
    let seq: u64 = body["seq"].as_str().unwrap().parse().unwrap();
    let message = body["messageId"].as_str().unwrap();
    if seq > ctx.head.seq {
        return Err(Abort::Refuse { status: 422, body: json!({"code": "invalid_target", "error": format!("{message} is at a different sequence.")}) });
    }
    let have: Option<(i64, String, i64)> = ctx
        .conn
        .query_row(
            "SELECT seq, at_epoch, at_seq FROM toy_reads WHERE server_id = ?1 AND account_id = ?2 AND thread_id = ?3",
            params![ctx.scope.server_id, ctx.scope.account_id, thread],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    if let Some((marker, at_epoch, at_seq)) = have
        && marker as u64 >= seq
    {
        return Ok(Decision::Noop { epoch: at_epoch, seq: at_seq as u64, entity: None });
    }
    let next = ctx.head.seq + 1;
    ctx.conn.execute(
        "INSERT INTO toy_reads (server_id, account_id, thread_id, seq, at_epoch, at_seq) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT DO UPDATE SET seq = excluded.seq, at_epoch = excluded.at_epoch, at_seq = excluded.at_seq",
        params![ctx.scope.server_id, ctx.scope.account_id, thread, seq as i64, ctx.head.epoch, next as i64],
    )?;
    Ok(Decision::Commit {
        appends: vec![Append {
            scope: ctx.scope.clone(),
            changes: vec![json!({"kind": "read.advanced", "marker": {"threadId": thread, "seq": seq.to_string(), "messageId": message}})],
        }],
        entity: None,
        decision_id: None,
    })
}

pub fn submit_save(c: &Connection, s: &Scope, body: &Value) -> Answer {
    submit(c, s, body, AT, |ctx| draft_save(ctx, body)).unwrap()
}

/// Every rule `verify` checks holds for the scope.
pub fn assert_sound(c: &Connection, s: &Scope) {
    let bad = verify(c, s).unwrap();
    assert!(bad.is_empty(), "{s:?}: {bad:?}");
}

pub fn all_events(c: &Connection, s: &Scope) -> Vec<Event> {
    let h = head(c, s, AT).unwrap();
    let floor: i64 = c.query_row("SELECT floor FROM protocol_partitions WHERE server_id = ?1 AND account_id = ?2", params![s.server_id, s.account_id], |r| r.get(0)).unwrap();
    events_after(c, s, &s.cursor(&h.epoch, floor as u64), usize::MAX).unwrap().unwrap().events
}

pub fn count(c: &Connection, sql: &str) -> i64 {
    c.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// Rows of the log and the domain, to compare before and after a failed write.
pub fn everything(c: &Connection) -> Vec<String> {
    let mut out = Vec::new();
    for table in ["protocol_epochs", "protocol_partitions", "protocol_events", "protocol_receipts", "toy_drafts", "toy_messages", "toy_reads"] {
        let mut st = c.prepare(&format!("SELECT * FROM {table} ORDER BY 1, 2, 3")).unwrap();
        let n = st.column_count();
        let rows = st
            .query_map([], |r| {
                let cols: Vec<String> = (0..n).map(|i| format!("{:?}", r.get_ref(i).unwrap())).collect();
                Ok(format!("{table}: {}", cols.join(" | ")))
            })
            .unwrap();
        out.extend(rows.map(|r| r.unwrap()));
    }
    out
}

#[test]
fn a_command_commits_state_sequence_event_and_receipt_together() {
    let (_, c) = fresh("together");
    let s = alice();
    let a = submit_save(&c, &s, &save("cmd_ios_draft_0001", "th_2", 0, "Book the venue"));
    assert_eq!(a.status, 200);
    assert!(!a.replay);
    let h = head(&c, &s, AT).unwrap();
    assert_eq!(h.seq, 1);
    assert_eq!(
        a.body,
        json!({"commandId": "cmd_ios_draft_0001", "kind": "draft.save", "state": "committed", "epoch": h.epoch, "seq": "1", "entity": {"kind": "draft", "id": "th_2", "rev": "1"}})
    );
    assert_eq!(draft(&c, &s, "th_2"), (1, "Book the venue".into()));
    let [Committed { scope: cs, event }] = a.committed.as_slice() else { panic!("{:?}", a.committed) };
    assert_eq!(cs, &s);
    assert_eq!((event.seq, event.prev, event.command_id.as_deref()), (1, 0, Some("cmd_ios_draft_0001")));
    assert_eq!(event.cursor, h.cursor);
    assert_eq!(all_events(&c, &s), vec![event.clone()]);
    assert_eq!(lookup(&c, &s, "cmd_ios_draft_0001").unwrap(), Some(a.body.clone()));
    assert_sound(&c, &s);

    let b = submit_save(&c, &s, &save("cmd_ios_draft_0002", "th_2", 1, "Book the venue for Friday"));
    assert_eq!(b.body["seq"], "2");
    assert_eq!(b.committed[0].event.prev, 1);
    assert_sound(&c, &s);
}

#[test]
fn server_commits_without_a_command_take_the_next_sequence() {
    let (_, c) = fresh("append");
    let s = alice();
    submit_save(&c, &s, &save("cmd_draft_00000001", "th_1", 0, "x"));
    let out = append(&c, AT + 1, |tx| {
        tx.execute("INSERT INTO toy_messages (id, thread_id, author, text) VALUES ('msg_bot', 'th_1', 'bot', 'Done')", [])?;
        Ok(vec![Append { scope: s.clone(), changes: vec![json!({"kind": "run.updated", "run": {"id": "run_1"}})] }])
    })
    .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].event.seq, out[0].event.prev, out[0].event.command_id.clone()), (2, 1, None));
    assert!(out[0].event.envelope().get("commandId").is_none());
    assert_eq!(count(&c, "SELECT count(*) FROM toy_messages"), 1);
    assert_sound(&c, &s);
}

#[test]
fn bad_changes_and_decisions_keep_nothing() {
    let (_, c) = fresh("bad-decisions");
    let s = alice();
    submit_save(&c, &s, &save("cmd_draft_00000001", "th_1", 0, "x"));
    let body = save("cmd_draft_00000002", "th_1", 1, "y");
    let live = head(&c, &s, AT).unwrap().epoch;
    let bobs = head(&c, &bob(), AT).unwrap().epoch;
    let before = everything(&c);
    let cases: Vec<Decision> = vec![
        Decision::Commit { appends: vec![], entity: None, decision_id: None },
        Decision::Commit { appends: vec![Append { scope: s.clone(), changes: vec![] }], entity: None, decision_id: None },
        Decision::Commit { appends: vec![Append { scope: s.clone(), changes: vec![json!({"kind": "message.exploded"})] }], entity: None, decision_id: None },
        Decision::Commit { appends: vec![Append { scope: bob(), changes: vec![json!({"kind": "run.updated"})] }], entity: None, decision_id: None },
        Decision::Commit {
            appends: vec![Append { scope: s.clone(), changes: vec![json!({"kind": "run.updated"})] }, Append { scope: s.clone(), changes: vec![json!({"kind": "run.updated"})] }],
            entity: None,
            decision_id: None,
        },
        Decision::Noop { epoch: "ep_unknown".into(), seq: 1, entity: None },
        Decision::Noop { epoch: live, seq: 99, entity: None },
        Decision::Noop { epoch: bobs, seq: 0, entity: None },
        Decision::Reject(json!({"code": "command_id_reused", "error": "no"})),
        Decision::Reject(json!({"code": "revision_conflict"})),
    ];
    for d in cases {
        let r = submit(&c, &s, &body, AT, |ctx| {
            put_draft(ctx.conn, ctx.scope, "th_1", 42, "half done")?;
            Ok(d.clone())
        });
        assert!(matches!(r, Err(Error::Invalid(_))), "{d:?}: {r:?}");
        assert_eq!(everything(&c), before, "{d:?}");
    }
    assert_eq!(lookup(&c, &s, "cmd_draft_00000002").unwrap(), None);
    assert_sound(&c, &s);
}

#[test]
fn installs_beside_botds_own_schema_and_is_idempotent() {
    let path = crate::db::temp_path("protocol-log-botd").join("app.sqlite");
    let db = crate::db::Db::open(&path).unwrap();
    db.with_conn(|c| {
        install(c).unwrap();
        install(c).unwrap();
        assert_eq!(schema::version(c).unwrap(), schema::VERSION);
        toy_install(c);
        let s = alice();
        let a = submit_save(c, &s, &save("cmd_draft_00000001", "th_1", 0, "x"));
        assert_eq!(a.status, 200);
        assert_sound(c, &s);
    });
}

#[test]
fn a_newer_schema_is_refused() {
    let (_, c) = fresh("newer");
    c.execute("UPDATE protocol_log_meta SET value = value + 1 WHERE key = 'schema'", []).unwrap();
    assert!(install(&c).is_err());
}

#[test]
fn the_database_itself_refuses_gaps_rewrites_and_orphans() {
    let (_, c) = fresh("guards");
    let s = alice();
    submit_save(&c, &s, &save("cmd_draft_00000001", "th_1", 0, "x"));
    let epoch = head(&c, &s, AT).unwrap().epoch;
    head(&c, &bob(), AT).unwrap();
    let next = format!(
        "INSERT INTO protocol_events (epoch, seq, prev, server_id, account_id, at, command_id, changes) VALUES ('{epoch}', 2, 1, 'srv_alpha', 'acct_alice', 0, 'cmd_x_00000001', '[]');
         UPDATE protocol_partitions SET head = 2 WHERE account_id = 'acct_alice'"
    );
    let receipt = "INSERT INTO protocol_receipts (server_id, account_id, command_id, kind, digest, status, epoch, seq, noop, body, created_at)";
    let attempts = [
        // A gap: sequence 3 after 1.
        format!("INSERT INTO protocol_events (epoch, seq, prev, server_id, account_id, at, changes) VALUES ('{epoch}', 3, 2, 'srv_alpha', 'acct_alice', 0, '[]')"),
        // A fork: a second commit at sequence 1.
        format!("INSERT INTO protocol_events (epoch, seq, prev, server_id, account_id, at, changes) VALUES ('{epoch}', 1, 0, 'srv_alpha', 'acct_alice', 0, '[]')"),
        // A broken link.
        format!("INSERT INTO protocol_events (epoch, seq, prev, server_id, account_id, at, changes) VALUES ('{epoch}', 2, 0, 'srv_alpha', 'acct_alice', 0, '[]')"),
        // Another partition's epoch.
        format!("INSERT INTO protocol_events (epoch, seq, prev, server_id, account_id, at, changes) VALUES ('{epoch}', 2, 1, 'srv_alpha', 'acct_bob', 0, '[]')"),
        // A rewrite.
        "UPDATE protocol_events SET changes = '[]'".into(),
        // A head moved back.
        "UPDATE protocol_partitions SET head = 0".into(),
        // A head that skips ahead, or steps without a commit.
        "UPDATE protocol_partitions SET head = head + 5".into(),
        "UPDATE protocol_partitions SET head = head + 1".into(),
        // A partition moved to an epoch that isn't its own and live.
        format!("UPDATE protocol_partitions SET epoch = '{epoch}', head = 0, floor = 0 WHERE account_id = 'acct_bob'"),
        // A partition that starts past 0.
        "INSERT INTO protocol_epochs (epoch, server_id, account_id, started_at) VALUES ('ep_carol', 'srv_alpha', 'acct_carol', 0);
         INSERT INTO protocol_partitions (server_id, account_id, epoch, head, floor) VALUES ('srv_alpha', 'acct_carol', 'ep_carol', 3, 0)"
            .into(),
        // A committed receipt without its commit.
        format!("INSERT INTO protocol_receipts (server_id, account_id, command_id, kind, digest, status, epoch, seq, body, created_at) VALUES ('srv_alpha', 'acct_alice', 'cmd_orphan_0001', 'draft.save', 'd', 200, '{epoch}', 1, '{{}}', 0)"),
        // A final receipt changed.
        "UPDATE protocol_receipts SET body = '{}'".into(),
        // A stored refusal.
        "INSERT INTO protocol_receipts (server_id, account_id, command_id, kind, digest, status, body, created_at) VALUES ('srv_alpha', 'acct_alice', 'cmd_refused_001', 'draft.save', 'd', 422, '{}', 0)".into(),
        // A commit naming a command with no receipt (checked at COMMIT).
        format!("INSERT INTO protocol_events (epoch, seq, prev, server_id, account_id, at, command_id, changes) VALUES ('{epoch}', 2, 1, 'srv_alpha', 'acct_alice', 0, 'cmd_nobody_0001', '[]')"),
        // A commit whose command's receipt says pending, rejected or no-op (checked at COMMIT).
        format!("{next}; {receipt} VALUES ('srv_alpha', 'acct_alice', 'cmd_x_00000001', 'draft.save', 'd', 202, NULL, NULL, 0, '{{}}', 0)"),
        format!("{next}; {receipt} VALUES ('srv_alpha', 'acct_alice', 'cmd_x_00000001', 'draft.save', 'd', 409, NULL, NULL, 0, '{{}}', 0)"),
        format!("{next}; {receipt} VALUES ('srv_alpha', 'acct_alice', 'cmd_x_00000001', 'draft.save', 'd', 200, '{epoch}', 2, 1, '{{}}', 0)"),
        // A commit whose receipt names another sequence.
        format!("{next}; {receipt} VALUES ('srv_alpha', 'acct_alice', 'cmd_x_00000001', 'draft.save', 'd', 200, '{epoch}', 1, 0, '{{}}', 0)"),
        // A new commit for a command already decided.
        format!("{receipt} VALUES ('srv_alpha', 'acct_alice', 'cmd_x_00000001', 'draft.save', 'd', 200, '{epoch}', 1, 1, '{{}}', 0); {next}"),
    ];
    for sql in attempts {
        let before = everything(&c);
        let tx = c.unchecked_transaction().unwrap();
        let outcome = tx.execute_batch(&sql).and_then(|_| tx.commit());
        assert!(outcome.is_err(), "accepted: {sql}");
        assert_eq!(everything(&c), before, "{sql}");
    }
    assert_sound(&c, &s);
}
