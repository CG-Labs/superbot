//! Read Markers on the ordered log, without HTTP: forward only, however late, stale or
//! concurrent a read is; targets must match exactly; retries are receipts; counts are
//! exact; and no Account sees or moves another's.

use super::*;
use crate::protocol_log::{self as log, Answer, EpochEnd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};

const AT: i64 = 1_797_724_900_000;

fn scope(server: &str, account: &str) -> Scope {
    Scope::new(server, account).unwrap()
}

fn ana() -> Scope {
    scope("srv_home", "acct_ana")
}

fn ben() -> Scope {
    scope("srv_home", "acct_ben")
}

fn temp_db() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("superbot-read-markers-{}", crate::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("botd.sqlite")
}

/// A connection set up as botd's are, with the log's and these tables.
fn open(path: &Path) -> Connection {
    let c = Connection::open(path).unwrap();
    c.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 30000;").unwrap();
    log::install(&c).unwrap();
    install(&c).unwrap();
    c
}

fn fresh() -> (PathBuf, Connection) {
    let path = temp_db();
    let c = open(&path);
    (path, c)
}

fn message(id: &str, thread: &str, bot: &str, seq: u64, role: &str, author: Option<&str>, state: &str) -> Value {
    let mut m = json!({ "id": id, "threadId": thread, "botId": bot, "seq": seq.to_string(), "rev": "1", "role": role, "state": state, "text": "hi", "createdAt": AT });
    if let Some(a) = author {
        m["authorId"] = json!(a);
    }
    m
}

/// Commits `m` to each scope at its own next sequence, as R7 will: `message.created`
/// and, when the counts moved, `unread.updated`, in one transaction. Returns each copy.
fn post(c: &Connection, to: &[&Scope], m: &Value) -> Vec<log::Committed> {
    let to: Vec<Scope> = to.iter().map(|s| (*s).clone()).collect();
    log::append(c, AT, |c| {
        to.iter()
            .map(|s| {
                let mut m = m.clone();
                m["seq"] = json!(log::next_seq(c, s, AT)?.to_string());
                let mut changes = vec![json!({ "kind": "message.created", "message": m })];
                changes.extend(index(c, s, &m)?);
                Ok(log::Append { scope: s.clone(), changes })
            })
            .collect()
    })
    .unwrap()
}

/// A Bot's final reply in `thread` to `s`, at the returned sequence.
fn reply(c: &Connection, s: &Scope, id: &str, thread: &str) -> u64 {
    post(c, &[s], &message(id, thread, "bot_news", 0, "bot", None, "final"))[0].event.seq
}

fn body(command_id: &str, thread: &str, message: &str, seq: u64) -> Value {
    json!({ "protocolVersion": "1.0", "commandId": command_id, "kind": "read.advance", "threadId": thread, "messageId": message, "seq": seq.to_string() })
}

fn read(c: &Connection, s: &Scope, command_id: &str, thread: &str, message: &str, seq: u64) -> Answer {
    let b = body(command_id, thread, message, seq);
    let cmd = Advance::parse(&b, "1.0").unwrap();
    log::submit(c, s, &b, AT, |ctx| advance(ctx, &cmd)).unwrap()
}

fn marker_of(c: &Connection, s: &Scope, thread: &str) -> Option<u64> {
    marker(c, s, thread).unwrap().map(|m| m.seq)
}

fn total(c: &Connection, s: &Scope) -> u64 {
    unread(c, s).unwrap()["total"].as_u64().unwrap()
}

fn sound(c: &Connection, s: &Scope) {
    assert_eq!(log::verify(c, s).unwrap(), Vec::<String>::new());
}

fn committed_seq(a: &Answer) -> u64 {
    a.body["seq"].as_str().unwrap().parse().unwrap()
}

#[test]
fn a_marker_only_moves_forward() {
    let (_, c) = fresh();
    let s = ana();
    let m1 = reply(&c, &s, "msg_1", "th_1");
    let m2 = reply(&c, &s, "msg_2", "th_1");
    let m3 = reply(&c, &s, "msg_3", "th_1");
    assert_eq!(total(&c, &s), 3);

    let a = read(&c, &s, "cmd_read_0002", "th_1", "msg_2", m2);
    assert_eq!((a.status, a.body.get("noop")), (200, None));
    let set_at = committed_seq(&a);
    assert_eq!(a.committed[0].event.changes, vec![
        json!({ "kind": "read.advanced", "marker": { "threadId": "th_1", "seq": m2.to_string(), "messageId": "msg_2" } }),
        json!({ "kind": "unread.updated", "unread": { "total": 1, "threads": [{ "threadId": "th_1", "count": 1 }], "bots": [{ "botId": "bot_news", "count": 1 }] } }),
    ]);
    assert_eq!(marker_of(&c, &s, "th_1"), Some(m2));

    // Older and equal reads: no-ops naming the commit that set the marker, no new commit.
    let head = log::head(&c, &s, AT).unwrap();
    for (id, msg, seq) in [("cmd_read_0001", "msg_1", m1), ("cmd_read_0022", "msg_2", m2)] {
        let a = read(&c, &s, id, "th_1", msg, seq);
        assert_eq!(a.body, json!({ "commandId": id, "kind": "read.advance", "state": "committed", "epoch": head.epoch, "seq": set_at.to_string(), "noop": true }), "{id}");
        assert!(a.committed.is_empty());
    }
    assert_eq!(log::head(&c, &s, AT).unwrap(), head, "nothing committed");
    assert_eq!(marker_of(&c, &s, "th_1"), Some(m2), "never moved back");

    let a = read(&c, &s, "cmd_read_0003", "th_1", "msg_3", m3);
    assert_eq!(a.committed[0].event.changes[1]["unread"], json!({ "total": 0, "threads": [], "bots": [] }));
    assert_eq!(marker_of(&c, &s, "th_1"), Some(m3));
    sound(&c, &s);
}

#[test]
fn the_database_refuses_a_marker_moving_back_or_to_a_message_it_cant_see() {
    let (_, c) = fresh();
    let s = ana();
    let m1 = reply(&c, &s, "msg_1", "th_1");
    let m2 = reply(&c, &s, "msg_2", "th_1");
    reply(&c, &ben(), "msg_b", "th_9");
    read(&c, &s, "cmd_read_0002", "th_1", "msg_2", m2);
    let set = |seq: u64, msg: &str, thread: &str| {
        c.execute(
            "UPDATE protocol_read_markers SET seq = ?1, message_id = ?2, thread_id = ?3 WHERE account_id = 'acct_ana'",
            params![seq as i64, msg, thread],
        )
    };
    for (seq, msg, thread) in [(m1, "msg_1", "th_1"), (m2, "msg_2", "th_1"), (9, "msg_x", "th_1"), (m2 + 5, "msg_2", "th_1"), (1, "msg_b", "th_9")] {
        let e = set(seq, msg, thread).unwrap_err().to_string();
        assert!(e.contains("read markers:"), "{seq} {msg}: {e}");
    }
    let e = c
        .execute("INSERT INTO protocol_read_markers VALUES ('srv_home', 'acct_ana', 'th_9', 1, 'msg_b', 'ep_x', 1)", [])
        .unwrap_err()
        .to_string();
    assert!(e.contains("not a message this Account has"), "another Account's message: {e}");
    assert_eq!(marker_of(&c, &s, "th_1"), Some(m2));
}

#[test]
fn a_read_names_a_message_at_its_exact_thread_and_sequence() {
    let (_, c) = fresh();
    let s = ana();
    let m1 = reply(&c, &s, "msg_1", "th_1");
    reply(&c, &s, "msg_2", "th_2");
    let head = log::head(&c, &s, AT).unwrap();
    for (id, thread, msg, seq, error) in [
        ("cmd_bad_00001", "th_1", "msg_1", m1 + 1, "msg_1 is at a different sequence."),
        ("cmd_bad_00002", "th_1", "msg_2", 2, "No message msg_2 in thread th_1."),
        ("cmd_bad_00003", "th_1", "msg_nope", m1, "No message msg_nope in thread th_1."),
        ("cmd_bad_00004", "th_nope", "msg_1", m1, "No message msg_1 in thread th_nope."),
        ("cmd_bad_00005", "th_1", "msg_1", 0, "msg_1 is at a different sequence."),
    ] {
        let a = read(&c, &s, id, thread, msg, seq);
        assert_eq!((a.status, a.body), (422, json!({ "code": "invalid_target", "error": error })), "{id}");
        assert_eq!(log::lookup(&c, &s, id).unwrap(), None, "{id}: a refusal leaves no record");
    }
    assert_eq!(log::head(&c, &s, AT).unwrap(), head);
    assert_eq!(marker_of(&c, &s, "th_1"), None);
    // The same ID judged afresh once the target is right.
    assert_eq!(read(&c, &s, "cmd_bad_00001", "th_1", "msg_1", m1).status, 200);
    sound(&c, &s);
}

#[test]
fn a_retry_gets_the_same_receipt_and_another_body_under_its_id_is_refused() {
    let (_, c) = fresh();
    let s = ana();
    let m1 = reply(&c, &s, "msg_1", "th_1");
    let m2 = reply(&c, &s, "msg_2", "th_1");
    let first = read(&c, &s, "cmd_read_0001", "th_1", "msg_1", m1);
    let again = read(&c, &s, "cmd_read_0001", "th_1", "msg_1", m1);
    assert_eq!((again.status, &again.body, again.replay), (200, &first.body, true));
    assert!(again.committed.is_empty());
    // Even after the marker moved on, the retry is its original answer, not a no-op.
    read(&c, &s, "cmd_read_0002", "th_1", "msg_2", m2);
    assert_eq!(read(&c, &s, "cmd_read_0001", "th_1", "msg_1", m1).body, first.body);
    let reused = read(&c, &s, "cmd_read_0001", "th_1", "msg_2", m2);
    assert_eq!((reused.status, reused.body["code"].as_str()), (409, Some("command_id_reused")));
    assert_eq!(log::lookup(&c, &s, "cmd_read_0001").unwrap(), Some(first.body));
    sound(&c, &s);
}

#[test]
fn unread_counts_incoming_final_messages_past_each_marker() {
    let (_, c) = fresh();
    let (a, b) = (ana(), ben());
    // Ana's own message, a Bot's replies in two threads of two Bots, a failed reply, and
    // Ben's message in a shared thread.
    assert_eq!(post(&c, &[&a], &message("msg_own", "th_1", "bot_news", 0, "user", Some("acct_ana"), "final"))[0].event.changes.len(), 1, "your own moves no count");
    let r1 = reply(&c, &a, "msg_r1", "th_1");
    reply(&c, &a, "msg_r2", "th_1");
    post(&c, &[&a], &message("msg_x", "th_1", "bot_news", 0, "bot", None, "failed"));
    post(&c, &[&a], &message("msg_w", "th_2", "bot_wx", 0, "bot", None, "final"));
    post(&c, &[&a, &b], &message("msg_ben", "th_2", "bot_wx", 0, "user", Some("acct_ben"), "final"));
    assert_eq!(unread(&c, &a).unwrap(), json!({
        "total": 4,
        "threads": [{ "threadId": "th_1", "count": 2 }, { "threadId": "th_2", "count": 2 }],
        "bots": [{ "botId": "bot_news", "count": 2 }, { "botId": "bot_wx", "count": 2 }],
    }));
    assert_eq!(total(&c, &b), 0, "Ben's own message is not unread for him");

    read(&c, &a, "cmd_read_0001", "th_1", "msg_r1", r1);
    assert_eq!(unread(&c, &a).unwrap()["threads"], json!([{ "threadId": "th_1", "count": 1 }, { "threadId": "th_2", "count": 2 }]));
    // Reading your own message moves the marker but not the counts.
    let own = post(&c, &[&a], &message("msg_own2", "th_1", "bot_news", 0, "user", None, "final"))[0].event.seq;
    let a2 = read(&c, &a, "cmd_read_0002", "th_1", "msg_own2", own);
    assert_eq!(a2.committed[0].event.changes[1]["unread"]["total"], 2, "msg_r2 is now read too");
    let own3 = post(&c, &[&a], &message("msg_own3", "th_1", "bot_news", 0, "user", None, "final"))[0].event.seq;
    let a3 = read(&c, &a, "cmd_read_0003", "th_1", "msg_own3", own3);
    assert_eq!(a3.committed[0].event.changes.len(), 1, "read.advanced alone when the counts didn't move");

    // A status change that makes a message final counts it; deleting it uncounts it.
    let x_seq: i64 = c.query_row("SELECT seq FROM protocol_read_messages WHERE message_id = 'msg_x'", [], |r| r.get(0)).unwrap();
    assert_eq!(index(&c, &a, &message("msg_x", "th_1", "bot_news", x_seq as u64, "bot", None, "final")).unwrap(), None, "msg_x is behind the marker");
    let late = post(&c, &[&a], &message("msg_late", "th_1", "bot_news", 0, "bot", None, "failed"))[0].event.seq;
    let retried = message("msg_late", "th_1", "bot_news", late, "bot", None, "final");
    assert_eq!(index(&c, &a, &retried).unwrap().unwrap()["unread"]["total"], 3, "a failed reply that turns final counts");
    assert_eq!(forget(&c, &a, "msg_late").unwrap().unwrap()["unread"]["total"], 2);
    assert_eq!(forget(&c, &a, "msg_w").unwrap().unwrap()["unread"]["total"], 1);
    assert_eq!(forget(&c, &a, "msg_w").unwrap(), None, "already gone");
    sound(&c, &a);
    sound(&c, &b);
}

#[test]
fn accounts_never_see_or_move_each_others_markers() {
    let (_, c) = fresh();
    let (a, b) = (ana(), ben());
    let other_server = scope("srv_away", "acct_ana");
    reply(&c, &b, "msg_b0", "th_b");
    let shared = post(&c, &[&a, &b], &message("msg_s", "th_s", "bot_news", 0, "bot", None, "final"));
    let (sa, sb) = (shared[0].event.seq, shared[1].event.seq);
    assert_ne!(sa, sb, "the shared message sits at each Account's own sequence");
    let private = reply(&c, &a, "msg_p", "th_p");

    // Ben can't name Ana's private message, nor the shared one at Ana's sequence.
    assert_eq!(read(&c, &b, "cmd_ben_00001", "th_p", "msg_p", private).status, 422);
    assert_eq!(read(&c, &b, "cmd_ben_00002", "th_s", "msg_s", sa).status, 422);
    // The same command ID is each Account's own.
    let ra = read(&c, &a, "cmd_same_0001", "th_s", "msg_s", sa);
    let rb = read(&c, &b, "cmd_same_0001", "th_s", "msg_s", sb);
    assert_eq!((ra.status, rb.status, rb.replay), (200, 200, false));
    assert_eq!(ra.committed[0].scope, a);
    assert_eq!(rb.committed[0].scope, b);
    assert_eq!(read(&c, &other_server, "cmd_same_0001", "th_s", "msg_s", sa).status, 422, "the same Account on another Server has no such message");
    assert_eq!(log::lookup(&c, &other_server, "cmd_same_0001").unwrap(), None);

    assert_eq!(markers(&c, &a).unwrap(), vec![json!({ "threadId": "th_s", "seq": sa.to_string(), "messageId": "msg_s" })]);
    assert_eq!(markers(&c, &b).unwrap(), vec![json!({ "threadId": "th_s", "seq": sb.to_string(), "messageId": "msg_s" })]);
    assert_eq!((total(&c, &a), total(&c, &b)), (1, 1), "each still has its own private reply unread");

    purge(&c, &b).unwrap();
    log::purge(&c, &b).unwrap();
    assert_eq!((markers(&c, &b).unwrap(), total(&c, &b)), (vec![], 0));
    assert_eq!(markers(&c, &a).unwrap().len(), 1, "erasing Ben leaves Ana's");
    sound(&c, &a);
}

#[test]
fn a_no_op_after_a_new_epoch_names_the_commit_in_the_ended_one() {
    let (_, c) = fresh();
    let s = ana();
    let m1 = reply(&c, &s, "msg_1", "th_1");
    let a = read(&c, &s, "cmd_read_0001", "th_1", "msg_1", m1);
    let old = log::head(&c, &s, AT).unwrap().epoch;
    log::new_epoch(&c, &s, EpochEnd::AccessChanged, AT).unwrap();
    let again = read(&c, &s, "cmd_read_0002", "th_1", "msg_1", m1);
    assert_eq!((again.body["epoch"].as_str(), again.body["seq"].clone(), again.body["noop"].clone()), (Some(old.as_str()), a.body["seq"].clone(), json!(true)));
    sound(&c, &s);
}

#[test]
fn concurrent_devices_race_and_the_furthest_read_wins() {
    const DEVICES: usize = 8;
    const READS: usize = 30;
    let (path, c) = fresh();
    let s = ana();
    let seqs: Vec<u64> = (0..READS).map(|i| reply(&c, &s, &format!("msg_{i:02}"), "th_1")).collect();
    let start = log::head(&c, &s, AT).unwrap();
    let barrier = Arc::new(Barrier::new(DEVICES));
    let handles: Vec<_> = (0..DEVICES)
        .map(|d| {
            let (barrier, path, seqs, s) = (barrier.clone(), path.clone(), seqs.clone(), s.clone());
            std::thread::spawn(move || {
                let c = open(&path);
                barrier.wait();
                // Each device reads in its own order: some forward, some backward, some jumping.
                (0..READS)
                    .map(|k| {
                        let i = (k * (d + 1) + d) % READS;
                        let i = if d % 2 == 0 { i } else { READS - 1 - i };
                        let a = read(&c, &s, &format!("cmd_dev{d}_{k:04}"), "th_1", &format!("msg_{i:02}"), seqs[i]);
                        assert_eq!(a.status, 200, "{}", a.body);
                        (seqs[i], a)
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let answers: Vec<(u64, Answer)> = handles.into_iter().flat_map(|h| h.join().unwrap()).collect();
    assert_eq!(marker_of(&c, &s, "th_1"), seqs.last().copied(), "the furthest read wins");
    assert_eq!(total(&c, &s), 0);

    // The stream: every read.advanced is further than the one before, and each commit is one
    // command's, whose receipt names it. Every no-op names a commit at or past its own read.
    let page = log::events_after(&c, &s, &start.cursor, 10_000).unwrap().unwrap();
    let mut last = 0;
    for e in &page.events {
        let seq: u64 = e.changes[0]["marker"]["seq"].as_str().unwrap().parse().unwrap();
        assert!(seq > last, "marker {seq} after {last}");
        last = seq;
    }
    let commits = answers.iter().filter(|(_, a)| a.body.get("noop").is_none()).count();
    assert_eq!(commits, page.events.len());
    for (read_seq, a) in &answers {
        if a.body["noop"] == json!(true) {
            let at = committed_seq(a);
            let e = page.events.iter().find(|e| e.seq == at).expect("names a commit");
            let covered: u64 = e.changes[0]["marker"]["seq"].as_str().unwrap().parse().unwrap();
            assert!(covered >= *read_seq);
        }
    }
    sound(&c, &s);
}

#[test]
fn bodies_that_arent_read_advance_commands_are_refused() {
    let good = body("cmd_read_0001", "th_1", "msg_1", 3);
    assert_eq!(Advance::parse(&good, "1.0"), Ok(Advance { thread_id: "th_1".into(), message_id: "msg_1".into(), seq: 3 }));
    let with = |k: &str, v: Value| {
        let mut b = good.clone();
        b[k] = v;
        b
    };
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("seq");
    for bad in [
        json!([]),
        missing,
        with("extra", json!("x")),
        with("seq", json!(3)),
        with("seq", json!("03")),
        with("seq", json!("-1")),
        with("seq", json!("99999999999999999999")),
        with("threadId", json!("")),
        with("messageId", json!("bad id")),
        with("protocolVersion", json!("1.1")),
    ] {
        assert!(Advance::parse(&bad, "1.0").is_err(), "{bad}");
    }
}

#[test]
fn install_is_idempotent_and_refuses_a_newer_schema() {
    let (path, c) = fresh();
    install(&c).unwrap();
    drop(open(&path));
    c.execute("UPDATE protocol_log_meta SET value = 2 WHERE key = 'read_markers'", []).unwrap();
    assert!(install(&c).is_err());
}
