//! Drafts (ADR 0381) against the ordered log: revisions, stale saves as stored conflicts,
//! unchanged saves as no-ops, sends consuming a revision, racing devices, failures that
//! keep nothing, replay against snapshots, isolation and erasure.

use super::*;
use crate::protocol_chat::{install, open_thread, sections, send};
use crate::protocol_log::fault::{self, Action, Point};
use crate::protocol_log::{self as log, Answer, EpochEnd, Event, Scope};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};

const AT: i64 = 1_797_724_900_000;
const SRV: &str = "srv_alpha";
const V: &str = "1.0";

fn setup(c: &Connection) {
    c.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    log::install(c).unwrap();
    crate::protocol::read::install(c).unwrap();
    install(c).unwrap();
}

fn db() -> Connection {
    let c = Connection::open_in_memory().unwrap();
    setup(&c);
    c
}

fn temp_db(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("superbot-drafts-{tag}-{}", crate::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("drafts.sqlite")
}

fn open(path: &Path) -> Connection {
    let c = Connection::open(path).unwrap();
    c.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 30000;").unwrap();
    setup(&c);
    c
}

fn scope(account: &str) -> Scope {
    Scope::new(SRV, account).unwrap()
}

fn save_body(command_id: &str, thread: &str, base: &str, text: &str) -> Value {
    json!({ "protocolVersion": V, "commandId": command_id, "kind": "draft.save", "threadId": thread, "baseRev": base, "text": text })
}

fn send_body(command_id: &str, thread: &str, draft_rev: &str, text: &str) -> Value {
    json!({ "protocolVersion": V, "commandId": command_id, "kind": "message.send", "threadId": thread, "draftRev": draft_rev, "text": text })
}

fn try_save(c: &Connection, account: &str, body: &Value) -> log::Result<Answer> {
    let cmd = Save::parse(body, V).unwrap();
    log::submit(c, &scope(account), body, AT, |ctx| save(ctx, &cmd))
}

fn save_as(c: &Connection, account: &str, body: &Value) -> Answer {
    try_save(c, account, body).unwrap()
}

fn send_as(c: &Connection, account: &str, body: &Value) -> Answer {
    log::submit(c, &scope(account), body, AT, |ctx| send(ctx, V, body)).unwrap()
}

fn events(c: &Connection, account: &str) -> Vec<Event> {
    let s = scope(account);
    let head = log::head(c, &s, AT).unwrap();
    log::events_after(c, &s, &s.cursor(&head.epoch, 0), 10_000).unwrap().unwrap().events
}

fn drafts(c: &Connection, account: &str) -> Vec<Value> {
    sections(c, account).unwrap()["drafts"].as_array().unwrap().clone()
}

fn head(c: &Connection, account: &str) -> log::Head {
    log::head(c, &scope(account), AT).unwrap()
}

fn clean(c: &Connection, partitions: &[&str]) {
    for (i, p) in partitions.iter().enumerate() {
        assert_eq!(log::verify(c, &scope(p)).unwrap(), Vec::<String>::new(), "partition {i}");
    }
}

fn solo(c: &Connection) {
    open_thread(c, SRV, AT, "thr_solo", "bot_ada", "Solo", &["acct_alice"]).unwrap();
}

fn draft_json(thread: &str, rev: u64, text: &str) -> Value {
    json!({ "threadId": thread, "rev": rev.to_string(), "text": text, "updatedAt": AT })
}

#[test]
fn parse_takes_exactly_a_draft_save_command() {
    let good = save_body("cmd_ios_draft_0001", "th_2", "2", "Book the venue");
    assert_eq!(Save::parse(&good, V), Ok(Save { thread_id: "th_2".into(), base_rev: 2, text: "Book the venue".into() }));
    assert_eq!(Save::parse(&save_body("cmd_ios_draft_0001", "th_2", "0", ""), V).unwrap().text, "", "an empty Draft clears it");
    let at_most = "é".repeat(MAX_TEXT);
    assert!(Save::parse(&save_body("cmd_ios_draft_0001", "th_2", "0", &at_most), V).is_ok(), "the limit counts characters, not bytes");
    assert_eq!(Save::parse(&good, "1.1"), Err("The body's protocolVersion doesn't match this Server's."));
    let with = |k: &str, v: Value| {
        let mut b = good.clone();
        b[k] = v;
        b
    };
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("text");
    for bad in [
        json!([]),
        missing,
        with("extra", json!("x")),
        with("baseRev", json!(2)),
        with("baseRev", json!("02")),
        with("baseRev", json!("-1")),
        with("baseRev", json!("")),
        with("baseRev", json!("10000000000000000000")),
        with("threadId", json!("th 2")),
        with("threadId", json!("")),
        with("text", json!(null)),
        with("text", json!("x".repeat(MAX_TEXT + 1))),
        with("protocolVersion", json!("1")),
    ] {
        assert!(Save::parse(&bad, V).is_err(), "{bad}");
    }
}

#[test]
fn the_first_save_is_revision_one_and_reaches_only_the_saver() {
    let c = db();
    open_thread(&c, SRV, AT, "thr_team", "bot_ada", "Team", &["acct_alice", "acct_bob"]).unwrap();
    let before = head(&c, "acct_alice");
    let a = save_as(&c, "acct_alice", &save_body("cmd_alice_draft_01", "thr_team", "0", "Ship it"));
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(
        a.body,
        json!({ "commandId": "cmd_alice_draft_01", "kind": "draft.save", "state": "committed", "epoch": before.epoch, "seq": (before.seq + 1).to_string(), "entity": { "kind": "draft", "id": "thr_team", "rev": "1" } })
    );
    assert_eq!(a.committed.len(), 1, "only the saver's partition");
    assert_eq!(a.committed[0].scope, scope("acct_alice"));
    let e = &a.committed[0].event;
    assert_eq!(e.command_id.as_deref(), Some("cmd_alice_draft_01"));
    assert_eq!(e.changes, [json!({ "kind": "draft.updated", "draft": draft_json("thr_team", 1, "Ship it") })]);
    assert_eq!(drafts(&c, "acct_alice"), [draft_json("thr_team", 1, "Ship it")]);
    assert!(drafts(&c, "acct_bob").is_empty(), "another member never sees it");
    assert_eq!(events(&c, "acct_bob").len(), 1, "bob has only the thread");

    // Bob's own Draft of the same thread is his, with its own revisions.
    let b = save_as(&c, "acct_bob", &save_body("cmd_alice_draft_01", "thr_team", "0", "Not yet"));
    assert_eq!((b.status, b.body["entity"]["rev"].as_str()), (200, Some("1")), "the same command ID from another Account is its own command");
    assert_eq!(drafts(&c, "acct_alice"), [draft_json("thr_team", 1, "Ship it")]);
    assert_eq!(drafts(&c, "acct_bob"), [draft_json("thr_team", 1, "Not yet")]);
    clean(&c, &["acct_alice", "acct_bob"]);
}

#[test]
fn each_save_names_its_base_and_a_stale_one_is_a_stored_conflict() {
    let c = db();
    solo(&c);
    for (i, text) in ["Book", "Book the", "Book the venue"].iter().enumerate() {
        let a = save_as(&c, "acct_alice", &save_body(&format!("cmd_iphone_save_{i:02}"), "thr_solo", &i.to_string(), text));
        assert_eq!((a.status, a.body["entity"]["rev"].clone()), (200, json!((i + 1).to_string())), "{}", a.body);
    }
    let h = head(&c, "acct_alice");

    let stale = save_body("cmd_laptop_save_01", "thr_solo", "1", "Book a table");
    let a = save_as(&c, "acct_alice", &stale);
    let want = json!({
        "code": "revision_conflict",
        "error": "The Draft changed on another device.",
        "commandId": "cmd_laptop_save_01",
        "entity": { "kind": "draft", "id": "thr_solo", "rev": "3" },
        "draft": draft_json("thr_solo", 3, "Book the venue"),
    });
    assert_eq!((a.status, &a.body), (409, &want));
    assert!(a.committed.is_empty());
    assert_eq!(head(&c, "acct_alice"), h, "nothing committed");
    assert_eq!(drafts(&c, "acct_alice"), [draft_json("thr_solo", 3, "Book the venue")], "the newer text stays");

    // A retry gets the same rejection, even once the Draft has moved on; a lookup holds it.
    let again = save_as(&c, "acct_alice", &stale);
    assert!(again.replay);
    assert_eq!((again.status, &again.body), (409, &want));
    assert_eq!(
        log::lookup(&c, &scope("acct_alice"), "cmd_laptop_save_01").unwrap(),
        Some(json!({ "commandId": "cmd_laptop_save_01", "kind": "draft.save", "state": "rejected", "rejection": want }))
    );
    let reused = save_as(&c, "acct_alice", &save_body("cmd_laptop_save_01", "thr_solo", "3", "Book a table"));
    assert_eq!((reused.status, reused.body["code"].as_str()), (409, Some("command_id_reused")), "the stale save is never rewritten into a fresh one");

    // Keeping the text takes a new command over the current revision.
    let kept = save_as(&c, "acct_alice", &save_body("cmd_laptop_save_02", "thr_solo", "3", "Book a table"));
    assert_eq!((kept.status, kept.body["entity"]["rev"].as_str()), (200, Some("4")));
    assert_eq!(save_as(&c, "acct_alice", &stale).body, want, "still the stored answer");
    assert_eq!(events(&c, "acct_alice").len(), 1 + 3 + 1);
    clean(&c, &["acct_alice"]);
}

#[test]
fn a_save_ahead_of_the_draft_or_over_none_conflicts_too() {
    let c = db();
    solo(&c);
    let a = save_as(&c, "acct_alice", &save_body("cmd_ahead_00001", "thr_solo", "3", "x"));
    assert_eq!(a.status, 409);
    assert_eq!(a.body["entity"], json!({ "kind": "draft", "id": "thr_solo", "rev": "0" }));
    assert_eq!(a.body["draft"], json!({ "threadId": "thr_solo", "rev": "0", "text": "" }), "no Draft yet: an empty revision 0");
    save_as(&c, "acct_alice", &save_body("cmd_first_00001", "thr_solo", "0", "x"));
    let ahead = save_as(&c, "acct_alice", &save_body("cmd_ahead_00002", "thr_solo", "2", "y"));
    assert_eq!((ahead.status, ahead.body["draft"]["rev"].as_str()), (409, Some("1")), "a base from the future is stale too");
    let huge = save_as(&c, "acct_alice", &save_body("cmd_ahead_00003", "thr_solo", "9999999999999999999", "y"));
    assert_eq!(huge.status, 409, "a base past any revision never matches");
    clean(&c, &["acct_alice"]);
}

#[test]
fn an_unchanged_save_is_a_noop_naming_the_commit_that_set_it() {
    let c = db();
    solo(&c);
    let first = save_as(&c, "acct_alice", &save_body("cmd_web_save_0001", "thr_solo", "0", "Same"));
    let set_at = first.body["seq"].clone();
    let h = head(&c, "acct_alice");
    let body = save_body("cmd_mac_save_0001", "thr_solo", "1", "Same");
    let a = save_as(&c, "acct_alice", &body);
    assert_eq!(
        (a.status, &a.body),
        (200, &json!({ "commandId": "cmd_mac_save_0001", "kind": "draft.save", "state": "committed", "epoch": h.epoch, "seq": set_at, "noop": true, "entity": { "kind": "draft", "id": "thr_solo", "rev": "1" } }))
    );
    assert!(a.committed.is_empty());
    assert_eq!(head(&c, "acct_alice"), h, "nothing committed");
    assert_eq!(save_as(&c, "acct_alice", &body).body, a.body, "a retry gets the same no-op");

    // A different text over the same revision is a real save.
    let b = save_as(&c, "acct_alice", &save_body("cmd_mac_save_0002", "thr_solo", "1", ""));
    assert_eq!((b.status, b.body["entity"]["rev"].as_str(), b.body.get("noop")), (200, Some("2"), None));
    clean(&c, &["acct_alice"]);
}

#[test]
fn after_a_new_epoch_an_unchanged_save_commits_again() {
    let c = db();
    solo(&c);
    save_as(&c, "acct_alice", &save_body("cmd_web_save_0001", "thr_solo", "0", "Same"));
    let fresh = log::new_epoch(&c, &scope("acct_alice"), EpochEnd::Reset, AT).unwrap();
    let a = save_as(&c, "acct_alice", &save_body("cmd_web_save_0002", "thr_solo", "1", "Same"));
    assert_eq!(
        (a.status, a.body["epoch"].as_str(), a.body["seq"].as_str(), a.body["entity"]["rev"].as_str(), a.body.get("noop")),
        (200, Some(fresh.epoch.as_str()), Some("1"), Some("2"), None),
        "the old epoch's commit is gone from every stream, so the revision is committed anew"
    );
    let again = save_as(&c, "acct_alice", &save_body("cmd_web_save_0003", "thr_solo", "2", "Same"));
    assert_eq!((again.body["noop"].as_bool(), again.body["seq"].as_str()), (Some(true), Some("1")));
    clean(&c, &["acct_alice"]);
}

#[test]
fn a_send_consumes_the_revision_and_a_stale_save_cannot_bring_it_back() {
    let c = db();
    solo(&c);
    save_as(&c, "acct_alice", &save_body("cmd_iphone_save_01", "thr_solo", "0", "Book the venue"));
    let sent = send_as(&c, "acct_alice", &send_body("cmd_win_send_0001", "thr_solo", "1", "Book the venue"));
    assert_eq!(sent.status, 200, "{}", sent.body);
    let message = sent.body["entity"]["id"].as_str().unwrap().to_string();
    let consumed = json!({ "threadId": "thr_solo", "rev": "2", "text": "", "sent": { "rev": "1", "messageId": message }, "updatedAt": AT });
    let changes = &sent.committed[0].event.changes;
    assert_eq!(changes[1], json!({ "kind": "draft.updated", "draft": consumed }), "the same commit as the message");
    assert_eq!(drafts(&c, "acct_alice"), [consumed.clone()]);

    // The offline device's save over the sent revision is rejected with the tombstone.
    let stale = save_as(&c, "acct_alice", &save_body("cmd_iphone_save_02", "thr_solo", "1", "Book the venue, and catering"));
    assert_eq!((stale.status, &stale.body["draft"]), (409, &consumed));
    assert_eq!(drafts(&c, "acct_alice"), [consumed.clone()], "never brought back");
    let resent = send_as(&c, "acct_alice", &send_body("cmd_win_send_0002", "thr_solo", "1", "Book the venue"));
    assert_eq!((resent.status, &resent.body["draft"]), (409, &consumed), "nor sent twice");

    // Saving the empty text over the consumed revision changes nothing and keeps `sent`.
    let noop = save_as(&c, "acct_alice", &save_body("cmd_iphone_save_03", "thr_solo", "2", ""));
    assert_eq!((noop.body["noop"].as_bool(), &noop.body["seq"]), (Some(true), &sent.body["seq"]), "it names the send's commit");
    assert_eq!(drafts(&c, "acct_alice"), [consumed]);

    // A new text over it starts a fresh Draft, with no tombstone.
    let next = save_as(&c, "acct_alice", &save_body("cmd_iphone_save_04", "thr_solo", "2", "And catering"));
    assert_eq!(next.status, 200);
    assert_eq!(drafts(&c, "acct_alice"), [draft_json("thr_solo", 3, "And catering")]);
    let late = send_as(&c, "acct_alice", &send_body("cmd_win_send_0003", "thr_solo", "2", "x"));
    assert_eq!((late.status, late.body["entity"]["rev"].as_str()), (409, Some("3")), "a send over an older revision conflicts");
    let ok = send_as(&c, "acct_alice", &send_body("cmd_win_send_0004", "thr_solo", "3", "And catering"));
    assert_eq!(ok.committed[0].event.changes[1]["draft"]["sent"]["rev"], "3");
    clean(&c, &["acct_alice"]);
}

#[test]
fn saving_into_a_thread_you_are_not_in_is_refused_and_not_kept() {
    let c = db();
    open_thread(&c, SRV, AT, "thr_bob", "bot_ada", "Bob's", &["acct_bob"]).unwrap();
    let refused = json!({ "code": "invalid_target", "error": "No such thread." });
    for thread in ["thr_bob", "thr_none"] {
        let a = save_as(&c, "acct_alice", &save_body("cmd_alice_peek_01", thread, "0", "x"));
        assert_eq!((a.status, &a.body), (422, &refused), "{thread}: another's thread looks like none");
        assert_eq!(log::lookup(&c, &scope("acct_alice"), "cmd_alice_peek_01").unwrap(), None, "a refusal isn't kept");
    }
    let over_bobs = save_as(&c, "acct_alice", &save_body("cmd_alice_peek_02", "thr_bob", "1", "x"));
    assert_eq!(over_bobs.status, 422, "no revision leaks through a conflict");
    assert!(events(&c, "acct_alice").is_empty());
    assert!(drafts(&c, "acct_alice").is_empty());
    assert_eq!(events(&c, "acct_bob").len(), 1);
    clean(&c, &["acct_alice", "acct_bob"]);
}

#[test]
fn sqlite_keeps_a_draft_forward_and_its_members_own() {
    let c = db();
    solo(&c);
    save_as(&c, "acct_alice", &save_body("cmd_alice_save_01", "thr_solo", "0", "a"));
    save_as(&c, "acct_alice", &save_body("cmd_alice_save_02", "thr_solo", "1", "b"));
    for sql in [
        "INSERT INTO protocol_chat_drafts (account_id, thread_id, rev, text, updated_at) VALUES ('acct_bob', 'thr_solo', 1, 'x', 0)",
        "UPDATE protocol_chat_drafts SET rev = 1, text = 'a' WHERE account_id = 'acct_alice'",
        "UPDATE protocol_chat_drafts SET text = 'c' WHERE account_id = 'acct_alice'",
        "UPDATE protocol_chat_drafts SET rev = 3, account_id = 'acct_bob' WHERE account_id = 'acct_alice'",
        "UPDATE protocol_chat_drafts SET rev = 3, sent_rev = 3, sent_message_id = 'msg_x' WHERE account_id = 'acct_alice'",
    ] {
        assert!(c.execute(sql, []).is_err(), "{sql}");
    }
    assert_eq!(drafts(&c, "acct_alice"), [draft_json("thr_solo", 2, "b")]);
}

#[test]
fn racing_saves_over_one_revision_have_exactly_one_winner() {
    const DEVICES: usize = 8;
    let path = temp_db("race");
    let c = open(&path);
    solo(&c);
    save_as(&c, "acct_alice", &save_body("cmd_seed_save_001", "thr_solo", "0", "seed"));
    let barrier = Arc::new(Barrier::new(DEVICES));
    let answers: Vec<Answer> = (0..DEVICES)
        .map(|i| {
            let (barrier, path) = (barrier.clone(), path.clone());
            std::thread::spawn(move || {
                let c = open(&path);
                let body = save_body(&format!("cmd_dev{i}_save_0001"), "thr_solo", "1", &format!("from device {i}"));
                barrier.wait();
                save_as(&c, "acct_alice", &body)
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    let winners: Vec<&Answer> = answers.iter().filter(|a| a.status == 200).collect();
    assert_eq!(winners.len(), 1, "{answers:?}");
    let won = &winners[0].committed[0].event.changes[0]["draft"];
    assert_eq!(won["rev"], "2");
    for a in answers.iter().filter(|a| a.status != 200) {
        assert_eq!((a.status, a.body["code"].as_str(), &a.body["draft"]), (409, Some("revision_conflict"), won), "every loser sees the winner");
    }
    assert_eq!(drafts(&c, "acct_alice"), [won.clone()]);
    let saves = events(&c, "acct_alice").iter().filter(|e| e.changes[0]["kind"] == "draft.updated").count();
    assert_eq!(saves, 2, "the seed and the one winner");
    clean(&c, &["acct_alice"]);
}

#[test]
fn racing_retries_of_one_save_commit_it_once() {
    const DEVICES: usize = 8;
    let path = temp_db("retry");
    let c = open(&path);
    solo(&c);
    let body = save_body("cmd_flaky_save_01", "thr_solo", "0", "once");
    let barrier = Arc::new(Barrier::new(DEVICES));
    let answers: Vec<Answer> = (0..DEVICES)
        .map(|_| {
            let (barrier, path, body) = (barrier.clone(), path.clone(), body.clone());
            std::thread::spawn(move || {
                let c = open(&path);
                barrier.wait();
                save_as(&c, "acct_alice", &body)
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    assert_eq!(answers.iter().filter(|a| !a.replay).count(), 1, "one runs, the rest replay");
    assert!(answers.iter().all(|a| a.status == 200 && a.body == answers[0].body));
    assert_eq!(drafts(&c, "acct_alice")[0]["rev"], "1");
    assert_eq!(events(&c, "acct_alice").len(), 2);
    clean(&c, &["acct_alice"]);
}

#[test]
fn a_failure_anywhere_keeps_nothing_and_the_retry_commits_once() {
    for point in [Point::AfterApply, Point::AfterEvent, Point::AfterReceipt, Point::BeforeCommit] {
        let c = db();
        solo(&c);
        save_as(&c, "acct_alice", &save_body("cmd_seed_save_001", "thr_solo", "0", "seed"));
        let h = head(&c, "acct_alice");
        let body = save_body("cmd_crash_save_01", "thr_solo", "1", "after");
        fault::arm(point, Action::Fail);
        assert!(try_save(&c, "acct_alice", &body).is_err(), "{point:?}");
        fault::disarm();
        assert_eq!(head(&c, "acct_alice"), h, "{point:?}: no commit");
        assert_eq!(drafts(&c, "acct_alice"), [draft_json("thr_solo", 1, "seed")], "{point:?}: no revision");
        assert_eq!(log::lookup(&c, &scope("acct_alice"), "cmd_crash_save_01").unwrap(), None, "{point:?}: no receipt");
        let a = save_as(&c, "acct_alice", &body);
        assert_eq!((a.status, a.replay, a.body["entity"]["rev"].as_str()), (200, false, Some("2")), "{point:?}");
        clean(&c, &["acct_alice"]);
    }
}

#[test]
fn a_snapshot_plus_the_commits_after_it_is_the_later_snapshot() {
    let c = db();
    open_thread(&c, SRV, AT, "thr_solo", "bot_ada", "Solo", &["acct_alice"]).unwrap();
    open_thread(&c, SRV, AT, "thr_team", "bot_ada", "Team", &["acct_alice", "acct_bob"]).unwrap();
    save_as(&c, "acct_alice", &save_body("cmd_early_save_01", "thr_solo", "0", "early"));
    let cut = head(&c, "acct_alice");
    let mut mirror: BTreeMap<String, Value> = drafts(&c, "acct_alice").into_iter().map(|d| (d["threadId"].as_str().unwrap().to_string(), d)).collect();

    save_as(&c, "acct_alice", &save_body("cmd_later_save_01", "thr_solo", "1", "later"));
    send_as(&c, "acct_alice", &send_body("cmd_later_send_01", "thr_solo", "2", "later"));
    save_as(&c, "acct_alice", &save_body("cmd_later_save_02", "thr_team", "0", "team"));
    save_as(&c, "acct_alice", &save_body("cmd_later_save_03", "thr_team", "0", "stale"));
    save_as(&c, "acct_alice", &save_body("cmd_later_save_04", "thr_team", "1", "team"));
    save_as(&c, "acct_bob", &save_body("cmd_bob_save_0001", "thr_team", "0", "bob's"));

    let s = scope("acct_alice");
    let page = log::events_after(&c, &s, &cut.cursor, 1000).unwrap().unwrap();
    let mut revs: BTreeMap<String, u64> = BTreeMap::new();
    for e in &page.events {
        for ch in e.changes.iter().filter(|ch| ch["kind"] == "draft.updated") {
            let d = &ch["draft"];
            let (thread, rev) = (d["threadId"].as_str().unwrap().to_string(), d["rev"].as_str().unwrap().parse::<u64>().unwrap());
            assert!(revs.get(&thread).is_none_or(|r| rev > *r), "revisions only grow along the stream");
            revs.insert(thread.clone(), rev);
            mirror.insert(thread, d.clone());
        }
    }
    assert_eq!(mirror.into_values().collect::<Vec<_>>(), drafts(&c, "acct_alice"));
    assert_eq!(revs, BTreeMap::from([("thr_solo".to_string(), 3), ("thr_team".to_string(), 1)]), "bob's save never reached alice");
    clean(&c, &["acct_alice", "acct_bob"]);
}

#[test]
fn erasing_an_account_deletes_only_its_drafts() {
    let c = db();
    open_thread(&c, SRV, AT, "thr_team", "bot_ada", "Team", &["acct_alice", "acct_bob"]).unwrap();
    save_as(&c, "acct_alice", &save_body("cmd_alice_save_01", "thr_team", "0", "private"));
    save_as(&c, "acct_bob", &save_body("cmd_bob_save_0001", "thr_team", "0", "mine"));
    erase(&c, "acct_alice").unwrap();
    assert!(drafts(&c, "acct_alice").is_empty());
    assert_eq!(drafts(&c, "acct_bob"), [draft_json("thr_team", 1, "mine")]);
}

#[test]
fn a_draft_from_before_r8_upgrades_and_still_saves() {
    let c = db();
    solo(&c);
    // The chat schema as R7 left it, holding a Draft with no record of its commit.
    c.execute_batch(
        "DROP TRIGGER protocol_chat_drafts_member;
         DROP TRIGGER protocol_chat_drafts_forward;
         ALTER TABLE protocol_chat_drafts DROP COLUMN epoch;
         ALTER TABLE protocol_chat_drafts DROP COLUMN at_seq;
         ALTER TABLE protocol_chat_messages DROP COLUMN citations;
         ALTER TABLE protocol_chat_runs DROP COLUMN message_id;
         UPDATE protocol_log_meta SET value = 1 WHERE key = 'chat';
         INSERT INTO protocol_chat_drafts (account_id, thread_id, rev, text, updated_at) VALUES ('acct_alice', 'thr_solo', 4, 'old', 1);",
    )
    .unwrap();
    install(&c).unwrap();
    install(&c).unwrap();
    let version: i64 = c.query_row("SELECT value FROM protocol_log_meta WHERE key = 'chat'", [], |r| r.get(0)).unwrap();
    assert_eq!(version, crate::protocol_chat::schema::VERSION);
    let a = save_as(&c, "acct_alice", &save_body("cmd_after_upgrade1", "thr_solo", "4", "old"));
    assert_eq!(
        (a.status, a.body["entity"]["rev"].as_str(), a.body.get("noop")),
        (200, Some("5"), None),
        "with no commit to name, an unchanged save commits"
    );
    let b = save_as(&c, "acct_alice", &save_body("cmd_after_upgrade2", "thr_solo", "5", "old"));
    assert_eq!(b.body["noop"].as_bool(), Some(true));
    assert!(c.execute("UPDATE protocol_chat_drafts SET rev = 1", []).is_err(), "the upgrade adds the rules");
    clean(&c, &["acct_alice"]);
}
