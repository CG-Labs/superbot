//! All or nothing: a panic, an error or a killed process at any step of a write leaves no
//! domain change, no sequence, no commit and no receipt, and the next write takes the next
//! sequence with no gap. What committed survives reopening the file.

use super::*;
use fault::{Action, Point};
use std::os::unix::process::ExitStatusExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Command;

const POINTS: [Point; 4] = [Point::AfterApply, Point::AfterEvent, Point::AfterReceipt, Point::BeforeCommit];
const CRASH_COMMAND: &str = "cmd_alice_send_crash";

/// Alice at sequence 2 with Draft revision 2 of the shared thread, Bob at sequence 1.
fn seeded(tag: &str) -> (PathBuf, Connection) {
    let (path, c) = fresh(tag);
    submit_save(&c, &alice(), &save("cmd_alice_draft_01", "th_team", 0, "Ship"));
    submit_save(&c, &alice(), &save("cmd_alice_draft_02", "th_team", 1, "Shipping today"));
    submit_save(&c, &bob(), &save("cmd_bob_draft_0001", "th_bob", 0, "Mine"));
    (path, c)
}

fn crash_body() -> Value {
    send(CRASH_COMMAND, "th_team", 2, "Shipping today")
}

/// The command under test: a big domain change (so SQLite spills pages to the WAL before
/// COMMIT), then a message that reaches Alice's and Bob's logs.
fn shared_send(ctx: &Ctx<'_>) -> std::result::Result<Decision, Abort> {
    let blob = "x".repeat(4096);
    for i in 0..64 {
        ctx.conn.execute("INSERT INTO toy_messages (id, thread_id, author, text) VALUES (?1, 'th_bulk', 'x', ?2)", params![format!("bulk_{i}"), blob])?;
    }
    message_send(ctx, &crash_body(), "msg_team_1", &[bob()])
}

fn assert_after_retry(c: &Connection) {
    let a = submit(c, &alice(), &crash_body(), AT, shared_send).unwrap();
    assert_eq!((a.status, a.replay), (200, false));
    assert_eq!(a.body["seq"], "3", "no gap in Alice's log");
    let seqs: Vec<(String, u64, u64)> = a.committed.iter().map(|x| (x.scope.account_id.clone(), x.event.seq, x.event.prev)).collect();
    assert_eq!(seqs, vec![("acct_alice".into(), 3, 2), ("acct_bob".into(), 2, 1)], "no gap in Bob's");
    assert_eq!(a.committed[1].event.command_id, None, "Bob's commit doesn't carry Alice's command ID");
    assert_eq!(a.committed[1].event.changes[0]["message"]["seq"], "2");
    assert_sound(c, &alice());
    assert_sound(c, &bob());
}

#[test]
fn a_failure_at_any_step_keeps_nothing() {
    for point in POINTS {
        let (_, c) = seeded("fail-step");
        let before = everything(&c);
        fault::arm(point, Action::Fail);
        let r = submit(&c, &alice(), &crash_body(), AT, shared_send);
        fault::disarm();
        assert!(matches!(r, Err(Error::Failed(_))), "{point:?}: {r:?}");
        assert_eq!(everything(&c), before, "{point:?}");
        assert_eq!(lookup(&c, &alice(), CRASH_COMMAND).unwrap(), None, "{point:?}: no receipt, so the retry isn't poisoned");
        assert_after_retry(&c);
    }
}

#[test]
fn a_panic_at_any_step_keeps_nothing() {
    for point in POINTS {
        let (_, c) = seeded("panic-step");
        let before = everything(&c);
        fault::arm(point, Action::Panic);
        let r = catch_unwind(AssertUnwindSafe(|| submit(&c, &alice(), &crash_body(), AT, shared_send)));
        fault::disarm();
        assert!(r.is_err(), "{point:?} panicked");
        assert!(c.is_autocommit(), "{point:?}: the transaction was rolled back");
        assert_eq!(everything(&c), before, "{point:?}");
        assert_after_retry(&c);
    }
}

#[test]
fn a_panic_inside_the_domain_change_keeps_nothing() {
    let (_, c) = seeded("panic-domain");
    let before = everything(&c);
    let r = catch_unwind(AssertUnwindSafe(|| {
        submit(&c, &alice(), &crash_body(), AT, |ctx| {
            ctx.conn.execute("INSERT INTO toy_messages (id, thread_id, author, text) VALUES ('m', 't', 'a', 'b')", [])?;
            panic!("a bug in the command");
        })
    }));
    assert!(r.is_err());
    assert_eq!(everything(&c), before);
    assert_after_retry(&c);
}

#[test]
fn settling_and_appending_are_all_or_nothing_too() {
    for point in POINTS {
        let (_, c) = seeded("fail-settle");
        let body = crash_body();
        submit(&c, &alice(), &body, AT, |_| Ok(Decision::Pending)).unwrap();
        let before = everything(&c);
        fault::arm(point, Action::Fail);
        let r = settle(&c, &alice(), CRASH_COMMAND, AT, shared_send);
        fault::disarm();
        assert!(matches!(r, Err(Error::Failed(_))), "{point:?}: {r:?}");
        assert_eq!(everything(&c), before, "{point:?}");
        assert_eq!(lookup(&c, &alice(), CRASH_COMMAND).unwrap().unwrap()["state"], "pending");
        let ok = settle(&c, &alice(), CRASH_COMMAND, AT, shared_send).unwrap();
        assert_eq!(ok.body["seq"], "3");
        assert_sound(&c, &alice());
        assert_sound(&c, &bob());
    }
    for point in [Point::AfterApply, Point::AfterEvent, Point::BeforeCommit] {
        let (_, c) = seeded("fail-append");
        let before = everything(&c);
        let fan_out = |tx: &Connection| -> std::result::Result<Vec<Append>, Abort> {
            tx.execute("INSERT INTO toy_messages (id, thread_id, author, text) VALUES ('msg_bot', 'th_team', 'bot', 'Done')", [])?;
            Ok([alice(), bob()].into_iter().map(|s| Append { scope: s, changes: vec![json!({"kind": "run.updated", "run": {}})] }).collect())
        };
        fault::arm(point, Action::Fail);
        assert!(append(&c, AT, fan_out).is_err(), "{point:?}");
        fault::disarm();
        assert_eq!(everything(&c), before, "{point:?}");
        let out = append(&c, AT, fan_out).unwrap();
        assert_eq!(out.iter().map(|x| x.event.seq).collect::<Vec<_>>(), vec![3, 2]);
        assert_sound(&c, &alice());
        assert_sound(&c, &bob());
    }
}

#[test]
fn a_reopened_database_keeps_its_sequence_receipts_and_cursors() {
    let (path, c) = seeded("reopen");
    let alice_head = head(&c, &alice(), AT).unwrap();
    let first = lookup(&c, &alice(), "cmd_alice_draft_01").unwrap().unwrap();
    drop(c);

    let c = open(&path);
    assert_eq!(schema::version(&c).unwrap(), schema::VERSION);
    assert_eq!(head(&c, &alice(), AT).unwrap(), alice_head, "same epoch and head");
    assert_eq!(lookup(&c, &alice(), "cmd_alice_draft_01").unwrap(), Some(first.clone()));
    let replay = submit(&c, &alice(), &save("cmd_alice_draft_01", "th_team", 0, "Ship"), AT, |_| panic!("must not run")).unwrap();
    assert_eq!((replay.body, replay.replay), (first, true));
    let resumed = events_after(&c, &alice(), &alice().cursor(&alice_head.epoch, 1), 10).unwrap().unwrap();
    assert_eq!(resumed.events.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![2]);
    assert_after_retry(&c);
    drop(c);

    let c = open(&path);
    assert_eq!(head(&c, &alice(), AT).unwrap().seq, 3);
    assert_eq!(head(&c, &bob(), AT).unwrap().seq, 2);
    assert_sound(&c, &alice());
    assert_sound(&c, &bob());
}

/// Runs in a child process from `a_killed_process_*`: opens the database it is given and
/// aborts at the point it is given, mid-transaction (or just after COMMIT).
#[test]
#[ignore = "run in a child process by the crash tests"]
fn crash_child() {
    let (Ok(path), Ok(point)) = (std::env::var("PROTOCOL_LOG_CRASH_DB"), std::env::var("PROTOCOL_LOG_CRASH_POINT")) else {
        return;
    };
    let c = open(Path::new(&path));
    c.execute_batch("PRAGMA cache_size = 2;").unwrap();
    if point == "AfterCommit" {
        submit(&c, &alice(), &crash_body(), AT, shared_send).unwrap();
        std::process::abort();
    }
    let point = POINTS.into_iter().find(|p| format!("{p:?}") == point).expect("a known point");
    fault::arm(point, Action::Abort);
    let _ = submit(&c, &alice(), &crash_body(), AT, shared_send);
    panic!("never reached {point:?}");
}

fn kill_child_at(path: &Path, point: &str) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "protocol_log::tests::atomicity::crash_child", "--ignored", "--test-threads=1", "--quiet"])
        .env("PROTOCOL_LOG_CRASH_DB", path)
        .env("PROTOCOL_LOG_CRASH_POINT", point)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.signal(), Some(libc::SIGABRT), "the child aborted at {point}: {status:?}");
}

fn integrity_ok(c: &Connection) {
    let r: String = c.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
    assert_eq!(r, "ok");
    let fk: i64 = c.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r.get(0)).unwrap();
    assert_eq!(fk, 0);
}

#[test]
fn a_killed_process_mid_transaction_leaves_nothing_behind() {
    for point in POINTS {
        let (path, c) = seeded("kill");
        let before = everything(&c);
        drop(c);
        kill_child_at(&path, &format!("{point:?}"));
        assert!(path.with_extension("sqlite-wal").exists(), "the child left a WAL to recover");

        let c = open(&path);
        integrity_ok(&c);
        assert_eq!(everything(&c), before, "{point:?}: zero partial state");
        assert_eq!(count(&c, "SELECT count(*) FROM toy_messages WHERE thread_id = 'th_bulk'"), 0);
        assert_eq!(lookup(&c, &alice(), CRASH_COMMAND).unwrap(), None, "{point:?}: zero orphaned receipts");
        assert_sound(&c, &alice());
        assert_sound(&c, &bob());
        assert_after_retry(&c);
    }
}

#[test]
fn a_killed_process_after_commit_keeps_the_whole_command() {
    let (path, c) = seeded("kill-after");
    drop(c);
    kill_child_at(&path, "AfterCommit");

    let c = open(&path);
    integrity_ok(&c);
    assert_eq!(head(&c, &alice(), AT).unwrap().seq, 3);
    assert_eq!(head(&c, &bob(), AT).unwrap().seq, 2);
    assert_eq!(count(&c, "SELECT count(*) FROM toy_messages WHERE thread_id = 'th_bulk'"), 64);
    let stored = lookup(&c, &alice(), CRASH_COMMAND).unwrap().unwrap();
    assert_eq!((&stored["state"], &stored["seq"]), (&json!("committed"), &json!("3")));
    let retry = submit(&c, &alice(), &crash_body(), AT, |_| panic!("must not run")).unwrap();
    assert_eq!((retry.status, retry.body, retry.replay), (200, stored, true));
    assert_sound(&c, &alice());
    assert_sound(&c, &bob());
}
