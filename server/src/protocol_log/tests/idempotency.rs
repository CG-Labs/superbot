//! Command IDs: a retry gets the stored `200`, `202` or `409` without running again, another
//! body under the same ID gets `command_id_reused` and changes nothing, and refusals and
//! failures are never stored, so they can't poison a later retry.

use super::*;
use std::cell::Cell;

#[test]
fn a_committed_retry_returns_the_receipt_without_running_again() {
    let (_, c) = fresh("replay-200");
    let s = alice();
    let body = save("cmd_win_draft_0001", "th_2", 0, "Book the venue");
    let first = submit_save(&c, &s, &body);
    let ran = Cell::new(false);
    let again = submit(&c, &s, &body, AT + 5, |_| {
        ran.set(true);
        Ok(Decision::Pending)
    })
    .unwrap();
    assert!(!ran.get(), "a retry never runs the command again");
    assert_eq!((again.status, &again.body, again.replay), (200, &first.body, true));
    assert!(again.committed.is_empty());
    assert_eq!(head(&c, &s, AT).unwrap().seq, 1);
    assert_eq!(draft(&c, &s, "th_2"), (1, "Book the venue".into()));
    assert_sound(&c, &s);
}

#[test]
fn spacing_and_key_order_are_the_same_body() {
    let (_, c) = fresh("canonical");
    let s = alice();
    let first = submit_save(&c, &s, &save("cmd_win_draft_0001", "th_2", 0, "Book"));
    let reordered: Value = serde_json::from_str(
        r#"{ "text": "Book", "threadId": "th_2", "kind": "draft.save",
             "commandId": "cmd_win_draft_0001", "baseRev": "0", "protocolVersion": "1.0" }"#,
    )
    .unwrap();
    let again = submit(&c, &s, &reordered, AT, |_| panic!("must not run")).unwrap();
    assert_eq!((again.status, again.body, again.replay), (200, first.body, true));
}

#[test]
fn another_body_under_the_same_id_is_command_id_reused() {
    let (_, c) = fresh("reused");
    let s = alice();
    let first = submit_save(&c, &s, &save("cmd_ios_draft_0001", "th_2", 0, "Book the venue"));
    let before = everything(&c);
    for other in [
        save("cmd_ios_draft_0001", "th_2", 0, "Book the venue, and catering"),
        save("cmd_ios_draft_0001", "th_9", 0, "Book the venue"),
        save("cmd_ios_draft_0001", "th_2", 1, "Book the venue"),
        send("cmd_ios_draft_0001", "th_2", 1, "Book the venue"),
    ] {
        let a = submit(&c, &s, &other, AT, |_| panic!("must not run")).unwrap();
        assert_eq!(a.status, 409);
        assert_eq!(a.body, json!({"code": "command_id_reused", "error": "This command ID already names a different request.", "commandId": "cmd_ios_draft_0001"}));
        assert!(!a.replay && a.committed.is_empty());
        assert_eq!(everything(&c), before, "nothing changes");
    }
    // The stored receipt is still the first one; an exact retry still gets it.
    assert_eq!(lookup(&c, &s, "cmd_ios_draft_0001").unwrap(), Some(first.body.clone()));
    assert_eq!(submit_save(&c, &s, &save("cmd_ios_draft_0001", "th_2", 0, "Book the venue")).body, first.body);
}

#[test]
fn a_rejection_is_stored_and_replayed_and_rolls_back_the_domain() {
    let (_, c) = fresh("replay-409");
    let s = alice();
    submit_save(&c, &s, &save("cmd_win_draft_0001", "th_2", 0, "Book the venue"));
    let stale = save("cmd_ios_draft_0002", "th_2", 0, "Book the venue, and catering");
    let before = everything(&c);
    let rejected = submit(&c, &s, &stale, AT, |ctx| {
        // A half-made change before deciding to reject must not survive.
        ctx.conn.execute("INSERT INTO toy_messages (id, thread_id, author, text) VALUES ('msg_half', 'th_2', 'x', 'y')", [])?;
        draft_save(ctx, &stale)
    })
    .unwrap();
    assert_eq!(rejected.status, 409);
    assert_eq!(rejected.body["code"], "revision_conflict");
    assert_eq!(rejected.body["commandId"], "cmd_ios_draft_0002");
    assert_eq!(rejected.body["draft"]["rev"], "1");
    assert!(rejected.committed.is_empty());
    let after = everything(&c);
    assert_eq!(after.iter().filter(|r| r.starts_with("toy_") || r.starts_with("protocol_events")).collect::<Vec<_>>(), before.iter().filter(|r| r.starts_with("toy_") || r.starts_with("protocol_events")).collect::<Vec<_>>());
    assert_eq!(head(&c, &s, AT).unwrap().seq, 1, "a rejection takes no sequence");

    // Even after the Draft moves on so the same body would now succeed, the retry gets the
    // stored rejection: an ID names one outcome.
    submit_save(&c, &s, &save("cmd_win_draft_0002", "th_2", 1, "x"));
    let again = submit(&c, &s, &stale, AT, |_| panic!("must not run")).unwrap();
    assert_eq!((again.status, &again.body, again.replay), (409, &rejected.body, true));
    assert_eq!(
        lookup(&c, &s, "cmd_ios_draft_0002").unwrap(),
        Some(json!({"commandId": "cmd_ios_draft_0002", "kind": "draft.save", "state": "rejected", "rejection": rejected.body}))
    );
    assert_sound(&c, &s);
}

#[test]
fn a_pending_command_replays_202_then_settles_to_its_commit() {
    let (_, c) = fresh("replay-202");
    let s = alice();
    submit_save(&c, &s, &save("cmd_win_draft_0001", "th_2", 0, "Book the venue for Friday"));
    let body = send("cmd_win_send_0001", "th_2", 1, "Book the venue for Friday");
    let pending = submit(&c, &s, &body, AT, |ctx| {
        // A pending command may keep work it queued.
        ctx.conn.execute("INSERT INTO toy_messages (id, thread_id, author, text) VALUES ('job_1', 'queue', 'x', 'queued')", [])?;
        Ok(Decision::Pending)
    })
    .unwrap();
    assert_eq!(pending.status, 202);
    assert_eq!(pending.body, json!({"commandId": "cmd_win_send_0001", "kind": "message.send", "state": "pending"}));
    assert_eq!(count(&c, "SELECT count(*) FROM toy_messages WHERE id = 'job_1'"), 1);
    assert_eq!(head(&c, &s, AT).unwrap().seq, 1, "pending takes no sequence");

    let retry = submit(&c, &s, &body, AT, |_| panic!("must not run")).unwrap();
    assert_eq!((retry.status, &retry.body, retry.replay), (202, &pending.body, true));
    assert_eq!(lookup(&c, &s, "cmd_win_send_0001").unwrap(), Some(pending.body.clone()));
    assert!(matches!(submit(&c, &s, &send("cmd_win_send_0001", "th_2", 1, "changed"), AT, |_| panic!()), Ok(Answer { status: 409, .. })));
    assert_sound(&c, &s);

    let settled = settle(&c, &s, "cmd_win_send_0001", AT + 20, |ctx| message_send(ctx, &body, "msg_20", &[])).unwrap();
    assert_eq!(settled.status, 200);
    assert_eq!(settled.body["state"], "committed");
    assert_eq!(settled.body["seq"], "2");
    assert_eq!(settled.committed[0].event.command_id.as_deref(), Some("cmd_win_send_0001"));
    let retry = submit(&c, &s, &body, AT, |_| panic!("must not run")).unwrap();
    assert_eq!((retry.status, &retry.body, retry.replay), (200, &settled.body, true));
    assert_eq!(lookup(&c, &s, "cmd_win_send_0001").unwrap(), Some(settled.body.clone()));
    assert!(matches!(settle(&c, &s, "cmd_win_send_0001", AT, |_| panic!()), Err(Error::NotPending)));
    assert!(matches!(settle(&c, &s, "cmd_nobody_00001", AT, |_| panic!()), Err(Error::UnknownCommand)));
    assert_sound(&c, &s);
}

#[test]
fn a_pending_command_can_settle_as_a_rejection() {
    let (_, c) = fresh("settle-409");
    let s = alice();
    let body = send("cmd_win_send_0001", "th_2", 3, "Hi");
    submit(&c, &s, &body, AT, |_| Ok(Decision::Pending)).unwrap();
    let r = settle(&c, &s, "cmd_win_send_0001", AT, |ctx| message_send(ctx, &body, "msg_1", &[])).unwrap();
    assert_eq!(r.status, 409);
    assert_eq!(submit(&c, &s, &body, AT, |_| panic!()).unwrap().body, r.body);
    assert_eq!(lookup(&c, &s, "cmd_win_send_0001").unwrap().unwrap()["state"], "rejected");
    assert!(matches!(settle(&c, &s, "cmd_win_send_0001", AT, |_| Ok(Decision::Pending)), Err(Error::NotPending)));
    assert_sound(&c, &s);
}

#[test]
fn a_noop_names_the_commit_that_already_satisfies_it() {
    let (_, c) = fresh("noop");
    let s = alice();
    for i in 0..3 {
        submit_save(&c, &s, &save(&format!("cmd_fill_draft_{i:04}"), "th_3", i, "x"));
    }
    let forward = read("cmd_web_read_0001", "th_3", "msg_b2", 3);
    let a = submit(&c, &s, &forward, AT, |ctx| read_advance(ctx, &forward)).unwrap();
    assert_eq!(a.body["seq"], "4");
    let late = read("cmd_ios_read_0001", "th_3", "msg_b1", 2);
    let before = everything(&c);
    let n = submit(&c, &s, &late, AT, |ctx| {
        let d = read_advance(ctx, &late)?;
        ctx.conn.execute("UPDATE toy_reads SET seq = 0", [])?;
        Ok(d)
    })
    .unwrap();
    assert_eq!(n.status, 200);
    assert_eq!(n.body, json!({"commandId": "cmd_ios_read_0001", "kind": "read.advance", "state": "committed", "epoch": head(&c, &s, AT).unwrap().epoch, "seq": "4", "noop": true}));
    assert!(n.committed.is_empty());
    let after = everything(&c);
    assert_eq!(after.iter().filter(|r| !r.starts_with("protocol_receipts")).collect::<Vec<_>>(), before.iter().filter(|r| !r.starts_with("protocol_receipts")).collect::<Vec<_>>(), "a no-op changes nothing but its receipt");
    assert_eq!(submit(&c, &s, &late, AT, |_| panic!()).unwrap().body, n.body);
    assert_sound(&c, &s);
}

#[test]
fn a_noop_keeps_the_epoch_of_the_commit_that_satisfied_it() {
    let (_, c) = fresh("noop-epoch");
    let s = alice();
    submit_save(&c, &s, &save("cmd_fill_draft_0000", "th_3", 0, "x"));
    let forward = read("cmd_web_read_0001", "th_3", "msg_b1", 1);
    submit(&c, &s, &forward, AT, |ctx| read_advance(ctx, &forward)).unwrap();
    let old = head(&c, &s, AT).unwrap();
    assert_eq!(old.seq, 2);
    let new = new_epoch(&c, &s, EpochEnd::Reset, AT).unwrap();
    // The marker still covers sequence 1, satisfied by sequence 2 of the ended epoch, once
    // the new epoch is behind it, level with it and past it.
    for i in 0..3 {
        let late = read(&format!("cmd_ios_read_{i:04}"), "th_3", "msg_b1", 0);
        let n = submit(&c, &s, &late, AT, |ctx| read_advance(ctx, &late)).unwrap();
        assert_eq!((n.status, &n.body["epoch"], &n.body["seq"], &n.body["noop"]), (200, &json!(old.epoch), &json!("2"), &json!(true)), "new head {i}");
        submit_save(&c, &s, &save(&format!("cmd_fill_draft_{:04}", i + 1), "th_4", i, "y"));
    }
    assert_ne!(head(&c, &s, AT).unwrap().epoch, old.epoch);
    assert_eq!(head(&c, &s, AT).unwrap().epoch, new.epoch);
    // Past the ended epoch's last sequence is no commit at all.
    let bad = read("cmd_ios_read_9999", "th_3", "msg_b1", 0);
    let r = submit(&c, &s, &bad, AT, |_| Ok(Decision::Noop { epoch: old.epoch.clone(), seq: 3, entity: None }));
    assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    assert_sound(&c, &s);
}

#[test]
fn refusals_are_not_stored_and_a_later_retry_is_judged_again() {
    let (_, c) = fresh("refusal");
    let s = alice();
    let body = read("cmd_ios_read_0002", "th_3", "msg_b3", 1);
    let before = everything(&c);
    for status in [400, 403, 422] {
        let a = submit(&c, &s, &body, AT, |ctx| {
            put_draft(ctx.conn, ctx.scope, "th_3", 7, "half")?;
            Err(Abort::Refuse { status, body: json!({"code": "invalid_target", "error": "msg_b3 is at a different sequence."}) })
        })
        .unwrap();
        assert_eq!((a.status, a.replay), (status, false));
        assert_eq!(lookup(&c, &s, "cmd_ios_read_0002").unwrap(), None, "lookup answers 404");
        assert_eq!(everything(&c), before, "nothing kept, not even the partition");
    }
    assert!(matches!(submit(&c, &s, &body, AT, |_| Err(Abort::Refuse { status: 500, body: json!({}) })), Err(Error::Invalid(_))));
    // The message exists now: the same ID and body go through.
    submit_save(&c, &s, &save("cmd_fill_draft_0001", "th_9", 0, "x"));
    let a = submit(&c, &s, &body, AT, |ctx| read_advance(ctx, &body)).unwrap();
    assert_eq!((a.status, &a.body["seq"]), (200, &json!("2")));
    assert_sound(&c, &s);
}

#[test]
fn transient_failures_are_not_stored_and_the_retry_applies_once() {
    let (_, c) = fresh("transient");
    let s = alice();
    let body = save("cmd_ios_draft_0001", "th_2", 0, "Book the venue");
    let before = everything(&c);
    let busy = submit(&c, &s, &body, AT, |ctx| {
        draft_save(ctx, &body)?;
        Err(Abort::Sql(rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY), None)))
    });
    assert!(matches!(busy, Err(Error::Sql(_))), "{busy:?}");
    let failed = submit(&c, &s, &body, AT, |ctx| {
        draft_save(ctx, &body)?;
        Err(Abort::Failed("the model provider timed out".into()))
    });
    assert!(matches!(failed, Err(Error::Failed(_))), "{failed:?}");
    assert_eq!(everything(&c), before, "nothing kept, not even the partition");
    assert_eq!(lookup(&c, &s, "cmd_ios_draft_0001").unwrap(), None);

    let ok = submit_save(&c, &s, &body);
    assert_eq!((ok.status, ok.replay, &ok.body["seq"]), (200, false, &json!("1")));
    assert!(submit_save(&c, &s, &body).replay);
    assert_eq!(draft(&c, &s, "th_2"), (1, "Book the venue".into()));
    assert_sound(&c, &s);
}

#[test]
fn malformed_commands_are_refused_before_the_log() {
    let (_, c) = fresh("malformed");
    let s = alice();
    let before = everything(&c);
    for body in [
        json!({"kind": "draft.save"}),
        json!({"commandId": "cmd_ios_draft_0001"}),
        json!({"commandId": "short", "kind": "draft.save"}),
        json!({"commandId": "-cmd_ios_draft_01", "kind": "draft.save"}),
        json!({"commandId": "cmd ios draft 01", "kind": "draft.save"}),
        json!({"commandId": "cmd_ios_draft_0001", "kind": "draft.delete"}),
        json!({"commandId": "cmd_ios_draft_0001", "kind": "draft.save", "weight": 1.5}),
        json!("cmd_ios_draft_0001"),
    ] {
        let a = submit(&c, &s, &body, AT, |_| panic!("must not run")).unwrap();
        assert_eq!((a.status, &a.body["code"]), (400, &json!("invalid_request")), "{body}");
    }
    assert_eq!(everything(&c), before);
}

#[test]
fn a_command_id_belongs_to_one_account_on_one_server() {
    let (_, c) = fresh("id-scope");
    let a = submit_save(&c, &alice(), &save("cmd_alice_send_01", "th_team", 0, "Shipping today"));
    // The same ID on another Server, and from another Account, is a different command.
    let beta = submit_save(&c, &alice_on_beta(), &save("cmd_alice_send_01", "th_team", 0, "Beta build is out"));
    let b = submit_save(&c, &bob(), &save("cmd_alice_send_01", "th_team", 0, "Mine"));
    for x in [&a, &beta, &b] {
        assert_eq!((x.status, x.replay, &x.body["seq"]), (200, false, &json!("1")));
    }
    assert_ne!(a.body["epoch"], beta.body["epoch"]);
    assert_eq!(draft(&c, &alice_on_beta(), "th_team").1, "Beta build is out");
    // Lookup is private to the sender's scope.
    assert_eq!(lookup(&c, &alice(), "cmd_alice_send_01").unwrap(), Some(a.body));
    assert_eq!(lookup(&c, &bob(), "cmd_alice_send_01").unwrap(), Some(b.body));
    assert_eq!(lookup(&c, &scope("srv_alpha", "acct_carol"), "cmd_alice_send_01").unwrap(), None);
}
