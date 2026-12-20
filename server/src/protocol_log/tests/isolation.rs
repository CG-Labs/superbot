//! M5: one partition per Server and Account. A cursor resumes only in the partition and
//! epoch it came from; anything else names the reason `410 resnapshot_required` gives.

use super::*;

fn page(c: &Connection, s: &Scope, cursor: &str) -> std::result::Result<Page, Resnapshot> {
    events_after(c, s, cursor, 100).unwrap()
}

#[test]
fn a_shared_message_reaches_each_account_at_its_own_sequence() {
    let (_, c) = fresh("m5-fan-out");
    // Bob's log is further along than Alice's, as in the M5 trace.
    for j in 0..3 {
        submit_save(&c, &bob(), &save(&format!("cmd_bob_draft_{j:04}"), "th_bob", j, "x"));
    }
    let body = send("cmd_alice_send_01", "th_team", 0, "Shipping today");
    let a = submit(&c, &alice(), &body, AT, |ctx| message_send(ctx, &body, "msg_team_1", &[bob()])).unwrap();
    assert_eq!(a.body["seq"], "1");
    let alice_events = all_events(&c, &alice());
    let bob_events = all_events(&c, &bob());
    let mine = &alice_events[0];
    let his = bob_events.last().unwrap();
    assert_eq!((mine.seq, his.seq), (1, 4));
    assert_eq!(mine.envelope()["commandId"], "cmd_alice_send_01");
    assert!(his.envelope().get("commandId").is_none(), "Bob never sees Alice's command ID");
    assert!(bob_events.iter().all(|e| e.command_id.as_deref() != Some("cmd_alice_send_01")));
    assert!(!his.changes.iter().any(|ch| ch["kind"] == "draft.updated"), "nor her Draft");
    assert_eq!(his.changes[0]["message"]["seq"], "4");
    assert_ne!(mine.epoch, his.epoch);
    assert_eq!(lookup(&c, &bob(), "cmd_alice_send_01").unwrap(), None);
    assert_sound(&c, &alice());
    assert_sound(&c, &bob());
}

#[test]
fn another_accounts_or_servers_cursor_is_foreign() {
    let (_, c) = fresh("m5-foreign");
    submit_save(&c, &alice(), &save("cmd_alice_draft_01", "th_1", 0, "x"));
    submit_save(&c, &bob(), &save("cmd_bob_draft_0001", "th_1", 0, "y"));
    submit_save(&c, &alice_on_beta(), &save("cmd_alice_draft_01", "th_1", 0, "z"));
    let alice_cursor = head(&c, &alice(), AT).unwrap().cursor;
    let beta = head(&c, &alice_on_beta(), AT).unwrap();

    assert_eq!(page(&c, &bob(), &alice_cursor), Err(Resnapshot::ForeignCursor), "another Account's");
    assert_eq!(page(&c, &alice_on_beta(), &alice_cursor), Err(Resnapshot::ForeignCursor), "another Server's");
    assert_eq!(page(&c, &alice(), &beta.cursor), Err(Resnapshot::ForeignCursor));
    assert_eq!(page(&c, &scope("srv_alpha", "acct_carol"), &alice_cursor), Err(Resnapshot::ForeignCursor), "an Account with no log yet");

    // A cursor edited to carry Bob's tag over Alice's epoch is still foreign.
    let alice_epoch = head(&c, &alice(), AT).unwrap().epoch;
    assert_eq!(page(&c, &bob(), &bob().cursor(&alice_epoch, 0)), Err(Resnapshot::ForeignCursor));
    // Each still resumes its own.
    assert_eq!(page(&c, &alice(), &alice().cursor(&alice_epoch, 0)).unwrap().events.len(), 1);
    assert_eq!(Resnapshot::ForeignCursor.body(), json!({"code": "resnapshot_required", "error": "This cursor belongs to another Account.", "reason": "foreign_cursor"}));
}

#[test]
fn an_old_epoch_says_why_it_ended() {
    let (_, c) = fresh("m5-epoch");
    let s = bob();
    submit_save(&c, &s, &save("cmd_bob_draft_0001", "th_1", 0, "x"));
    let old = head(&c, &s, AT).unwrap();

    let new = new_epoch(&c, &s, EpochEnd::AccessChanged, AT + 1).unwrap();
    assert_ne!(new.epoch, old.epoch);
    assert_eq!(new.seq, 0);
    assert_eq!(page(&c, &s, &old.cursor), Err(Resnapshot::AccessChanged));
    assert_eq!(count(&c, &format!("SELECT count(*) FROM protocol_events WHERE epoch = '{}'", old.epoch)), 0, "the old epoch's commits are gone");
    assert_eq!(page(&c, &s, &new.cursor).unwrap(), Page { events: vec![], head: new.clone() });

    // Receipts outlive the epoch: a retry still gets its original answer.
    let replay = submit(&c, &s, &save("cmd_bob_draft_0001", "th_1", 0, "x"), AT, |_| panic!("must not run")).unwrap();
    assert_eq!((replay.body["epoch"].as_str(), replay.replay), (Some(old.epoch.as_str()), true));

    let a = submit_save(&c, &s, &save("cmd_bob_draft_0002", "th_1", 1, "y"));
    assert_eq!((a.body["epoch"].as_str(), a.body["seq"].as_str()), (Some(new.epoch.as_str()), Some("1")));
    assert_eq!(a.committed[0].event.prev, 0);

    let newer = new_epoch(&c, &s, EpochEnd::Reset, AT + 2).unwrap();
    assert_eq!(page(&c, &s, &a.committed[0].event.cursor), Err(Resnapshot::EpochChanged));
    assert_eq!(page(&c, &s, &old.cursor), Err(Resnapshot::AccessChanged));
    assert_eq!(head(&c, &s, AT).unwrap(), newer);
    assert_sound(&c, &s);
}

#[test]
fn malformed_unknown_and_future_cursors_are_invalid() {
    let (_, c) = fresh("invalid-cursor");
    let s = alice();
    submit_save(&c, &s, &save("cmd_alice_draft_01", "th_1", 0, "x"));
    let h = head(&c, &s, AT).unwrap();
    assert_eq!(page(&c, &s, "cur_1_40"), Err(Resnapshot::CursorInvalid));
    assert_eq!(page(&c, &s, ""), Err(Resnapshot::CursorInvalid));
    assert_eq!(page(&c, &s, &s.cursor("ep_0000", 0)), Err(Resnapshot::CursorInvalid), "an epoch this server never had");
    assert_eq!(page(&c, &s, &s.cursor(&h.epoch, 2)), Err(Resnapshot::CursorInvalid), "ahead of the log, as after a restore");
    assert_eq!(page(&c, &s, &s.cursor(&h.epoch, 1)).unwrap().events, vec![]);
}

#[test]
fn compacted_cursors_expire_and_later_ones_resume() {
    let (_, c) = fresh("compact");
    let s = alice();
    for j in 0..5 {
        submit_save(&c, &s, &save(&format!("cmd_alice_draft_{j:02}"), "th_1", j, "x"));
    }
    let epoch = head(&c, &s, AT).unwrap().epoch;
    assert_eq!(compact(&c, &s, 3, AT).unwrap(), 3);
    assert_eq!(compact(&c, &s, 1, AT).unwrap(), 3, "the floor never moves back");
    assert_eq!(page(&c, &s, &s.cursor(&epoch, 2)), Err(Resnapshot::CursorExpired));
    assert_eq!(page(&c, &s, &s.cursor(&epoch, 3)).unwrap().events.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![4, 5]);
    assert_sound(&c, &s);

    assert_eq!(compact(&c, &s, 99, AT).unwrap(), 5, "nor past the head");
    assert_eq!(page(&c, &s, &s.cursor(&epoch, 4)), Err(Resnapshot::CursorExpired));
    assert_eq!(page(&c, &s, &s.cursor(&epoch, 5)).unwrap().events, vec![]);
    // Receipts of compacted commits still answer retries.
    assert_eq!(lookup(&c, &s, "cmd_alice_draft_00").unwrap().unwrap()["seq"], "1");
    let next = submit_save(&c, &s, &save("cmd_alice_draft_05", "th_1", 5, "x"));
    assert_eq!((next.body["seq"].as_str(), next.committed[0].event.prev), (Some("6"), 5));
    assert_sound(&c, &s);
}

#[test]
fn pages_are_ordered_and_bounded() {
    let (_, c) = fresh("pages");
    let s = alice();
    for j in 0..7 {
        submit_save(&c, &s, &save(&format!("cmd_alice_draft_{j:02}"), "th_1", j, "x"));
    }
    let h = head(&c, &s, AT).unwrap();
    let mut cursor = s.cursor(&h.epoch, 0);
    let mut seen = Vec::new();
    loop {
        let p = page_limit(&c, &s, &cursor, 3);
        assert!(p.events.len() <= 3);
        assert_eq!(p.head, h);
        let Some(last) = p.events.last() else { break };
        seen.extend(p.events.iter().map(|e| e.seq));
        cursor = last.cursor.clone();
    }
    assert_eq!(seen, (1..=7).collect::<Vec<_>>());
}

fn page_limit(c: &Connection, s: &Scope, cursor: &str, limit: usize) -> Page {
    events_after(c, s, cursor, limit).unwrap().unwrap()
}

#[test]
fn purging_an_account_leaves_others_untouched() {
    let (_, c) = fresh("purge");
    let body = send("cmd_alice_send_01", "th_team", 0, "Shipping today");
    submit(&c, &alice(), &body, AT, |ctx| message_send(ctx, &body, "msg_team_1", &[bob()])).unwrap();
    let alice_cursor = head(&c, &alice(), AT).unwrap().cursor;
    let bob_before = all_events(&c, &bob());
    purge(&c, &alice()).unwrap();
    assert_eq!(count(&c, "SELECT count(*) FROM protocol_events WHERE account_id = 'acct_alice'"), 0);
    assert_eq!(count(&c, "SELECT count(*) FROM protocol_receipts WHERE account_id = 'acct_alice'"), 0);
    assert_eq!(page(&c, &alice(), &alice_cursor), Err(Resnapshot::CursorInvalid));
    assert_eq!(lookup(&c, &alice(), "cmd_alice_send_01").unwrap(), None);
    assert_eq!(all_events(&c, &bob()), bob_before);
    assert_sound(&c, &bob());
    // A purged Account starts again in a new epoch.
    assert_eq!(head(&c, &alice(), AT).unwrap().seq, 0);
    assert_sound(&c, &alice());
}

#[test]
fn scopes_take_only_protocol_ids() {
    assert!(Scope::new("srv_alpha", "acct_alice").is_ok());
    assert!(Scope::new("srv:alpha.1", "a").is_ok());
    for (s, a) in [("", "a"), ("s", ""), ("_s", "a"), ("s", "a b"), ("s", "a/b"), ("s", &"a".repeat(129))] {
        assert!(Scope::new(s, a).is_err(), "{s:?} {a:?}");
    }
}
