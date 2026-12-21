//! Cards and their arbitration without HTTP: the digest, the card an Approval opens, every
//! closing path racing for it, the database's refusal to reopen a card, and the sweep.

use super::*;
use crate::approvals::DecideError;
use crate::audit::Actor;
use crate::acl::Visibility;
use crate::rbac::Role;
use crate::runner::App;
use std::sync::Arc;

const M4: &str = include_str!("../../../../protocol/v1/fixtures/m4-first-decision-wins.json");

fn user() -> Who {
    Who { actor: Actor::operator(), source: crate::audit::Source { ip: Some("192.0.2.9".into()), user_agent: None } }
}

/// A test server with a person, `acct_ana`, owning a Bot.
fn setup() -> (Arc<App>, Bot, Scope) {
    let app = crate::runner::test_app();
    app.db.create_user(Some("acct_ana"), Some("ana@example.com"), "Ana", Role::Member).unwrap();
    let bot = app.db.create_bot_owned("Ops", "#fff", "waddle", "claude", None, true, "acct_ana", Visibility::Private);
    let scope = Scope::new(app.protocol.server_id(&app.db), "acct_ana").unwrap();
    (app, bot, scope)
}

fn ask(app: &App, bot: &Bot) -> (Approval, Card) {
    let a = app.db.add_approval(&bot.id, "claude", "Bash", "shell", "git push origin main", &json!({}), "git_push", "Pushes to a git remote", db::now() + 60_000);
    let card = open(app, &a, bot).expect("a card");
    (a, card)
}

fn stored(app: &App, scope: &Scope, id: &str) -> Card {
    app.db.with_conn(|c| card(c, scope, id)).unwrap().unwrap()
}

fn changes(app: &App, scope: &Scope) -> Vec<Value> {
    let head = app.db.with_conn(|c| log::head(c, scope, db::now())).unwrap();
    let page = app.db.with_conn(|c| log::events_after(c, scope, &scope.cursor(&head.epoch, 0), 1_000)).unwrap().unwrap();
    page.events.into_iter().flat_map(|e| e.changes).collect()
}

/// Every card of M4 carries the digest of exactly what it shows.
#[test]
fn digests_match_the_m4_fixture() {
    let m4: Value = serde_json::from_str(M4).unwrap();
    let mut seen = 0;
    let mut check = |c: &Value| {
        let (Some(id), Some(kind), Some(rev), Some(title)) = (c["id"].as_str(), c["kind"].as_str(), c["rev"].as_str(), c["title"].as_str()) else { return };
        let want = c["digest"].as_str().unwrap();
        assert_eq!(digest(id, kind, rev.parse().unwrap(), title, &c["terms"], &c["options"]), want, "{c}");
        seen += 1;
    };
    fn walk(v: &Value, f: &mut dyn FnMut(&Value)) {
        match v {
            Value::Object(o) => {
                if o.contains_key("digest") && o.contains_key("terms") {
                    f(v);
                }
                o.values().for_each(|x| walk(x, f));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, f)),
            _ => {}
        }
    }
    walk(&m4, &mut check);
    assert!(seen >= 2, "M4 shows cards");
}

#[test]
fn an_approval_opens_a_card_in_its_requesters_partition() {
    let (app, bot, scope) = setup();
    let (a, card) = ask(&app, &bot);
    assert_eq!(card.id, format!("card_{}", a.id));
    let j = card.json();
    assert_eq!((j["kind"].as_str(), j["state"].as_str(), j["rev"].as_str(), j["botId"].as_str()), (Some("approval"), Some("open"), Some("1"), Some(bot.id.as_str())));
    assert_eq!(j["title"], "Ops asks to use Bash");
    assert_eq!(j["terms"][2], json!({ "label": "Action", "value": "git push origin main" }));
    assert_eq!(j["digest"], digest(&card.id, "approval", 1, &card.title, &card.terms, &card.options));
    assert_eq!(stored(&app, &scope, &card.id), card);
    assert_eq!(changes(&app, &scope), vec![json!({ "kind": "card.upserted", "card": j })]);
    let snapshot = app.db.with_conn(|c| open_cards(c, &scope)).unwrap();
    assert_eq!(snapshot, vec![j]);

    // Another Account's partition never finds it.
    app.db.create_user(Some("acct_bo"), Some("bo@example.com"), "Bo", Role::Member).unwrap();
    let bo = Scope::new(app.protocol.server_id(&app.db), "acct_bo").unwrap();
    assert!(app.db.with_conn(|c| super::card(c, &bo, &card.id)).unwrap().is_none());
    assert!(app.db.with_conn(|c| open_cards(c, &bo)).unwrap().is_empty());
}

#[test]
fn a_bot_without_a_person_owner_opens_no_card() {
    let app = crate::runner::test_app();
    let bot = app.db.create_bot("A", "#fff", "waddle", "claude", None, true);
    let a = app.db.add_approval(&bot.id, "claude", "Bash", "shell", "git push", &json!({}), "git_push", "Pushes", db::now() + 60_000);
    assert!(open(&app, &a, &bot).is_none());
    // Closing still works without a card.
    assert_eq!(app.decide(&a.id, true, None, None, &user()).unwrap().status, "approved");
}

#[test]
fn a_legacy_decision_closes_the_card_and_a_second_one_loses() {
    let (app, bot, scope) = setup();
    let (a, card) = ask(&app, &bot);
    let done = app.decide(&a.id, false, None, Some("not now"), &user()).unwrap();
    assert_eq!(done.status, "denied");
    let closed = stored(&app, &scope, &card.id);
    assert_eq!((closed.open, closed.rev), (false, 2));
    let r = closed.resolution.clone().unwrap();
    assert_eq!((r["outcome"].as_str(), r["optionId"].as_str(), r["by"].as_str()), (Some("denied"), Some("deny"), Some("account")));
    assert!(r["decisionId"].as_str().unwrap().starts_with("dec_"));
    let all = changes(&app, &scope);
    assert_eq!(all.last().unwrap(), &json!({ "kind": "card.closed", "cardId": card.id, "rev": "2", "resolution": r }));

    assert!(matches!(app.decide(&a.id, true, None, None, &user()), Err(DecideError::Closed(s)) if s == "denied"));
    assert_eq!(changes(&app, &scope).len(), all.len(), "a losing decision commits nothing");
    let audit = app.db.audit_events(&crate::audit::Filter::default(), 100, false);
    assert_eq!(audit.iter().filter(|e| e.action.starts_with("approval.") && e.action != "approval.requested").count(), 1);
}

/// Many closings race for one card from many threads; exactly one wins, and the card, the
/// Approval and the audit trail agree on it.
#[test]
fn racing_closings_have_one_winner() {
    let (app, bot, scope) = setup();
    let (a, card) = ask(&app, &bot);
    let statuses = ["approved", "denied", "expired", "cancelled"];
    let wins: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..16)
            .map(|i| {
                let (app, id) = (&app, &a.id);
                s.spawn(move || close(app, id, &Closing { status: statuses[i % 4], scope: None, note: None, rule: None, extra: json!({}) }, &user()))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let won: Vec<_> = wins.iter().filter_map(|w| w.as_ref().ok()).collect();
    assert_eq!(won.len(), 1, "{:?}", wins.iter().map(|w| w.as_ref().map(|a| &a.status)).collect::<Vec<_>>());
    let status = won[0].status.clone();
    for w in &wins {
        if let Err(e) = w {
            assert_eq!(e, &Lost::Closed(status.clone()));
        }
    }
    let closed = stored(&app, &scope, &card.id);
    assert_eq!(status_of(closed.resolution.as_ref()), status);
    assert_eq!(changes(&app, &scope).iter().filter(|c| c["kind"] == "card.closed").count(), 1);
    let audit = app.db.audit_events(&crate::audit::Filter::default(), 100, false);
    assert_eq!(audit.iter().filter(|e| e.action == format!("approval.{status}")).count(), 1);
}

#[test]
fn the_database_never_reopens_or_rewrites_a_card() {
    let (app, bot, scope) = setup();
    let (a, card) = ask(&app, &bot);
    // An open card steps exactly one revision at a time and keeps its identity.
    let skip = app.db.with_conn(|c| c.execute("UPDATE protocol_cards SET rev = rev + 2 WHERE card_id = ?1", [&card.id]));
    assert!(skip.is_err());
    let rename = app.db.with_conn(|c| c.execute("UPDATE protocol_cards SET approval_id = 'other', rev = rev + 1 WHERE card_id = ?1", [&card.id]));
    assert!(rename.is_err());
    app.decide(&a.id, true, None, None, &user()).unwrap();
    let reopen = app.db.with_conn(|c| c.execute("UPDATE protocol_cards SET state = 'open', resolution = NULL, rev = rev + 1 WHERE card_id = ?1", [&card.id]));
    assert!(reopen.is_err());
    assert!(!stored(&app, &scope, &card.id).open);
}

#[test]
fn timeouts_stops_and_restarts_close_the_card_for_every_window() {
    let (app, bot, scope) = setup();
    let (a, card) = ask(&app, &bot);
    app.settle(&a.id, "expired", &Who::system("approvals"), Some("No answer"));
    let r = stored(&app, &scope, &card.id).resolution.unwrap();
    assert_eq!((r["outcome"].as_str(), r["by"].as_str(), r.get("optionId")), (Some("expired"), Some("timeout"), None));

    let (b, card) = ask(&app, &bot);
    app.cancel_approvals(&bot.id, "Stopped");
    assert_eq!(app.db.approval(&b.id).unwrap().status, "cancelled");
    let r = stored(&app, &scope, &card.id).resolution.unwrap();
    assert_eq!((r["outcome"].as_str(), r["by"].as_str()), (Some("cancelled"), Some("server")));

    // A restart: the Approval closed while botd was down; the sweep closes its card.
    let (c, card) = ask(&app, &bot);
    app.db.with_conn(|conn| conn.execute("UPDATE approvals SET status = 'expired' WHERE id = ?1", [&c.id])).unwrap();
    app.expire_stale_approvals();
    let r = stored(&app, &scope, &card.id).resolution.unwrap();
    assert_eq!((r["outcome"].as_str(), r["by"].as_str()), (Some("expired"), Some("timeout")));
    assert!(app.db.with_conn(|c| open_cards(c, &scope)).unwrap().is_empty());
}

#[test]
fn a_remembered_decision_that_loses_saves_no_rule() {
    let (app, bot, _) = setup();
    let (a, _) = ask(&app, &bot);
    app.settle(&a.id, "expired", &Who::system("approvals"), None);
    assert!(matches!(app.decide(&a.id, true, Some(crate::approvals::Remember::Bot), None, &user()), Err(DecideError::Closed(s)) if s == "expired"));
    assert!(app.db.rules(Some(&bot.id)).is_empty());

    let (b, _) = ask(&app, &bot);
    app.decide(&b.id, true, Some(crate::approvals::Remember::Bot), None, &user()).unwrap();
    assert_eq!(app.db.rules(Some(&bot.id)).len(), 1);
    let audit = app.db.audit_events(&crate::audit::Filter::default(), 100, false);
    assert_eq!(audit[0].action, "rule.added");
    assert_eq!(audit[1].action, "approval.approved");
}

#[test]
fn an_approval_closed_before_its_card_opens_gets_no_card() {
    let (app, bot, scope) = setup();
    let a = app.db.add_approval(&bot.id, "claude", "Bash", "shell", "git push", &json!({}), "git_push", "Pushes", db::now() + 60_000);
    app.settle(&a.id, "cancelled", &Who::system("approvals"), Some("Stopped"));
    assert!(open(&app, &a, &bot).is_none());
    assert!(app.db.with_conn(|c| open_cards(c, &scope)).unwrap().is_empty());
    assert!(changes(&app, &scope).is_empty());
}

/// An Approval kept in its owner's region (ADR 0228) never copies its text into botd's
/// main database: no card, and it is decided as before.
#[test]
fn a_regional_approval_gets_no_card() {
    let (app, bot, scope) = setup();
    let lon = crate::db::temp_path("lon");
    std::fs::create_dir_all(&lon).unwrap();
    app.db.attach_chat_stores(&[("gb-lon".to_string(), lon)], &[], None).unwrap();
    app.db.pin_residency(crate::db::PinOn::User, "acct_ana", "gb-lon", "DPA-1", None).unwrap();
    let a = app.db.add_approval(&bot.id, "claude", "Bash", "shell", "cat contract.txt", &json!({}), "git_push", "Reads", db::now() + 60_000);
    assert_eq!(app.db.place_of("approvals", &a.id), Some(Some("gb-lon".into())));
    assert!(open(&app, &a, &bot).is_none());
    assert!(changes(&app, &scope).is_empty());
    let n: i64 = app.db.with_conn(|c| c.query_row("SELECT COUNT(*) FROM protocol_cards", [], |r| r.get(0))).unwrap();
    assert_eq!(n, 0);
    assert_eq!(app.decide(&a.id, true, None, None, &user()).unwrap().status, "approved");
}

#[test]
fn erasing_a_person_deletes_their_cards_and_log() {
    let (app, bot, scope) = setup();
    let (a, _) = ask(&app, &bot);
    app.decide(&a.id, false, None, None, &user()).unwrap();
    ask(&app, &bot);
    app.db.create_user(Some("acct_bo"), Some("bo@example.com"), "Bo", Role::Member).unwrap();
    let theirs = app.db.create_bot_owned("Bo's", "#fff", "waddle", "claude", None, false, "acct_bo", Visibility::Private);
    ask(&app, &theirs);
    let count = |table: &str, account: &str| -> i64 { app.db.with_conn(|c| c.query_row(&format!("SELECT COUNT(*) FROM {table} WHERE account_id = ?1"), [account], |r| r.get(0))).unwrap() };
    assert_eq!(count("protocol_cards", "acct_ana"), 2);
    app.db.erase_user("acct_ana", "erased-1", None, std::slice::from_ref(&bot.id)).unwrap_or_else(|e| panic!("{e:?}"));
    for t in ["protocol_cards", "protocol_events", "protocol_partitions", "protocol_epochs", "protocol_receipts", "protocol_challenges"] {
        assert_eq!(count(t, "acct_ana"), 0, "{t}");
    }
    assert_eq!(count("protocol_cards", "acct_bo"), 1, "nobody else's");
    let _ = scope;
}
