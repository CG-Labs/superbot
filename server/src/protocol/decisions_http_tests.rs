//! Q8 on the real router (ADR 0378): devices racing to decide one card over HTTP, the
//! closure every open stream gets at once, idempotent retries and lookups, the checks a
//! decision must pass, the fenced legacy routes, and isolation between Accounts (Q16).

use crate::acl::Visibility;
use crate::db::{Approval, Bot};
use crate::policy::{Action, Verdict};
use crate::protocol_log::Scope;
use crate::rbac::Role;
use crate::tests::{call, call_with, serve_app};
use crate::users_http_tests::{parse, signed_in};
use crate::AppState;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const V1: &str = "SuperBot-Protocol-Version: 1.0\r\n";

/// One open `GET /api/v1/events`, read record by record.
struct Stream {
    s: TcpStream,
    buf: Vec<u8>,
}

impl Stream {
    async fn resume(port: u16, auth: &str, cursor: &str) -> Stream {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(format!("GET /api/v1/events HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {auth}\r\n{V1}Last-Event-ID: {cursor}\r\n\r\n").as_bytes()).await.unwrap();
        let mut got = Vec::new();
        let end = loop {
            if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.expect("the stream's head").unwrap();
            assert!(n > 0, "closed before its head");
            got.extend_from_slice(&buf[..n]);
        };
        let head = String::from_utf8_lossy(&got[..end]).to_string();
        assert!(head.starts_with("HTTP/1.0 200") || head.starts_with("HTTP/1.1 200"), "{head}");
        Stream { s, buf: got[end + 4..].to_vec() }
    }

    /// The next record, skipping keep-alive comments.
    async fn next(&mut self) -> Value {
        loop {
            if let Some(i) = self.buf.windows(2).position(|w| w == b"\n\n") {
                let raw: Vec<u8> = self.buf.drain(..i + 2).collect();
                let text = String::from_utf8(raw).unwrap();
                let mut record = serde_json::Map::new();
                for line in text.lines().filter(|l| !l.is_empty() && !l.starts_with(':')) {
                    let (field, value) = line.split_once(": ").unwrap_or((line, ""));
                    let v = if field == "data" { serde_json::from_str(value).unwrap() } else { json!(value) };
                    record.insert(field.to_string(), v);
                }
                if record.is_empty() {
                    continue;
                }
                return Value::Object(record);
            }
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(5), self.s.read(&mut buf)).await.expect("a record").unwrap();
            assert!(n > 0, "the stream ended");
            self.buf.extend_from_slice(&buf[..n]);
        }
    }

    /// The next commit's changes, after any `caught_up`.
    async fn changes(&mut self) -> Vec<Value> {
        loop {
            let r = self.next().await;
            if r["event"] == "commit" {
                return r["data"]["changes"].as_array().unwrap().clone();
            }
        }
    }
}

/// A server, a person (`acct_ana`) signed in on three devices, and a Bot she owns.
struct World {
    port: u16,
    app: AppState,
    admin: String,
    devices: Vec<String>,
    bot: Bot,
}

async fn world() -> World {
    let (port, app, admin, _) = serve_app().await;
    app.db.create_user(Some("acct_ana"), Some("ana@example.com"), "Ana", Role::Member).unwrap();
    let mut devices = Vec::new();
    for _ in 0..3 {
        devices.push(signed_in(port, &admin, "acct_ana").await.unwrap());
    }
    let bot = app.db.create_bot_owned("Ops", "#fff", "waddle", "claude", None, true, "acct_ana", Visibility::Private);
    World { port, app, admin, devices, bot }
}

/// The Bot asks to push, and waits; returns its waiting hook and the open card.
async fn ask(w: &World, cmd: &'static str) -> (tokio::task::JoinHandle<Verdict>, Approval, Value) {
    let before = w.app.db.approvals(Some("pending"), None, 100).len();
    let task = tokio::spawn({
        let (app, bot) = (w.app.clone(), w.bot.clone());
        async move { app.check(&bot, "claude", "Bash", json!({ "command": cmd }), None, None).await }
    });
    for _ in 0..300 {
        let pending = w.app.db.approvals(Some("pending"), None, 100);
        if pending.len() > before {
            let a = pending.into_iter().find(|a| a.subject == cmd).unwrap();
            let card = snapshot(w.port, &w.devices[0]).await["cards"].as_array().unwrap().iter().find(|c| c["id"] == format!("card_{}", a.id)).cloned();
            if let Some(card) = card {
                return (task, a, card);
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no card");
}

async fn snapshot(port: u16, auth: &str) -> Value {
    let (code, _, body) = call_with(port, "GET", "/api/v1/snapshot", auth, V1, "").await;
    assert_eq!(code, 200, "{body}");
    parse(&body)
}

async fn post(port: u16, path: &str, auth: &str, body: &Value) -> (u16, Value) {
    let (code, _, b) = call_with(port, "POST", path, auth, V1, &body.to_string()).await;
    (code, parse(&b))
}

/// A fresh challenge for what `card` shows.
async fn challenge(port: u16, auth: &str, card: &Value) -> String {
    let (code, got) = post(port, &format!("/api/v1/cards/{}/challenges", card["id"].as_str().unwrap()), auth, &json!({ "protocolVersion": "1.0", "rev": card["rev"], "digest": card["digest"] })).await;
    assert_eq!(code, 201, "{got}");
    assert_eq!((&got["cardId"], &got["rev"], &got["digest"]), (&card["id"], &card["rev"], &card["digest"]));
    let token = got["challenge"].as_str().unwrap().to_string();
    assert!(token.starts_with("chl_") && token.len() == 68, "{token}");
    token
}

fn decide(command_id: &str, card: &Value, option: &str, challenge: &str) -> Value {
    json!({ "protocolVersion": "1.0", "commandId": command_id, "kind": "card.decide", "cardId": card["id"], "rev": card["rev"], "digest": card["digest"], "optionId": option, "challenge": challenge })
}

fn decided(app: &AppState, approval: &str) -> Vec<String> {
    app.db.audit_events(&crate::audit::Filter::default(), 500, false).into_iter().filter(|e| e.target_id.as_deref() == Some(approval) && e.action != "approval.requested" && e.action.starts_with("approval.")).map(|e| e.action).collect()
}

#[tokio::test]
async fn the_first_decision_from_any_device_wins_and_closes_every_window() {
    let w = world().await;
    let (hook, a, card) = ask(&w, "git push origin main").await;
    assert_eq!((card["state"].as_str(), card["rev"].as_str(), card["title"].as_str()), (Some("open"), Some("1"), Some("Ops asks to use Bash")));

    // Two windows watch the stream from their snapshot.
    let cursor = snapshot(w.port, &w.devices[1]).await["cursor"].as_str().unwrap().to_string();
    let mut watching = vec![Stream::resume(w.port, &w.devices[1], &cursor).await, Stream::resume(w.port, &w.devices[2], &cursor).await];

    // Every device reviews, then all decide at once: approve, deny, approve.
    let mut tokens = Vec::new();
    for d in &w.devices {
        tokens.push(challenge(w.port, d, &card).await);
    }
    let options = ["approve", "deny", "approve"];
    let bodies: Vec<Value> = (0..3).map(|i| decide(&format!("cmd_race_{i}"), &card, options[i], &tokens[i])).collect();
    let answers = futures_util::future::join_all((0..3).map(|i| post(w.port, "/api/v1/commands", &w.devices[i], &bodies[i]))).await;

    let winners: Vec<usize> = (0..3).filter(|i| answers[*i].0 == 200).collect();
    assert_eq!(winners.len(), 1, "{answers:?}");
    let win = winners[0];
    let (_, receipt) = &answers[win];
    assert_eq!((receipt["commandId"].as_str(), receipt["kind"].as_str(), receipt["state"].as_str()), (Some(format!("cmd_race_{win}").as_str()), Some("card.decide"), Some("committed")));
    assert_eq!(receipt["entity"], json!({ "kind": "card", "id": card["id"], "rev": "2" }));
    let decision_id = receipt["decisionId"].as_str().unwrap();
    let outcome = if options[win] == "approve" { "approved" } else { "denied" };
    let said = if outcome == "approved" { "Approved on another device." } else { "Denied on another device." };
    for i in (0..3).filter(|i| *i != win) {
        let (code, lost) = &answers[i];
        assert_eq!(*code, 409, "{lost}");
        assert_eq!((lost["code"].as_str(), lost["error"].as_str(), lost["commandId"].as_str()), (Some("already_resolved"), Some(said), Some(format!("cmd_race_{i}").as_str())));
        assert_eq!((lost["rev"].as_str(), lost["resolution"]["outcome"].as_str(), lost["resolution"]["decisionId"].as_str()), (Some("2"), Some(outcome), Some(decision_id)));
        assert_eq!((lost["resolution"]["optionId"].as_str(), lost["resolution"]["by"].as_str()), (Some(options[win]), Some("account")));
    }

    // The action ran (or was refused) exactly once, as the winner said.
    let verdict = hook.await.unwrap();
    assert_eq!(verdict.action, if outcome == "approved" { Action::Allow } else { Action::Deny });
    assert_eq!(w.app.db.approval(&a.id).unwrap().status, outcome);
    assert_eq!(decided(&w.app, &a.id), vec![format!("approval.{outcome}")]);

    // Every window closes the card right away.
    for s in &mut watching {
        let changes = s.changes().await;
        assert_eq!(changes.len(), 1);
        assert_eq!((changes[0]["kind"].as_str(), changes[0]["cardId"].as_str(), changes[0]["rev"].as_str()), (Some("card.closed"), card["id"].as_str(), Some("2")));
        assert_eq!(changes[0]["resolution"]["decisionId"].as_str(), Some(decision_id));
    }
    assert_eq!(snapshot(w.port, &w.devices[0]).await["cards"], json!([]));

    // A retry with the same command ID gets the same answer; nothing runs twice.
    for i in 0..3 {
        let again = post(w.port, "/api/v1/commands", &w.devices[i], &bodies[i]).await;
        assert_eq!(again, answers[i], "retry {i}");
    }
    assert_eq!(decided(&w.app, &a.id).len(), 1);
    // And lookup holds each answer.
    let (code, _, got) = call_with(w.port, "GET", &format!("/api/v1/commands/cmd_race_{win}"), &w.devices[0], V1, "").await;
    assert_eq!((code, parse(&got)["state"].as_str()), (200, Some("committed")));
    let lost = (0..3).find(|i| *i != win).unwrap();
    let (code, _, got) = call_with(w.port, "GET", &format!("/api/v1/commands/cmd_race_{lost}"), &w.devices[2], V1, "").await;
    let got = parse(&got);
    assert_eq!((code, got["state"].as_str(), got["rejection"]["code"].as_str()), (200, Some("rejected"), Some("already_resolved")));
    // The same command ID with another body is refused, and changes nothing.
    let other = decide(&format!("cmd_race_{win}"), &card, "deny", &tokens[win]);
    assert_eq!(post(w.port, "/api/v1/commands", &w.devices[win], &other).await.0, 409);
}

#[tokio::test]
async fn many_devices_racing_many_times_never_double_decide() {
    let w = world().await;
    for round in 0..4 {
        let (hook, a, card) = ask(&w, ["git push a", "git push b", "git push c", "git push d"][round]).await;
        let mut tokens = Vec::new();
        for d in &w.devices {
            tokens.push(challenge(w.port, d, &card).await);
        }
        let bodies: Vec<Value> = (0..3).map(|i| decide(&format!("cmd_r{round}_{i}"), &card, if i % 2 == 0 { "approve" } else { "deny" }, &tokens[i])).collect();
        let answers = futures_util::future::join_all((0..3).map(|i| post(w.port, "/api/v1/commands", &w.devices[i], &bodies[i]))).await;
        assert_eq!(answers.iter().filter(|a| a.0 == 200).count(), 1, "{answers:?}");
        assert_eq!(answers.iter().filter(|a| a.0 == 409 && a.1["code"] == "already_resolved").count(), 2, "{answers:?}");
        hook.await.unwrap();
        assert_eq!(decided(&w.app, &a.id).len(), 1);
    }
}

#[tokio::test]
async fn a_decision_must_name_what_it_reviewed_with_a_live_challenge_from_this_session() {
    let w = world().await;
    let (hook, a, card) = ask(&w, "git push origin main").await;
    let cmd = "/api/v1/commands";

    // A challenge for another revision or digest is stale.
    let path = format!("/api/v1/cards/{}/challenges", card["id"].as_str().unwrap());
    let (code, stale) = post(w.port, &path, &w.devices[0], &json!({ "protocolVersion": "1.0", "rev": "7", "digest": card["digest"] })).await;
    assert_eq!((code, stale["code"].as_str(), stale["rev"].as_str(), &stale["digest"]), (409, Some("stale_review"), Some("1"), &card["digest"]));
    assert_eq!(post(w.port, &path, &w.devices[0], &json!({ "protocolVersion": "1.0", "rev": "1" })).await.0, 400);
    assert_eq!(post(w.port, "/api/v1/cards/card_nope/challenges", &w.devices[0], &json!({ "protocolVersion": "1.0", "rev": "1", "digest": card["digest"] })).await.0, 404);

    // A decision on a digest it didn't review is stale, and kept as such.
    let token = challenge(w.port, &w.devices[0], &card).await;
    let mut wrong = decide("cmd_stale", &card, "approve", &token);
    wrong["digest"] = json!(format!("sha256:{}", "0".repeat(64)));
    let (code, got) = post(w.port, cmd, &w.devices[0], &wrong).await;
    assert_eq!((code, got["code"].as_str(), got["commandId"].as_str()), (409, Some("stale_review"), Some("cmd_stale")));

    // A challenge belongs to the session that got it.
    let (code, got) = post(w.port, cmd, &w.devices[1], &decide("cmd_thief", &card, "approve", &token)).await;
    assert_eq!((code, got["code"].as_str()), (409, Some("challenge_invalid")));
    // An unknown challenge is no better.
    let (code, got) = post(w.port, cmd, &w.devices[0], &decide("cmd_made_up", &card, "approve", "chl_made_up")).await;
    assert_eq!((code, got["code"].as_str()), (409, Some("challenge_invalid")));
    // An unknown option, or a body off the contract, decides nothing and keeps nothing.
    let (code, got) = post(w.port, cmd, &w.devices[0], &decide("cmd_option", &card, "maybe", &token)).await;
    assert_eq!((code, got["code"].as_str()), (422, Some("invalid_target")));
    let mut extra = decide("cmd_extra", &card, "approve", &token);
    extra["note"] = json!("hi");
    assert_eq!(post(w.port, cmd, &w.devices[0], &extra).await.0, 400);
    let mut old = decide("cmd_old_version", &card, "approve", &token);
    old["protocolVersion"] = json!("0.9");
    assert_eq!(post(w.port, cmd, &w.devices[0], &old).await.0, 400);

    // Only a signed-in person's session may review or decide: not the break-glass
    // password, an API key, a Bot or a read-only person.
    let (code, k) = call(w.port, "POST", "/api/me/api-keys", &w.devices[0], &json!({ "label": "CLI" }).to_string()).await;
    assert_eq!(code, 201, "{k}");
    let key = format!("Bearer {}", parse(&k)["key"].as_str().unwrap());
    assert_eq!(post(w.port, &path, &key, &json!({ "protocolVersion": "1.0", "rev": "1", "digest": card["digest"] })).await.0, 403);
    assert_eq!(post(w.port, cmd, &key, &decide("cmd_api_key", &card, "approve", &token)).await.0, 403);
    assert_eq!(post(w.port, &path, &w.admin, &json!({ "protocolVersion": "1.0", "rev": "1", "digest": card["digest"] })).await.0, 403);
    assert_eq!(post(w.port, cmd, &w.admin, &decide("cmd_admin", &card, "approve", &token)).await.0, 403);
    w.app.db.create_user(Some("acct_reader"), Some("reader@example.com"), "Reader", Role::Readonly).unwrap();
    let reader = signed_in(w.port, &w.admin, "acct_reader").await.unwrap();
    assert_eq!(post(w.port, cmd, &reader, &decide("cmd_reader", &card, "approve", &token)).await.0, 403);

    // Nothing above decided anything: the hook still waits and the card is open.
    assert!(!hook.is_finished());
    assert_eq!(w.app.db.approval(&a.id).unwrap().status, "pending");
    assert!(decided(&w.app, &a.id).is_empty());

    // The rightful challenge still works, once.
    let (code, got) = post(w.port, cmd, &w.devices[0], &decide("cmd_decide_ok", &card, "deny", &token)).await;
    assert_eq!(code, 200, "{got}");
    assert_eq!(hook.await.unwrap().action, Action::Deny);
    let (code, got) = post(w.port, cmd, &w.devices[0], &decide("cmd_reuse", &card, "approve", &token)).await;
    assert_eq!((code, got["code"].as_str(), got["error"].as_str()), (409, Some("already_resolved"), Some("Denied on another device.")));
}

#[tokio::test]
async fn a_challenge_is_bound_to_one_card() {
    let w = world().await;
    let (_first, _, card) = ask(&w, "git push origin main").await;
    let (_second, _, other) = ask(&w, "git push origin other").await;
    let token = challenge(w.port, &w.devices[0], &card).await;
    let (code, got) = post(w.port, "/api/v1/commands", &w.devices[0], &decide("cmd_other", &other, "approve", &token)).await;
    assert_eq!((code, got["code"].as_str()), (409, Some("challenge_invalid")));
    let (code, _) = post(w.port, "/api/v1/commands", &w.devices[0], &decide("cmd_this", &card, "approve", &token)).await;
    assert_eq!(code, 200);
}

#[tokio::test]
async fn legacy_routes_close_the_card_and_cannot_bypass_protocol_checks() {
    let w = world().await;
    let (hook, a, card) = ask(&w, "git push origin main").await;
    let cursor = snapshot(w.port, &w.devices[1]).await["cursor"].as_str().unwrap().to_string();
    let mut s = Stream::resume(w.port, &w.devices[1], &cursor).await;
    let legacy = format!("/api/approvals/{}/approve", a.id);

    // A Window Client (it names a Protocol Version) must use card.decide.
    for v in [V1, "SuperBot-Protocol-Version: 0.9\r\n", "SuperBot-Protocol-Version: nope\r\n"] {
        let (code, _, body) = call_with(w.port, "POST", &legacy, &w.devices[0], v, "{}").await;
        assert_eq!(code, 403, "{v}: {body}");
    }
    assert_eq!(w.app.db.approval(&a.id).unwrap().status, "pending");
    let fenced = w.app.db.audit_events(&crate::audit::Filter::default(), 100, false);
    assert!(fenced.iter().any(|e| e.action == "access.denied" && e.details["reason"] == "protocol_v1_client"));

    // A legacy client still decides, through the same card: it closes everywhere.
    let (code, body) = call(w.port, "POST", &legacy, &w.devices[0], "{}").await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(hook.await.unwrap().action, Action::Allow);
    let changes = s.changes().await;
    assert_eq!((changes[0]["kind"].as_str(), changes[0]["resolution"]["outcome"].as_str(), changes[0]["resolution"]["by"].as_str()), (Some("card.closed"), Some("approved"), Some("account")));

    // A device that reviewed before then loses cleanly.
    let (code, got) = post(w.port, "/api/v1/commands", &w.devices[2], &decide("cmd_late", &card, "deny", "chl_whatever")).await;
    assert_eq!((code, got["code"].as_str(), got["error"].as_str()), (409, Some("already_resolved"), Some("Approved on another device.")));
    // And so does a second legacy decision.
    let deny = format!("/api/approvals/{}/deny", a.id);
    assert_eq!(call(w.port, "POST", &deny, &w.devices[0], "{}").await.0, 409);
    assert_eq!(decided(&w.app, &a.id), vec!["approval.approved".to_string()]);
}

#[tokio::test]
async fn a_legacy_decision_racing_card_decide_has_one_winner() {
    let w = world().await;
    for round in 0..4 {
        let (hook, a, card) = ask(&w, ["git push w", "git push x", "git push y", "git push z"][round]).await;
        let token = challenge(w.port, &w.devices[0], &card).await;
        let body = decide(&format!("cmd_mixed_{round}"), &card, "approve", &token);
        let legacy = format!("/api/approvals/{}/deny", a.id);
        let (v1, old) = tokio::join!(post(w.port, "/api/v1/commands", &w.devices[0], &body), call(w.port, "POST", &legacy, &w.devices[1], "{}"));
        assert!((v1.0 == 200) ^ (old.0 == 200), "{v1:?} {old:?}");
        let status = w.app.db.approval(&a.id).unwrap().status;
        assert_eq!(hook.await.unwrap().action == Action::Allow, status == "approved");
        assert_eq!(decided(&w.app, &a.id).len(), 1);
        if v1.0 != 200 {
            assert_eq!((v1.0, v1.1["code"].as_str()), (409, Some("already_resolved")));
        }
    }
}

#[tokio::test]
async fn a_timeout_or_a_stop_closes_the_card_in_every_window() {
    let w = world().await;
    let (hook, a, card) = ask(&w, "git push origin main").await;
    let cursor = snapshot(w.port, &w.devices[0]).await["cursor"].as_str().unwrap().to_string();
    let mut s = Stream::resume(w.port, &w.devices[0], &cursor).await;
    w.app.stop(&w.bot.id);
    assert_eq!(hook.await.unwrap().action, Action::Deny);
    let changes = s.changes().await;
    assert_eq!((changes[0]["kind"].as_str(), changes[0]["cardId"].as_str(), changes[0]["resolution"]["outcome"].as_str()), (Some("card.closed"), card["id"].as_str(), Some("cancelled")));
    assert_eq!(w.app.db.approval(&a.id).unwrap().status, "cancelled");
    let token = "chl_x";
    let (code, got) = post(w.port, "/api/v1/commands", &w.devices[1], &decide("cmd_after_stop", &card, "approve", token)).await;
    assert_eq!((code, got["error"].as_str()), (409, Some("This approval was cancelled.")));
}

#[tokio::test]
async fn another_account_never_sees_or_decides_the_card() {
    let w = world().await;
    let (hook, a, card) = ask(&w, "git push origin main").await;
    w.app.db.create_user(Some("acct_bo"), Some("bo@example.com"), "Bo", Role::Member).unwrap();
    let bo = signed_in(w.port, &w.admin, "acct_bo").await.unwrap();
    assert_eq!(snapshot(w.port, &bo).await["cards"], json!([]));
    let path = format!("/api/v1/cards/{}/challenges", card["id"].as_str().unwrap());
    let (code, got) = post(w.port, &path, &bo, &json!({ "protocolVersion": "1.0", "rev": "1", "digest": card["digest"] })).await;
    assert_eq!((code, got["code"].as_str()), (404, Some("not_found")));
    // Even with Ana's challenge, Bo's partition has no such card.
    let token = challenge(w.port, &w.devices[0], &card).await;
    let (code, got) = post(w.port, "/api/v1/commands", &bo, &decide("cmd_from_bo", &card, "approve", &token)).await;
    assert_eq!((code, got["code"].as_str()), (422, Some("invalid_target")));
    assert!(!hook.is_finished());

    // Ana decides; Bo can't look her command up, and his stream never hears of it.
    let bo_cursor = snapshot(w.port, &bo).await["cursor"].as_str().unwrap().to_string();
    let (code, _) = post(w.port, "/api/v1/commands", &w.devices[0], &decide("cmd_from_ana", &card, "approve", &token)).await;
    assert_eq!(code, 200);
    hook.await.unwrap();
    let (code, _, got) = call_with(w.port, "GET", "/api/v1/commands/cmd_from_ana", &bo, V1, "").await;
    assert_eq!((code, parse(&got)["code"].as_str()), (404, Some("not_found")));
    // The same command ID is Bo's own to use: a separate partition.
    let (code, got) = post(w.port, "/api/v1/commands", &bo, &decide("cmd_from_ana", &card, "approve", &token)).await;
    assert_eq!((code, got["code"].as_str()), (422, Some("invalid_target")));
    let after = snapshot(w.port, &bo).await;
    assert_eq!(after["cursor"], json!(bo_cursor), "nothing reached Bo's log");
    assert_eq!(decided(&w.app, &a.id).len(), 1);
    let ana = Scope::new(w.app.protocol.server_id(&w.app.db), "acct_ana").unwrap();
    assert_ne!(ana.account_id, "acct_bo");
}

#[tokio::test]
async fn the_other_command_kinds_still_wait_for_their_slices() {
    let w = world().await;
    let body = json!({ "protocolVersion": "1.0", "commandId": "cmd_draft", "kind": "draft.save", "threadId": "th_1", "baseRev": "1", "text": "hi" });
    assert_eq!(post(w.port, "/api/v1/commands", &w.devices[0], &body).await.0, 501);
    let (code, _) = post(w.port, "/api/v1/commands", &w.devices[0], &json!({ "kind": "nope" })).await;
    assert_eq!(code, 400);
    let (code, _, got) = call_with(w.port, "GET", "/api/v1/commands/cmd_never", &w.devices[0], V1, "").await;
    assert_eq!((code, parse(&got)["code"].as_str()), (404, Some("not_found")));
}
