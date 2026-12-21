//! Read Markers (ADR 0377) on the real router: `read.advance` through `POST /api/v1/commands`,
//! receipts and lookup, forward-only across devices however late or concurrent a read is,
//! snapshots and streams that agree, who may send, accounts that never leak into each other,
//! and the M3 trace.

use super::read;
use super::replay_http_tests::{AT, Names, Stream, V1, caught_up, fill, head, header, last_event_id, person, scope_of, snapshot};
use crate::AppState;
use crate::protocol_log::{self as log, Scope};
use crate::tests::{call_with, serve_app};
use crate::users_http_tests::{parse, signed_in, user_with};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

const M3: &str = include_str!("../../../protocol/v1/fixtures/m3-read-markers-forward-only.json");

fn message(id: &str, thread: &str, bot: &str, role: &str, author: Option<&str>) -> Value {
    let mut m = json!({ "id": id, "threadId": thread, "botId": bot, "seq": "0", "rev": "1", "role": role, "state": "final", "text": id, "createdAt": AT });
    if let Some(a) = author {
        m["authorId"] = json!(a);
    }
    m
}

/// Commits `message` to each scope at its own next sequence with the counts it moves, as R7
/// will commit a message: one transaction, `message.created` then `unread.updated`.
fn post(app: &AppState, at: i64, to: &[&Scope], message: &Value) -> Vec<log::Committed> {
    let to: Vec<Scope> = to.iter().map(|s| (*s).clone()).collect();
    app.db
        .with_conn(|c| {
            log::append(c, at, |c| {
                to.iter()
                    .map(|s| {
                        let mut m = message.clone();
                        m["seq"] = json!(log::next_seq(c, s, at)?.to_string());
                        let mut changes = vec![json!({ "kind": "message.created", "message": m })];
                        changes.extend(read::index(c, s, &m)?);
                        Ok(log::Append { scope: s.clone(), changes })
                    })
                    .collect()
            })
        })
        .unwrap()
}

/// A Bot's reply in `thread` to `s`, at the returned sequence.
fn reply(app: &AppState, s: &Scope, id: &str, thread: &str) -> u64 {
    post(app, AT, &[s], &message(id, thread, "bot_news", "bot", None))[0].event.seq
}

fn read_body(command_id: &str, thread: &str, message: &str, seq: u64) -> String {
    json!({ "protocolVersion": "1.0", "commandId": command_id, "kind": "read.advance", "threadId": thread, "messageId": message, "seq": seq.to_string() }).to_string()
}

async fn command(port: u16, auth: &str, body: &str) -> (u16, Value) {
    let (code, head, res) = call_with(port, "POST", "/api/v1/commands", auth, V1, body).await;
    assert_eq!(header(&head, "cache-control"), Some("no-store"), "{head}");
    (code, parse(&res))
}

async fn read(port: u16, auth: &str, command_id: &str, thread: &str, message: &str, seq: u64) -> (u16, Value) {
    command(port, auth, &read_body(command_id, thread, message, seq)).await
}

async fn lookup(port: u16, auth: &str, command_id: &str) -> (u16, Value) {
    let (code, head, res) = call_with(port, "GET", &format!("/api/v1/commands/{command_id}"), auth, V1, "").await;
    assert_eq!(header(&head, "cache-control"), Some("no-store"), "{head}");
    (code, parse(&res))
}

fn not_found() -> Value {
    json!({ "code": "not_found", "error": "No such command." })
}

fn seq_of(receipt: &Value) -> u64 {
    receipt["seq"].as_str().unwrap().parse().unwrap()
}

/// Markers and counts as a window's mirror holds them.
#[derive(Clone, Debug, Default, PartialEq)]
struct Mirror {
    markers: BTreeMap<String, Value>,
    unread: Value,
}

impl Mirror {
    fn of(snapshot: &Value) -> Mirror {
        let markers = snapshot["readMarkers"].as_array().unwrap().iter().map(|m| (m["threadId"].as_str().unwrap().to_string(), m.clone())).collect();
        Mirror { markers, unread: snapshot["unread"].clone() }
    }

    /// Applies a commit's changes, as a client's reducer does.
    fn apply(&mut self, record: &Value) {
        assert_eq!(record["event"], "commit", "{record}");
        for ch in record["data"]["changes"].as_array().unwrap() {
            match ch["kind"].as_str().unwrap() {
                "read.advanced" => {
                    let m = &ch["marker"];
                    let thread = m["threadId"].as_str().unwrap().to_string();
                    let seq = |v: &Value| v["seq"].as_str().unwrap().parse::<u64>().unwrap();
                    if let Some(old) = self.markers.get(&thread) {
                        assert!(seq(m) > seq(old), "the stream moved {thread} from {old} back to {m}");
                    }
                    self.markers.insert(thread, m.clone());
                }
                "unread.updated" => self.unread = ch["unread"].clone(),
                _ => {}
            }
        }
    }
}

// ---- Forward only, across devices ----

#[tokio::test]
async fn a_stale_read_from_another_device_is_a_no_op_and_every_window_agrees() {
    let (port, app, admin, _) = serve_app().await;
    let phone = person(port, &app, &admin, "acct_alice").await;
    let mac = signed_in(port, &admin, "acct_alice").await.unwrap();
    let s = scope_of(&app, "acct_alice");
    let m1 = reply(&app, &s, "msg_1", "th_1");
    let m2 = reply(&app, &s, "msg_2", "th_1");
    let m3 = reply(&app, &s, "msg_3", "th_1");
    let before = snapshot(port, &mac).await;
    assert_eq!(before["unread"], json!({ "total": 3, "threads": [{ "threadId": "th_1", "count": 3 }], "bots": [{ "botId": "bot_news", "count": 3 }] }));
    assert_eq!(before["readMarkers"], json!([]));
    let cursor = before["cursor"].as_str().unwrap();
    let mut on_phone = Stream::resume(port, &phone, cursor).await;
    let mut on_mac = Stream::resume(port, &mac, cursor).await;
    let h = head(&app, &s);
    for st in [&mut on_phone, &mut on_mac] {
        assert_eq!(st.next().await, Some(caught_up(&h.epoch, m3)));
    }

    // The phone reads everything; the Mac, offline, sends its older reads late.
    let (code, read_all) = read(port, &phone, "cmd_phone_0001", "th_1", "msg_3", m3).await;
    assert_eq!((code, read_all["noop"].clone()), (200, Value::Null), "{read_all}");
    assert_eq!(read_all, json!({ "commandId": "cmd_phone_0001", "kind": "read.advance", "state": "committed", "epoch": h.epoch, "seq": (m3 + 1).to_string() }));
    for (id, msg, seq) in [("cmd_mac_00001", "msg_1", m1), ("cmd_mac_00002", "msg_2", m2), ("cmd_mac_00003", "msg_3", m3)] {
        let (code, late) = read(port, &mac, id, "th_1", msg, seq).await;
        assert_eq!((code, late), (200, json!({ "commandId": id, "kind": "read.advance", "state": "committed", "epoch": h.epoch, "seq": (m3 + 1).to_string(), "noop": true })), "{id}");
    }

    // Both windows get the one commit, and nothing for the no-ops.
    let want = json!({
        "event": "commit",
        "id": s.cursor(&h.epoch, m3 + 1),
        "data": { "epoch": h.epoch, "seq": (m3 + 1).to_string(), "prev": m3.to_string(), "commandId": "cmd_phone_0001", "changes": [
            { "kind": "read.advanced", "marker": { "threadId": "th_1", "seq": m3.to_string(), "messageId": "msg_3" } },
            { "kind": "unread.updated", "unread": { "total": 0, "threads": [], "bots": [] } },
        ] },
    });
    for st in [&mut on_phone, &mut on_mac] {
        let mut got = st.next().await.unwrap();
        assert!(got["data"]["at"].as_i64().is_some());
        got["data"].as_object_mut().unwrap().remove("at");
        assert_eq!(got, want);
        st.quiet().await;
    }
    let (a, b) = (snapshot(port, &phone).await, snapshot(port, &mac).await);
    assert_eq!(Mirror::of(&a), Mirror::of(&b));
    assert_eq!(a["readMarkers"], json!([{ "threadId": "th_1", "seq": m3.to_string(), "messageId": "msg_3" }]));
    assert_eq!(a["unread"]["total"], 0);

    // A lost response: the retry and the lookup, from either device, answer the same.
    assert_eq!(read(port, &phone, "cmd_phone_0001", "th_1", "msg_3", m3).await, (200, read_all.clone()));
    assert_eq!(lookup(port, &mac, "cmd_phone_0001").await, (200, read_all));
    let (code, reused) = read(port, &phone, "cmd_phone_0001", "th_1", "msg_1", m1).await;
    assert_eq!((code, reused["code"].as_str()), (409, Some("command_id_reused")));
    assert!(log::verify(&app.db.conn_for_tests(), &s).unwrap().is_empty());
}

#[tokio::test]
async fn concurrent_devices_never_move_a_marker_back() {
    const DEVICES: usize = 4;
    const MESSAGES: usize = 12;
    let (port, app, admin, _) = serve_app().await;
    let first = person(port, &app, &admin, "acct_alice").await;
    let mut devices = vec![first];
    for _ in 1..DEVICES {
        devices.push(signed_in(port, &admin, "acct_alice").await.unwrap());
    }
    let s = scope_of(&app, "acct_alice");
    let seqs: Vec<u64> = (0..MESSAGES).map(|i| reply(&app, &s, &format!("msg_{i:02}"), "th_1")).collect();
    let start = snapshot(port, &devices[0]).await;
    let tasks: Vec<_> = devices
        .iter()
        .enumerate()
        .map(|(d, auth)| {
            let (auth, seqs) = (auth.clone(), seqs.clone());
            tokio::spawn(async move {
                let mut out = Vec::new();
                for k in 0..MESSAGES {
                    let i = (k * (d + 3) + d) % MESSAGES;
                    let i = if d % 2 == 0 { i } else { MESSAGES - 1 - i };
                    let (code, receipt) = read(port, &auth, &format!("cmd_dev{d}_{k:04}"), "th_1", &format!("msg_{i:02}"), seqs[i]).await;
                    assert_eq!(code, 200, "{receipt}");
                    out.push(receipt);
                }
                out
            })
        })
        .collect();
    let mut commits = 0;
    for t in tasks {
        commits += t.await.unwrap().iter().filter(|r| r.get("noop").is_none()).count();
    }
    let end = snapshot(port, &devices[1]).await;
    assert_eq!(end["readMarkers"], json!([{ "threadId": "th_1", "seq": seqs[MESSAGES - 1].to_string(), "messageId": format!("msg_{:02}", MESSAGES - 1) }]));
    assert_eq!(end["unread"]["total"], 0);

    // Replaying the stream onto the first snapshot reaches the last, moving only forward.
    let mut mirror = Mirror::of(&start);
    let mut st = Stream::resume(port, &devices[2], start["cursor"].as_str().unwrap()).await;
    for _ in 0..commits {
        mirror.apply(&st.next().await.unwrap());
    }
    assert_eq!(st.next().await.unwrap()["event"], "caught_up");
    assert_eq!(mirror, Mirror::of(&end));
    assert!(log::verify(&app.db.conn_for_tests(), &s).unwrap().is_empty());
}

#[tokio::test]
async fn every_snapshot_plus_the_stream_after_it_equals_the_latest_snapshot() {
    let (port, app, admin, _) = serve_app().await;
    let alice = person(port, &app, &admin, "acct_alice").await;
    person(port, &app, &admin, "acct_bob").await;
    let (a, b) = (scope_of(&app, "acct_alice"), scope_of(&app, "acct_bob"));
    let mut snapshots = vec![snapshot(port, &alice).await];
    let mut posted: Vec<(String, String, u64)> = Vec::new();
    // Messages in three threads of two Bots, Alice's own, Bob's in a shared thread, unrelated
    // commits, and reads forward, stale and repeated, with a snapshot after every step.
    for step in 0..40u64 {
        let thread = format!("th_{}", step % 3);
        let bot = if step % 3 == 2 { "bot_wx" } else { "bot_news" };
        match step % 5 {
            0 | 3 => {
                let id = format!("msg_{step:02}");
                let m = match step % 4 {
                    0 => message(&id, &thread, bot, "user", Some("acct_bob")),
                    1 => message(&id, &thread, bot, "user", Some("acct_alice")),
                    _ => message(&id, &thread, bot, "bot", None),
                };
                let c = post(&app, AT, &[&a, &b], &m);
                posted.push((thread, id, c[0].event.seq));
            }
            1 => fill(&app, &a, 1),
            _ => {
                if let Some((thread, id, seq)) = posted.get((step as usize * 7) % posted.len().max(1)).cloned() {
                    let (code, body) = read(port, &alice, &format!("cmd_read_{step:04}"), &thread, &id, seq).await;
                    assert_eq!(code, 200, "{body}");
                }
            }
        }
        snapshots.push(snapshot(port, &alice).await);
    }
    let latest = Mirror::of(snapshots.last().unwrap());
    assert!(latest.unread["total"].as_u64().unwrap() > 0 && !latest.markers.is_empty(), "the trace leaves something read and something unread: {latest:?}");
    let end = head(&app, &a);
    for snap in &snapshots {
        let mut mirror = Mirror::of(snap);
        let from: u64 = snap["head"].as_str().unwrap().parse().unwrap();
        let mut st = Stream::resume(port, &alice, snap["cursor"].as_str().unwrap()).await;
        for _ in from..end.seq {
            mirror.apply(&st.next().await.unwrap());
        }
        assert_eq!(st.next().await, Some(caught_up(&end.epoch, end.seq)));
        assert_eq!(mirror, latest, "from {from}");
    }
    assert!(log::verify(&app.db.conn_for_tests(), &a).unwrap().is_empty());
}

// ---- Targets, bodies and who ----

#[tokio::test]
async fn a_read_must_name_a_visible_message_at_its_thread_and_sequence() {
    let (port, app, admin, _) = serve_app().await;
    let alice = person(port, &app, &admin, "acct_alice").await;
    let s = scope_of(&app, "acct_alice");
    let m1 = reply(&app, &s, "msg_1", "th_1");
    let h = head(&app, &s);
    for (id, thread, msg, seq, error) in [
        ("cmd_bad_00001", "th_1", "msg_1", m1 + 1, "msg_1 is at a different sequence."),
        ("cmd_bad_00002", "th_2", "msg_1", m1, "No message msg_1 in thread th_2."),
        ("cmd_bad_00003", "th_1", "msg_9", m1, "No message msg_9 in thread th_1."),
    ] {
        assert_eq!(read(port, &alice, id, thread, msg, seq).await, (422, json!({ "code": "invalid_target", "error": error })), "{id}");
        assert_eq!(lookup(port, &alice, id).await, (404, not_found()), "{id}: nothing kept");
    }
    assert_eq!(head(&app, &s), h, "nothing committed");
    assert_eq!(read(port, &alice, "cmd_bad_00001", "th_1", "msg_1", m1).await.0, 200, "the ID is judged afresh");
}

#[tokio::test]
async fn malformed_commands_are_refused_and_leave_no_record() {
    let (port, app, admin, key) = serve_app().await;
    let alice = person(port, &app, &admin, "acct_alice").await;
    let s = scope_of(&app, "acct_alice");
    let m1 = reply(&app, &s, "msg_1", "th_1");
    let good: Value = serde_json::from_str(&read_body("cmd_read_0001", "th_1", "msg_1", m1)).unwrap();
    let with = |k: &str, v: Value| {
        let mut b = good.clone();
        b[k] = v;
        b.to_string()
    };
    let h = head(&app, &s);
    for bad in [
        "not json".to_string(),
        "[]".to_string(),
        json!({ "commandId": "cmd_read_0001" }).to_string(),
        with("kind", json!("read.retreat")),
        with("seq", json!(m1)),
        with("seq", json!(format!("0{m1}"))),
        with("messageId", json!("msg 1")),
        with("extra", json!("x")),
        with("protocolVersion", json!("1.1")),
        with("commandId", json!("short")),
    ] {
        let (code, body) = command(port, &alice, &bad).await;
        assert_eq!((code, body["code"].as_str()), (400, Some("invalid_request")), "{bad}: {body}");
        assert_eq!(lookup(port, &alice, "cmd_read_0001").await.0, 404, "{bad}");
    }
    assert_eq!(head(&app, &s), h);

    // Kinds whose slice hasn't landed are still off.
    let arrange = json!({ "protocolVersion": "1.0", "commandId": "cmd_arrange_01", "kind": "bots.arrange", "baseRev": "0", "order": [], "pins": [] }).to_string();
    assert_eq!(command(port, &alice, &arrange).await.0, 501);

    // Signed out, a Bot, or read-only: refused before anything runs.
    let body = good.to_string();
    assert_eq!(call_with(port, "POST", "/api/v1/commands", "", V1, &body).await.0, 401);
    assert_eq!(call_with(port, "GET", "/api/v1/commands/cmd_read_0001", "", V1, "").await.0, 401);
    let bot = key.auth(&app.db.create_bot("A", "#fff", "waddle", "claude", None, true).id);
    let (code, refused) = command(port, &bot, &body).await;
    assert_eq!((code, refused["code"].as_str()), (403, Some("forbidden")), "{refused}");
    assert_eq!(lookup(port, &bot, "cmd_read_0001").await.0, 403);
    let (_, reader) = user_with(port, &admin, "r@example.com", "readonly").await;
    assert_eq!(call_with(port, "POST", "/api/v1/commands", &reader, V1, &body).await.0, 403, "read-only people send no commands");
    assert_eq!(head(&app, &s), h);
    assert_eq!(command(port, &alice, &body).await.0, 200);
}

// ---- Isolation (Q16) ----

#[tokio::test]
async fn accounts_never_read_see_or_move_each_others_markers() {
    let (port, app, admin, _) = serve_app().await;
    let alice = person(port, &app, &admin, "acct_alice").await;
    let bob = person(port, &app, &admin, "acct_bob").await;
    let (a, b) = (scope_of(&app, "acct_alice"), scope_of(&app, "acct_bob"));
    fill(&app, &b, 3);
    let shared = post(&app, AT, &[&a, &b], &message("msg_s", "th_s", "bot_news", "bot", None));
    let (sa, sb) = (shared[0].event.seq, shared[1].event.seq);
    let private = reply(&app, &a, "msg_p", "th_p");
    let hb = head(&app, &b);
    let mut bobs = Stream::resume(port, &bob, &hb.cursor).await;
    assert_eq!(bobs.next().await, Some(caught_up(&hb.epoch, hb.seq)));

    // Alice reads; Bob hears nothing and his counts stay his.
    assert_eq!(read(port, &alice, "cmd_same_0001", "th_s", "msg_s", sa).await.0, 200);
    assert_eq!(read(port, &alice, "cmd_alice_0002", "th_p", "msg_p", private).await.0, 200);
    bobs.quiet().await;
    assert_eq!(snapshot(port, &bob).await["unread"]["total"], 1);
    assert_eq!(snapshot(port, &bob).await["readMarkers"], json!([]));

    // Bob can't name Alice's private message, nor the shared one at her sequence, nor see her command.
    assert_eq!(read(port, &bob, "cmd_bob_00001", "th_p", "msg_p", private).await.0, 422);
    assert_eq!(read(port, &bob, "cmd_bob_00002", "th_s", "msg_s", sa).await.0, 422);
    assert_eq!(lookup(port, &bob, "cmd_alice_0002").await, (404, not_found()));
    // The same command ID is his own.
    let (code, his) = read(port, &bob, "cmd_same_0001", "th_s", "msg_s", sb).await;
    assert_eq!((code, his["noop"].clone(), seq_of(&his)), (200, Value::Null, hb.seq + 1));
    let got = bobs.next().await.unwrap();
    assert_eq!(got["data"]["changes"][0]["marker"], json!({ "threadId": "th_s", "seq": sb.to_string(), "messageId": "msg_s" }));
    assert_eq!(snapshot(port, &alice).await["readMarkers"].as_array().unwrap().len(), 2);
    assert_eq!(snapshot(port, &bob).await["unread"]["total"], 0);
    for s in [&a, &b] {
        assert!(log::verify(&app.db.conn_for_tests(), s).unwrap().is_empty());
    }
}

// ---- The M3 trace ----

/// Builds the window's partition up to the trace's snapshot `head`, committing each of its
/// messages at its sequence (as R7 will) and each marker once its message is in, with filler
/// between, then checks the snapshot's cut, markers and counts against the trace.
async fn check_snapshot(port: u16, app: &AppState, auth: &str, scope: &Scope, names: &mut Names, want: &Value, note: &str) {
    let target: u64 = want["head"].as_str().unwrap().parse().unwrap();
    let messages: HashMap<u64, &Value> = want["messages"].as_array().unwrap().iter().map(|m| (m["seq"].as_str().unwrap().parse().unwrap(), m)).collect();
    let mut markers: Vec<&Value> = want["readMarkers"].as_array().unwrap().iter().collect();
    let mut h = head(app, scope).seq;
    while h < target {
        let next = h + 1;
        if let Some(m) = messages.get(&next) {
            post(app, m["createdAt"].as_i64().unwrap(), &[scope], m);
        } else if let Some(i) = markers.iter().position(|r| r["seq"].as_str().unwrap().parse::<u64>().unwrap() < next) {
            let r = markers.remove(i);
            let body: Value = serde_json::from_str(&read_body(&format!("cmd_setup_{next:04}"), r["threadId"].as_str().unwrap(), r["messageId"].as_str().unwrap(), r["seq"].as_str().unwrap().parse().unwrap())).unwrap();
            let cmd = read::Advance::parse(&body, "1.0").unwrap();
            let a = app.db.with_conn(|c| log::submit(c, scope, &body, AT, |ctx| read::advance(ctx, &cmd))).unwrap();
            assert_eq!(a.status, 200, "{note}: {}", a.body);
        } else {
            fill(app, scope, 1);
        }
        h = head(app, scope).seq;
    }
    assert_eq!(h, target, "{note}: the trace's head");
    let got = snapshot(port, auth).await;
    names.bind(want["epoch"].as_str().unwrap(), got["epoch"].as_str().unwrap());
    names.bind(want["cursor"].as_str().unwrap(), got["cursor"].as_str().unwrap());
    let got = names.as_fixture(&got);
    for k in ["protocolVersion", "scope", "epoch", "head", "cursor", "readMarkers", "unread"] {
        assert_eq!(got[k], want[k], "{note}: {k}");
    }
    let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<std::collections::BTreeSet<_>>();
    assert_eq!(keys(&got), keys(want), "{note}");
}

struct Window {
    auth: String,
    /// The cursor the trace opened the stream at, and the records it expects from it so far.
    cursor: Option<String>,
    expected: Vec<Value>,
}

/// Replays `protocol/v1/fixtures/m3-read-markers-forward-only.json` on the real router: both
/// windows' snapshots, every `read.advance` and lookup, and both streams. A stream is
/// connected when the trace first expects its `caught_up`, so it replays every record the
/// trace showed before it; Bot messages the trace shows arriving commit as R7 will commit them.
#[tokio::test]
async fn m3_replays() {
    let trace: Value = serde_json::from_str(M3).unwrap();
    let (port, app, admin, _) = serve_app().await;
    app.db.set_setting("protocol_server_id", "srv_home");
    let mut windows: HashMap<String, Window> = HashMap::new();
    let mut scope = None;
    for (name, w) in trace["windows"].as_object().unwrap() {
        assert_eq!(w["server"], "srv_home");
        let account = w["account"].as_str().unwrap();
        let auth = match app.db.user(account) {
            Some(_) => signed_in(port, &admin, account).await.unwrap(),
            None => person(port, &app, &admin, account).await,
        };
        scope = Some(scope_of(&app, account));
        windows.insert(name.clone(), Window { auth, cursor: None, expected: Vec::new() });
    }
    let scope = scope.unwrap();
    let mut names = Names::default();
    for step in trace["steps"].as_array().unwrap() {
        let note = step["note"].as_str().unwrap_or_default();
        let w = windows.get_mut(step["window"].as_str().unwrap()).unwrap();
        if let Some(sse) = step.get("sse") {
            for want in sse.as_array().unwrap() {
                let data = &want["data"];
                if want["event"] == "commit" && data["seq"].as_str().unwrap().parse::<u64>().unwrap() > head(&app, &scope).seq {
                    // Not made by any request in the trace: a Bot's message reaching the Account.
                    assert!(data.get("commandId").is_none(), "{note}");
                    let created = &data["changes"][0];
                    assert_eq!(created["kind"], "message.created", "{note}");
                    let c = post(&app, data["at"].as_i64().unwrap(), &[&scope], &created["message"]);
                    names.bind(want["id"].as_str().unwrap(), &c[0].event.cursor);
                }
                w.expected.push(want.clone());
            }
            if sse.as_array().unwrap().last().unwrap()["event"] == "caught_up" {
                let cursor = w.cursor.take().unwrap_or_else(|| panic!("{note}: no stream"));
                let mut st = Stream::resume(port, &w.auth, names.real(&cursor)).await;
                for want in w.expected.drain(..) {
                    let mut got = st.next().await.unwrap_or_else(|| panic!("{note}: ended early"));
                    if want["event"] == "commit" {
                        names.bind(want["id"].as_str().unwrap(), got["id"].as_str().unwrap());
                        // A command's commit is stamped with the Server's clock, not the trace's.
                        assert!(got["data"]["at"].as_i64().is_some(), "{note}");
                        got["data"]["at"] = want["data"]["at"].clone();
                    }
                    assert_eq!(names.as_fixture(&got), want, "{note}");
                }
                st.quiet().await;
            }
            continue;
        }
        let req = &step["request"];
        let (method, path) = (req["method"].as_str().unwrap(), req["path"].as_str().unwrap());
        let want = &step["response"];
        let status = want["status"].as_u64().unwrap() as u16;
        match (method, path) {
            ("GET", "/api/v1/snapshot") => check_snapshot(port, &app, &w.auth, &scope, &mut names, &want["body"], note).await,
            ("GET", "/api/v1/events") => {
                assert_eq!(status, 200, "{note}");
                let cursor = req["headers"]["Last-Event-ID"].as_str().unwrap();
                // The stream opens now; the trace reads it later.
                drop(Stream::open(port, path, &w.auth, &last_event_id(names.real(cursor))).await.unwrap_or_else(|e| panic!("{note}: {e:?}")));
                w.cursor = Some(cursor.to_string());
            }
            _ => {
                let body = req.get("body").map(Value::to_string).unwrap_or_default();
                let (code, _, got) = call_with(port, method, path, &w.auth, V1, &body).await;
                assert_eq!((code, names.as_fixture(&parse(&got))), (status, want["body"].clone()), "{note}");
            }
        }
    }
    for (name, want) in trace["expect"].as_object().unwrap() {
        let got = snapshot(port, &windows[name].auth).await;
        assert_eq!(got["head"], want["seq"], "{name}");
        let markers: BTreeMap<String, Value> = got["readMarkers"].as_array().unwrap().iter().map(|m| (m["threadId"].as_str().unwrap().to_string(), m["seq"].clone())).collect();
        let want_markers: BTreeMap<String, Value> = want["readMarkers"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        assert_eq!(markers, want_markers, "{name}");
        assert_eq!(got["unread"]["total"], want["unreadTotal"], "{name}");
    }
    assert!(log::verify(&app.db.conn_for_tests(), &scope).unwrap().is_empty());
}

