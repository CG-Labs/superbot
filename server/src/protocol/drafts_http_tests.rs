//! Drafts (ADR 0381) on the real router: `draft.save` with its receipts and stored
//! conflicts, the send that consumes a revision, racing windows, every window of an Account
//! and no other Account's, snapshots against the stream, erasure, and the M2 trace.

use super::replay_http_tests::{AT, Names, Stream, V1, caught_up, fill, head, person, scope_of, snapshot, untimed};
use crate::AppState;
use crate::protocol_chat::{self as chat, Op};
use crate::protocol_log::{self as log, Scope};
use crate::tests::{call_with, serve_app};
use crate::users_http_tests::{parse, user_with};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

const M2: &str = include_str!("../../../protocol/v1/fixtures/m2-draft-sync-conflict.json");

fn save_body(command_id: &str, thread: &str, base: &str, text: &str) -> Value {
    json!({ "protocolVersion": "1.0", "commandId": command_id, "kind": "draft.save", "threadId": thread, "baseRev": base, "text": text })
}

fn send_body(command_id: &str, thread: &str, draft_rev: &str, text: &str) -> Value {
    json!({ "protocolVersion": "1.0", "commandId": command_id, "kind": "message.send", "threadId": thread, "draftRev": draft_rev, "text": text })
}

async fn post(port: u16, auth: &str, body: &Value) -> (u16, Value) {
    let (code, _, res) = call_with(port, "POST", "/api/v1/commands", auth, V1, &body.to_string()).await;
    (code, parse(&res))
}

async fn get(port: u16, auth: &str, path: &str) -> (u16, Value) {
    let (code, _, res) = call_with(port, "GET", path, auth, V1, "").await;
    (code, parse(&res))
}

fn open_thread(app: &AppState, id: &str, bot: &str, title: &str, members: &[&str]) {
    let server = app.protocol.server_id(&app.db).to_string();
    app.db.with_conn(|c| chat::open_thread(c, &server, AT, id, bot, title, members)).unwrap();
}

fn verify(app: &AppState, scope: &Scope) {
    assert_eq!(log::verify(&app.db.conn_for_tests(), scope).unwrap(), Vec::<String>::new());
}

fn kinds(record: &Value) -> Vec<&str> {
    record["data"]["changes"].as_array().unwrap().iter().map(|c| c["kind"].as_str().unwrap()).collect()
}

/// Draft as a snapshot or a `draft.updated` carries it, without its time.
fn draft(rev: &str, text: &str, thread: &str) -> Value {
    json!({ "threadId": thread, "rev": rev, "text": text })
}

// ---- Saving ----

#[tokio::test]
async fn a_save_commits_once_and_a_stale_one_is_a_stored_conflict() {
    let (port, app, admin, _) = serve_app().await;
    let ana = person(port, &app, &admin, "acct_ana").await;
    let bob = person(port, &app, &admin, "acct_bob").await;
    let sa = scope_of(&app, "acct_ana");
    open_thread(&app, "th_ana", "bot_scout", "Ana's", &["acct_ana"]);
    let h = head(&app, &sa);
    let mut stream = Stream::resume(port, &ana, &h.cursor).await;
    assert_eq!(stream.next().await, Some(caught_up(&h.epoch, h.seq)));

    let body = save_body("cmd_ana_save_0001", "th_ana", "0", "Book the");
    let (code, first) = post(port, &ana, &body).await;
    let want = json!({ "commandId": "cmd_ana_save_0001", "kind": "draft.save", "state": "committed", "epoch": h.epoch, "seq": (h.seq + 1).to_string(), "entity": { "kind": "draft", "id": "th_ana", "rev": "1" } });
    assert_eq!((code, &first), (200, &want));
    let commit = stream.next().await.unwrap();
    assert_eq!((commit["data"]["commandId"].as_str(), kinds(&commit)), (Some("cmd_ana_save_0001"), vec!["draft.updated"]));
    assert_eq!(untimed(&commit["data"]["changes"][0]["draft"]), draft("1", "Book the", "th_ana"));

    for _ in 0..3 {
        assert_eq!(post(port, &ana, &body).await, (200, want.clone()), "a retry gets the stored answer");
    }
    assert_eq!(get(port, &ana, "/api/v1/commands/cmd_ana_save_0001").await, (200, want.clone()));
    assert_eq!(get(port, &bob, "/api/v1/commands/cmd_ana_save_0001").await.0, 404, "only the saver finds it");
    stream.quiet().await;
    let (code, reused) = post(port, &ana, &save_body("cmd_ana_save_0001", "th_ana", "0", "Book a")).await;
    assert_eq!((code, reused["code"].as_str()), (409, Some("command_id_reused")));

    // Another device's save over revision 0: a stored 409 with the Draft as it is.
    let stale = save_body("cmd_ana_save_0002", "th_ana", "0", "Book a table");
    let (code, conflict) = post(port, &ana, &stale).await;
    assert_eq!((code, conflict["code"].as_str(), conflict["commandId"].as_str()), (409, Some("revision_conflict"), Some("cmd_ana_save_0002")));
    assert_eq!(conflict["entity"], json!({ "kind": "draft", "id": "th_ana", "rev": "1" }));
    assert_eq!(untimed(&conflict["draft"]), draft("1", "Book the", "th_ana"));
    assert_eq!(post(port, &ana, &stale).await, (409, conflict.clone()));
    let (code, receipt) = get(port, &ana, "/api/v1/commands/cmd_ana_save_0002").await;
    assert_eq!((code, receipt["state"].as_str(), &receipt["rejection"]), (200, Some("rejected"), &conflict));
    stream.quiet().await;

    // The same text over the current revision changes nothing.
    let (code, noop) = post(port, &ana, &save_body("cmd_ana_save_0003", "th_ana", "1", "Book the")).await;
    assert_eq!((code, noop["noop"].as_bool(), &noop["seq"], &noop["entity"]["rev"]), (200, Some(true), &first["seq"], &json!("1")));
    stream.quiet().await;
    let snap = snapshot(port, &ana).await;
    assert_eq!(untimed(&snap["drafts"]), json!([draft("1", "Book the", "th_ana")]));
    assert_eq!(snap["head"], first["seq"]);
    verify(&app, &sa);
}

#[tokio::test]
async fn bad_or_foreign_saves_are_refused_and_not_kept() {
    let (port, app, admin, key) = serve_app().await;
    let ana = person(port, &app, &admin, "acct_ana").await;
    person(port, &app, &admin, "acct_bob").await;
    open_thread(&app, "th_bob", "bot_scout", "Bob's", &["acct_bob"]);
    open_thread(&app, "th_ana", "bot_scout", "Ana's", &["acct_ana"]);
    let sa = scope_of(&app, "acct_ana");
    let before = head(&app, &sa);

    let refused = json!({ "code": "invalid_target", "error": "No such thread." });
    for thread in ["th_bob", "th_none"] {
        assert_eq!(post(port, &ana, &save_body("cmd_ana_peek_0001", thread, "0", "x")).await, (422, refused.clone()), "{thread}");
    }
    assert_eq!(get(port, &ana, "/api/v1/commands/cmd_ana_peek_0001").await.0, 404, "a refusal isn't kept");

    let good = save_body("cmd_ana_save_0001", "th_ana", "0", "x");
    let with = |k: &str, v: Value| {
        let mut b = good.clone();
        b[k] = v;
        b.to_string()
    };
    for bad in [
        "not json".to_string(),
        "[]".to_string(),
        json!({ "commandId": "cmd_ana_save_0001", "kind": "draft.save" }).to_string(),
        with("baseRev", json!(0)),
        with("baseRev", json!("01")),
        with("threadId", json!("th ana")),
        with("text", json!("x".repeat(100_001))),
        with("draftRev", json!("0")),
        with("protocolVersion", json!("0.9")),
        with("commandId", json!("short")),
    ] {
        let (code, _, res) = call_with(port, "POST", "/api/v1/commands", &ana, V1, &bad).await;
        assert_eq!((code, parse(&res)["code"].as_str()), (400, Some("invalid_request")), "{bad:.80}");
        assert_eq!(get(port, &ana, "/api/v1/commands/cmd_ana_save_0001").await.0, 404, "{bad:.80}");
    }
    assert_eq!(head(&app, &sa), before, "nothing committed");

    // Signed out, a Bot, or read-only: refused before anything runs.
    let body = good.to_string();
    assert_eq!(call_with(port, "POST", "/api/v1/commands", "", V1, &body).await.0, 401);
    let bot = key.auth(&app.db.create_bot("A", "#fff", "waddle", "claude", None, true).id);
    assert_eq!(post(port, &bot, &good).await.0, 403);
    let (_, reader) = user_with(port, &admin, "r@example.com", "readonly").await;
    assert_eq!(post(port, &reader, &good).await.0, 403, "read-only people save no Drafts");
    assert_eq!(head(&app, &sa), before);
    assert_eq!(post(port, &ana, &good).await.0, 200);
    verify(&app, &sa);
}

// ---- Windows and Accounts ----

#[tokio::test]
async fn a_draft_reaches_every_window_of_its_account_and_no_one_else() {
    let (port, app, admin, _) = serve_app().await;
    let ana = person(port, &app, &admin, "acct_ana").await;
    let bob = person(port, &app, &admin, "acct_bob").await;
    let (sa, sb) = (scope_of(&app, "acct_ana"), scope_of(&app, "acct_bob"));
    open_thread(&app, "th_team", "bot_scout", "Team", &["acct_ana", "acct_bob"]);
    let (ha, hb) = (head(&app, &sa), head(&app, &sb));
    let mut phone = Stream::resume(port, &ana, &ha.cursor).await;
    let mut laptop = Stream::resume(port, &ana, &ha.cursor).await;
    let mut bobs = Stream::resume(port, &bob, &hb.cursor).await;
    for s in [&mut phone, &mut laptop] {
        assert_eq!(s.next().await, Some(caught_up(&ha.epoch, ha.seq)));
    }
    assert_eq!(bobs.next().await, Some(caught_up(&hb.epoch, hb.seq)));

    let (code, saved) = post(port, &ana, &save_body("cmd_ana_save_0001", "th_team", "0", "Ship Friday?")).await;
    assert_eq!(code, 200);
    let (p, l) = (phone.next().await.unwrap(), laptop.next().await.unwrap());
    assert_eq!(p, l, "every window of the Account gets the same commit");
    assert_eq!((p["data"]["seq"].clone(), p["data"]["commandId"].as_str()), (saved["seq"].clone(), Some("cmd_ana_save_0001")));
    bobs.quiet().await;

    // Bob's Draft of the same thread is his own, on his own sequence.
    let (code, his) = post(port, &bob, &save_body("cmd_bob_save_0001", "th_team", "0", "Ship Monday")).await;
    assert_eq!((code, his["entity"]["rev"].as_str()), (200, Some("1")));
    let b = bobs.next().await.unwrap();
    assert_eq!(untimed(&b["data"]["changes"][0]["draft"]), draft("1", "Ship Monday", "th_team"));
    phone.quiet().await;
    let (code, stale) = post(port, &ana, &save_body("cmd_ana_save_0002", "th_team", "0", "x")).await;
    assert_eq!((code, untimed(&stale["draft"])), (409, draft("1", "Ship Friday?", "th_team")), "Bob's save didn't move Ana's revision");

    // Ana sends: Bob gets the message, never her Draft or her command ID.
    let (code, sent) = post(port, &ana, &send_body("cmd_ana_send_0001", "th_team", "1", "Ship Friday?")).await;
    assert_eq!(code, 200);
    let (p, l, b) = (phone.next().await.unwrap(), laptop.next().await.unwrap(), bobs.next().await.unwrap());
    assert_eq!(p, l);
    assert_eq!(kinds(&p), ["message.created", "draft.updated"]);
    assert_eq!(p["data"]["changes"][1]["draft"]["sent"], json!({ "rev": "1", "messageId": sent["entity"]["id"] }));
    assert_eq!((kinds(&b), b["data"].get("commandId")), (vec!["message.created", "unread.updated"], None));

    let (snap_a, snap_b) = (snapshot(port, &ana).await, snapshot(port, &bob).await);
    assert_eq!(untimed(&snap_a["drafts"][0]), json!({ "threadId": "th_team", "rev": "2", "text": "", "sent": { "rev": "1", "messageId": sent["entity"]["id"] } }));
    assert_eq!(untimed(&snap_b["drafts"]), json!([draft("1", "Ship Monday", "th_team")]));
    assert_eq!(get(port, &bob, "/api/v1/commands/cmd_ana_save_0001").await.0, 404);
    verify(&app, &sa);
    verify(&app, &sb);
}

#[tokio::test]
async fn racing_windows_get_one_winner_and_the_stream_agrees() {
    const WINDOWS: usize = 8;
    let (port, app, admin, _) = serve_app().await;
    let ana = person(port, &app, &admin, "acct_ana").await;
    let sa = scope_of(&app, "acct_ana");
    open_thread(&app, "th_ana", "bot_scout", "Ana's", &["acct_ana"]);
    post(port, &ana, &save_body("cmd_seed_save_0001", "th_ana", "0", "seed")).await;
    let before = snapshot(port, &ana).await;

    let tasks: Vec<_> = (0..WINDOWS)
        .map(|i| {
            let auth = ana.clone();
            tokio::spawn(async move { post(port, &auth, &save_body(&format!("cmd_win{i}_save_0001"), "th_ana", "1", &format!("window {i}"))).await })
        })
        .collect();
    let mut answers = Vec::new();
    for t in tasks {
        answers.push(t.await.unwrap());
    }
    let winners: Vec<&Value> = answers.iter().filter(|(code, _)| *code == 200).map(|(_, a)| a).collect();
    assert_eq!(winners.len(), 1, "{answers:?}");
    let after = snapshot(port, &ana).await;
    let current = &after["drafts"][0];
    assert_eq!((current["rev"].as_str(), &winners[0]["seq"]), (Some("2"), &after["head"]));
    for (code, a) in answers.iter().filter(|(code, _)| *code != 200) {
        assert_eq!((*code, a["code"].as_str(), &a["draft"]), (409, Some("revision_conflict"), current), "every loser sees the winner");
    }

    // The earlier snapshot plus the stream after its cursor is the later snapshot.
    let mut s = Stream::resume(port, &ana, before["cursor"].as_str().unwrap()).await;
    let commit = s.next().await.unwrap();
    assert_eq!(commit["data"]["changes"], json!([{ "kind": "draft.updated", "draft": current }]));
    assert_eq!(s.next().await, Some(caught_up(after["epoch"].as_str().unwrap(), 3)));
    s.quiet().await;
    verify(&app, &sa);
}

#[tokio::test]
async fn erasing_a_person_deletes_their_drafts() {
    let (port, app, admin, _) = serve_app().await;
    let ana = person(port, &app, &admin, "acct_ana").await;
    let bob = person(port, &app, &admin, "acct_bob").await;
    open_thread(&app, "th_team", "bot_scout", "Team", &["acct_ana", "acct_bob"]);
    assert_eq!(post(port, &ana, &save_body("cmd_ana_save_0001", "th_team", "0", "my private note")).await.0, 200);
    assert_eq!(post(port, &bob, &save_body("cmd_bob_save_0001", "th_team", "0", "his")).await.0, 200);
    app.db.erase_user("acct_ana", "erased-1", None, &[]).unwrap_or_else(|e| panic!("{e:?}"));
    let left: Vec<String> = app.db.with_conn(|c| {
        let mut st = c.prepare("SELECT account_id FROM protocol_chat_drafts").unwrap();
        st.query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>()
    })
    .unwrap();
    assert_eq!(left, ["acct_bob"]);
    assert_eq!(untimed(&snapshot(port, &bob).await["drafts"]), json!([draft("1", "his", "th_team")]));
}

// ---- The trace ----

/// One window's mirror, kept as the contract says: commits in `prev` order, a Draft
/// replaced only by a newer revision.
#[derive(Debug, Default)]
struct Mirror {
    seq: u64,
    stale: bool,
    messages: Vec<Value>,
    drafts: BTreeMap<String, Value>,
}

impl Mirror {
    fn of(snap: &Value) -> Mirror {
        let mut m = Mirror { seq: snap["head"].as_str().unwrap().parse().unwrap(), messages: snap["messages"].as_array().unwrap().clone(), ..Mirror::default() };
        for d in snap["drafts"].as_array().unwrap() {
            m.drafts.insert(d["threadId"].as_str().unwrap().into(), d.clone());
        }
        m
    }

    fn apply(&mut self, r: &Value) {
        if r["event"] != "commit" {
            return;
        }
        let d = &r["data"];
        if d["prev"].as_str().unwrap().parse::<u64>().unwrap() != self.seq {
            self.stale = true;
            return;
        }
        self.seq = d["seq"].as_str().unwrap().parse().unwrap();
        for ch in d["changes"].as_array().unwrap() {
            match ch["kind"].as_str().unwrap() {
                "message.created" => self.messages.push(ch["message"].clone()),
                "draft.updated" => {
                    let rev = |v: &Value| v["rev"].as_str().unwrap().parse::<u64>().unwrap();
                    let thread = ch["draft"]["threadId"].as_str().unwrap().to_string();
                    if self.drafts.get(&thread).is_none_or(|have| rev(&ch["draft"]) > rev(have)) {
                        self.drafts.insert(thread, ch["draft"].clone());
                    }
                }
                _ => {}
            }
        }
    }
}

struct Window {
    stream: Option<Stream>,
    /// Whether this connection already sent its `caught_up`.
    caught_up: bool,
    mirror: Mirror,
}

/// What botd adds beyond the trace: a send in a thread only the sender is in also queues
/// the thread's Bot's Run (ADR 0376), which M2 leaves out to show only the Draft.
fn without_runs(record: &Value) -> Value {
    let mut r = record.clone();
    if let Some(changes) = r["data"].get_mut("changes").and_then(Value::as_array_mut) {
        changes.retain(|ch| ch["kind"] != "run.updated");
    }
    r
}

/// The committed receipt the trace's later lookup gives a command it shows as pending.
fn committed_receipt<'a>(trace: &'a Value, command_id: &str) -> &'a Value {
    trace["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["request"]["path"] == format!("/api/v1/commands/{command_id}") && s["response"]["body"]["state"] == "committed")
        .map(|s| &s["response"]["body"])
        .unwrap_or_else(|| panic!("the trace looks {command_id} up"))
}

/// Replays `protocol/v1/fixtures/m2-draft-sync-conflict.json` on the real router, every
/// step in order: the iPhone and the PC edit one Draft; the PC sends revision 4; the
/// iPhone's offline save over revision 3 is a stored conflict carrying the consumed
/// revision; it catches up from its old cursor and keeps its text with a new save; lookups
/// and a lost-response retry get the stored receipts. botd commits a send at once, so where
/// the trace shows `202 pending`, botd answers the committed receipt its lookup shows.
#[tokio::test]
async fn m2_replays_on_two_windows() {
    let trace: Value = serde_json::from_str(M2).unwrap();
    let (port, app, admin, _) = serve_app().await;
    app.db.set_setting("protocol_server_id", "srv_home");
    let ana = person(port, &app, &admin, "acct_ana").await;
    let scope = scope_of(&app, "acct_ana");
    let server = scope.server_id.clone();
    let mut names = Names::default();

    // The trace's state at 60: Draft revision 2, and the Bot's question at 59, read.
    open_thread(&app, "th_2", "bot_plan", "Offsite", &["acct_ana"]);
    fill(&app, &scope, 57 - head(&app, &scope).seq);
    assert_eq!(post(port, &ana, &save_body("cmd_seed_draft_001", "th_2", "0", "Book")).await.0, 200);
    let asked = app.db.with_conn(|c| chat::commit(c, &server, "th_2", AT, vec![Op::Post { text: "Which venue should I book?".into(), run_id: None }])).unwrap();
    let msg_19 = asked[0].event.changes[0]["message"]["id"].as_str().unwrap().to_string();
    names.alias("msg_19", &msg_19);
    let epoch = head(&app, &scope).epoch;
    app.db
        .with_conn(|c| {
            c.execute(
                "INSERT INTO protocol_read_markers (server_id, account_id, thread_id, seq, message_id, epoch, at_seq) VALUES (?1, ?2, 'th_2', 59, ?3, ?4, 59)",
                rusqlite::params![server, scope.account_id, msg_19, epoch],
            )
        })
        .unwrap();
    assert_eq!(post(port, &ana, &save_body("cmd_seed_draft_002", "th_2", "1", "Book the")).await.0, 200);
    assert_eq!(head(&app, &scope).seq, 60);
    names.bind("ep_1", &epoch);
    for n in 60..=64 {
        names.bind(&format!("cur_2_{n}"), &scope.cursor(&epoch, n));
    }

    let mut windows: HashMap<String, Window> = HashMap::new();
    let steps = trace["steps"].as_array().unwrap();
    for step in steps {
        let name = step["window"].as_str().unwrap().to_string();
        let note = step["note"].as_str().unwrap();
        if let Some(local) = step["local"].as_str() {
            if local == "offline" {
                let w = windows.get_mut(&name).unwrap();
                w.stream = None;
            }
            continue;
        }
        if let Some(sse) = step["sse"].as_array() {
            let w = windows.get_mut(&name).unwrap();
            let want: Vec<Value> = sse.iter().filter(|r| !(w.caught_up && r["event"] == "caught_up")).map(untimed).collect();
            let s = w.stream.as_mut().unwrap_or_else(|| panic!("{note}: {name} has no stream"));
            let mut got = Vec::new();
            for _ in 0..want.len() {
                let r = s.next().await.unwrap();
                if r["event"] == "commit" && r["data"]["changes"].as_array().unwrap().iter().any(|ch| ch["kind"] == "run.updated") {
                    assert_eq!(r["data"]["changes"][2]["run"]["state"], "queued", "{note}: the send queues the Run in the same commit");
                }
                let r = without_runs(&r);
                w.caught_up |= r["event"] == "caught_up";
                w.mirror.apply(&r);
                got.push(untimed(&names.as_fixture(&r)));
            }
            assert_eq!(got, want, "{note}");
            continue;
        }
        let req = &step["request"];
        let (method, path) = (req["method"].as_str().unwrap(), req["path"].as_str().unwrap());
        let want_status = step["response"]["status"].as_u64().unwrap() as u16;
        let want_body = &step["response"]["body"];
        match (method, path) {
            ("GET", "/api/v1/snapshot") => {
                let snap = snapshot(port, &ana).await;
                let got = names.as_fixture(&snap);
                let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<std::collections::BTreeSet<_>>();
                assert_eq!(keys(&got), keys(want_body), "{note}");
                // Sections later slices fill (bots, arrangement, history) are only checked to be there.
                for k in ["protocolVersion", "scope", "epoch", "head", "cursor", "threads", "messages", "drafts", "readMarkers", "unread", "runs", "steps", "replies", "cards"] {
                    assert_eq!(untimed(&got[k]), untimed(&want_body[k]), "{note}: {k}");
                }
                windows.insert(name, Window { stream: None, caught_up: false, mirror: Mirror::of(&snap) });
            }
            ("GET", "/api/v1/events") => {
                let cursor = names.real(req["headers"]["Last-Event-ID"].as_str().unwrap()).to_string();
                let w = windows.get_mut(&name).unwrap();
                let mut s = Stream::resume(port, &ana, &cursor).await;
                // The trace leaves out the caught_up a stream opens with at the head.
                let h = head(&app, &scope);
                w.caught_up = cursor == h.cursor;
                if w.caught_up {
                    assert_eq!(s.next().await, Some(caught_up(&h.epoch, h.seq)), "{note}");
                }
                w.stream = Some(s);
            }
            ("POST", "/api/v1/commands") => {
                let (code, got) = post(port, &ana, &req["body"]).await;
                if want_status == 202 {
                    let receipt = committed_receipt(&trace, req["body"]["commandId"].as_str().unwrap());
                    names.alias(receipt["entity"]["id"].as_str().unwrap(), got["entity"]["id"].as_str().unwrap());
                    assert_eq!((code, names.as_fixture(&got)), (200, receipt.clone()), "{note}");
                } else {
                    assert_eq!((code, untimed(&names.as_fixture(&got))), (want_status, untimed(want_body)), "{note}");
                }
            }
            ("GET", _) => {
                let (code, got) = get(port, &ana, path).await;
                assert_eq!((code, untimed(&names.as_fixture(&got))), (want_status, untimed(want_body)), "{note}");
            }
            _ => panic!("{note}: unexpected {method} {path}"),
        }
    }

    let fresh = snapshot(port, &ana).await;
    for (name, w) in &windows {
        let want = &trace["expect"][name];
        assert_eq!((w.mirror.seq.to_string(), w.mirror.stale), (want["seq"].as_str().unwrap().to_string(), false), "{name}");
        let drafts: BTreeMap<_, _> = w.mirror.drafts.iter().map(|(t, d)| (t.clone(), json!({ "rev": d["rev"], "text": d["text"] }))).collect();
        assert_eq!(json!(drafts), want["drafts"], "{name}");
        let messages: Vec<Value> = w.mirror.messages.iter().map(|m| json!({ "id": m["id"], "text": m["text"] })).collect();
        assert_eq!(names.as_fixture(&json!({ "th_2": messages })), want["messages"], "{name}");
        assert_eq!(json!(w.mirror.drafts.values().collect::<Vec<_>>()), fresh["drafts"], "{name}: the same Drafts as a snapshot");
    }
    assert_eq!(windows.len(), 2);
    verify(&app, &scope);
}
