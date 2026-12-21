//! Chat (ADR 0376) on the real router: `message.send` with its receipts, replies and deltas
//! on snapshots and the stream, joining mid-stream, resuming, tool Steps, isolation, and the
//! M1 trace replayed on four windows of one Account.

use super::replay_http_tests::{
    AT, Names, Stream, V1, caught_up, fill, head, person, scope_of, snapshot, untimed,
};
use crate::AppState;
use crate::protocol_chat::{self as chat, Op, Outcome, RunState, StepState};
use crate::protocol_log::{self as log, EpochEnd, Scope};
use crate::tests::{call_with, serve_app};
use crate::users_http_tests::{parse, user_with};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

const M1: &str = include_str!("../../../protocol/v1/fixtures/m1-stream-mid-join.json");

/// The chat sections of a snapshot.
const CHAT: [&str; 6] = ["threads", "messages", "drafts", "runs", "steps", "replies"];

fn send_body(command_id: &str, thread: &str, draft_rev: &str, text: &str) -> Value {
    json!({ "protocolVersion": "1.0", "commandId": command_id, "kind": "message.send", "threadId": thread, "draftRev": draft_rev, "text": text })
}

async fn post(port: u16, auth: &str, body: &Value) -> (u16, Value) {
    let (code, _, res) = call_with(
        port,
        "POST",
        "/api/v1/commands",
        auth,
        V1,
        &body.to_string(),
    )
    .await;
    (code, parse(&res))
}

async fn get(port: u16, auth: &str, path: &str) -> (u16, Value) {
    let (code, _, res) = call_with(port, "GET", path, auth, V1, "").await;
    (code, parse(&res))
}

fn open_thread(app: &AppState, id: &str, title: &str, members: &[&str]) {
    let server = app.protocol.server_id(&app.db).to_string();
    app.db
        .with_conn(|c| chat::open_thread(c, &server, AT, id, "bot_scout", title, members))
        .unwrap();
}

/// What the thread's Bot does, as one commit.
fn bot(app: &AppState, thread: &str, ops: Vec<Op>) -> Vec<log::Committed> {
    let server = app.protocol.server_id(&app.db).to_string();
    app.db
        .with_conn(|c| chat::commit(c, &server, thread, AT, ops))
        .unwrap()
}

fn delta(app: &AppState, reply: &str, text: &str) -> Value {
    app.db
        .with_conn(|c| chat::append_delta(c, reply, text))
        .unwrap()
}

fn delta_record(d: &Value) -> Value {
    json!({ "event": "delta", "data": d })
}

fn running(run: &str) -> Op {
    Op::Run {
        id: run.into(),
        state: RunState::Running,
        waiting_reason: None,
    }
}

fn open(id: &str, run: &str) -> Op {
    Op::OpenReply {
        id: id.into(),
        run_id: run.into(),
    }
}

fn step(id: &str, run: &str, parent: Option<&str>, state: StepState) -> Op {
    Op::Step {
        id: id.into(),
        run_id: run.into(),
        parent_id: parent.map(Into::into),
        tool: "calendar.read".into(),
        title: "Reading your calendar".into(),
        state,
        detail: None,
    }
}

fn close(id: &str) -> Op {
    Op::CloseReply {
        id: id.into(),
        outcome: Outcome::Final,
        text: None,
    }
}

/// The Run a send started, the newest in the snapshot.
async fn last_run(port: u16, auth: &str) -> String {
    snapshot(port, auth).await["runs"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}

fn verify(app: &AppState, scope: &Scope) {
    assert_eq!(
        log::verify(&app.db.conn_for_tests(), scope).unwrap(),
        Vec::<String>::new()
    );
}

// ---- A reference client ----

#[derive(Clone, Debug, Default)]
struct Preview {
    generation: i64,
    text: String,
    broken: bool,
}

/// One window's mirror, kept the way the contract tells a client to: commits in `prev`
/// order, a delta appended only at the preview's end, an exact repeat ignored, anything
/// else a broken preview, and nothing after `reply.closed`.
#[derive(Debug, Default)]
struct Mirror {
    epoch: String,
    seq: u64,
    stale: bool,
    messages: Vec<Value>,
    drafts: BTreeMap<String, Value>,
    runs: BTreeMap<String, String>,
    steps: BTreeMap<String, String>,
    previews: BTreeMap<String, Preview>,
    closed: HashSet<String>,
    /// The preview each closed reply had, beside the message it became.
    finals: BTreeMap<String, String>,
    repeats: usize,
}

impl Mirror {
    fn of(snap: &Value) -> Mirror {
        let mut m = Mirror {
            epoch: snap["epoch"].as_str().unwrap().into(),
            seq: snap["head"].as_str().unwrap().parse().unwrap(),
            messages: snap["messages"].as_array().unwrap().clone(),
            ..Mirror::default()
        };
        for d in snap["drafts"].as_array().unwrap() {
            m.drafts
                .insert(d["threadId"].as_str().unwrap().into(), d.clone());
        }
        for r in snap["runs"].as_array().unwrap() {
            m.runs.insert(
                r["id"].as_str().unwrap().into(),
                r["state"].as_str().unwrap().into(),
            );
        }
        for s in snap["steps"].as_array().unwrap() {
            m.steps.insert(
                s["id"].as_str().unwrap().into(),
                s["state"].as_str().unwrap().into(),
            );
        }
        for p in snap["replies"].as_array().unwrap() {
            assert_eq!(
                p["nextOffset"].as_u64().unwrap() as usize,
                p["text"].as_str().unwrap().len()
            );
            m.previews.insert(
                p["id"].as_str().unwrap().into(),
                Preview {
                    generation: p["generation"].as_i64().unwrap(),
                    text: p["text"].as_str().unwrap().into(),
                    broken: false,
                },
            );
        }
        m
    }

    fn apply(&mut self, r: &Value) {
        let d = &r["data"];
        match r["event"].as_str().unwrap() {
            "commit" => {
                if d["prev"].as_str().unwrap().parse::<u64>().unwrap() != self.seq {
                    self.stale = true;
                    return;
                }
                self.seq = d["seq"].as_str().unwrap().parse().unwrap();
                for ch in d["changes"].as_array().unwrap() {
                    match ch["kind"].as_str().unwrap() {
                        "message.created" => {
                            let id = &ch["message"]["id"];
                            assert!(
                                self.messages.iter().all(|m| &m["id"] != id),
                                "one message.created per message"
                            );
                            self.messages.push(ch["message"].clone());
                        }
                        "draft.updated" => {
                            self.drafts.insert(
                                ch["draft"]["threadId"].as_str().unwrap().into(),
                                ch["draft"].clone(),
                            );
                        }
                        "run.updated" => {
                            self.runs.insert(
                                ch["run"]["id"].as_str().unwrap().into(),
                                ch["run"]["state"].as_str().unwrap().into(),
                            );
                        }
                        "step.updated" => {
                            self.steps.insert(
                                ch["step"]["id"].as_str().unwrap().into(),
                                ch["step"]["state"].as_str().unwrap().into(),
                            );
                        }
                        "reply.opened" => {
                            let generation = ch["generation"].as_i64().unwrap();
                            self.previews.insert(
                                ch["replyId"].as_str().unwrap().into(),
                                Preview {
                                    generation,
                                    ..Preview::default()
                                },
                            );
                        }
                        "reply.closed" => {
                            let id = ch["replyId"].as_str().unwrap().to_string();
                            if let Some(p) = self.previews.remove(&id) {
                                assert!(!p.broken, "{id}'s preview broke");
                                self.finals.insert(id.clone(), p.text);
                            }
                            self.closed.insert(id);
                        }
                        _ => {}
                    }
                }
            }
            "delta" => {
                let id = d["replyId"].as_str().unwrap();
                if self.closed.contains(id) {
                    return;
                }
                let p = self.previews.entry(id.into()).or_insert_with(|| Preview {
                    broken: true,
                    ..Preview::default()
                });
                let (offset, text) = (
                    d["offset"].as_u64().unwrap() as usize,
                    d["text"].as_str().unwrap(),
                );
                if d["generation"].as_i64() != Some(p.generation) {
                    p.broken = true;
                } else if offset == p.text.len() {
                    p.text.push_str(text);
                } else if offset + text.len() <= p.text.len()
                    && &p.text.as_bytes()[offset..offset + text.len()] == text.as_bytes()
                {
                    self.repeats += 1;
                } else {
                    p.broken = true;
                }
            }
            "caught_up" => {}
            other => panic!("unexpected {other}"),
        }
    }

    async fn read(&mut self, s: &mut Stream, n: usize) -> Vec<Value> {
        let mut got = Vec::with_capacity(n);
        for _ in 0..n {
            let r = s.next().await.expect("the stream stays open");
            self.apply(&r);
            got.push(r);
        }
        got
    }

    fn text_of(&self, message_id: &str) -> &str {
        self.messages
            .iter()
            .find(|m| m["id"] == message_id)
            .and_then(|m| m["text"].as_str())
            .unwrap()
    }
}

// ---- Sending ----

#[tokio::test]
async fn a_send_commits_once_and_every_retry_gets_its_receipt() {
    let (port, app, admin, _) = serve_app().await;
    let ana = person(port, &app, &admin, "acct_ana").await;
    let bob = person(port, &app, &admin, "acct_bob").await;
    let (sa, sb) = (scope_of(&app, "acct_ana"), scope_of(&app, "acct_bob"));
    open_thread(&app, "th_ana", "Ana's", &["acct_ana"]);
    open_thread(&app, "th_bob", "Bob's", &["acct_bob"]);
    let h = head(&app, &sa);
    let mut stream = Stream::resume(port, &ana, &h.cursor).await;
    assert_eq!(stream.next().await, Some(caught_up(&h.epoch, h.seq)));

    let body = send_body("cmd_ana_send_0001", "th_ana", "0", "What’s on today?");
    let (code, first) = post(port, &ana, &body).await;
    assert_eq!(code, 200, "{first}");
    assert_eq!(first["state"], "committed");
    assert_eq!(
        (first["epoch"].as_str(), first["seq"].as_str()),
        (Some(h.epoch.as_str()), Some("2"))
    );
    assert_eq!(first["entity"]["kind"], "message");
    let commit = stream.next().await.unwrap();
    assert_eq!(commit["data"]["commandId"], "cmd_ana_send_0001");
    assert_eq!(
        commit["data"]["changes"][0]["message"]["id"],
        first["entity"]["id"]
    );
    assert_eq!(
        commit["data"]["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["kind"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["message.created", "draft.updated", "run.updated"]
    );

    for _ in 0..3 {
        assert_eq!(
            post(port, &ana, &body).await,
            (200, first.clone()),
            "a retry gets the stored answer"
        );
    }
    assert_eq!(
        get(port, &ana, "/api/v1/commands/cmd_ana_send_0001").await,
        (200, first.clone())
    );
    stream.quiet().await;
    assert_eq!(
        snapshot(port, &ana).await["messages"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "one message for every retry"
    );

    let (code, reused) = post(
        port,
        &ana,
        &send_body("cmd_ana_send_0001", "th_ana", "0", "Something else"),
    )
    .await;
    assert_eq!(
        (code, reused["code"].as_str()),
        (409, Some("command_id_reused"))
    );
    let later_kind = json!({ "protocolVersion": "1.0", "commandId": "cmd_ana_send_0001", "kind": "draft.save", "threadId": "th_ana", "baseRev": "1", "text": "x" });
    let (code, reused) = post(port, &ana, &later_kind).await;
    assert_eq!(
        (code, reused["code"].as_str()),
        (409, Some("command_id_reused")),
        "a used ID is reused whatever its kind"
    );
    let stale_save = json!({ "protocolVersion": "1.0", "commandId": "cmd_ana_save_0001", "kind": "draft.save", "threadId": "th_ana", "baseRev": "0", "text": "x" });
    let (code, conflict) = post(port, &ana, &stale_save).await;
    assert_eq!(
        (code, &conflict["draft"]["sent"]["messageId"]),
        (409, &first["entity"]["id"]),
        "a save over the revision the send consumed conflicts: {conflict}"
    );
    let not_found = json!({ "code": "not_found", "error": "No such command." });
    assert_eq!(
        get(port, &bob, "/api/v1/commands/cmd_ana_send_0001").await,
        (404, not_found.clone()),
        "only the sender finds it"
    );
    let (code, bobs) = post(
        port,
        &bob,
        &send_body("cmd_ana_send_0001", "th_bob", "0", "Mine"),
    )
    .await;
    assert_eq!(
        code, 200,
        "the same ID from another Account is another command: {bobs}"
    );
    assert_ne!(bobs["entity"]["id"], first["entity"]["id"]);

    // A stale Draft revision: a stored 409 with the Draft as it is.
    let stale = send_body("cmd_ana_send_0002", "th_ana", "0", "Again");
    let (code, conflict) = post(port, &ana, &stale).await;
    assert_eq!(
        (
            code,
            conflict["code"].as_str(),
            conflict["commandId"].as_str()
        ),
        (409, Some("revision_conflict"), Some("cmd_ana_send_0002"))
    );
    assert_eq!(
        conflict["entity"],
        json!({ "kind": "draft", "id": "th_ana", "rev": "1" })
    );
    assert_eq!(
        (
            conflict["draft"]["rev"].as_str(),
            conflict["draft"]["sent"]["messageId"].as_str()
        ),
        (Some("1"), first["entity"]["id"].as_str())
    );
    assert_eq!(post(port, &ana, &stale).await, (409, conflict.clone()));
    let (code, receipt) = get(port, &ana, "/api/v1/commands/cmd_ana_send_0002").await;
    assert_eq!(
        (code, receipt["state"].as_str(), &receipt["rejection"]),
        (200, Some("rejected"), &conflict)
    );
    let (code, _) = post(
        port,
        &ana,
        &send_body("cmd_ana_send_0003", "th_ana", "1", "Next"),
    )
    .await;
    assert_eq!(code, 200, "the current revision sends");
    verify(&app, &sa);
    verify(&app, &sb);
}

#[tokio::test]
async fn bad_or_foreign_sends_are_refused_and_not_kept() {
    let (port, app, admin, key) = serve_app().await;
    let ana = person(port, &app, &admin, "acct_ana").await;
    person(port, &app, &admin, "acct_bob").await;
    open_thread(&app, "th_bob", "Bob's", &["acct_bob"]);
    open_thread(&app, "th_ana", "Ana's", &["acct_ana"]);
    let before = head(&app, &scope_of(&app, "acct_ana"));

    let foreign = send_body("cmd_ana_send_0001", "th_bob", "0", "Peek");
    assert_eq!(
        post(port, &ana, &foreign).await,
        (
            422,
            json!({ "code": "invalid_target", "error": "No such thread." })
        )
    );
    assert_eq!(
        post(
            port,
            &ana,
            &send_body("cmd_ana_send_0001", "th_none", "0", "x")
        )
        .await
        .0,
        422,
        "a missing thread looks the same"
    );
    assert_eq!(
        get(port, &ana, "/api/v1/commands/cmd_ana_send_0001")
            .await
            .0,
        404,
        "a refusal isn't kept"
    );

    let (code, _, res) = call_with(port, "POST", "/api/v1/commands", &ana, V1, "not json").await;
    assert_eq!(
        (code, parse(&res)["code"].as_str()),
        (400, Some("invalid_request"))
    );
    let mut extra = send_body("cmd_ana_send_0002", "th_ana", "0", "x");
    extra["botId"] = json!("bot_scout");
    let mut old = send_body("cmd_ana_send_0003", "th_ana", "0", "x");
    old["protocolVersion"] = json!("0.9");
    for body in [
        extra,
        old,
        send_body("cmd_ana_send_0004", "th_ana", "0", ""),
        send_body("cmd_ana_send_0005", "th_ana", "-1", "x"),
        json!({ "commandId": "cmd_ana_send_0006", "kind": "message.send" }),
    ] {
        let (code, res) = post(port, &ana, &body).await;
        assert_eq!(
            (code, res["code"].as_str()),
            (400, Some("invalid_request")),
            "{body}"
        );
    }
    let arrange =
        json!({ "protocolVersion": "1.0", "commandId": "cmd_ana_kind_0001", "kind": "bots.arrange" });
    assert_eq!(
        post(port, &ana, &arrange).await.0,
        501,
        "bots.arrange is a later slice's"
    );
    assert_eq!(
        head(&app, &scope_of(&app, "acct_ana")).seq,
        before.seq,
        "nothing committed"
    );

    let (_, reader) = user_with(port, &admin, "r@example.com", "readonly").await;
    assert_eq!(
        post(
            port,
            &reader,
            &send_body("cmd_reader_0001", "th_ana", "0", "x")
        )
        .await
        .0,
        403
    );
    let bot = key.auth(
        &app.db
            .create_bot("A", "#fff", "waddle", "claude", None, true)
            .id,
    );
    assert_eq!(
        post(port, &bot, &send_body("cmd_bot_00001", "th_ana", "0", "x"))
            .await
            .0,
        403,
        "a Bot sends through its run, not as a person"
    );
}

// ---- Streaming ----

#[tokio::test]
async fn tool_steps_and_runs_reach_the_stream_and_the_snapshot() {
    let (port, app, admin, _) = serve_app().await;
    let ana = person(port, &app, &admin, "acct_ana").await;
    open_thread(&app, "th_1", "Today", &["acct_ana"]);
    let (code, _) = post(
        port,
        &ana,
        &send_body("cmd_ana_send_0001", "th_1", "0", "Plan my day"),
    )
    .await;
    assert_eq!(code, 200);
    let run = last_run(port, &ana).await;
    let snap = snapshot(port, &ana).await;
    let mut s = Stream::resume(port, &ana, snap["cursor"].as_str().unwrap()).await;
    let mut m = Mirror::of(&snap);
    m.read(&mut s, 1).await;

    bot(
        &app,
        "th_1",
        vec![running(&run), step("stp_1", &run, None, StepState::Running)],
    );
    bot(
        &app,
        "th_1",
        vec![step("stp_2", &run, Some("stp_1"), StepState::Running)],
    );
    bot(
        &app,
        "th_1",
        vec![
            Op::Run {
                id: run.clone(),
                state: RunState::Waiting,
                waiting_reason: Some("Needs your OK".into()),
            },
            step("stp_2", &run, Some("stp_1"), StepState::Waiting),
        ],
    );
    bot(
        &app,
        "th_1",
        vec![
            running(&run),
            step("stp_2", &run, Some("stp_1"), StepState::Succeeded),
            step("stp_1", &run, None, StepState::Failed),
        ],
    );
    let got = m.read(&mut s, 4).await;
    let changes = |i: usize| got[i]["data"]["changes"].as_array().unwrap().clone();
    assert_eq!(
        changes(0)[1]["step"],
        json!({ "id": "stp_1", "runId": run, "tool": "calendar.read", "title": "Reading your calendar", "rev": "1", "state": "running" })
    );
    assert_eq!(changes(1)[0]["step"]["parentId"], "stp_1");
    assert_eq!(
        (
            changes(2)[0]["run"]["state"].as_str(),
            changes(2)[0]["run"]["waitingReason"].as_str()
        ),
        (Some("waiting"), Some("Needs your OK"))
    );
    assert_eq!(
        (
            changes(3)[1]["step"]["rev"].as_str(),
            changes(3)[1]["step"]["state"].as_str()
        ),
        (Some("3"), Some("succeeded"))
    );
    assert_eq!(changes(3)[0]["run"].get("waitingReason"), None);
    assert_eq!(
        (
            m.runs[&run].as_str(),
            m.steps["stp_1"].as_str(),
            m.steps["stp_2"].as_str()
        ),
        ("running", "failed", "succeeded")
    );

    // An ended Step doesn't move again, and nothing reaches the stream for the refusal.
    let server = app.protocol.server_id(&app.db).to_string();
    assert!(
        app.db
            .with_conn(|c| chat::commit(
                c,
                &server,
                "th_1",
                AT,
                vec![step("stp_1", &run, None, StepState::Running)]
            ))
            .is_err()
    );
    bot(
        &app,
        "th_1",
        vec![Op::Run {
            id: run.clone(),
            state: RunState::Succeeded,
            waiting_reason: None,
        }],
    );
    m.read(&mut s, 1).await;
    assert!(
        app.db
            .with_conn(|c| chat::commit(
                c,
                &server,
                "th_1",
                AT,
                vec![step("stp_3", &run, None, StepState::Running)]
            ))
            .is_err(),
        "nor does an ended Run take Steps"
    );
    s.quiet().await;

    let snap = snapshot(port, &ana).await;
    let fresh = Mirror::of(&snap);
    assert_eq!(
        (fresh.runs.clone(), fresh.steps.clone(), fresh.seq),
        (m.runs.clone(), m.steps.clone(), m.seq),
        "the snapshot is the stream's sum"
    );
    assert_eq!(snap["steps"][1]["parentId"], "stp_1");
    verify(&app, &scope_of(&app, "acct_ana"));
}

#[tokio::test]
async fn joining_at_any_point_of_a_stream_gets_every_byte_once() {
    let (port, app, admin, _) = serve_app().await;
    let ana = person(port, &app, &admin, "acct_ana").await;
    open_thread(&app, "th_1", "Today", &["acct_ana"]);
    assert_eq!(
        post(
            port,
            &ana,
            &send_body("cmd_ana_send_0001", "th_1", "0", "Write a long one")
        )
        .await
        .0,
        200
    );
    let run = last_run(port, &ana).await;
    bot(&app, "th_1", vec![running(&run), open("rpl_1", &run)]);

    let chunks: Vec<String> = (0..300)
        .map(|i| {
            if i % 3 == 0 {
                format!("é{i}’ ")
            } else {
                format!("w{i} ")
            }
        })
        .collect();
    let full: String = chunks.concat();
    let writer = {
        let (app, chunks) = (app.clone(), chunks.clone());
        tokio::spawn(async move {
            for (i, c) in chunks.iter().enumerate() {
                let d = delta(&app, "rpl_1", c);
                assert_eq!(
                    d["offset"].as_u64().unwrap() as usize,
                    chunks[..i].concat().len(),
                    "contiguous byte offsets"
                );
                if i % 5 == 0 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        })
    };
    // Windows join at different points: a snapshot, then the stream from its cursor.
    let mut joined = Vec::new();
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(15)).await;
        let snap = snapshot(port, &ana).await;
        let s = Stream::resume(port, &ana, snap["cursor"].as_str().unwrap()).await;
        joined.push((Mirror::of(&snap), s));
    }
    writer.await.unwrap();
    let late = snapshot(port, &ana).await;
    assert_eq!(
        late["replies"][0]["text"], full,
        "the snapshot carries the whole prefix"
    );
    joined.push((
        Mirror::of(&late),
        Stream::resume(port, &ana, late["cursor"].as_str().unwrap()).await,
    ));
    let closed = bot(
        &app,
        "th_1",
        vec![
            close("rpl_1"),
            Op::Run {
                id: run.clone(),
                state: RunState::Succeeded,
                waiting_reason: None,
            },
        ],
    );
    let message_id = closed[0].event.changes[0]["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    for (i, (m, s)) in joined.iter_mut().enumerate() {
        while !m.closed.contains("rpl_1") {
            let r = s.next().await.expect("open");
            m.apply(&r);
            if let Some(p) = m.previews.get("rpl_1") {
                assert!(
                    !p.broken && full.starts_with(&p.text),
                    "window {i}: a preview is always a prefix"
                );
            }
        }
        assert_eq!(m.finals["rpl_1"], full, "window {i}: every byte, once");
        assert_eq!(m.text_of(&message_id), full, "window {i}: the final text");
        assert!(!m.stale);
        s.quiet().await;
    }
    assert!(
        joined.iter().any(|(m, _)| m.repeats > 0),
        "some window joined with a prefix"
    );
    verify(&app, &scope_of(&app, "acct_ana"));
}

#[tokio::test]
async fn another_account_sees_nothing_of_a_thread_it_isnt_in() {
    let (port, app, admin, _) = serve_app().await;
    let ana = person(port, &app, &admin, "acct_ana").await;
    let bob = person(port, &app, &admin, "acct_bob").await;
    open_thread(&app, "th_ana", "Ana's", &["acct_ana"]);
    open_thread(&app, "th_team", "Team", &["acct_ana", "acct_bob"]);
    let (hb, hb_snap) = (
        head(&app, &scope_of(&app, "acct_bob")),
        snapshot(port, &bob).await,
    );
    let mut sb = Stream::resume(port, &bob, &hb.cursor).await;
    assert_eq!(sb.next().await, Some(caught_up(&hb.epoch, hb.seq)));

    assert_eq!(
        post(
            port,
            &ana,
            &send_body("cmd_ana_send_0001", "th_ana", "0", "Private")
        )
        .await
        .0,
        200
    );
    let run = last_run(port, &ana).await;
    bot(
        &app,
        "th_ana",
        vec![
            running(&run),
            open("rpl_ana", &run),
            step("stp_1", &run, None, StepState::Running),
        ],
    );
    delta(&app, "rpl_ana", "secret");
    sb.quiet().await;
    assert_eq!(
        get(port, &bob, "/api/v1/replies/rpl_ana").await,
        (
            404,
            json!({ "code": "not_found", "error": "No such reply." })
        )
    );
    assert_eq!(
        get(port, &ana, "/api/v1/replies/rpl_ana").await.1["text"],
        "secret"
    );
    let snap = snapshot(port, &bob).await;
    for k in CHAT {
        assert_eq!(snap[k], hb_snap[k], "{k}");
    }
    assert!(snap["messages"].as_array().unwrap().is_empty());
    assert_eq!(snap["runs"], json!([]));

    // The shared thread reaches both, each at its own sequence, the message the same.
    let ha = head(&app, &scope_of(&app, "acct_ana"));
    let mut sa = Stream::resume(port, &ana, &ha.cursor).await;
    let first = sa.next().await.unwrap();
    assert_eq!(
        (first["event"].as_str(), first["data"]["text"].as_str()),
        (Some("delta"), Some("secret")),
        "a stream first sends what is streaming"
    );
    assert_eq!(sa.next().await, Some(caught_up(&ha.epoch, ha.seq)));
    let (code, sent) = post(
        port,
        &bob,
        &send_body("cmd_bob_send_0001", "th_team", "0", "@Scout hi"),
    )
    .await;
    assert_eq!(code, 200);
    let (a, b) = (sa.next().await.unwrap(), sb.next().await.unwrap());
    assert_eq!(
        a["data"]["changes"][0]["message"]["id"],
        sent["entity"]["id"]
    );
    assert_eq!(
        b["data"]["changes"][0]["message"]["id"],
        sent["entity"]["id"]
    );
    assert_eq!(a["data"]["changes"][0]["message"]["seq"], a["data"]["seq"]);
    assert_eq!(b["data"]["changes"][0]["message"]["seq"], b["data"]["seq"]);
    assert_ne!(a["data"]["seq"], b["data"]["seq"]);
    assert_eq!(
        a["data"].get("commandId"),
        None,
        "only the sender gets its command ID"
    );
    assert_eq!(
        a["data"]["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|ch| ch["kind"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["message.created", "unread.updated"],
        "nor its Draft, and the message is unread for the other member"
    );
    assert_eq!(b["data"]["changes"][1]["kind"], "draft.updated");
    // A reply in the shared thread streams to both.
    let other = bot(
        &app,
        "th_team",
        vec![Op::Post {
            text: "On it".into(),
            run_id: None,
        }],
    );
    assert_eq!(other.len(), 2);
    sa.next().await;
    sb.next().await;
    sb.quiet().await;
    verify(&app, &scope_of(&app, "acct_ana"));
    verify(&app, &scope_of(&app, "acct_bob"));
}

// ---- The trace ----

fn trace_step<'a>(trace: &'a Value, note: &str) -> &'a Value {
    trace["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["note"].as_str().is_some_and(|n| n.starts_with(note)))
        .unwrap_or_else(|| panic!("no step {note}"))
}

/// The trace's records of a step, without those it makes up to show a client's faults
/// (`duplicate`, `reordered` and `late` deliveries) and without `caught_up`, which each
/// stream sends once.
fn records(step: &Value) -> Vec<Value> {
    step["sse"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r.get("delivery").is_none() && r["event"] != "caught_up")
        .map(untimed)
        .collect()
}

fn check_sections(names: &Names, got: &Value, want: &Value, note: &str) {
    for k in CHAT {
        assert_eq!(
            untimed(&names.as_fixture(&got[k])),
            untimed(&want[k]),
            "{note}: {k}"
        );
    }
}

/// What the trace expects of each window at the end.
fn check_end(names: &Names, m: &Mirror, want: &Value, note: &str) {
    assert_eq!(
        (
            m.seq.to_string(),
            names.as_fixture(&json!(m.epoch)),
            m.stale
        ),
        (
            want["seq"].as_str().unwrap().to_string(),
            want["epoch"].clone(),
            false
        ),
        "{note}"
    );
    let messages: Vec<Value> = m
        .messages
        .iter()
        .map(|x| json!({ "id": x["id"], "text": x["text"] }))
        .collect();
    assert_eq!(
        names.as_fixture(&json!({ "th_1": messages })),
        want["messages"],
        "{note}"
    );
    assert!(m.previews.is_empty(), "{note}: no preview left");
    let drafts: BTreeMap<_, _> = m
        .drafts
        .iter()
        .map(|(t, d)| (t.clone(), json!({ "rev": d["rev"], "text": d["text"] })))
        .collect();
    assert_eq!(json!(drafts), want["drafts"], "{note}");
    let runs: BTreeMap<_, _> = m
        .runs
        .iter()
        .map(|(id, state)| {
            (
                names.as_fixture(&json!(id)).as_str().unwrap().to_string(),
                state.clone(),
            )
        })
        .collect();
    assert_eq!(json!(runs), want["runs"], "{note}");
    assert_eq!(json!(m.steps), want["steps"], "{note}");
}

/// Replays `protocol/v1/fixtures/m1-stream-mid-join.json` on the real router, with a
/// fourth window (Windows) joining later still. The iPhone sends and watches; the Mac joins
/// mid-stream from a snapshot; the web resumes an old epoch's cursor and resnapshots; the
/// iPhone drops off and resumes. Every window ends on the same message, its preview gone,
/// with no chunk missing or applied twice. botd serves no fault the trace makes up, so a
/// delta never arrives out of order or after `reply.closed`.
#[tokio::test]
async fn m1_replays_on_four_windows() {
    let trace: Value = serde_json::from_str(M1).unwrap();
    let (port, app, admin, _) = serve_app().await;
    app.db.set_setting("protocol_server_id", "srv_home");
    let ana = person(port, &app, &admin, "acct_ana").await;
    let scope = scope_of(&app, "acct_ana");
    let server = scope.server_id.clone();
    let mut names = Names::default();

    // An earlier epoch whose cursor the web still holds, then the trace's state at 40.
    let old = head(&app, &scope);
    fill(&app, &scope, 17);
    let old_cursor = scope.cursor(&old.epoch, 17);
    app.db
        .with_conn(|c| log::new_epoch(c, &scope, EpochEnd::Reset, AT))
        .unwrap();
    open_thread(&app, "th_1", "Today", &["acct_ana"]);
    fill(&app, &scope, 38 - head(&app, &scope).seq);
    let morning = bot(
        &app,
        "th_1",
        vec![Op::Post {
            text: "Morning. Ask me about your day.".into(),
            run_id: None,
        }],
    );
    names.alias(
        "msg_1",
        morning[0].event.changes[0]["message"]["id"]
            .as_str()
            .unwrap(),
    );
    // Ana has read it: her marker is at 39, set by that commit.
    let msg_1 = morning[0].event.changes[0]["message"]["id"]
        .as_str()
        .unwrap();
    let epoch = head(&app, &scope).epoch;
    app.db
        .with_conn(|c| {
            c.execute(
                "INSERT INTO protocol_read_markers (server_id, account_id, thread_id, seq, message_id, epoch, at_seq) VALUES (?1, ?2, 'th_1', 39, ?3, ?4, 39)",
                rusqlite::params![server, scope.account_id, msg_1, epoch],
            )
        })
        .unwrap();
    app.db
        .with_conn(|c| chat::put_draft(c, &server, "acct_ana", "th_1", 2, "What’s on today?", AT))
        .unwrap();

    // iPhone: snapshot at 40 and the stream after it.
    let want = &trace_step(&trace, "Takes a snapshot at 40")["response"]["body"];
    let snap = snapshot(port, &ana).await;
    names.bind("ep_1", snap["epoch"].as_str().unwrap());
    for n in 40..=44 {
        names.bind(
            &format!("cur_1_{n}"),
            &scope.cursor(snap["epoch"].as_str().unwrap(), n),
        );
    }
    assert_eq!(snap["cursor"].as_str(), Some(names.real("cur_1_40")));
    assert_eq!(names.as_fixture(&snap["head"]), want["head"]);
    check_sections(&names, &snap, want, "iPhone at 40");
    let mut iphone = Mirror::of(&snap);
    let mut si = Stream::resume(port, &ana, names.real("cur_1_40")).await;
    iphone.read(&mut si, 1).await;

    // Web: the old epoch's cursor is refused; it resnapshots and streams by the query.
    let refused = trace_step(&trace, "Resumes a cursor from a previous epoch");
    let (code, _, body) = Stream::open(
        port,
        "/api/v1/events",
        &ana,
        &format!("{V1}Last-Event-ID: {old_cursor}\r\n"),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(
        (code, body["code"].clone(), body["reason"].clone()),
        (
            410,
            refused["response"]["body"]["code"].clone(),
            refused["response"]["body"]["reason"].clone()
        )
    );
    let snap = snapshot(port, &ana).await;
    check_sections(
        &names,
        &snap,
        &trace_step(&trace, "Resnapshots at 40")["response"]["body"],
        "web at 40",
    );
    let mut web = Mirror::of(&snap);
    let mut sw = Stream::open(
        port,
        &format!("/api/v1/events?cursor={}", names.real("cur_1_40")),
        &ana,
        V1,
    )
    .await
    .unwrap();
    web.read(&mut sw, 1).await;

    // iPhone sends Draft revision 2; the Bot starts, reads the calendar and streams.
    let send = trace_step(&trace, "Sends its Draft revision 2");
    let (code, got) = post(port, &ana, &send["request"]["body"]).await;
    names.alias("msg_2", got["entity"]["id"].as_str().unwrap());
    assert_eq!(
        (code, names.as_fixture(&got)),
        (200, send["response"]["body"].clone())
    );
    let run = last_run(port, &ana).await;
    names.alias("run_1", &run);
    let job = snapshot(port, &ana).await["runs"][0]["jobId"]
        .as_str()
        .unwrap()
        .to_string();
    names.alias("job_1", &job);
    bot(
        &app,
        "th_1",
        vec![
            running(&run),
            step("stp_1", &run, None, StepState::Running),
            open("rpl_1", &run),
        ],
    );
    delta(&app, "rpl_1", "You’ve got ");
    delta(&app, "rpl_1", "two meetings");
    let want = records(trace_step(&trace, "The send, the consumed Draft"));
    for (who, m, s) in [("iPhone", &mut iphone, &mut si), ("web", &mut web, &mut sw)] {
        let got: Vec<Value> = m
            .read(s, 4)
            .await
            .iter()
            .map(|r| untimed(&names.as_fixture(r)))
            .collect();
        assert_eq!(got, want, "{who}");
    }

    // Mac joins mid-stream: the snapshot has the prefix; the stream's chunks of it are repeats.
    let snap = snapshot(port, &ana).await;
    check_sections(
        &names,
        &snap,
        &trace_step(&trace, "Joins mid-stream")["response"]["body"],
        "Mac at 42",
    );
    assert_eq!(snap["cursor"].as_str(), Some(names.real("cur_1_42")));
    let mut mac = Mirror::of(&snap);
    let mut sm = Stream::resume(port, &ana, names.real("cur_1_42")).await;
    let got = mac.read(&mut sm, 3).await;
    assert_eq!(
        got.iter()
            .map(|r| r["event"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["delta", "delta", "caught_up"],
        "the chunks it may hold, then caught_up"
    );
    assert_eq!(
        (mac.repeats, mac.previews["rpl_1"].text.as_str()),
        (2, "You’ve got two meetings")
    );

    let more = delta(&app, "rpl_1", " and a call.");
    assert_eq!(
        untimed(&names.as_fixture(&delta_record(&more))),
        records(trace_step(&trace, "Keeps streaming"))[0]
    );
    for m in [
        (&mut iphone, &mut si),
        (&mut web, &mut sw),
        (&mut mac, &mut sm),
    ] {
        assert_eq!(m.0.read(m.1, 1).await, [delta_record(&more)]);
    }

    // The iPhone loses the network; Windows joins with the longer prefix.
    drop(si);
    let snap = snapshot(port, &ana).await;
    assert_eq!(snap["replies"][0]["nextOffset"], 37);
    let mut windows = Mirror::of(&snap);
    let mut sx = Stream::resume(port, &ana, snap["cursor"].as_str().unwrap()).await;
    windows.read(&mut sx, 4).await;
    assert_eq!(windows.repeats, 3);

    let last = delta(&app, "rpl_1", " Lunch is free.");
    assert_eq!(last["offset"], 37);
    for m in [
        (&mut web, &mut sw),
        (&mut mac, &mut sm),
        (&mut windows, &mut sx),
    ] {
        assert_eq!(m.0.read(m.1, 1).await, [delta_record(&last)]);
    }
    let refetch = trace_step(&trace, "Refetches the reply after the gap");
    let (code, got) = get(port, &ana, "/api/v1/replies/rpl_1").await;
    assert_eq!(
        (code, names.as_fixture(&got)),
        (200, refetch["response"]["body"].clone())
    );

    // The Step ends; the final message lands with reply.closed and the Run's end.
    bot(
        &app,
        "th_1",
        vec![step("stp_1", &run, None, StepState::Succeeded)],
    );
    let closed = bot(
        &app,
        "th_1",
        vec![
            close("rpl_1"),
            Op::Run {
                id: run.clone(),
                state: RunState::Succeeded,
                waiting_reason: None,
            },
        ],
    );
    let msg_3 = closed[0].event.changes[0]["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    names.alias("msg_3", &msg_3);
    let want = records(trace_step(&trace, "The step ends"));
    for (who, m, s) in [
        ("web", &mut web, &mut sw),
        ("Mac", &mut mac, &mut sm),
        ("Windows", &mut windows, &mut sx),
    ] {
        let got: Vec<Value> = m
            .read(s, 2)
            .await
            .iter()
            .map(|r| untimed(&names.as_fixture(r)))
            .collect();
        assert_eq!(got, want, "{who}");
        s.quiet().await;
    }
    assert!(
        app.db
            .with_conn(|c| chat::append_delta(c, "rpl_1", " Late."))
            .is_err(),
        "a closed reply takes no delta"
    );

    // The iPhone comes back and resumes after 42: 43 and 44, then caught_up, and no delta.
    let mut si = Stream::resume(port, &ana, names.real("cur_1_42")).await;
    let got = iphone.read(&mut si, 3).await;
    let want = records(trace_step(&trace, "Replays 43 and 44"));
    assert_eq!(
        got[..2]
            .iter()
            .map(|r| untimed(&names.as_fixture(r)))
            .collect::<Vec<_>>(),
        want
    );
    assert_eq!(got[2], caught_up(&iphone.epoch, 44));
    si.quiet().await;

    // The web's resnapshot at 44 is what every window has.
    let snap = snapshot(port, &ana).await;
    check_sections(
        &names,
        &snap,
        &trace_step(&trace, "Resnapshots after going stale")["response"]["body"],
        "web at 44",
    );
    let mut sw2 = Stream::open(
        port,
        &format!("/api/v1/events?cursor={}", snap["cursor"].as_str().unwrap()),
        &ana,
        V1,
    )
    .await
    .unwrap();
    assert_eq!(sw2.next().await, Some(caught_up(&iphone.epoch, 44)));
    let fresh = Mirror::of(&snap);
    for (who, m) in [
        ("iphone", &iphone),
        ("mac", &mac),
        ("web", &web),
        ("windows", &windows),
    ] {
        check_end(
            &names,
            m,
            &trace["expect"][if who == "windows" { "mac" } else { who }],
            who,
        );
        assert_eq!(
            untimed(&json!(m.messages)),
            untimed(&json!(fresh.messages)),
            "{who}: the same messages as a snapshot"
        );
        assert_eq!(
            (&m.drafts, &m.runs, &m.steps),
            (&fresh.drafts, &fresh.runs, &fresh.steps),
            "{who}"
        );
        if who != "iphone" {
            assert_eq!(
                m.finals.get("rpl_1").map(String::as_str),
                Some(m.text_of(&msg_3)),
                "{who}: the preview was the final text"
            );
        }
    }
    verify(&app, &scope);
}
