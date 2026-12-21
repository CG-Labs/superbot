//! The chat domain against the ordered log: fan-out, sends, Runs and Steps, streaming
//! replies and isolation, checked through the log's own commits and the snapshot sections.

use super::*;
use crate::protocol_log::{self as log, Answer, Scope};
use rusqlite::Connection;
use serde_json::{Value, json};

const AT: i64 = 1_797_724_900_000;
const SRV: &str = "srv_alpha";

fn db() -> Connection {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    log::install(&c).unwrap();
    crate::protocol::read::install(&c).unwrap();
    install(&c).unwrap();
    c
}

fn scope(account: &str) -> Scope {
    Scope::new(SRV, account).unwrap()
}

fn send_body(command_id: &str, thread: &str, draft_rev: &str, text: &str) -> Value {
    json!({ "protocolVersion": "1", "commandId": command_id, "kind": "message.send", "threadId": thread, "draftRev": draft_rev, "text": text })
}

fn submit(c: &Connection, account: &str, body: &Value) -> Answer {
    log::submit(c, &scope(account), body, AT, |ctx| send(ctx, "1", body)).unwrap()
}

fn kinds(changes: &[Value]) -> Vec<&str> {
    changes
        .iter()
        .map(|ch| ch["kind"].as_str().unwrap())
        .collect()
}

fn events(c: &Connection, account: &str) -> Vec<log::Event> {
    let s = scope(account);
    let head = log::head(c, &s, AT).unwrap();
    let start = s.cursor(&head.epoch, 0);
    log::events_after(c, &s, &start, 1000)
        .unwrap()
        .unwrap()
        .events
}

fn section(c: &Connection, account: &str, name: &str) -> Vec<Value> {
    sections(c, account).unwrap()[name]
        .as_array()
        .unwrap()
        .clone()
}

fn clean(c: &Connection, accounts: &[&str]) {
    for a in accounts {
        assert_eq!(log::verify(c, &scope(a)).unwrap(), Vec::<String>::new());
    }
}

/// A private thread of alice's with a Run streaming a reply.
fn streaming(c: &Connection) -> (String, String) {
    open_thread(c, SRV, AT, "thr_solo", "bot_ada", "Solo", &["acct_alice"]).unwrap();
    let a = submit(
        c,
        "acct_alice",
        &send_body("cmd_send_0001", "thr_solo", "0", "hi"),
    );
    assert_eq!(a.status, 200, "{}", a.body);
    let run = section(c, "acct_alice", "runs")[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    commit(
        c,
        SRV,
        "thr_solo",
        AT,
        vec![
            Op::Run {
                id: run.clone(),
                state: RunState::Running,
                waiting_reason: None,
            },
            Op::OpenReply {
                id: "rpl_one".into(),
                run_id: run.clone(),
            },
        ],
    )
    .unwrap();
    (run, "rpl_one".into())
}

#[test]
fn a_thread_reaches_each_member_at_its_own_sequence() {
    let c = db();
    open_thread(&c, SRV, AT, "thr_solo", "bot_ada", "Solo", &["acct_bob"]).unwrap();
    let made = open_thread(
        &c,
        SRV,
        AT,
        "thr_team",
        "bot_ada",
        "Team",
        &["acct_bob", "acct_alice"],
    )
    .unwrap();
    assert_eq!(made.len(), 2);
    commit(
        &c,
        SRV,
        "thr_team",
        AT,
        vec![Op::Post {
            text: "hello".into(),
            run_id: None,
        }],
    )
    .unwrap();

    let alice = section(&c, "acct_alice", "messages");
    let bob = section(&c, "acct_bob", "messages");
    assert_eq!(alice.len(), 1);
    assert_eq!(alice[0]["id"], bob[0]["id"]);
    assert_eq!(alice[0]["seq"], "2");
    assert_eq!(bob[0]["seq"], "3");
    let threads: Vec<_> = section(&c, "acct_alice", "threads")
        .iter()
        .map(|t| t["id"].clone())
        .collect();
    assert_eq!(threads, [json!("thr_team")]);
    assert_eq!(section(&c, "acct_alice", "threads")[0]["shared"], true);
    for (who, seq) in [("acct_alice", 2), ("acct_bob", 3)] {
        let last = events(&c, who).pop().unwrap();
        assert_eq!(last.seq, seq);
        assert_eq!(last.changes[0]["message"]["seq"], seq.to_string());
    }
    clean(&c, &["acct_alice", "acct_bob"]);
}

#[test]
fn messages_of_one_commit_keep_their_order_in_the_snapshot() {
    let c = db();
    let (run, reply) = streaming(&c);
    append_delta(&c, &reply, "Done").unwrap();
    commit(
        &c,
        SRV,
        "thr_solo",
        AT,
        vec![
            Op::CloseReply {
                id: reply,
                outcome: Outcome::Final,
                text: None,
            },
            Op::Post {
                text: "And one more thing".into(),
                run_id: Some(run),
            },
        ],
    )
    .unwrap();
    for i in 0..20 {
        commit(
            &c,
            SRV,
            "thr_solo",
            AT,
            vec![
                Op::Post {
                    text: format!("{i}a"),
                    run_id: None,
                },
                Op::Post {
                    text: format!("{i}b"),
                    run_id: None,
                },
                Op::Post {
                    text: format!("{i}c"),
                    run_id: None,
                },
            ],
        )
        .unwrap();
    }
    let streamed: Vec<Value> = events(&c, "acct_alice")
        .iter()
        .flat_map(|e| e.changes.clone())
        .filter(|ch| ch["kind"] == "message.created")
        .map(|ch| ch["message"]["id"].clone())
        .collect();
    let snapshot: Vec<Value> = section(&c, "acct_alice", "messages")
        .iter()
        .map(|m| m["id"].clone())
        .collect();
    assert_eq!(snapshot.len(), 1 + 2 + 60);
    assert_eq!(
        snapshot, streamed,
        "a snapshot orders messages as the stream did"
    );
}

#[test]
fn bad_threads_are_refused() {
    let c = db();
    assert!(open_thread(&c, SRV, AT, "thr_x", "bot_ada", "X", &[]).is_err());
    assert!(open_thread(&c, SRV, AT, "thr_x", "bot_ada", "X", &["acct_a", "acct_a"]).is_err());
    assert!(open_thread(&c, SRV, AT, "bad id", "bot_ada", "X", &["acct_a"]).is_err());
    open_thread(&c, SRV, AT, "thr_x", "bot_ada", "X", &["acct_a"]).unwrap();
    assert!(open_thread(&c, SRV, AT, "thr_x", "bot_ada", "X", &["acct_a"]).is_err());
    assert!(
        commit(
            &c,
            SRV,
            "thr_none",
            AT,
            vec![Op::Post {
                text: "x".into(),
                run_id: None
            }]
        )
        .is_err()
    );
    assert_eq!(events(&c, "acct_a").len(), 1);
}

#[test]
fn a_send_commits_once_and_a_retry_gets_the_stored_answer() {
    let c = db();
    open_thread(&c, SRV, AT, "thr_solo", "bot_ada", "Solo", &["acct_alice"]).unwrap();
    put_draft(&c, SRV, "acct_alice", "thr_solo", 3, "draft", AT).unwrap();
    let body = send_body("cmd_send_0001", "thr_solo", "3", "Find the bug");
    let first = submit(&c, "acct_alice", &body);
    assert_eq!(first.status, 200, "{}", first.body);
    assert!(!first.replay);
    let commit = &first.committed[0].event;
    assert_eq!(commit.command_id.as_deref(), Some("cmd_send_0001"));
    assert_eq!(
        kinds(&commit.changes),
        ["message.created", "draft.updated", "run.updated"]
    );
    let m = &commit.changes[0]["message"];
    assert_eq!(
        (
            m["role"].as_str(),
            m["authorId"].as_str(),
            m["text"].as_str(),
            m["state"].as_str()
        ),
        (
            Some("user"),
            Some("acct_alice"),
            Some("Find the bug"),
            Some("final")
        )
    );
    assert_eq!(first.body["entity"]["id"], m["id"]);
    let d = &commit.changes[1]["draft"];
    assert_eq!(d["rev"], "4");
    assert_eq!(d["text"], "");
    assert_eq!(d["sent"], json!({ "rev": "3", "messageId": m["id"] }));
    assert_eq!(commit.changes[2]["run"]["state"], "queued");

    let again = submit(&c, "acct_alice", &body);
    assert!(again.replay);
    assert_eq!((again.status, &again.body), (200, &first.body));
    assert!(again.committed.is_empty());
    assert_eq!(section(&c, "acct_alice", "messages").len(), 1);
    assert_eq!(section(&c, "acct_alice", "runs").len(), 1);
    assert_eq!(
        log::lookup(&c, &scope("acct_alice"), "cmd_send_0001").unwrap(),
        Some(first.body.clone())
    );
    assert_eq!(
        log::lookup(&c, &scope("acct_bob"), "cmd_send_0001").unwrap(),
        None
    );

    let reused = submit(
        &c,
        "acct_alice",
        &send_body("cmd_send_0001", "thr_solo", "3", "Other text"),
    );
    assert_eq!(
        (reused.status, reused.body["code"].as_str()),
        (409, Some("command_id_reused"))
    );
    assert_eq!(section(&c, "acct_alice", "messages").len(), 1);
    clean(&c, &["acct_alice"]);
}

#[test]
fn a_stale_draft_is_a_stored_conflict_and_changes_nothing() {
    let c = db();
    open_thread(&c, SRV, AT, "thr_solo", "bot_ada", "Solo", &["acct_alice"]).unwrap();
    let none = submit(
        &c,
        "acct_alice",
        &send_body("cmd_send_0001", "thr_solo", "2", "x"),
    );
    assert_eq!(none.status, 409);
    assert_eq!(none.body["code"], "revision_conflict");
    assert_eq!(
        none.body["draft"],
        json!({ "threadId": "thr_solo", "rev": "0", "text": "" })
    );

    put_draft(&c, SRV, "acct_alice", "thr_solo", 5, "newer", AT).unwrap();
    let stale = send_body("cmd_send_0002", "thr_solo", "4", "older");
    let a = submit(&c, "acct_alice", &stale);
    assert_eq!(a.status, 409);
    assert_eq!(a.body["commandId"], "cmd_send_0002");
    assert_eq!(
        a.body["entity"],
        json!({ "kind": "draft", "id": "thr_solo", "rev": "5" })
    );
    assert_eq!(a.body["draft"]["text"], "newer");
    assert!(a.committed.is_empty());
    assert!(section(&c, "acct_alice", "messages").is_empty());
    assert!(section(&c, "acct_alice", "runs").is_empty());
    let again = submit(&c, "acct_alice", &stale);
    assert!(again.replay);
    assert_eq!(again.status, 409);
    assert_eq!(
        log::lookup(&c, &scope("acct_alice"), "cmd_send_0002")
            .unwrap()
            .unwrap()["state"],
        "rejected"
    );
    clean(&c, &["acct_alice"]);
}

#[test]
fn bad_sends_are_refused_and_not_kept() {
    let c = db();
    open_thread(&c, SRV, AT, "thr_mine", "bot_ada", "Mine", &["acct_alice"]).unwrap();
    open_thread(&c, SRV, AT, "thr_bobs", "bot_ada", "Bob's", &["acct_bob"]).unwrap();
    let foreign = send_body("cmd_send_0001", "thr_bobs", "0", "peek");
    let a = submit(&c, "acct_alice", &foreign);
    assert_eq!(
        (a.status, a.body["code"].as_str()),
        (422, Some("invalid_target"))
    );
    assert_eq!(
        log::lookup(&c, &scope("acct_alice"), "cmd_send_0001").unwrap(),
        None
    );

    let mut extra = send_body("cmd_send_0002", "thr_mine", "0", "x");
    extra["botId"] = json!("bot_ada");
    let mut version = send_body("cmd_send_0003", "thr_mine", "0", "x");
    version["protocolVersion"] = json!("2");
    for body in [
        extra,
        version,
        send_body("cmd_send_0004", "thr_mine", "0", ""),
        send_body("cmd_send_0005", "thr_mine", "01", "x"),
        send_body("cmd_send_0006", "bad id", "0", "x"),
    ] {
        let a = submit(&c, "acct_alice", &body);
        assert_eq!(
            (a.status, a.body["code"].as_str()),
            (400, Some("invalid_request")),
            "{body}"
        );
    }
    let long = "é".repeat(MAX_TEXT + 1);
    assert_eq!(
        submit(
            &c,
            "acct_alice",
            &send_body("cmd_send_0007", "thr_mine", "0", &long)
        )
        .status,
        400
    );
    assert_eq!(
        submit(
            &c,
            "acct_alice",
            &send_body("cmd_send_0008", "thr_mine", "0", &"é".repeat(MAX_TEXT))
        )
        .status,
        200
    );
    assert_eq!(events(&c, "acct_bob").len(), 1);
    clean(&c, &["acct_alice", "acct_bob"]);
}

#[test]
fn a_shared_thread_posts_to_everyone_without_a_run_and_only_the_sender_sees_its_draft() {
    let c = db();
    open_thread(
        &c,
        SRV,
        AT,
        "thr_team",
        "bot_ada",
        "Team",
        &["acct_alice", "acct_bob"],
    )
    .unwrap();
    let a = submit(
        &c,
        "acct_alice",
        &send_body("cmd_send_0001", "thr_team", "0", "@team hi"),
    );
    assert_eq!(a.status, 200);
    assert_eq!(a.committed.len(), 2);
    let mut by: Vec<_> = a
        .committed
        .iter()
        .map(|k| {
            (
                k.scope.account_id.clone(),
                kinds(&k.event.changes).join(","),
                k.event.command_id.clone(),
            )
        })
        .collect();
    by.sort();
    assert_eq!(
        by[0],
        (
            "acct_alice".into(),
            "message.created,draft.updated".into(),
            Some("cmd_send_0001".into())
        )
    );
    assert_eq!(
        by[1],
        (
            "acct_bob".into(),
            "message.created,unread.updated".into(),
            None
        ),
        "Alice's message is unread for Bob"
    );
    assert!(section(&c, "acct_bob", "drafts").is_empty());
    assert!(section(&c, "acct_alice", "runs").is_empty());
    clean(&c, &["acct_alice", "acct_bob"]);
}

#[test]
fn runs_and_steps_move_forward_and_stop_once_ended() {
    let c = db();
    let (run, reply) = streaming(&c);
    let step = |state, detail: Option<&str>| Op::Step {
        id: "stp_grep".into(),
        run_id: run.clone(),
        parent_id: None,
        tool: "shell".into(),
        title: "Search the logs".into(),
        state,
        detail: detail.map(Into::into),
    };
    commit(
        &c,
        SRV,
        "thr_solo",
        AT,
        vec![step(StepState::Running, None)],
    )
    .unwrap();
    commit(
        &c,
        SRV,
        "thr_solo",
        AT,
        vec![step(StepState::Succeeded, Some("3 matches"))],
    )
    .unwrap();
    let steps = section(&c, "acct_alice", "steps");
    assert_eq!(
        steps,
        [
            json!({ "id": "stp_grep", "runId": run, "tool": "shell", "title": "Search the logs", "rev": "2", "state": "succeeded", "detail": "3 matches" })
        ]
    );
    assert!(
        commit(
            &c,
            SRV,
            "thr_solo",
            AT,
            vec![step(StepState::Running, None)]
        )
        .is_err()
    );
    let other_tool = Op::Step {
        id: "stp_grep".into(),
        run_id: run.clone(),
        parent_id: None,
        tool: "web".into(),
        title: "x".into(),
        state: StepState::Running,
        detail: None,
    };
    assert!(commit(&c, SRV, "thr_solo", AT, vec![other_tool]).is_err());
    let orphan = Op::Step {
        id: "stp_child".into(),
        run_id: run.clone(),
        parent_id: Some("stp_none".into()),
        tool: "shell".into(),
        title: "x".into(),
        state: StepState::Running,
        detail: None,
    };
    assert!(commit(&c, SRV, "thr_solo", AT, vec![orphan]).is_err());
    assert!(
        commit(
            &c,
            SRV,
            "thr_solo",
            AT,
            vec![Op::Run {
                id: run.clone(),
                state: RunState::Running,
                waiting_reason: Some("why".into())
            }]
        )
        .is_err()
    );

    commit(
        &c,
        SRV,
        "thr_solo",
        AT,
        vec![Op::Run {
            id: run.clone(),
            state: RunState::Waiting,
            waiting_reason: Some("Needs approval".into()),
        }],
    )
    .unwrap();
    let r = &section(&c, "acct_alice", "runs")[0];
    assert_eq!(
        (
            r["state"].as_str(),
            r["waitingReason"].as_str(),
            r["rev"].as_str()
        ),
        (Some("waiting"), Some("Needs approval"), Some("3"))
    );
    commit(
        &c,
        SRV,
        "thr_solo",
        AT,
        vec![
            Op::CloseReply {
                id: reply,
                outcome: Outcome::Final,
                text: None,
            },
            Op::Run {
                id: run.clone(),
                state: RunState::Succeeded,
                waiting_reason: None,
            },
        ],
    )
    .unwrap();
    let r = &section(&c, "acct_alice", "runs")[0];
    assert_eq!(
        (r["state"].as_str(), r["endedAt"].as_i64()),
        (Some("succeeded"), Some(AT))
    );
    assert!(r.get("waitingReason").is_none());
    assert!(
        commit(
            &c,
            SRV,
            "thr_solo",
            AT,
            vec![Op::Run {
                id: run.clone(),
                state: RunState::Running,
                waiting_reason: None
            }]
        )
        .is_err()
    );
    assert!(
        commit(
            &c,
            SRV,
            "thr_solo",
            AT,
            vec![Op::OpenReply {
                id: "rpl_two".into(),
                run_id: run
            }]
        )
        .is_err()
    );
    clean(&c, &["acct_alice"]);
}

#[test]
fn a_failed_op_rolls_back_the_whole_commit() {
    let c = db();
    let (run, _) = streaming(&c);
    let before = events(&c, "acct_alice").len();
    let ops = vec![
        Op::Post {
            text: "kept?".into(),
            run_id: Some(run.clone()),
        },
        Op::Run {
            id: "run_none".into(),
            state: RunState::Failed,
            waiting_reason: None,
        },
    ];
    assert!(commit(&c, SRV, "thr_solo", AT, ops).is_err());
    assert_eq!(events(&c, "acct_alice").len(), before);
    assert_eq!(section(&c, "acct_alice", "messages").len(), 1);
    clean(&c, &["acct_alice"]);
}

#[test]
fn deltas_take_contiguous_byte_offsets() {
    let c = db();
    let (_, reply) = streaming(&c);
    let a = append_delta(&c, &reply, "Héllo").unwrap();
    let b = append_delta(&c, &reply, ", wörld").unwrap();
    assert_eq!(
        (a["offset"].as_u64(), b["offset"].as_u64()),
        (Some(0), Some(6))
    );
    assert_eq!(a["generation"], 1);
    assert!(append_delta(&c, &reply, "").is_err());
    assert!(append_delta(&c, "rpl_none", "x").is_err());
    let state = reply_state(&c, "acct_alice", &reply).unwrap().unwrap();
    assert_eq!(
        (
            state["text"].as_str(),
            state["nextOffset"].as_u64(),
            state["state"].as_str()
        ),
        (Some("Héllo, wörld"), Some(14), Some("streaming"))
    );
    assert_eq!(section(&c, "acct_alice", "replies"), [state]);

    // The schema holds chunks to the reply's end, whoever writes them.
    let gap = c.execute("INSERT INTO protocol_chat_chunks (reply_id, generation, pos, text) VALUES (?1, 1, 99, 'x')", [&reply]);
    assert!(gap.is_err());
    let overlap = c.execute(
        "INSERT INTO protocol_chat_chunks (reply_id, generation, pos, text) VALUES (?1, 1, 6, 'x')",
        [&reply],
    );
    assert!(overlap.is_err());
    assert!(
        c.execute(
            "UPDATE protocol_chat_chunks SET text = 'z' WHERE reply_id = ?1",
            [&reply]
        )
        .is_err()
    );
}

#[test]
fn a_stream_sends_every_chunk_once_from_where_it_is() {
    let c = db();
    let (_, reply) = streaming(&c);
    append_delta(&c, &reply, "ab").unwrap();
    append_delta(&c, &reply, "cd").unwrap();
    let (first, sent) = deltas(&c, "acct_alice", &Sent::new()).unwrap();
    assert_eq!(
        first
            .iter()
            .map(|d| (d["offset"].as_u64().unwrap(), d["text"].as_str().unwrap()))
            .collect::<Vec<_>>(),
        [(0, "ab"), (2, "cd")]
    );
    assert_eq!(sent[&reply], (1, 4));
    let (none, same) = deltas(&c, "acct_alice", &sent).unwrap();
    assert!(none.is_empty());
    assert_eq!(same, sent);
    append_delta(&c, &reply, "e").unwrap();
    let (next, _) = deltas(&c, "acct_alice", &sent).unwrap();
    assert_eq!(
        next,
        [
            json!({ "replyId": reply, "runId": next[0]["runId"], "threadId": "thr_solo", "generation": 1, "offset": 4, "text": "e" })
        ]
    );
    assert!(deltas(&c, "acct_bob", &Sent::new()).unwrap().0.is_empty());
}

#[test]
fn closing_a_reply_commits_its_text_and_fences_it() {
    let c = db();
    let (run, reply) = streaming(&c);
    append_delta(&c, &reply, "The bug is").unwrap();
    let wrong = Op::CloseReply {
        id: reply.clone(),
        outcome: Outcome::Final,
        text: Some("Not the prefix".into()),
    };
    assert!(commit(&c, SRV, "thr_solo", AT, vec![wrong]).is_err());
    let made = commit(
        &c,
        SRV,
        "thr_solo",
        AT,
        vec![Op::CloseReply {
            id: reply.clone(),
            outcome: Outcome::Final,
            text: Some("The bug is in parse().".into()),
        }],
    )
    .unwrap();
    let changes = &made[0].event.changes;
    assert_eq!(
        kinds(changes),
        ["message.created", "reply.closed", "unread.updated"]
    );
    let m = &changes[0]["message"];
    assert_eq!(
        (
            m["text"].as_str(),
            m["role"].as_str(),
            m["runId"].as_str(),
            m["replyId"].as_str()
        ),
        (
            Some("The bug is in parse()."),
            Some("bot"),
            Some(run.as_str()),
            Some(reply.as_str())
        )
    );
    assert_eq!(
        changes[1],
        json!({ "kind": "reply.closed", "replyId": reply, "generation": 1, "outcome": "final", "messageId": m["id"] })
    );

    assert!(append_delta(&c, &reply, "late").is_err());
    assert!(
        commit(
            &c,
            SRV,
            "thr_solo",
            AT,
            vec![Op::CloseReply {
                id: reply.clone(),
                outcome: Outcome::Final,
                text: None
            }]
        )
        .is_err()
    );
    assert!(section(&c, "acct_alice", "replies").is_empty());
    assert!(deltas(&c, "acct_alice", &Sent::new()).unwrap().0.is_empty());
    let state = reply_state(&c, "acct_alice", &reply).unwrap().unwrap();
    assert_eq!(
        (
            state["state"].as_str(),
            state["text"].as_str(),
            state["messageId"].as_str()
        ),
        (Some("closed"), Some(""), m["id"].as_str())
    );
    let chunks: i64 = c
        .query_row("SELECT count(*) FROM protocol_chat_chunks", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(chunks, 0);
    clean(&c, &["acct_alice"]);
}

#[test]
fn a_cancelled_reply_with_no_text_has_no_message() {
    let c = db();
    let (_, reply) = streaming(&c);
    let made = commit(
        &c,
        SRV,
        "thr_solo",
        AT,
        vec![Op::CloseReply {
            id: reply.clone(),
            outcome: Outcome::Cancelled,
            text: None,
        }],
    )
    .unwrap();
    assert_eq!(
        made[0].event.changes,
        [
            json!({ "kind": "reply.closed", "replyId": reply, "generation": 1, "outcome": "cancelled" })
        ]
    );
    assert_eq!(section(&c, "acct_alice", "messages").len(), 1);
}

#[test]
fn another_account_sees_none_of_a_thread() {
    let c = db();
    let (_, reply) = streaming(&c);
    append_delta(&c, &reply, "secret").unwrap();
    put_draft(&c, SRV, "acct_alice", "thr_solo", 9, "private", AT).unwrap();
    assert!(put_draft(&c, SRV, "acct_bob", "thr_solo", 1, "x", AT).is_err());
    let bob = sections(&c, "acct_bob").unwrap();
    for k in [
        "threads", "messages", "drafts", "runs", "steps", "replies", "history",
    ] {
        assert_eq!(bob[k], json!([]), "{k}");
    }
    assert_eq!(reply_state(&c, "acct_bob", &reply).unwrap(), None);
    assert!(events(&c, "acct_bob").is_empty());
    // The same Account on another server is another partition.
    let beta = Scope::new("srv_beta", "acct_alice").unwrap();
    let head = log::head(&c, &beta, AT).unwrap();
    assert_eq!(head.seq, 0);
}

#[test]
fn install_is_idempotent() {
    let c = db();
    install(&c).unwrap();
    open_thread(&c, SRV, AT, "thr_solo", "bot_ada", "Solo", &["acct_alice"]).unwrap();
    install(&c).unwrap();
    assert_eq!(section(&c, "acct_alice", "threads").len(), 1);
}
