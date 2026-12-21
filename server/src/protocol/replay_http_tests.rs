//! Replay (ADR 0369) on the real router: snapshots with their cursor, the stream resumed by
//! `Last-Event-ID` or `?cursor=`, the hand-off from replay to live under concurrent writes,
//! every `410 resnapshot_required`, who may read a mirror, and the M5 and Q21 traces.

use super::Version;
use crate::protocol_log::{self as log, Append, EpochEnd, Scope};
use crate::rbac::Role;
use crate::tests::{call, call_with, serve_app};
use crate::users_http_tests::{parse, signed_in, user_with};
use crate::AppState;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const M5: &str = include_str!("../../../protocol/v1/fixtures/m5-isolation.json");
const Q21: &str = include_str!("../../../protocol/v1/fixtures/q21-version-mismatch.json");
const BUILD: &str = concat!("botd ", env!("CARGO_PKG_VERSION"));
pub(super) const V1: &str = "SuperBot-Protocol-Version: 1.0\r\n";
pub(super) const AT: i64 = 1_797_724_900_000;

/// Every key `Snapshot` requires, and no others.
const SNAPSHOT_KEYS: [&str; 19] = [
    "protocolVersion", "scope", "epoch", "head", "cursor", "generatedAt", "capabilities", "bots", "arrangement", "threads", "messages", "history", "drafts", "readMarkers", "unread", "runs", "steps", "replies", "cards",
];

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim()))
}

pub(super) fn scope_of(app: &AppState, account: &str) -> Scope {
    Scope::new(app.protocol.server_id(&app.db), account).unwrap()
}

/// A person with this exact ID, signed in.
pub(super) async fn person(port: u16, app: &AppState, admin: &str, id: &str) -> String {
    app.db.create_user(Some(id), Some(&format!("{id}@example.com")), id, Role::Member).unwrap();
    signed_in(port, admin, id).await.unwrap()
}

fn filler() -> Value {
    json!({ "kind": "capabilities.changed", "capabilities": { "revision": "0", "workflows": [] } })
}

/// Commits `changes` to each scope in one transaction, as a Bot's reply fanned out would.
fn append(app: &AppState, at: i64, appends: Vec<(Scope, Vec<Value>)>) -> Vec<log::Committed> {
    let appends = appends.into_iter().map(|(scope, changes)| Append { scope, changes }).collect();
    app.db.with_conn(|c| log::append(c, at, |_| Ok(appends))).unwrap()
}

pub(super) fn fill(app: &AppState, scope: &Scope, n: u64) {
    for _ in 0..n {
        append(app, AT, vec![(scope.clone(), vec![filler()])]);
    }
}

pub(super) fn head(app: &AppState, scope: &Scope) -> log::Head {
    app.db.with_conn(|c| log::head(c, scope, AT)).unwrap()
}

pub(super) async fn snapshot(port: u16, auth: &str) -> Value {
    let (code, head, body) = call_with(port, "GET", "/api/v1/snapshot", auth, V1, "").await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(header(&head, "cache-control"), Some("no-store"), "{head}");
    parse(&body)
}

fn resnapshot(reason: &str) -> Value {
    let error = match reason {
        "cursor_expired" => "This cursor has expired.",
        "cursor_invalid" => "This cursor can't be resumed.",
        "foreign_cursor" => "This cursor belongs to another Account.",
        "epoch_changed" => "The log started a new epoch.",
        "access_changed" => "Your access changed.",
        _ => unreachable!(),
    };
    json!({ "code": "resnapshot_required", "error": error, "reason": reason })
}

fn last_event_id(cursor: &str) -> String {
    format!("{V1}Last-Event-ID: {cursor}\r\n")
}

/// One open `GET /api/v1/events`, read record by record.
pub(super) struct Stream {
    s: TcpStream,
    buf: Vec<u8>,
}

impl Stream {
    /// Opens the stream, or returns the status, head and body it was refused with.
    pub(super) async fn open(port: u16, path: &str, auth: &str, extra: &str) -> Result<Stream, (u16, String, Value)> {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let auth = if auth.is_empty() { String::new() } else { format!("Authorization: {auth}\r\n") };
        s.write_all(format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n{auth}{extra}\r\n").as_bytes()).await.unwrap();
        let mut got = Vec::new();
        let end = loop {
            if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.expect("the stream's head").unwrap();
            assert!(n > 0, "closed before its head: {}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&buf[..n]);
        };
        let head = String::from_utf8_lossy(&got[..end]).to_string();
        let code: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        let mut rest = got[end + 4..].to_vec();
        if code != 200 {
            s.read_to_end(&mut rest).await.unwrap();
            return Err((code, head, parse(&String::from_utf8(rest).unwrap())));
        }
        assert_eq!(header(&head, "content-type"), Some("text/event-stream"), "{head}");
        Ok(Stream { s, buf: rest })
    }

    pub(super) async fn resume(port: u16, auth: &str, cursor: &str) -> Stream {
        Stream::open(port, "/api/v1/events", auth, &last_event_id(cursor)).await.unwrap_or_else(|e| panic!("{e:?}"))
    }

    /// The next record, skipping keep-alive comments; None once the server closes the stream.
    pub(super) async fn next(&mut self) -> Option<Value> {
        loop {
            if let Some(i) = self.buf.windows(2).position(|w| w == b"\n\n") {
                let raw: Vec<u8> = self.buf.drain(..i + 2).collect();
                let text = String::from_utf8(raw).unwrap();
                let mut record = serde_json::Map::new();
                for line in text.lines().filter(|l| !l.is_empty() && !l.starts_with(':')) {
                    let (field, value) = line.split_once(": ").unwrap_or((line, ""));
                    let v = if field == "data" { serde_json::from_str(value).unwrap() } else { json!(value) };
                    assert!(record.insert(field.to_string(), v).is_none(), "one line per field: {text}");
                }
                if record.is_empty() {
                    continue;
                }
                return Some(Value::Object(record));
            }
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(5), self.s.read(&mut buf)).await.expect("a record or the end").unwrap();
            if n == 0 {
                assert!(self.buf.iter().all(|b| b.is_ascii_whitespace()), "a partial record: {}", String::from_utf8_lossy(&self.buf));
                return None;
            }
            self.buf.extend_from_slice(&buf[..n]);
        }
    }

    pub(super) async fn ends(mut self) {
        let next = self.next().await;
        assert_eq!(next, None, "the stream ends");
    }

    /// Nothing arrives for a while: the stream waits at the head.
    pub(super) async fn quiet(&mut self) {
        assert!(tokio::time::timeout(Duration::from_millis(300), self.next()).await.is_err(), "nothing more yet");
    }
}

pub(super) fn commit_record(scope: &Scope, e: &log::Event) -> Value {
    json!({ "event": "commit", "id": scope.cursor(&e.epoch, e.seq), "data": e.envelope() })
}

pub(super) fn caught_up(epoch: &str, seq: u64) -> Value {
    json!({ "event": "caught_up", "data": { "epoch": epoch, "seq": seq.to_string() } })
}

// ---- Snapshot and resume ----

#[tokio::test]
async fn a_snapshot_names_its_cut_and_the_stream_resumes_after_it() {
    let (port, app, admin, _) = serve_app().await;
    let alice = person(port, &app, &admin, "acct_alice").await;
    let scope = scope_of(&app, "acct_alice");

    let first = snapshot(port, &alice).await;
    let mut keys: Vec<_> = first.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut want = SNAPSHOT_KEYS.to_vec();
    want.sort_unstable();
    assert_eq!(keys, want, "exactly the contract's keys");
    let epoch = first["epoch"].as_str().unwrap().to_string();
    assert!(epoch.starts_with("ep_"), "{epoch}");
    assert_eq!(first["protocolVersion"], "1.0");
    assert_eq!(first["scope"], json!({ "serverId": app.protocol.server_id(&app.db), "accountId": "acct_alice" }));
    assert_eq!((first["head"].as_str(), first["cursor"].as_str()), (Some("0"), Some(scope.cursor(&epoch, 0).as_str())));
    assert!(first["generatedAt"].as_i64().is_some_and(|t| t > 0));
    assert_eq!(first["capabilities"], json!({ "revision": "0", "workflows": [] }));
    assert_eq!(first["unread"], json!({ "total": 0, "threads": [], "bots": [] }));
    assert_eq!(snapshot(port, &alice).await["epoch"], epoch, "the same epoch every time");

    let commits: Vec<log::Event> = (0..3).flat_map(|_| append(&app, AT, vec![(scope.clone(), vec![filler()])])).map(|c| c.event).collect();
    let second = snapshot(port, &alice).await;
    assert_eq!((second["head"].as_str(), second["cursor"].as_str()), (Some("3"), Some(scope.cursor(&epoch, 3).as_str())));

    // From the first snapshot's cursor: every commit after it, in order, then caught_up.
    let mut s = Stream::resume(port, &alice, first["cursor"].as_str().unwrap()).await;
    for e in &commits {
        let got = s.next().await.unwrap();
        assert_eq!(got, commit_record(&scope, e));
        assert_eq!(got["data"]["prev"], (e.seq - 1).to_string());
    }
    assert_eq!(s.next().await, Some(caught_up(&epoch, 3)));
    s.quiet().await;

    // From the second's: nothing to replay.
    let mut s = Stream::resume(port, &alice, second["cursor"].as_str().unwrap()).await;
    assert_eq!(s.next().await, Some(caught_up(&epoch, 3)));

    // From the middle, by the query, and the header winning over it.
    let mid = scope.cursor(&epoch, 1);
    let mut s = Stream::open(port, &format!("/api/v1/events?cursor={mid}"), &alice, V1).await.unwrap();
    assert_eq!(s.next().await, Some(commit_record(&scope, &commits[1])));
    let mut s = Stream::open(port, "/api/v1/events?cursor=nonsense", &alice, &last_event_id(&mid)).await.unwrap();
    assert_eq!(s.next().await, Some(commit_record(&scope, &commits[1])));
    let (code, head, body) = Stream::open(port, &format!("/api/v1/events?cursor={mid}"), &alice, &last_event_id("nonsense")).await.err().unwrap();
    assert_eq!((code, body), (410, resnapshot("cursor_invalid")), "the header wins even when it's wrong");
    assert_eq!(header(&head, "cache-control"), Some("no-store"), "{head}");
}

#[tokio::test]
async fn a_snapshot_carries_the_same_capabilities_as_its_route() {
    let (port, app, admin, _) = serve_app().await;
    let alice = person(port, &app, &admin, "acct_alice").await;
    for (m, p, b) in [("PUT", "/api/admin/cohorts/coh_pilot/members/acct_alice", json!({})), ("PUT", "/api/admin/cohorts/coh_pilot/workflows/daily_briefing_v1", json!({ "enabled": true, "reason": "pilot" }))] {
        let (code, body) = call(port, m, p, &admin, &b.to_string()).await;
        assert_eq!(code, 200, "{p}: {body}");
    }
    let (code, _, caps) = call_with(port, "GET", "/api/v1/capabilities", &alice, V1, "").await;
    assert_eq!(code, 200, "{caps}");
    let caps = parse(&caps);
    assert_eq!(caps["workflows"][0]["enabled"], true, "{caps}");
    assert_eq!(snapshot(port, &alice).await["capabilities"], caps);
}

#[tokio::test]
async fn replay_hands_off_to_live_with_no_gap_or_duplicate() {
    let (port, app, admin, _) = serve_app().await;
    let alice = person(port, &app, &admin, "acct_alice").await;
    let scope = scope_of(&app, "acct_alice");
    let start = head(&app, &scope);
    // More than one page of replay, and more commits landing while it runs.
    fill(&app, &scope, 300);
    let writer = {
        let (app, scope) = (app.clone(), scope.clone());
        tokio::spawn(async move {
            for i in 0..200 {
                append(&app, AT + i, vec![(scope.clone(), vec![filler()])]);
                if i % 7 == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        })
    };
    let mut s = Stream::resume(port, &alice, &start.cursor).await;
    let (mut seen, mut caught) = (0u64, None);
    while seen < 500 || caught.is_none() {
        let r = s.next().await.expect("the stream stays open");
        match r["event"].as_str() {
            Some("commit") => {
                let seq: u64 = r["data"]["seq"].as_str().unwrap().parse().unwrap();
                assert_eq!((seq, r["data"]["prev"].as_str()), (seen + 1, Some(seen.to_string().as_str())), "contiguous, once each");
                assert_eq!(r["id"], scope.cursor(&start.epoch, seq));
                seen = seq;
            }
            Some("caught_up") => {
                assert!(caught.is_none(), "one caught_up");
                assert_eq!(r["data"], json!({ "epoch": start.epoch, "seq": seen.to_string() }), "at the last commit sent");
                caught = Some(seen);
            }
            _ => panic!("{r}"),
        }
    }
    writer.await.unwrap();
    assert!(caught.is_some_and(|c| c >= 300), "caught up once, at or after the replayed head: {caught:?}");
    if caught == Some(500) {
        // The replay outran no writes; a later one still arrives live.
        let e = append(&app, AT, vec![(scope.clone(), vec![filler()])]).remove(0).event;
        assert_eq!(s.next().await, Some(commit_record(&scope, &e)));
    } else {
        s.quiet().await;
    }
    assert!(log::verify(&app.db.conn_for_tests(), &scope).unwrap().is_empty());
}

#[tokio::test]
async fn a_fan_out_reaches_each_open_stream_at_its_own_sequence() {
    let (port, app, admin, _) = serve_app().await;
    let alice = person(port, &app, &admin, "acct_alice").await;
    let bob = person(port, &app, &admin, "acct_bob").await;
    let (a, b) = (scope_of(&app, "acct_alice"), scope_of(&app, "acct_bob"));
    fill(&app, &b, 4);
    let (ha, hb) = (head(&app, &a), head(&app, &b));
    let mut sa = Stream::resume(port, &alice, &ha.cursor).await;
    let mut sb = Stream::resume(port, &bob, &hb.cursor).await;
    assert_eq!(sa.next().await, Some(caught_up(&ha.epoch, 0)));
    assert_eq!(sb.next().await, Some(caught_up(&hb.epoch, 4)));
    let c = append(&app, AT, vec![(a.clone(), vec![filler()]), (b.clone(), vec![filler()])]);
    assert_eq!(sa.next().await, Some(commit_record(&a, &c[0].event)));
    assert_eq!(sb.next().await, Some(commit_record(&b, &c[1].event)));
    assert_eq!((c[0].event.seq, c[1].event.seq), (1, 5));
}

// ---- Cursors the log can't resume ----

#[tokio::test]
async fn cursors_that_cant_resume_get_410() {
    let (port, app, admin, _) = serve_app().await;
    let alice = person(port, &app, &admin, "acct_alice").await;
    let scope = scope_of(&app, "acct_alice");
    fill(&app, &scope, 6);
    let h = head(&app, &scope);
    let refused = |extra: String| {
        let alice = alice.clone();
        async move {
            let (code, head, body) = Stream::open(port, "/api/v1/events", &alice, &extra).await.err().expect("refused");
            assert_eq!(header(&head, "cache-control"), Some("no-store"), "{head}");
            assert!(header(&head, "content-type").is_some_and(|t| t.starts_with("application/json")), "{head}");
            (code, body)
        }
    };

    // None, garbage, ahead of the head, or an epoch no one has.
    assert_eq!(refused(V1.to_string()).await, (410, resnapshot("cursor_invalid")), "a window starts from a snapshot's cursor");
    for bad in ["nonsense".to_string(), scope.cursor(&h.epoch, 7), scope.cursor("ep_0000", 1), format!("{}x", h.cursor)] {
        assert_eq!(refused(last_event_id(&bad)).await, (410, resnapshot("cursor_invalid")), "{bad}");
    }
    // Pruned: below the compaction floor.
    app.db.with_conn(|c| log::compact(c, &scope, 3, AT)).unwrap();
    for seq in [0, 2] {
        assert_eq!(refused(last_event_id(&scope.cursor(&h.epoch, seq))).await, (410, resnapshot("cursor_expired")), "{seq}");
    }
    let mut s = Stream::resume(port, &alice, &scope.cursor(&h.epoch, 3)).await;
    assert_eq!(s.next().await.unwrap()["data"]["seq"], "4", "the floor itself still resumes");
    // An ended epoch, for a reset or for changed access.
    app.db.with_conn(|c| log::new_epoch(c, &scope, EpochEnd::Reset, AT)).unwrap();
    assert_eq!(refused(last_event_id(&h.cursor)).await, (410, resnapshot("epoch_changed")));
    let second = head(&app, &scope);
    app.db.with_conn(|c| log::new_epoch(c, &scope, EpochEnd::AccessChanged, AT)).unwrap();
    assert_eq!(refused(last_event_id(&second.cursor)).await, (410, resnapshot("access_changed")));
    assert_eq!(refused(last_event_id(&h.cursor)).await, (410, resnapshot("epoch_changed")), "each ended epoch keeps its reason");
    // Erased: unknown here now.
    let third = head(&app, &scope);
    app.db.with_conn(|c| log::purge(c, &scope)).unwrap();
    assert_eq!(refused(last_event_id(&third.cursor)).await, (410, resnapshot("cursor_invalid")));
}

#[tokio::test]
async fn another_accounts_or_servers_cursor_is_foreign() {
    let (alpha, app, admin, _) = serve_app().await;
    let (beta, app_b, admin_b, _) = serve_app().await;
    let alice = person(alpha, &app, &admin, "acct_alice").await;
    let bob = person(alpha, &app, &admin, "acct_bob").await;
    let alice_b = person(beta, &app_b, &admin_b, "acct_alice").await;
    assert_ne!(app.protocol.server_id(&app.db), app_b.protocol.server_id(&app_b.db));
    let theirs = [snapshot(alpha, &bob).await["cursor"].clone(), snapshot(beta, &alice_b).await["cursor"].clone()];
    let own = snapshot(alpha, &alice).await["cursor"].clone();
    for (port, auth, cursor) in [(alpha, &alice, &theirs[0]), (alpha, &alice, &theirs[1]), (beta, &alice_b, &own)] {
        let cursor = cursor.as_str().unwrap();
        let (code, _, body) = Stream::open(port, "/api/v1/events", auth, &last_event_id(cursor)).await.err().expect("refused");
        assert_eq!((code, body), (410, resnapshot("foreign_cursor")), "{cursor}");
        let (code, _, body) = Stream::open(port, &format!("/api/v1/events?cursor={cursor}"), auth, V1).await.err().expect("refused");
        assert_eq!((code, body), (410, resnapshot("foreign_cursor")), "{cursor} by query");
    }
}

#[tokio::test]
async fn an_open_stream_resets_when_its_epoch_ends_or_its_log_is_erased() {
    let (port, app, admin, _) = serve_app().await;
    let alice = person(port, &app, &admin, "acct_alice").await;
    let scope = scope_of(&app, "acct_alice");
    for (why, reason) in [(Some(EpochEnd::AccessChanged), "access_changed"), (Some(EpochEnd::Reset), "epoch_changed"), (None, "cursor_invalid")] {
        let h = head(&app, &scope);
        let mut s = Stream::resume(port, &alice, &h.cursor).await;
        assert_eq!(s.next().await, Some(caught_up(&h.epoch, h.seq)));
        app.db.with_conn(|c| match why {
            Some(w) => log::new_epoch(c, &scope, w, AT).map(drop),
            None => log::purge(c, &scope),
        })
        .unwrap();
        assert_eq!(s.next().await, Some(json!({ "event": "reset", "data": resnapshot(reason) })), "{reason}");
        s.ends().await;
    }
}

// ---- Who may read ----

#[tokio::test]
async fn only_signed_in_people_read_their_own_mirror() {
    let (port, app, admin, key) = serve_app().await;
    let unauthorized = json!({ "code": "unauthorized", "error": "Sign in again." });
    for extra in [String::new(), V1.to_string(), last_event_id("x")] {
        for path in ["/api/v1/snapshot", "/api/v1/events"] {
            let (code, head, body) = call_with(port, "GET", path, "", &extra, "").await;
            assert_eq!((code, parse(&body)), (401, unauthorized.clone()), "{path} {extra:?}: sign in first");
            assert!(header(&head, "set-cookie").is_none_or(|c| !c.contains("superbot_session=;")), "{head}");
        }
    }
    let (_, reader) = user_with(port, &admin, "r@example.com", "readonly").await;
    let (rid, member) = user_with(port, &admin, "m@example.com", "member").await;
    for (who, auth) in [("readonly", &reader), ("member", &member), ("admin", &admin)] {
        let s = snapshot(port, auth).await;
        let mut stream = Stream::resume(port, auth, s["cursor"].as_str().unwrap()).await;
        assert_eq!(stream.next().await.unwrap()["event"], "caught_up", "{who}");
    }
    assert_eq!(snapshot(port, &member).await["scope"]["accountId"], rid, "each person's own partition");

    let bot = key.auth(&app.db.create_bot("A", "#fff", "waddle", "claude", None, true).id);
    let forbidden = json!({ "code": "forbidden", "error": "Only a signed-in person has a mirror, not a Bot." });
    for path in ["/api/v1/snapshot", "/api/v1/events"] {
        let (code, head, body) = call_with(port, "GET", path, &bot, V1, "").await;
        assert_eq!((code, parse(&body)), (403, forbidden.clone()), "{path}");
        assert_eq!(header(&head, "cache-control"), Some("no-store"), "{head}");
    }
}

#[tokio::test]
async fn an_open_stream_closes_when_its_session_ends() {
    let (port, app, admin, _) = serve_app().await;
    let alice = person(port, &app, &admin, "acct_alice").await;
    let scope = scope_of(&app, "acct_alice");
    let h = head(&app, &scope);
    let mut s = Stream::resume(port, &alice, &h.cursor).await;
    assert_eq!(s.next().await, Some(caught_up(&h.epoch, 0)));
    let (code, body) = call(port, "POST", "/api/auth/logout", &alice, "").await;
    assert!(code < 300, "{code} {body}");
    s.ends().await;
    assert_eq!(call_with(port, "GET", "/api/v1/snapshot", &alice, V1, "").await.0, 401);
}

// ---- Versions ----

#[tokio::test]
async fn an_open_stream_ends_with_update_required_when_the_server_switches() {
    let (port, app, admin, _) = serve_app().await;
    let alice = person(port, &app, &admin, "acct_alice").await;
    let scope = scope_of(&app, "acct_alice");
    let h = head(&app, &scope);
    let mut s = Stream::resume(port, &alice, &h.cursor).await;
    assert_eq!(s.next().await, Some(caught_up(&h.epoch, 0)));
    app.protocol.switch(Version::parse("1.1").unwrap());
    let got = s.next().await.unwrap();
    assert_eq!(got["event"], "update_required");
    assert_eq!((got["data"]["serverVersion"].as_str(), got["data"]["clientVersion"].as_str()), (Some("1.1"), Some("1.0")));
    s.ends().await;
    fill(&app, &scope, 1);
    assert_eq!(call_with(port, "GET", "/api/v1/events", &alice, &last_event_id(&h.cursor), "").await.0, 426, "and can't reopen");
}

// ---- The traces ----

/// Fixture names for this run's real epochs and cursors, both ways.
#[derive(Default)]
pub(super) struct Names {
    real: HashMap<String, String>,
    fixture: HashMap<String, String>,
}

impl Names {
    pub(super) fn bind(&mut self, fixture: &str, real: &str) {
        if let Some(r) = self.real.get(fixture) {
            assert_eq!(r, real, "{fixture} names one thing");
        }
        self.real.insert(fixture.into(), real.into());
        self.fixture.insert(real.into(), fixture.into());
    }

    /// Names `real` as the fixture does where the fixture reuses the name on another Server.
    pub(super) fn alias(&mut self, fixture: &str, real: &str) {
        self.fixture.insert(real.into(), fixture.into());
    }

    pub(super) fn real<'a>(&'a self, fixture: &'a str) -> &'a str {
        self.real.get(fixture).map_or(fixture, String::as_str)
    }

    /// `v` with every real epoch and cursor in it named as the fixture names it.
    pub(super) fn as_fixture(&self, v: &Value) -> Value {
        match v {
            Value::String(s) => json!(self.fixture.get(s).unwrap_or(s)),
            Value::Array(a) => a.iter().map(|x| self.as_fixture(x)).collect(),
            Value::Object(o) => o.iter().map(|(k, x)| (k.clone(), self.as_fixture(x))).collect::<serde_json::Map<_, _>>().into(),
            _ => v.clone(),
        }
    }
}

struct Window {
    port: u16,
    app: AppState,
    auth: String,
    scope: Scope,
    /// A stream the trace opened, connected when the trace first reads it.
    pending: Option<String>,
    open: Option<Stream>,
}

/// Fills the window's partition up to `head` in the fixture's epoch, takes the snapshot, and
/// checks its cut and its cursor against the trace. Sections later slices fill (R7 to R10)
/// are only checked to be there.
async fn check_snapshot(w: &Window, names: &mut Names, want: &Value, note: &str) {
    let h = head(&w.app, &w.scope);
    names.bind(want["epoch"].as_str().unwrap(), &h.epoch);
    let target: u64 = want["head"].as_str().unwrap().parse().unwrap();
    assert!(h.seq <= target, "{note}: the trace's head {target} is behind ours {}", h.seq);
    fill(&w.app, &w.scope, target - h.seq);
    let got = snapshot(w.port, &w.auth).await;
    names.bind(want["cursor"].as_str().unwrap(), got["cursor"].as_str().unwrap());
    let got = names.as_fixture(&got);
    for k in ["protocolVersion", "scope", "epoch", "head", "cursor"] {
        assert_eq!(got[k], want[k], "{note}: {k}");
    }
    let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<std::collections::BTreeSet<_>>();
    assert_eq!(keys(&got), keys(want), "{note}");
}

/// `v` without its wall-clock times, which the trace fixes and botd takes from its clock,
/// and without the changes later slices make (`unread.updated` is R9's).
pub(super) fn untimed(v: &Value) -> Value {
    match v {
        Value::Array(a) => a.iter().filter(|x| x["kind"] != "unread.updated").map(untimed).collect(),
        Value::Object(o) => o.iter().filter(|(k, _)| !matches!(k.as_str(), "at" | "createdAt" | "updatedAt" | "startedAt" | "endedAt")).map(|(k, x)| (k.clone(), untimed(x))).collect::<serde_json::Map<_, _>>().into(),
        _ => v.clone(),
    }
}

/// Replays `protocol/v1/fixtures/m5-isolation.json` on two real Servers, all through the
/// real router. The threads and Drafts the trace starts with are seeded first.
#[tokio::test]
async fn m5_replays() {
    let trace: Value = serde_json::from_str(M5).unwrap();
    let mut servers: HashMap<String, (u16, AppState, String)> = HashMap::new();
    for name in ["srv_alpha", "srv_beta"] {
        let (port, app, admin, _) = serve_app().await;
        app.db.set_setting("protocol_server_id", name);
        assert_eq!(app.protocol.server_id(&app.db), name);
        servers.insert(name.into(), (port, app, admin));
    }
    let mut windows: HashMap<String, Window> = HashMap::new();
    for (name, w) in trace["windows"].as_object().unwrap() {
        let (port, app, admin) = &servers[w["server"].as_str().unwrap()];
        let account = w["account"].as_str().unwrap();
        let auth = match app.db.user(account) {
            Some(_) => signed_in(*port, admin, account).await.unwrap(),
            None => person(*port, app, admin, account).await,
        };
        windows.insert(name.clone(), Window { port: *port, app: app.clone(), auth, scope: scope_of(app, account), pending: None, open: None });
    }
    // The team thread on alpha is Alice's and Bob's; on beta Alice shares it with Carol,
    // who has no window. Each of Alice's Drafts is at revision 1.
    for (server, members) in [("srv_alpha", ["acct_alice", "acct_bob"]), ("srv_beta", ["acct_alice", "acct_carol"])] {
        let app = &servers[server].1;
        app.db.with_conn(|c| crate::protocol_chat::open_thread(c, server, AT, "th_team", "bot_team", "Team", &members)).unwrap();
        app.db.with_conn(|c| crate::protocol_chat::put_draft(c, server, "acct_alice", "th_team", 1, "Shipping today", AT)).unwrap();
    }
    let mut names = Names::default();
    let steps = trace["steps"].as_array().unwrap();
    for (i, step) in steps.iter().enumerate() {
        let note = step["note"].as_str().unwrap_or_default();
        let name = step["window"].as_str().unwrap();
        let w = windows.get_mut(name).unwrap();
        if step["local"] == "sign_out" {
            let (code, body) = call(w.port, "POST", "/api/auth/logout", &w.auth, "").await;
            assert!(code < 300, "{note}: {code} {body}");
            continue;
        }
        if let Some(sse) = step.get("sse") {
            let sse = sse.as_array().unwrap();
            if sse[0]["event"] == "reset" {
                let why = if sse[0]["data"]["reason"] == "access_changed" { EpochEnd::AccessChanged } else { EpochEnd::Reset };
                w.app.db.with_conn(|c| log::new_epoch(c, &w.scope, why, AT)).unwrap();
            }
            if w.open.is_none() {
                let cursor = w.pending.take().unwrap_or_else(|| panic!("{note}: no stream"));
                w.open = Some(Stream::resume(w.port, &w.auth, &cursor).await);
            }
            for want in sse {
                let got = w.open.as_mut().unwrap().next().await.unwrap_or_else(|| panic!("{note}: ended early"));
                if want["event"] == "commit" {
                    let seq: u64 = got["data"]["seq"].as_str().unwrap().parse().unwrap();
                    assert_eq!(got["id"], w.scope.cursor(names.real(want["data"]["epoch"].as_str().unwrap()), seq), "{note}");
                    names.bind(want["id"].as_str().unwrap(), got["id"].as_str().unwrap());
                }
                assert_eq!(untimed(&names.as_fixture(&got)), untimed(want), "{note}");
            }
            if matches!(sse.last().unwrap()["event"].as_str(), Some("reset" | "update_required")) {
                w.open.take().unwrap().ends().await;
            }
            continue;
        }
        let req = &step["request"];
        let (method, path) = (req["method"].as_str().unwrap(), req["path"].as_str().unwrap());
        let headers = req["headers"].as_object().unwrap();
        let want = &step["response"];
        let status = want["status"].as_u64().unwrap() as u16;
        match (method, path) {
            ("GET", "/api/v1/snapshot") if status == 200 => check_snapshot(w, &mut names, &want["body"], note).await,
            ("GET", "/api/v1/events") => {
                let cursor = names.real(headers["Last-Event-ID"].as_str().unwrap()).to_string();
                match Stream::open(w.port, path, &w.auth, &last_event_id(&cursor)).await {
                    Ok(_) => {
                        assert_eq!(status, 200, "{note}");
                        // The trace reads this stream later; connect then, so it replays what landed since.
                        w.open = None;
                        w.pending = Some(cursor);
                    }
                    Err((code, _, body)) => assert_eq!((code, body), (status, want["body"].clone()), "{note}"),
                }
            }
            ("POST", "/api/v1/commands") => {
                // The commits this command makes are the trace's next records on this Server.
                let server = &trace["windows"][name]["server"];
                for later in steps[i + 1..].iter().take_while(|s| s.get("sse").is_some_and(|r| r[0]["event"] == "commit")) {
                    let other = later["window"].as_str().unwrap();
                    assert_eq!(&trace["windows"][other]["server"], server);
                    let seq: u64 = later["sse"][0]["data"]["seq"].as_str().unwrap().parse().unwrap();
                    assert_eq!(head(&windows[other].app, &windows[other].scope).seq + 1, seq, "{note}");
                }
                let w = &windows[name];
                let (code, _, got) = call_with(w.port, method, path, &w.auth, V1, &req["body"].to_string()).await;
                let got = parse(&got);
                if code == 200 {
                    names.alias(want["body"]["entity"]["id"].as_str().unwrap(), got["entity"]["id"].as_str().unwrap());
                }
                assert_eq!((code, names.as_fixture(&got)), (status, want["body"].clone()), "{note}");
            }
            _ => {
                let (code, _, got) = call_with(w.port, method, path, &w.auth, V1, "").await;
                assert_eq!((code, parse(&got)), (status, want["body"].clone()), "{note}");
            }
        }
    }
    for w in windows.values() {
        assert!(log::verify(&w.app.db.conn_for_tests(), &w.scope).unwrap().is_empty());
    }
}

/// Replays `protocol/v1/fixtures/q21-version-mismatch.json` on the real router, its open
/// stream the real `GET /api/v1/events`.
#[tokio::test]
async fn q21_replays() {
    let (port, app, admin, _) = serve_app().await;
    app.db.set_setting("protocol_server_id", "srv_home");
    let trace: Value = serde_json::from_str(Q21).unwrap();
    assert_eq!(trace["protocolVersion"], super::VERSION.to_string());
    let ana = person(port, &app, &admin, "acct_ana").await;
    let mut w = Window { port, app: app.clone(), auth: ana.clone(), scope: scope_of(&app, "acct_ana"), pending: None, open: None };
    let mut names = Names::default();
    let mut checked = 0;
    for step in trace["steps"].as_array().unwrap() {
        let note = step["note"].as_str().unwrap_or_default();
        checked += 1;
        if let Some(sse) = step.get("sse") {
            let to = sse[0]["data"]["serverVersion"].as_str().unwrap();
            app.protocol.switch(Version::parse(to).unwrap());
            let mut s = w.open.take().expect("an open stream");
            for want in sse.as_array().unwrap() {
                assert_eq!(names.as_fixture(&s.next().await.unwrap()), *want, "{note}");
            }
            s.ends().await;
            continue;
        }
        let req = &step["request"];
        let (method, path) = (req["method"].as_str().unwrap(), req["path"].as_str().unwrap());
        let extra: String = req["headers"].as_object().into_iter().flatten().map(|(k, v)| format!("{k}: {}\r\n", names.real(v.as_str().unwrap()))).collect();
        let body = req.get("body").map(Value::to_string).unwrap_or_default();
        let want = &step["response"];
        let status = want["status"].as_u64().unwrap() as u16;
        match (path, status) {
            ("/api/v1/snapshot", 200) => check_snapshot(&w, &mut names, &want["body"], note).await,
            ("/api/v1/events", 200) => {
                let mut s = Stream::open(port, path, &ana, &extra).await.unwrap_or_else(|e| panic!("{note}: {e:?}"));
                // The trace leaves out the caught_up a stream opens with at the head.
                let h = head(&app, &w.scope);
                assert_eq!(s.next().await, Some(caught_up(&h.epoch, h.seq)), "{note}");
                w.open = Some(s);
            }
            _ => {
                let auth = if path.starts_with("/api/v1/") { ana.as_str() } else { "" };
                let (code, _, got) = call_with(port, method, path, auth, &extra, &body).await;
                let mut want = want["body"].clone();
                if path == "/api/protocol" {
                    assert_eq!(want["server"]["build"], "botd 0.1.0");
                    want["server"]["build"] = json!(BUILD);
                }
                assert_eq!((code, parse(&got)), (status, want), "{note}");
            }
        }
    }
    assert_eq!(checked, trace["steps"].as_array().unwrap().len());
    assert!(w.open.is_none() && w.pending.is_none(), "the stream ended");
}
