//! The version gate (ADR 0362) on the real router: discovery open to every client, an exact
//! match on everything under `/api/v1/`, the Q21 trace replayed, and legacy routes untouched.

use super::gate::{self, until_switched};
use super::{Claim, VERSION, Version};
use crate::AppState;
use crate::tests::{call, call_with, serve_app};
use crate::users_http_tests::{parse, user_with};
use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event, Sse};
use axum::routing::get;
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use std::convert::Infallible;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const Q21: &str = include_str!("../../../protocol/v1/fixtures/q21-version-mismatch.json");
const BUILD: &str = concat!("botd ", env!("CARGO_PKG_VERSION"));

/// Every route of the contract under `/api/v1/`, with a body where it takes one.
const ROUTES: [(&str, &str, &str); 8] = [
    ("GET", "/api/v1/capabilities", ""),
    ("GET", "/api/v1/snapshot", ""),
    ("GET", "/api/v1/history?token=hist_th_1_300", ""),
    ("GET", "/api/v1/events", ""),
    ("GET", "/api/v1/replies/rep_1", ""),
    ("POST", "/api/v1/commands", r#"{"protocolVersion":"1.0","commandId":"cmd_00000001","kind":"draft.save","threadId":"th_1","baseRev":"1","text":"hi"}"#),
    ("GET", "/api/v1/commands/cmd_00000001", ""),
    ("POST", "/api/v1/cards/card_1/challenges", r#"{"protocolVersion":"1.0","rev":"1","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}"#),
];

fn sends(version: &str) -> String {
    format!("SuperBot-Protocol-Version: {version}\r\n")
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim()))
}

fn update_required(server: &str, client: Option<&str>) -> Value {
    let (direction, action) = match client.map(|c| Version::parse(c).unwrap().cmp(&Version::parse(server).unwrap())) {
        None => ("missing", "update_client"),
        Some(std::cmp::Ordering::Less) => ("client_older", "update_client"),
        Some(_) => ("client_newer", "contact_server_admin"),
    };
    let mut body = json!({ "code": "update_required", "serverVersion": server, "direction": direction, "action": action, "readOnlyFormats": [] });
    match client {
        Some(c) => (body["clientVersion"], body["error"]) = (json!(c), json!(format!("This Server speaks protocol {server}. This app speaks {c}."))),
        None => body["error"] = json!(format!("This Server speaks protocol {server}.")),
    }
    body
}

/// Asks for `/api/protocol` with `extra` header lines and no credentials, checking it's never cached.
async fn discover(port: u16, extra: &str) -> Value {
    let (code, head, body) = call_with(port, "GET", "/api/protocol", "", extra, "").await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(header(&head, "cache-control"), Some("no-store"), "{head}");
    assert_eq!(header(&head, "vary"), Some("superbot-protocol-version"), "{head}");
    parse(&body)
}

#[tokio::test]
async fn discovery_answers_every_client_without_credentials() {
    let (port, app, admin, _) = serve_app().await;
    let plain = discover(port, "").await;
    let id = plain["server"]["id"].as_str().unwrap().to_string();
    assert!(id.strip_prefix("srv_").is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit())), "{id}");
    assert_eq!(plain, json!({ "protocolVersion": "1.0", "server": { "id": id, "build": BUILD }, "readOnlyFormats": [] }));
    assert_eq!(app.db.setting("protocol_server_id").as_deref(), Some(id.as_str()), "kept, so it survives a restart");

    for (sent, compatibility) in [
        ("1.0", json!({ "clientVersion": "1.0", "match": "exact" })),
        ("0.9", json!({ "clientVersion": "0.9", "match": "client_older", "action": "update_client" })),
        ("0.10", json!({ "clientVersion": "0.10", "match": "client_older", "action": "update_client" })),
        ("1.1", json!({ "clientVersion": "1.1", "match": "client_newer", "action": "contact_server_admin" })),
        ("10.0", json!({ "clientVersion": "10.0", "match": "client_newer", "action": "contact_server_admin" })),
    ] {
        let got = discover(port, &sends(sent)).await;
        assert_eq!(got["compatibility"], compatibility, "{sent}");
        assert_eq!(got["server"]["id"], id, "{sent}: one ID");
    }
    for bad in ["01.0", "1.00", "1.0.0", "v1.0", "", "1", "1.0, 1.0", "10000.0"] {
        assert_eq!(discover(port, &sends(bad)).await, plain, "{bad:?}: what isn't a version gets plain discovery, never an error");
    }
    assert_eq!(discover(port, &format!("{}{}", sends("1.0"), sends("1.0"))).await, plain, "two version headers aren't one version");
    assert_eq!(discover(port, &format!("{}SuperBot-Client-Build: ios/2026.12.20 (431)\r\n", sends("0.9"))).await["compatibility"]["match"], "client_older");
    let (code, body) = call(port, "GET", "/api/protocol", &admin, "").await;
    assert_eq!((code, parse(&body)), (200, plain), "signed in, the same");
}

#[tokio::test]
async fn discovery_keeps_the_host_check() {
    let (port, _, _, _) = serve_app().await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(b"GET /api/protocol HTTP/1.0\r\nHost: attacker.example\r\n\r\n").await.unwrap();
    let mut res = String::new();
    s.read_to_string(&mut res).await.unwrap();
    assert!(res.starts_with("HTTP/1.0 403"), "{res}");
}

#[tokio::test]
async fn every_v1_route_needs_the_exact_version() {
    let (port, _, admin, _) = serve_app().await;
    let older = ["0.9", "0.0", "0.10", "0.9999"];
    let newer = ["1.1", "2.0", "1.10", "9999.0"];
    // Leading zeros, extra parts, prefixes, lists and empties: no version at all, so "missing".
    let malformed = ["", "01.0", "1.00", "1.01", "001.0", "00.0", "1.0.0", "1", "1.", ".0", "v1.0", "1.0-beta", "1.0, 1.0", "10000.0", "1,0", "+1.0"];
    for (method, path, body) in ROUTES {
        let (code, head, res) = call_with(port, method, path, &admin, "", body).await;
        assert_eq!((code, parse(&res)), (426, update_required("1.0", None)), "{method} {path} with no version");
        assert_eq!(header(&head, "cache-control"), Some("no-store"), "{head}");
        assert!(header(&head, "content-type").is_some_and(|t| t.starts_with("application/json")), "{head}");
        for v in older.iter().chain(&newer) {
            let (code, _, res) = call_with(port, method, path, &admin, &sends(v), body).await;
            assert_eq!((code, parse(&res)), (426, update_required("1.0", Some(v))), "{method} {path} with {v}");
        }
        for v in malformed {
            let (code, _, res) = call_with(port, method, path, &admin, &sends(v), body).await;
            assert_eq!((code, parse(&res)), (426, update_required("1.0", None)), "{method} {path} with {v:?}");
        }
        let twice = format!("{}{}", sends("1.0"), sends("1.0"));
        assert_eq!(call_with(port, method, path, &admin, &twice, body).await.0, 426, "{method} {path} with two version headers");
        assert_eq!(call_with(port, method, path, &admin, "X-SuperBot-Protocol: 1.0\r\n", body).await.0, 426, "{method} {path}: only the contract's header counts");
        // Capabilities are served (R3, ADR 0366); the rest are still off.
        let past = if path == "/api/v1/capabilities" { 200 } else { 501 };
        let (code, _, res) = call_with(port, method, path, &admin, &sends("1.0"), body).await;
        assert_eq!(code, past, "{method} {path}: past the gate: {res}");
        assert_eq!(call_with(port, method, path, &admin, "superbot-protocol-version: 1.0\r\n", body).await.0, past, "header names are case-insensitive");
    }
}

#[tokio::test]
async fn the_gate_covers_unknown_paths_and_methods_too() {
    let (port, _, admin, _) = serve_app().await;
    for (method, path) in [("GET", "/api/v1"), ("GET", "/api/v1/"), ("GET", "/api/v1/nope"), ("GET", "/api/v1/commands/a/b"), ("PUT", "/api/v1/x/y/z"), ("POST", "/api/v1/snapshot"), ("DELETE", "/api/v1/commands")] {
        let (code, _, res) = call_with(port, method, path, &admin, &sends("0.9"), "").await;
        assert_eq!((code, parse(&res)), (426, update_required("1.0", Some("0.9"))), "{method} {path}");
    }
    let (code, _, res) = call_with(port, "GET", "/api/v1/nope", &admin, &sends("1.0"), "").await;
    assert_eq!((code, parse(&res)), (404, json!({ "code": "not_found", "error": "Not found." })));
    assert_eq!(call_with(port, "POST", "/api/v1/snapshot", &admin, &sends("1.0"), "").await.0, 405);
}

#[tokio::test]
async fn credentials_and_roles_come_before_the_gate() {
    let (port, app, admin, key) = serve_app().await;
    for (method, path, body) in ROUTES {
        for extra in [String::new(), sends("0.9"), sends("1.0")] {
            assert_eq!(call_with(port, method, path, "", &extra, body).await.0, 401, "{method} {path} {extra:?}: sign in first");
        }
    }
    let (_, member) = user_with(port, &admin, "m@example.com", "member").await;
    let (_, reader) = user_with(port, &admin, "r@example.com", "readonly").await;
    for (who, auth) in [("member", &member), ("readonly", &reader)] {
        assert_eq!(call_with(port, "GET", "/api/v1/snapshot", auth, &sends("1.0"), "").await.0, 501, "{who}");
        let (code, _, res) = call_with(port, "GET", "/api/v1/snapshot", auth, &sends("0.9"), "").await;
        assert_eq!((code, parse(&res)), (426, update_required("1.0", Some("0.9"))), "{who}");
    }
    let (_, _, body) = ROUTES[5];
    assert_eq!(call_with(port, "POST", "/api/v1/commands", &member, &sends("1.0"), body).await.0, 501);
    assert_eq!(call_with(port, "POST", "/api/v1/commands", &reader, &sends("1.0"), body).await.0, 403, "read-only people can't send commands");
    let (_, _, body) = ROUTES[7];
    assert_eq!(call_with(port, "POST", "/api/v1/cards/card_1/challenges", &reader, &sends("1.0"), body).await.0, 403, "nor decide cards");
    let bot = key.auth(&app.db.create_bot("A", "#fff", "waddle", "claude", None, true).id);
    assert_eq!(call_with(port, "GET", "/api/v1/snapshot", &bot, &sends("0.9"), "").await.0, 426, "a Bot is gated like anyone");
    assert_eq!(call_with(port, "POST", "/api/v1/cards/card_1/challenges", &bot, &sends("1.0"), body).await.0, 403, "nor can a Bot");
}

#[tokio::test]
async fn legacy_routes_ignore_the_header() {
    let (port, _, admin, _) = serve_app().await;
    for path in ["/api/state", "/api/bots", "/api/policy"] {
        for extra in [String::new(), sends("0.9"), sends("1.0"), sends("01.0")] {
            assert_eq!(call_with(port, "GET", path, &admin, &extra, "").await.0, 200, "{path} {extra:?}");
        }
    }
    assert_eq!(call_with(port, "GET", "/healthz", "", &sends("0.9"), "").await.0, 200);
    assert_eq!(call_with(port, "GET", "/api/policy", "", &sends("1.0"), "").await.0, 401, "and still need credentials");
}

#[tokio::test]
async fn a_switched_server_refuses_its_old_version() {
    let (port, app, admin, _) = serve_app().await;
    app.protocol.switch(Version::parse("1.1").unwrap());
    let (code, _, res) = call_with(port, "GET", "/api/v1/snapshot", &admin, &sends("1.0"), "").await;
    assert_eq!((code, parse(&res)), (426, update_required("1.1", Some("1.0"))));
    assert_eq!(call_with(port, "GET", "/api/v1/snapshot", &admin, &sends("1.1"), "").await.0, 501);
    assert_eq!(discover(port, &sends("1.1")).await["protocolVersion"], "1.1");
}

// ---- Streams ----

/// `GET /api/v1/events` is off until R6, so this stands in for it behind the real gate:
/// no records, until the Server switches version.
async fn serve_stand_in_stream(app: AppState) -> u16 {
    async fn events(State(app): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
        let client = Claim::of(&headers).version().expect("the gate let it through");
        Sse::new(until_switched(&app.protocol, client, stream::pending()))
    }
    let router = Router::new()
        .route("/api/v1/events", get(events))
        .layer(axum::middleware::from_fn_with_state(app.clone(), gate::check))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    port
}

/// Opens a stream, checking its head, and returns it with what came after the head.
async fn open_stream(port: u16, extra: &str) -> (TcpStream, Vec<u8>) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(format!("GET /api/v1/events HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n{extra}\r\n").as_bytes()).await.unwrap();
    let mut got = Vec::new();
    let end = loop {
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut buf)).await.expect("the stream's head").unwrap();
        assert!(n > 0, "closed before its head: {}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
        if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
    };
    let head = String::from_utf8_lossy(&got[..end]).to_string();
    assert!(head.starts_with("HTTP/1.0 200") || head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(header(&head, "content-type"), Some("text/event-stream"), "{head}");
    (s, got[end + 4..].to_vec())
}

/// Reads the rest of a stream until the server closes it, as SSE records.
async fn records(mut s: TcpStream, mut got: Vec<u8>) -> Vec<Value> {
    tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut got)).await.expect("the stream ends").unwrap();
    sse_records(&String::from_utf8(got).unwrap())
}

fn sse_records(text: &str) -> Vec<Value> {
    text.split("\n\n")
        .filter(|r| !r.trim().is_empty())
        .map(|r| {
            let mut record = json!({});
            for line in r.lines() {
                let (field, value) = line.split_once(": ").unwrap_or((line, ""));
                record[field] = if field == "data" { serde_json::from_str(value).unwrap() } else { json!(value) };
            }
            record
        })
        .collect()
}

#[tokio::test]
async fn an_open_stream_ends_with_update_required_when_the_server_switches() {
    let (_, app, _, _) = serve_app().await;
    let port = serve_stand_in_stream(app.clone()).await;
    let (code, _, res) = call_with(port, "GET", "/api/v1/events", "", &sends("0.9"), "").await;
    assert_eq!((code, parse(&res)), (426, update_required("1.0", Some("0.9"))), "a stream is gated before it opens");
    let (older, older_rest) = open_stream(port, &sends("1.0")).await;
    app.protocol.switch(Version::parse("1.1").unwrap());
    let want = json!([{ "event": "update_required", "data": update_required("1.1", Some("1.0")) }]);
    assert_eq!(Value::from(records(older, older_rest).await), want);
    let (code, _, res) = call_with(port, "GET", "/api/v1/events", "", &sends("1.0"), "").await;
    assert_eq!((code, parse(&res)), (426, update_required("1.1", Some("1.0"))), "and can't be reopened");
}

/// Renders events as the wire would carry them.
async fn wire(events: Vec<Result<Event, Infallible>>) -> String {
    let res = Sse::new(stream::iter(events)).into_response();
    String::from_utf8(axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap()
}

#[tokio::test]
async fn records_flow_until_the_switch_and_none_after() {
    let gate = super::Gate::default();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let mut s = Box::pin(until_switched(&gate, VERSION, tokio_stream::wrappers::ReceiverStream::new(rx)));
    tx.send(Ok(Event::default().event("commit").id("cur_1").data("{}"))).await.unwrap();
    let first = s.next().await.unwrap();
    gate.switch(Version::parse("2.0").unwrap());
    tx.send(Ok(Event::default().event("commit").id("cur_2").data("{}"))).await.unwrap();
    let last = s.next().await.unwrap();
    assert!(s.next().await.is_none(), "the stream ends");
    let text = wire(vec![first, last]).await;
    let body = serde_json::to_string(&update_required("2.0", Some("1.0"))).unwrap();
    assert!(text.starts_with("event: commit\nid: cur_1\ndata: {}\n\nevent: update_required\ndata: {"), "{text}");
    assert!(!text.contains("cur_2"), "nothing after the switch: {text}");
    assert_eq!(sse_records(&text)[1]["data"], serde_json::from_str::<Value>(&body).unwrap());
    assert_eq!(text.matches('\n').count(), 7, "each record's data on one line: {text}");
}

#[tokio::test]
async fn a_stream_that_ends_by_itself_sends_no_update_required() {
    let gate = super::Gate::default();
    let s = until_switched(&gate, VERSION, stream::iter([Ok(Event::default().event("caught_up").data("{}"))]));
    assert_eq!(wire(s.collect().await).await, "event: caught_up\ndata: {}\n\n");
}

#[tokio::test]
async fn a_stream_of_another_version_ends_at_once() {
    let gate = super::Gate::default();
    let s = until_switched(&gate, Version::parse("0.9").unwrap(), stream::pending());
    let records = sse_records(&wire(s.collect().await).await);
    assert_eq!(Value::from(records), json!([{ "event": "update_required", "data": update_required("1.0", Some("0.9")) }]));
}

#[tokio::test]
async fn a_stream_outlives_its_gate() {
    let gate = super::Gate::default();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let mut s = Box::pin(until_switched(&gate, VERSION, tokio_stream::wrappers::ReceiverStream::new(rx)));
    drop(gate);
    tx.send(Ok(Event::default().data("still here"))).await.unwrap();
    drop(tx);
    let got: Vec<_> = (&mut s).collect().await;
    assert_eq!(wire(got).await, "data: still here\n\n");
}

// ---- The Q21 trace ----

/// Replays `protocol/v1/fixtures/q21-version-mismatch.json` against the real router. Routes
/// still off answer 501 where the trace has 200, which shows the gate let them through;
/// the trace's open stream is the stand-in behind the same gate and the same App.
#[tokio::test]
async fn q21_replays() {
    let (port, app, admin, _) = serve_app().await;
    app.db.set_setting("protocol_server_id", "srv_home");
    let stream_port = serve_stand_in_stream(app.clone()).await;
    let trace: Value = serde_json::from_str(Q21).unwrap();
    assert_eq!(trace["protocolVersion"], VERSION.to_string());
    let mut open = None;
    let mut checked = 0;
    for step in trace["steps"].as_array().unwrap() {
        let note = step["note"].as_str().unwrap_or_default();
        if let Some(sse) = step.get("sse") {
            let to = sse[0]["data"]["serverVersion"].as_str().unwrap();
            app.protocol.switch(Version::parse(to).unwrap());
            let (s, rest) = open.take().expect("an open stream");
            assert_eq!(&Value::from(records(s, rest).await), sse, "{note}");
            checked += 1;
            continue;
        }
        let req = &step["request"];
        let (method, path) = (req["method"].as_str().unwrap(), req["path"].as_str().unwrap());
        let extra: String = req["headers"].as_object().into_iter().flatten().map(|(k, v)| format!("{k}: {}\r\n", v.as_str().unwrap())).collect();
        let body = req.get("body").map(Value::to_string).unwrap_or_default();
        let want = &step["response"];
        let status = want["status"].as_u64().unwrap() as u16;
        let auth = if path.starts_with("/api/v1/") { admin.as_str() } else { "" };
        let (code, _, got) = call_with(port, method, path, auth, &extra, &body).await;
        if path.starts_with("/api/v1/") && status == 200 {
            assert_eq!(code, 501, "{note}: past the gate, to a route that's still off: {got}");
            if path == "/api/v1/events" {
                open = Some(open_stream(stream_port, &extra).await);
            }
        } else {
            let mut want = want["body"].clone();
            if path == "/api/protocol" {
                assert_eq!(want["server"]["build"], "botd 0.1.0");
                want["server"]["build"] = json!(BUILD);
            }
            assert_eq!((code, parse(&got)), (status, want), "{note}");
        }
        checked += 1;
    }
    assert_eq!(checked, trace["steps"].as_array().unwrap().len());
    assert!(open.is_none(), "the stream ended");
}
