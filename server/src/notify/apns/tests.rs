use super::*;
use crate::notify::push::Message;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, KeyPair, UnparsedPublicKey};
use axum::extract::{Path, Request, State};
use axum::response::{IntoResponse, Response};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// A fresh P-256 key as a `.p8` file holds it, and its public key.
pub(crate) fn p8() -> (String, Vec<u8>) {
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref()).unwrap();
    let b64 = STANDARD.encode(doc.as_ref());
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    (format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", lines.join("\n")), pair.public_key().as_ref().to_vec())
}

pub(crate) fn cfg() -> Config {
    Config { key_id: "ABC123DEFG".into(), team_id: "TEAM123456".into(), ios_topic: "com.example.superbot".into(), macos_topic: "com.example.superbot.mac".into(), environment: Environment::Sandbox }
}

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> String {
    let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    move |k| m.get(k).cloned().unwrap_or_default()
}

fn part(jwt: &str, i: usize) -> Value {
    serde_json::from_slice(&B64.decode(jwt.split('.').nth(i).unwrap()).unwrap()).unwrap()
}

pub(crate) const T1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub(crate) const T2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
pub(crate) const T3: &str = "3333333333333333333333333333333333333333333333333333333333333333";

#[test]
fn settings_come_from_the_environment() {
    let base = [("APNS_KEY_ID", "ABC123DEFG"), ("APNS_TEAM_ID", "TEAM123456"), ("APNS_TOPIC", "com.example.superbot")];
    let c = Config::from_env(&env(&base)).unwrap();
    assert_eq!((c.environment, c.macos_topic.as_str()), (Environment::Production, "com.example.superbot"));
    assert_eq!(c.environment.url(), "https://api.push.apple.com");
    let mut sandbox = base.to_vec();
    sandbox.extend([("APNS_ENVIRONMENT", "Sandbox"), ("APNS_MACOS_TOPIC", "com.example.mac")]);
    let c = Config::from_env(&env(&sandbox)).unwrap();
    assert_eq!((c.environment.url(), c.topic("macos"), c.topic("ios"), c.topic("android")), ("https://api.sandbox.push.apple.com", Some("com.example.mac"), Some("com.example.superbot"), None));
    for (k, v, says) in [
        ("APNS_KEY_ID", "short", "APNS_KEY_ID must be"),
        ("APNS_TEAM_ID", "team123456", "APNS_TEAM_ID must be"),
        ("APNS_TOPIC", "superbot", "APNS_TOPIC must be"),
        ("APNS_ENVIRONMENT", "staging", "APNS_ENVIRONMENT must be production or sandbox"),
    ] {
        let mut e = base.to_vec();
        e.retain(|(n, _)| *n != k);
        e.push((k, v));
        let err = Config::from_env(&env(&e)).unwrap_err();
        assert!(err.starts_with(says), "{err}");
    }
}

#[test]
fn device_tokens_are_hex() {
    assert!(token_ok(T1));
    assert!(token_ok(&"ab".repeat(100)));
    assert!(!token_ok(&T1[..62]));
    assert!(!token_ok(&"ab".repeat(101)));
    assert!(!token_ok(&format!("{}g", &T1[..63])));
    assert!(!token_ok("ExponentPushToken[abc]"));
}

#[test]
fn the_provider_token_is_es256_signed_by_the_key() {
    let (pem, public) = p8();
    let jwt = sign("ABC123DEFG", "TEAM123456", &pem, 1_800_000_000).unwrap();
    assert_eq!(part(&jwt, 0), json!({ "alg": "ES256", "kid": "ABC123DEFG" }));
    assert_eq!(part(&jwt, 1), json!({ "iss": "TEAM123456", "iat": 1_800_000_000 }));
    let (input, sig) = jwt.rsplit_once('.').unwrap();
    let sig = B64.decode(sig).unwrap();
    assert_eq!(sig.len(), 64, "ES256 is r || s, not DER");
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public).verify(input.as_bytes(), &sig).unwrap();
    // Another key's signature doesn't verify.
    let (other, _) = p8();
    let forged = sign("ABC123DEFG", "TEAM123456", &other, 1_800_000_000).unwrap();
    let (input, sig) = forged.rsplit_once('.').unwrap();
    assert!(UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public).verify(input.as_bytes(), &B64.decode(sig).unwrap()).is_err());
}

#[test]
fn a_bad_key_is_refused_without_quoting_it() {
    for pem in ["", "not a key", "-----BEGIN PRIVATE KEY-----\nc2VjcmV0LXRoaW5n\n-----END PRIVATE KEY-----"] {
        let err = sign("ABC123DEFG", "TEAM123456", pem, 1).unwrap_err();
        assert!(err.starts_with("APNS_KEY isn't"), "{err}");
        assert!(!err.contains("c2VjcmV0") || pem.is_empty());
    }
}

#[test]
fn the_provider_token_is_kept_for_fifty_minutes() {
    let (pem, _) = p8();
    let s = Signer::default();
    let c = cfg();
    let first = s.bearer(&c, &pem, 1_000).unwrap();
    assert_eq!(s.bearer(&c, &pem, 1_000 + TOKEN_REFRESH_SECS - 1).unwrap(), first);
    assert_eq!(s.signed(), 1);
    let second = s.bearer(&c, &pem, 1_000 + TOKEN_REFRESH_SECS).unwrap();
    assert_ne!(second, first);
    assert_eq!(part(&second, 1)["iat"], json!(1_000 + TOKEN_REFRESH_SECS));
    assert_eq!(s.signed(), 2);
    // A clock that went back is a new token, not one from the future.
    s.bearer(&c, &pem, 10).unwrap();
    assert_eq!(s.signed(), 3);
}

#[test]
fn a_new_key_team_or_key_id_is_a_new_token_at_once() {
    let (pem, _) = p8();
    let (other, _) = p8();
    let s = Signer::default();
    let c = cfg();
    let first = s.bearer(&c, &pem, 1_000).unwrap();
    assert_ne!(s.bearer(&c, &other, 1_001).unwrap(), first);
    let moved = Config { key_id: "ZZZ999YYYY".into(), ..cfg() };
    assert_eq!(part(&s.bearer(&moved, &other, 1_002).unwrap(), 0)["kid"], "ZZZ999YYYY");
    let team = Config { team_id: "TEAM999999".into(), ..moved.clone() };
    assert_eq!(part(&s.bearer(&team, &other, 1_003).unwrap(), 1)["iss"], "TEAM999999");
    assert_eq!(s.signed(), 4);
}

#[test]
fn an_expired_token_is_signed_again_once() {
    let (pem, _) = p8();
    let s = Signer::default();
    let c = cfg();
    let first = s.bearer(&c, &pem, 1_000).unwrap();
    s.expired("some older token");
    assert_eq!(s.bearer(&c, &pem, 1_001).unwrap(), first);
    s.expired(&first);
    let fresh = s.bearer(&c, &pem, 1_002).unwrap();
    assert_ne!(fresh, first);
    assert_eq!(s.signed(), 2);
}

fn message(data: Value) -> Message {
    Message {
        to: T1.into(),
        platform: "ios".into(),
        title: "Approval needed: deploy to prod-db-7".into(),
        body: "Ops wants to run `rm -rf /srv/payroll` for alice@example.com".into(),
        data,
    }
}

/// Words from titles, bodies, prompts, URLs and settings that must never reach Apple.
const SECRET_WORDS: [&str; 12] = ["Approval needed", "prod-db-7", "Ops", "rm -rf", "payroll", "alice@example.com", "/home?", "https://", "prompt", "Draft reply", "Quarterly numbers", "example.org"];

fn assert_opaque(p: &Value) {
    let text = p.to_string();
    for w in SECRET_WORDS {
        assert!(!text.contains(w), "{w} reached the APNs payload: {text}");
    }
    let top: Vec<&String> = p.as_object().unwrap().keys().collect();
    assert_eq!(top, ["aps", "sb"]);
    let aps: Vec<&String> = p["aps"].as_object().unwrap().keys().collect();
    assert_eq!(aps, ["alert", "sound", "thread-id"]);
    let alert: Vec<&String> = p["aps"]["alert"].as_object().unwrap().keys().collect();
    assert_eq!(alert, ["body", "title"]);
    for k in p["sb"].as_object().unwrap().keys() {
        assert!(["v", "id", "kind", "server", "thread", "action"].contains(&k.as_str()), "unexpected field {k}");
    }
}

#[test]
fn the_payload_is_opaque() {
    let data = json!({
        "type": "approval",
        "botId": "b1a2",
        "approvalId": "ap_77",
        "serverId": "srv_0123456789abcdef0123456789abcdef",
        "url": "/home?approval=ap_77",
        "server": "https://bots.example.org",
        "botName": "Ops",
        "prompt": "Draft reply to Quarterly numbers",
        "email": { "subject": "Quarterly numbers", "from": "alice@example.com" },
    });
    let p = payload(&message(data), "6f1c2c1e-1111-4222-8333-444455556666");
    assert_opaque(&p);
    assert_eq!(
        p,
        json!({
            "aps": { "alert": { "title": "SuperBot", "body": "Something is waiting for your approval." }, "sound": "default", "thread-id": "b1a2" },
            "sb": { "v": 1, "id": "6f1c2c1e-1111-4222-8333-444455556666", "kind": "approval", "server": "srv_0123456789abcdef0123456789abcdef", "thread": "b1a2", "action": "ap_77" },
        })
    );
}

#[test]
fn ids_that_could_carry_text_are_dropped() {
    let data = json!({ "type": "Approval needed for payroll", "botId": "Ops deploys prod-db-7", "approvalId": "alice@example.com", "serverId": 7 });
    let p = payload(&message(data), "id");
    assert_opaque(&p);
    assert_eq!(p["sb"], json!({ "v": 1, "id": "id", "kind": "notice" }));
    assert_eq!(p["aps"]["thread-id"], "notice");
    for (kind, body) in [("routine", "A scheduled routine finished."), ("briefing", "Your Daily Briefing is ready."), ("test", Kind::Test.body()), ("role_request", Kind::RoleRequest.body()), ("role_decision", Kind::RoleDecision.body())] {
        let p = payload(&message(json!({ "type": kind })), "id");
        assert_eq!((p["sb"]["kind"].as_str(), p["aps"]["alert"]["body"].as_str()), (Some(kind), Some(body)));
        assert_opaque(&p);
    }
}

#[test]
fn notification_ids_are_uuids() {
    let a = notification_id();
    assert_ne!(a, notification_id());
    let parts: Vec<usize> = a.split('-').map(str::len).collect();
    assert_eq!(parts, [8, 4, 4, 4, 12]);
    assert_eq!(&a[14..15], "4");
    assert!("89ab".contains(&a[19..20]));
}

// A stand-in APNs, speaking HTTP/2 without TLS (h2c, prior knowledge).

#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub version: axum::http::Version,
    pub token: String,
    pub headers: HashMap<String, String>,
    pub body: Value,
}

#[derive(Clone, Default)]
pub(crate) struct Mock {
    pub url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    answers: Arc<Mutex<HashMap<String, VecDeque<(u16, &'static str)>>>>,
}

impl Mock {
    pub async fn start() -> Mock {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock = Mock { url: format!("http://{}", listener.local_addr().unwrap()), ..Mock::default() };
        let app = axum::Router::new().route("/3/device/{token}", axum::routing::post(device)).with_state(mock.clone());
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let svc = hyper_util::service::TowerToHyperService::new(app.clone());
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new()).serve_connection(hyper_util::rt::TokioIo::new(tcp), svc).await;
                });
            }
        });
        mock
    }

    /// The next request for `token` gets `status` and `reason`.
    pub fn answer(&self, token: &str, status: u16, reason: &'static str) {
        self.answers.lock().unwrap().entry(token.into()).or_default().push_back((status, reason));
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

async fn device(State(m): State<Mock>, Path(token): Path<String>, req: Request) -> Response {
    let version = req.version();
    let headers = req.headers().iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or_default().to_string())).collect();
    let body = axum::body::to_bytes(req.into_body(), 1 << 20).await.unwrap();
    m.seen.lock().unwrap().push(Seen { version, token: token.clone(), headers, body: serde_json::from_slice(&body).unwrap_or(Value::Null) });
    let next = m.answers.lock().unwrap().get_mut(&token).and_then(VecDeque::pop_front);
    match next {
        None => (axum::http::StatusCode::OK, [("apns-id", "ok")]).into_response(),
        Some((status, reason)) => (axum::http::StatusCode::from_u16(status).unwrap(), axum::Json(json!({ "reason": reason }))).into_response(),
    }
}

pub(crate) fn fixed_now() -> i64 {
    1_800_000_000
}

pub(crate) fn apns(mock: &Mock, pem: Option<String>) -> Apns {
    Apns::with(cfg(), mock.url.clone(), Box::new(move || Ok(pem.clone())), fixed_now)
}

fn to(token: &str, platform: &str) -> Message {
    Message { to: token.into(), platform: platform.into(), ..message(json!({ "type": "approval", "botId": "b1", "approvalId": "a1", "serverId": "srv_1" })) }
}

#[tokio::test]
async fn sends_over_http2_with_the_provider_token() {
    let mock = Mock::start().await;
    let (pem, public) = p8();
    let a = apns(&mock, Some(pem));
    let out = a.send(&[to(T1, "ios"), to(T2, "macos")]).await;
    assert_eq!(out, [Ticket::Ok, Ticket::Ok]);
    let seen = mock.seen();
    assert_eq!(seen.len(), 2);
    for s in &seen {
        assert_eq!(s.version, axum::http::Version::HTTP_2);
        let topic = if s.token == T1 { "com.example.superbot" } else { "com.example.superbot.mac" };
        assert_eq!(s.headers["apns-topic"], topic);
        assert_eq!((s.headers["apns-push-type"].as_str(), s.headers["apns-priority"].as_str()), ("alert", "10"));
        assert_eq!(s.headers["apns-expiration"], (fixed_now() + 86_400).to_string());
        assert_eq!(s.headers["apns-id"], s.body["sb"]["id"].as_str().unwrap());
        let jwt = s.headers["authorization"].strip_prefix("bearer ").or_else(|| s.headers["authorization"].strip_prefix("Bearer ")).unwrap();
        assert_eq!(part(jwt, 1), json!({ "iss": "TEAM123456", "iat": fixed_now() }));
        let (input, sig) = jwt.rsplit_once('.').unwrap();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public).verify(input.as_bytes(), &B64.decode(sig).unwrap()).unwrap();
        assert_opaque(&s.body);
        assert_eq!(s.body["sb"]["action"], "a1");
    }
    // Both went with the one cached token, and the next send reuses it too.
    assert_eq!(seen[0].headers["authorization"], seen[1].headers["authorization"]);
    a.send(&[to(T1, "ios")]).await;
    assert_eq!(a.signer.signed(), 1);
}

#[tokio::test]
async fn gone_tokens_come_back_as_gone() {
    let mock = Mock::start().await;
    let (pem, _) = p8();
    mock.answer(T1, 410, "Unregistered");
    mock.answer(T2, 400, "BadDeviceToken");
    mock.answer(T3, 400, "DeviceTokenNotForTopic");
    let other = "4".repeat(64);
    mock.answer(&other, 400, "PayloadTooLarge");
    let busy = "5".repeat(64);
    mock.answer(&busy, 429, "TooManyRequests");
    let out = apns(&mock, Some(pem)).send(&[to(T1, "ios"), to(T2, "ios"), to(T3, "macos"), to(&other, "ios"), to(&busy, "ios"), to("not-hex", "ios"), to(T1, "android")]).await;
    assert_eq!(
        out,
        [
            Ticket::Gone("Unregistered"),
            Ticket::Gone("BadDeviceToken"),
            Ticket::Gone("DeviceTokenNotForTopic"),
            Ticket::Failed("APNs answered HTTP 400 (PayloadTooLarge)".into()),
            Ticket::Failed("APNs answered HTTP 429 (TooManyRequests)".into()),
            Ticket::Gone("BadDeviceToken"),
            Ticket::Failed("android isn't an Apple platform".into()),
        ]
    );
    // The malformed token and the Android device never went out.
    assert_eq!(mock.seen().len(), 5);
}

#[tokio::test]
async fn an_expired_provider_token_is_renewed_and_retried_once() {
    let mock = Mock::start().await;
    let (pem, _) = p8();
    mock.answer(T1, 403, "ExpiredProviderToken");
    let a = apns(&mock, Some(pem));
    assert_eq!(a.send(&[to(T1, "ios")]).await, [Ticket::Ok]);
    assert_eq!((mock.seen().len(), a.signer.signed()), (2, 2));
    mock.answer(T2, 403, "ExpiredProviderToken");
    mock.answer(T2, 403, "ExpiredProviderToken");
    assert_eq!(a.send(&[to(T2, "ios")]).await, [Ticket::Failed("APNs answered HTTP 403 (ExpiredProviderToken)".into())]);
    assert_eq!(mock.seen().len(), 4);
}

#[tokio::test]
async fn a_renewed_provider_token_serves_the_later_chunks() {
    let mock = Mock::start().await;
    let (pem, _) = p8();
    let tokens: Vec<String> = (0..CONCURRENCY + 4).map(|i| format!("{i:064x}")).collect();
    mock.answer(&tokens[0], 403, "ExpiredProviderToken");
    let a = apns(&mock, Some(pem));
    let out = a.send(&tokens.iter().map(|t| to(t, "ios")).collect::<Vec<_>>()).await;
    assert!(out.iter().all(|t| *t == Ticket::Ok), "{out:?}");
    let seen = mock.seen();
    assert_eq!((seen.len(), a.signer.signed()), (tokens.len() + 1, 2), "one retry, not one per later device");
    let retried = &seen.iter().rfind(|s| s.token == tokens[0]).unwrap().headers["authorization"];
    for t in &tokens[CONCURRENCY..] {
        assert_eq!(&seen.iter().find(|s| &s.token == t).unwrap().headers["authorization"], retried, "the later chunk uses the new token");
    }
}

#[test]
fn the_key_is_never_a_bots() {
    assert!(crate::secrets::server_secret(KEY));
}

#[tokio::test]
async fn no_key_sends_nothing() {
    let mock = Mock::start().await;
    let out = apns(&mock, None).send(&[to(T1, "ios")]).await;
    assert_eq!(out, [Ticket::Failed("APNS_KEY isn't set".into())]);
    let bad = apns(&mock, Some("not a key".into())).send(&[to(T1, "ios")]).await;
    assert!(matches!(&bad[0], Ticket::Failed(e) if e.starts_with("APNS_KEY isn't")));
    assert!(mock.seen().is_empty());
}

#[tokio::test]
async fn an_unreachable_apns_fails_without_the_token() {
    let (pem, _) = p8();
    let a = Apns::with(cfg(), "http://127.0.0.1:9".into(), Box::new(move || Ok(Some(pem.clone()))), fixed_now);
    let out = a.send(&[to(T1, "ios")]).await;
    let Ticket::Failed(e) = &out[0] else { panic!("{out:?}") };
    assert!(e.starts_with("couldn't reach APNs") && !e.contains(T1), "{e}");
}
