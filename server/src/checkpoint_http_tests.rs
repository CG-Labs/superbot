//! C3, the Entra checkpoint (ADR 0380): two people, two Servers and one shared Bot, signed in
//! through a fake Entra tenant as each of the four Window Clients. The tests here prove the
//! Server's half on the wire. [`harness`] keeps the same topology up while the iPhone, iPad,
//! Mac, Windows and web suites prove theirs against it, and
//! [`every_surface_proved_every_invariant`] turns every suite's evidence into the one report
//! C4 reads. The surfaces, invariants and suites are listed in `protocol/checkpoints/entra.json`.

use crate::protocol::csrf;
use crate::protocol_log::{self as log, Append, Scope};
use crate::sso::Sso;
use crate::sso::jwt::test_keys::{jwks, keys};
use crate::sso_http_tests::{header, http, s256, set_cookies};
use crate::tests::{call_with, serve_app_and_auth};
use crate::*;
use axum::extract::{Form, Query};
use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MANIFEST: &str = include_str!("../../protocol/checkpoints/entra.json");
const SUITE: &str = "server/src/checkpoint_http_tests.rs";
const TENANT: &str = "c3c3c3c3-0000-4000-8000-000000000003";
/// The fake tenant's browser session: which person the browser is signed in to Entra as.
const ENTRA_COOKIE: &str = "fake_entra_user";
const V1: &str = "SuperBot-Protocol-Version: 1.0\r\n";
const AT: i64 = 1_797_724_900_000;
const BOT: &str = "bot_shared";
/// Each surface advances its own thread of the shared Bot's, so one suite's Read Markers never
/// decide another's checks against the same harness.
const THREADS: [&str; 5] = ["server", "ios", "macos", "windows", "web"];
const SESSION_COOKIE: &str = "__Host-superbot_session";

struct Person {
    key: &'static str,
    oid: &'static str,
    name: &'static str,
    email: &'static str,
}

const PEOPLE: [Person; 2] = [
    Person { key: "a", oid: "c3000000-0000-4000-8000-00000000000a", name: "Ada Lovelace", email: "ada@example.com" },
    Person { key: "b", oid: "c3000000-0000-4000-8000-00000000000b", name: "Grace Hopper", email: "grace@example.com" },
];
const A: usize = 0;
const B: usize = 1;

// ---- The fake Entra tenant ----

/// One Entra tenant with an app registration per Server. The browser picks the person with
/// [`ENTRA_COOKIE`], as a real tenant's session cookie would; without it, authorize refuses.
struct Entra {
    authority: String,
    /// botd's provider ID for this tenant, the same on both Servers, as the apps ship one.
    provider: String,
    /// client ID -> client secret. One secret for the tenant: botd keeps it by provider ID.
    apps: HashMap<String, String>,
    codes: Mutex<HashMap<String, Grant>>,
    /// The next ID token names another nonce, as a replayed or forged one would.
    tamper_nonce: AtomicBool,
}

struct Grant {
    client: String,
    challenge: String,
    nonce: String,
    redirect: String,
    person: usize,
}

fn person_of(headers: &HeaderMap) -> Option<usize> {
    let cookies = headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).map(str::trim);
    let key = cookies.filter_map(|c| c.strip_prefix(ENTRA_COOKIE)?.strip_prefix('=')).next()?;
    PEOPLE.iter().position(|p| p.key == key)
}

async fn entra(clients: &[&str]) -> Arc<Entra> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let authority = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let secret = random_hex(16);
    let apps = clients.iter().map(|c| (c.to_string(), secret.clone())).collect();
    let provider = format!("c3{}", random_hex(4));
    let e = Arc::new(Entra { authority: authority.clone(), provider, apps, codes: Mutex::default(), tamper_nonce: AtomicBool::new(false) });
    let (a, b) = (e.clone(), e.clone());
    let r = Router::new()
        .route(
            "/{tenant}/v2.0/.well-known/openid-configuration",
            get(move |Path(tenant): Path<String>| async move {
                let base = format!("{authority}/{tenant}");
                Json(json!({
                    "issuer": format!("{authority}/{{tenantid}}/v2.0"),
                    "authorization_endpoint": format!("{base}/oauth2/v2.0/authorize"),
                    "token_endpoint": format!("{base}/oauth2/v2.0/token"),
                    "jwks_uri": format!("{authority}/discovery/v2.0/keys"),
                    "token_endpoint_auth_methods_supported": ["client_secret_post"],
                }))
            }),
        )
        .route("/discovery/v2.0/keys", get(|| async { Json(jwks(&[&keys()[0]])) }))
        .route(
            "/{tenant}/oauth2/v2.0/authorize",
            get(move |Path(tenant): Path<String>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>| async move {
                let get = |k: &str| q.get(k).map(String::as_str).unwrap_or_default();
                let well_formed = tenant == TENANT
                    && a.apps.contains_key(get("client_id"))
                    && get("response_type") == "code"
                    && get("code_challenge_method") == "S256"
                    && get("code_challenge").len() == 43
                    && !get("nonce").is_empty()
                    && !get("state").is_empty()
                    && get("scope").split(' ').any(|s| s == "openid")
                    && url::Url::parse(get("redirect_uri")).is_ok();
                if !well_formed {
                    return (StatusCode::BAD_REQUEST, "AADSTS900144: the request is malformed").into_response();
                }
                let Some(person) = person_of(&headers) else {
                    return (StatusCode::UNAUTHORIZED, "Sign in to the fake tenant first").into_response();
                };
                let code = random_hex(16);
                let grant = Grant { client: get("client_id").into(), challenge: get("code_challenge").into(), nonce: get("nonce").into(), redirect: get("redirect_uri").into(), person };
                a.codes.lock().unwrap().insert(code.clone(), grant);
                let mut back = url::Url::parse(get("redirect_uri")).unwrap();
                back.query_pairs_mut().extend_pairs([("code", code.as_str()), ("state", get("state"))]);
                (StatusCode::SEE_OTHER, [(header::LOCATION, back.to_string())]).into_response()
            }),
        )
        .route(
            "/{tenant}/oauth2/v2.0/token",
            post(move |Form(f): Form<HashMap<String, String>>| async move {
                let get = |k: &str| f.get(k).map(String::as_str).unwrap_or_default();
                let found = b.codes.lock().unwrap().remove(get("code"));
                // The code is spent whatever happens next, and only its own app may redeem it.
                let ok = |g: &Grant| {
                    get("grant_type") == "authorization_code"
                        && get("client_id") == g.client
                        && b.apps.get(&g.client).is_some_and(|s| s == get("client_secret"))
                        && get("redirect_uri") == g.redirect
                        && s256(get("code_verifier")) == g.challenge
                };
                let Some(g) = found.filter(ok) else {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response();
                };
                let p = &PEOPLE[g.person];
                let nonce = if b.tamper_nonce.swap(false, Ordering::SeqCst) { random_hex(8) } else { g.nonce.clone() };
                let now = db::now() / 1000;
                let claims = json!({
                    "iss": format!("{}/{TENANT}/v2.0", b.authority), "aud": g.client, "tid": TENANT, "oid": p.oid,
                    "sub": format!("pairwise-{}-{}", p.key, g.client), "name": p.name, "email": p.email, "preferred_username": p.email,
                    "xms_edov": true, "nonce": nonce, "iat": now, "nbf": now, "exp": now + 3600,
                });
                Json(json!({ "token_type": "Bearer", "id_token": keys()[0].sign(&claims) })).into_response()
            }),
        );
    tokio::spawn(async move { axum::serve(listener, r).await.unwrap() });
    e
}

// ---- Servers, clients and sessions ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Ios,
    Macos,
    Windows,
    Web,
}

const KINDS: [Kind; 4] = [Kind::Ios, Kind::Macos, Kind::Windows, Kind::Web];

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Ios => "ios",
            Kind::Macos => "macos",
            Kind::Windows => "windows",
            Kind::Web => "web",
        }
    }

    /// The redirect each app uses: the Apple apps' custom scheme, the Windows app's loopback
    /// listener on whatever port it got, and the web app's own page.
    fn redirect(self, port: u16) -> String {
        match self {
            Kind::Ios | Kind::Macos => "superbot://auth".into(),
            Kind::Windows => {
                let b = random_bytes(2);
                format!("http://127.0.0.1:{}/superbot/auth", 49152 + u16::from_be_bytes([b[0], b[1]]) % 16000)
            }
            Kind::Web => format!("http://127.0.0.1:{port}/app/auth"),
        }
    }
}

/// One of the shared Bot's messages in one Account's mirror.
#[derive(Clone, Debug)]
struct Seeded {
    thread: String,
    message: String,
    seq: u64,
}

struct Node {
    key: &'static str,
    port: u16,
    app: AppState,
    provider: String,
    /// Each person's Account ID here, once they've signed in.
    accounts: [String; 2],
    /// (person, thread) -> the shared Bot's message there, in that person's mirror.
    seeded: BTreeMap<(usize, String), Seeded>,
}

impl Node {
    fn server_id(&self) -> String {
        self.app.protocol.server_id(&self.app.db).to_string()
    }

    fn team(&self, person: usize, surface: &str) -> &Seeded {
        &self.seeded[&(person, format!("thr_team_{surface}"))]
    }

    fn dm(&self, person: usize) -> &Seeded {
        &self.seeded[&(person, format!("thr_dm_{}", PEOPLE[person].key))]
    }
}

/// botd with one Entra provider on `entra` for app registration `client`, which signs people
/// up just in time, and every Window Client's redirect listed.
async fn serve(entra: &Entra, key: &'static str, client: &str) -> Node {
    let provider = entra.provider.clone();
    let up = provider.to_ascii_uppercase();
    crate::secrets::global().put(&format!("SSO_{up}_CLIENT_SECRET"), &entra.apps[client]).unwrap();
    let mut vars: HashMap<String, String> = HashMap::from([
        ("SSO_PROVIDERS".into(), provider.clone()),
        (format!("SSO_{up}_TYPE"), "entra".into()),
        (format!("SSO_{up}_LABEL"), "Microsoft".into()),
        (format!("SSO_{up}_CLIENT_ID"), client.into()),
        (format!("SSO_{up}_TENANT"), TENANT.into()),
        (format!("SSO_{up}_AUTHORITY"), entra.authority.clone()),
        (format!("SSO_{up}_JIT_ROLE"), "member".into()),
    ]);
    let (port, app, _, _, _, _) = serve_app_and_auth(|a| {
        let port = a.hosts[0].rsplit(':').next().unwrap().to_string();
        vars.insert("SSO_PUBLIC_URL".into(), format!("http://127.0.0.1:{port}"));
        vars.insert("SSO_APP_REDIRECTS".into(), format!("superbot://auth,http://127.0.0.1/superbot/auth,http://127.0.0.1:{port}/app/auth"));
        a.sso = Sso::from_vars(&|k| vars.get(k).cloned()).unwrap();
        a.sso.refresh_gap = Duration::ZERO;
        // The checkpoint spends many codes from one IP on purpose.
        a.limiter = crate::users::Limiter::new(1000, 60_000);
    })
    .await;
    Node { key, port, app, provider, accounts: Default::default(), seeded: BTreeMap::new() }
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// What a browser leaves at the client's redirect: its query.
async fn authorize(n: &Node, person: Option<usize>, kind: Kind, redirect: &str, verifier: &str, state: &str) -> HashMap<String, String> {
    let start = format!(
        "/api/auth/session/start?provider={}&client={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&state={state}&label=checkpoint",
        n.provider,
        kind.name(),
        enc(redirect),
        s256(verifier)
    );
    let (status, head, body) = call_with(n.port, "GET", &start, "", "", "").await;
    assert_eq!(status, 303, "{head}\n{body}");
    assert!(set_cookies(&head).is_empty(), "a Window Client's start sets no cookie");
    let to_entra = header(&head, "location").unwrap();
    let mut req = http().get(&to_entra);
    if let Some(p) = person {
        req = req.header("cookie", format!("{ENTRA_COOKIE}={}", PEOPLE[p].key));
    }
    let res = req.send().await.unwrap();
    assert_eq!(res.status(), 303, "the fake tenant signs the browser's person in");
    let back = res.headers()["location"].to_str().unwrap().to_string();
    let path = back.strip_prefix(&format!("http://127.0.0.1:{}", n.port)).expect("back to the same botd").to_string();
    let (status, head, _) = call_with(n.port, "GET", &path, "", "", "").await;
    assert_eq!(status, 303, "{head}");
    let mut to = url::Url::parse(&header(&head, "location").unwrap()).unwrap();
    let q: HashMap<String, String> = to.query_pairs().into_owned().collect();
    to.set_query(None);
    assert_eq!(to.as_str(), redirect, "botd sends the browser only to the client's own redirect");
    assert_eq!(q.get("state").map(String::as_str), Some(state), "with the client's state");
    q
}

fn origin_of(port: u16) -> String {
    format!("Origin: http://127.0.0.1:{port}\r\n")
}

async fn exchange(port: u16, body: &Value, kind: Kind) -> (u16, String, Value) {
    let extra = if kind == Kind::Web { origin_of(port) } else { String::new() };
    let (status, head, res) = call_with(port, "POST", "/api/auth/session/exchange", "", &extra, &body.to_string()).await;
    (status, head, serde_json::from_str(&res).unwrap_or(Value::Null))
}

fn secrets() -> (String, String) {
    (B64.encode(random_bytes(32)), B64.encode(random_bytes(16)))
}

/// One signed-in client: a Bearer token for the native apps, the HttpOnly cookie and its CSRF
/// token for the web app.
#[derive(Clone)]
struct Session {
    kind: Kind,
    port: u16,
    user: String,
    bearer: Option<String>,
    cookie: Option<String>,
    csrf: Option<String>,
}

impl Session {
    fn auth(&self) -> String {
        self.bearer.as_ref().map(|t| format!("Bearer {t}")).unwrap_or_default()
    }

    fn cookie_line(&self) -> String {
        self.cookie.as_ref().map(|c| format!("Cookie: {SESSION_COOKIE}={c}\r\n")).unwrap_or_default()
    }

    /// What a write carries besides the credential: the web app's CSRF token and Origin.
    fn write_lines(&self) -> String {
        match &self.csrf {
            Some(t) => format!("SuperBot-CSRF-Token: {t}\r\n{}", origin_of(self.port)),
            None => String::new(),
        }
    }

    async fn on(&self, port: u16, method: &str, path: &str, extra: &str, body: &str) -> (u16, Value) {
        let (status, _, res) = call_with(port, method, path, &self.auth(), &format!("{}{extra}", self.cookie_line()), body).await;
        (status, serde_json::from_str(&res).unwrap_or(Value::Null))
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        self.on(self.port, "GET", path, V1, "").await
    }

    async fn snapshot(&self) -> Value {
        let (status, s) = self.get("/api/v1/snapshot").await;
        assert_eq!(status, 200, "{s}");
        s
    }

    async fn advance(&self, s: &Seeded) -> (u16, Value) {
        let body = json!({ "protocolVersion": "1.0", "commandId": format!("cmd_{}", random_hex(8)), "kind": "read.advance", "threadId": s.thread, "messageId": s.message, "seq": s.seq.to_string() });
        self.on(self.port, "POST", "/api/v1/commands", &format!("{V1}{}", self.write_lines()), &body.to_string()).await
    }

    /// `DELETE /api/auth/session`, with the CSRF token on the cookie.
    async fn end(&self) -> u16 {
        self.on(self.port, "DELETE", "/api/auth/session", &self.write_lines(), "").await.0
    }
}

/// The whole sign-in for `person` as `kind`: botd's start, the fake tenant, botd's callback,
/// and the exchange, checking what each client gets.
async fn sign_in(n: &Node, person: usize, kind: Kind) -> Session {
    let (verifier, state) = secrets();
    let redirect = kind.redirect(n.port);
    let q = authorize(n, Some(person), kind, &redirect, &verifier, &state).await;
    let code = q.get("code").unwrap_or_else(|| panic!("a code: {q:?}"));
    assert!(code.starts_with("sbh_"), "{code}");
    let body = json!({ "code": code, "codeVerifier": verifier, "redirectUri": redirect, "state": state, "client": kind.name(), "label": "checkpoint" });
    let (status, head, res) = exchange(n.port, &body, kind).await;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["client"].as_str(), Some(kind.name()), "{res}");
    assert_eq!(res["user"]["email"].as_str(), Some(PEOPLE[person].email), "{res}");
    let user = res["user"]["id"].as_str().unwrap().to_string();
    let (bearer, cookie, csrf) = if kind == Kind::Web {
        assert!(res["token"].is_null(), "the web app never sees its token: {res}");
        let set = set_cookies(&head).into_iter().find(|c| c.starts_with(&format!("{SESSION_COOKIE}=sbs_"))).expect("the session cookie");
        assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict") && set.contains("Secure"), "{set}");
        let token = set.split(';').next().unwrap()[SESSION_COOKIE.len() + 1..].to_string();
        let csrf_token = res["csrfToken"].as_str().unwrap().to_string();
        assert_eq!(csrf_token, csrf::token(&token));
        (None, Some(token), Some(csrf_token))
    } else {
        assert!(set_cookies(&head).is_empty() && res["csrfToken"].is_null(), "a native client gets no cookie: {res}");
        (Some(res["token"].as_str().unwrap().to_string()), None, None)
    };
    // One use only.
    assert_eq!(exchange(n.port, &body, kind).await.0, 401, "a code works once");
    Session { kind, port: n.port, user, bearer, cookie, csrf }
}

/// Commits a shared Bot message to each person's mirror at their own next sequence, with the
/// unread counts it moves, as R7 will.
fn deliver(n: &mut Node, to: &[usize], thread: &str, message: &str) {
    let server_id = n.server_id();
    let scopes: Vec<(usize, Scope)> = to.iter().map(|&p| (p, Scope::new(&server_id, &n.accounts[p]).unwrap())).collect();
    let committed = n
        .app
        .db
        .with_conn(|c| {
            log::append(c, AT, |c| {
                scopes
                    .iter()
                    .map(|(_, s)| {
                        let seq = log::next_seq(c, s, AT)?;
                        let m = json!({ "id": message, "threadId": thread, "botId": BOT, "seq": seq.to_string(), "rev": "1", "role": "bot", "state": "final", "text": "Shared with both of you.", "createdAt": AT });
                        let mut changes = vec![json!({ "kind": "message.created", "message": m })];
                        changes.extend(crate::protocol::read::index(c, s, &m)?);
                        Ok(Append { scope: s.clone(), changes })
                    })
                    .collect()
            })
        })
        .unwrap();
    for ((p, _), c) in scopes.iter().zip(committed) {
        n.seeded.insert((*p, thread.to_string()), Seeded { thread: thread.into(), message: message.into(), seq: c.event.seq });
    }
}

/// The checkpoint's topology: one tenant, two Servers, both people signed up on both, the
/// shared Bot in both people's mirrors on each, and a private thread for each person.
struct Topology {
    entra: Arc<Entra>,
    servers: [Node; 2],
}

impl Topology {
    async fn up() -> Topology {
        let entra = entra(&["c3-server-1", "c3-server-2"]).await;
        let mut servers = [serve(&entra, "server-1", "c3-server-1").await, serve(&entra, "server-2", "c3-server-2").await];
        for n in servers.iter_mut() {
            for p in [A, B] {
                let s = sign_in(n, p, Kind::Ios).await;
                n.accounts[p] = s.user.clone();
                assert_eq!(s.end().await, 200);
            }
            assert_ne!(n.accounts[A], n.accounts[B]);
            for surface in THREADS {
                deliver(n, &[A, B], &format!("thr_team_{surface}"), &format!("msg_team_{surface}"));
            }
            for p in [A, B] {
                deliver(n, &[p], &format!("thr_dm_{}", PEOPLE[p].key), &format!("msg_dm_{}", PEOPLE[p].key));
            }
        }
        assert_ne!(servers[0].server_id(), servers[1].server_id());
        Topology { entra, servers }
    }

    /// What the client suites need to find their way: URLs, providers, people and what was seeded.
    fn descriptor(&self) -> Value {
        let seeded = |s: &Seeded| json!({ "thread": s.thread, "message": s.message, "seq": s.seq.to_string() });
        let servers: Vec<Value> = self
            .servers
            .iter()
            .map(|n| {
                let people: Map<String, Value> = [A, B]
                    .into_iter()
                    .map(|p| {
                        let team: Map<String, Value> = THREADS.iter().map(|t| (t.to_string(), seeded(n.team(p, t)))).collect();
                        (PEOPLE[p].key.to_string(), json!({ "account": n.accounts[p], "team": team, "private": seeded(n.dm(p)) }))
                    })
                    .collect();
                json!({ "key": n.key, "url": format!("http://127.0.0.1:{}", n.port), "provider": n.provider, "serverId": n.server_id(), "people": people })
            })
            .collect();
        json!({
            "checkpoint": "C3",
            "schemaVersion": 1,
            "protocolVersion": crate::protocol::VERSION,
            "entra": { "authority": self.entra.authority, "tenant": TENANT, "cookie": ENTRA_COOKIE },
            "people": PEOPLE.iter().map(|p| json!({ "key": p.key, "name": p.name, "email": p.email })).collect::<Vec<_>>(),
            "bot": BOT,
            "redirects": { "ios": "superbot://auth", "macos": "superbot://auth", "windows": "http://127.0.0.1/superbot/auth", "web": "/app/auth" },
            "servers": servers,
        })
    }
}

// ---- Evidence ----

/// Notes that `surface` proved each of `invariants` in `test`, for the checkpoint's report.
/// Called only after the test's assertions, and only when `SUPERBOT_CHECKPOINT_DIR` is set.
fn proved(surface: &str, invariants: &[&str], test: &str) {
    let Ok(dir) = std::env::var("SUPERBOT_CHECKPOINT_DIR") else { return };
    let dir = std::path::Path::new(&dir).join(surface);
    std::fs::create_dir_all(&dir).unwrap();
    for i in invariants {
        let e = json!({ "surface": surface, "invariant": i, "outcome": "proved", "suite": SUITE, "test": test, "runner": std::env::consts::OS });
        std::fs::write(dir.join(format!("{i}.json")), serde_json::to_vec_pretty(&e).unwrap()).unwrap();
    }
}

// ---- The event stream ----

/// One open `GET /api/v1/events`, read record by record.
struct Stream {
    s: tokio::net::TcpStream,
    buf: Vec<u8>,
}

impl Stream {
    async fn open(s: &Session, port: u16, cursor: &str) -> Result<Stream, u16> {
        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let auth = if s.auth().is_empty() { String::new() } else { format!("Authorization: {}\r\n", s.auth()) };
        let req = format!("GET /api/v1/events HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n{auth}{}{V1}Last-Event-ID: {cursor}\r\n\r\n", s.cookie_line());
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        let end = loop {
            if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf)).await.expect("the stream's head").unwrap();
            assert!(n > 0, "closed before its head");
            got.extend_from_slice(&buf[..n]);
        };
        let head = String::from_utf8_lossy(&got[..end]).to_string();
        let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        if status != 200 {
            return Err(status);
        }
        Ok(Stream { s: tcp, buf: got[end + 4..].to_vec() })
    }

    /// The next record's event name and data, skipping keep-alives; None once botd closes it.
    async fn next(&mut self) -> Option<(String, Value)> {
        loop {
            if let Some(i) = self.buf.windows(2).position(|w| w == b"\n\n") {
                let raw: Vec<u8> = self.buf.drain(..i + 2).collect();
                let text = String::from_utf8(raw).unwrap();
                let (mut event, mut data) = (String::new(), Value::Null);
                for line in text.lines().filter(|l| !l.is_empty() && !l.starts_with(':')) {
                    match line.split_once(": ").unwrap_or((line, "")) {
                        ("event", v) => event = v.to_string(),
                        ("data", v) => data = serde_json::from_str(v).unwrap(),
                        _ => {}
                    }
                }
                if event.is_empty() {
                    continue;
                }
                return Some((event, data));
            }
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(10), self.s.read(&mut buf)).await.expect("a record or the end").unwrap();
            if n == 0 {
                return None;
            }
            self.buf.extend_from_slice(&buf[..n]);
        }
    }

    async fn caught_up(&mut self) {
        loop {
            match self.next().await {
                Some((e, _)) if e == "caught_up" => return,
                Some(_) => {}
                None => panic!("ended before caught_up"),
            }
        }
    }

    async fn ends(mut self) {
        while let Some((e, _)) = self.next().await {
            assert_ne!(e, "commit", "nothing more is sent once the session ends");
        }
    }

    async fn quiet(&mut self) {
        assert!(tokio::time::timeout(Duration::from_millis(400), self.next()).await.is_err(), "nothing for this Account");
    }
}

fn unread(snapshot: &Value, thread: &str) -> u64 {
    snapshot["unread"]["threads"].as_array().unwrap().iter().find(|t| t["threadId"] == thread).map_or(0, |t| t["count"].as_u64().unwrap())
}

fn marker(snapshot: &Value, thread: &str) -> Option<String> {
    snapshot["readMarkers"].as_array().unwrap().iter().find(|m| m["threadId"] == thread).map(|m| m["messageId"].as_str().unwrap().to_string())
}

// ---- The Server's half of the checkpoint ----

#[tokio::test]
async fn every_client_signs_both_people_in_to_both_servers() {
    let t = Topology::up().await;
    for n in &t.servers {
        let server_id = n.server_id();
        for p in [A, B] {
            let other = 1 - p;
            for kind in KINDS {
                let s = sign_in(n, p, kind).await;
                let what = format!("{} {} {}", n.key, PEOPLE[p].key, kind.name());
                assert_eq!(s.user, n.accounts[p], "{what}: the same Account each time, by Entra object ID");

                // Exactly this Protocol Version, with good credentials or without.
                for (line, direction) in [("", "missing"), ("SuperBot-Protocol-Version: 0.9\r\n", "client_older"), ("SuperBot-Protocol-Version: 1.1\r\n", "client_newer"), ("SuperBot-Protocol-Version: 01.0\r\n", "missing")] {
                    let (status, body) = s.on(n.port, "GET", "/api/v1/snapshot", line, "").await;
                    assert_eq!((status, body["code"].as_str(), body["direction"].as_str()), (426, Some("update_required"), Some(direction)), "{what} {line:?}");
                }
                let (status, discovery) = s.on(n.port, "GET", "/api/protocol", V1, "").await;
                assert_eq!((status, discovery["compatibility"]["match"].as_str()), (200, Some("exact")), "{what}");
                assert_eq!(discovery["server"]["id"], server_id, "{what}");

                let (status, me) = s.on(n.port, "GET", "/api/auth/session", "", "").await;
                assert_eq!((status, me["user"]["id"].as_str(), me["transport"].as_str()), (200, Some(s.user.as_str()), Some(if kind == Kind::Web { "cookie" } else { "bearer" })), "{what}");

                // Its own mirror on this Server, with the shared Bot's threads and only its own private one.
                let snap = s.snapshot().await;
                assert_eq!(snap["scope"], json!({ "serverId": server_id, "accountId": n.accounts[p] }), "{what}");
                assert_eq!(unread(&snap, &n.dm(p).thread), 1, "{what}: its own private thread");
                assert_eq!(unread(&snap, &n.dm(other).thread), 0, "{what}: never the other's");
                assert!(snap["unread"]["bots"].as_array().unwrap().iter().any(|b| b["botId"] == BOT), "{what}: the shared Bot");
                assert_eq!(s.end().await, 200, "{what}");
            }
            // Both people reach the shared Bot's message in their own mirror.
            let s = sign_in(n, p, Kind::Ios).await;
            assert_eq!(s.advance(n.team(p, "server")).await.0, 200);
            assert_eq!(marker(&s.snapshot().await, &n.team(p, "server").thread).as_deref(), Some("msg_team_server"));
        }
    }
    proved("server", &["version-gate", "two-users-two-servers", "shared-bot"], "every_client_signs_both_people_in_to_both_servers");
}

#[tokio::test]
async fn codes_are_bound_to_pkce_state_nonce_client_and_server() {
    let t = Topology::up().await;
    let [one, two] = &t.servers;
    for kind in KINDS {
        let (verifier, state) = secrets();
        let redirect = kind.redirect(one.port);
        let body = |code: &str, verifier: &str, state: &str, client: &str, redirect: &str| json!({ "code": code, "codeVerifier": verifier, "redirectUri": redirect, "state": state, "client": client });
        let (other_verifier, other_state) = secrets();
        let other_client = if kind == Kind::Ios { "macos" } else { "ios" };
        // Each mismatch is refused and spends the code, so the right exchange then fails too.
        for (what, wrong) in [
            ("verifier", body("", &other_verifier, &state, kind.name(), &redirect)),
            ("state", body("", &verifier, &other_state, kind.name(), &redirect)),
            ("client", body("", &verifier, &state, other_client, &redirect)),
            ("redirect", body("", &verifier, &state, kind.name(), "superbot://elsewhere")),
        ] {
            let q = authorize(one, Some(A), kind, &redirect, &verifier, &state).await;
            let mut wrong = wrong;
            wrong["code"] = json!(q["code"]);
            assert_eq!(exchange(one.port, &wrong, kind).await.0, 401, "{} wrong {what}", kind.name());
            assert_eq!(exchange(one.port, &body(&q["code"], &verifier, &state, kind.name(), &redirect), kind).await.0, 401, "{} spent by a wrong {what}", kind.name());
        }
        // A code from Server 1 means nothing to Server 2, and isn't spent there.
        let q = authorize(one, Some(A), kind, &redirect, &verifier, &state).await;
        let right = body(&q["code"], &verifier, &state, kind.name(), &redirect);
        assert_eq!(exchange(two.port, &right, kind).await.0, 401, "{}: another Server's code", kind.name());
        assert_eq!(exchange(one.port, &right, kind).await.0, 200, "{}: still good at its own Server", kind.name());
    }
    // botd asks the tenant for PKCE S256 with a nonce and checks the nonce it gets back: a
    // token naming another one signs nobody in, and the client gets an error, not a code.
    let (verifier, state) = secrets();
    t.entra.tamper_nonce.store(true, Ordering::SeqCst);
    let q = authorize(one, Some(B), Kind::Ios, "superbot://auth", &verifier, &state).await;
    assert!(q.get("code").is_none() && q.contains_key("error"), "{q:?}");
    let start = format!("/api/auth/session/start?provider={}&client=ios&redirect_uri={}&code_challenge={}&code_challenge_method=S256&state={state}", one.provider, enc("superbot://auth"), s256(&verifier));
    // No browser signed in to the tenant: no code at all.
    let (status, head, _) = call_with(one.port, "GET", &start, "", "", "").await;
    assert_eq!(status, 303);
    assert_eq!(http().get(header(&head, "location").unwrap()).send().await.unwrap().status(), 401);
    // botd refuses a weaker start outright.
    for weak in [start.replace("S256", "plain"), start.replace(&format!("state={state}"), "state=short")] {
        assert_eq!(call_with(one.port, "GET", &weak, "", "", "").await.0, 400, "{weak}");
    }
    proved("server", &["pkce-exchange"], "codes_are_bound_to_pkce_state_nonce_client_and_server");
}

#[tokio::test]
async fn neither_person_reads_or_moves_the_others_private_state() {
    let t = Topology::up().await;
    for n in &t.servers {
        // A native app and the web app for each person, at once.
        let a = [sign_in(n, A, Kind::Macos).await, sign_in(n, A, Kind::Web).await];
        let b = [sign_in(n, B, Kind::Windows).await, sign_in(n, B, Kind::Web).await];
        let team = n.team(A, "server").thread.clone();

        let b_before = b[0].snapshot().await;
        let mut b_stream = Stream::open(&b[1], n.port, b_before["cursor"].as_str().unwrap()).await.unwrap();
        b_stream.caught_up().await;
        let a_before = a[0].snapshot().await;
        let mut a_stream = Stream::open(&a[1], n.port, a_before["cursor"].as_str().unwrap()).await.unwrap();
        a_stream.caught_up().await;

        // A reads the shared thread from the web: A's marker moves, on every one of A's
        // windows, and nothing of it reaches B.
        let (status, receipt) = a[1].advance(n.team(A, "server")).await;
        assert_eq!(status, 200, "{receipt}");
        let command = receipt["commandId"].as_str().unwrap().to_string();
        let (event, data) = a_stream.next().await.unwrap();
        assert_eq!((event.as_str(), data["changes"][0]["kind"].as_str()), ("commit", Some("read.advanced")));
        b_stream.quiet().await;
        assert_eq!(marker(&a[0].snapshot().await, &team).as_deref(), Some("msg_team_server"));
        let b_after = b[0].snapshot().await;
        assert_eq!((marker(&b_after, &team), unread(&b_after, &team)), (marker(&b_before, &team), unread(&b_before, &team)), "B's marker and counts stay B's");

        for s in &b {
            // B can't move A's marker in A's private thread, nor learn A's command.
            let (status, body) = s.advance(n.dm(A)).await;
            assert_eq!((status, body["code"].as_str()), (422, Some("invalid_target")), "{body}");
            assert_eq!(s.get(&format!("/api/v1/commands/{command}")).await.0, 404);
            // Nor resume A's stream.
            assert_eq!(Stream::open(s, n.port, a_before["cursor"].as_str().unwrap()).await.err(), Some(410));
            assert_eq!(unread(&s.snapshot().await, &n.dm(A).thread), 0);
        }
        assert_eq!(a[0].get(&format!("/api/v1/commands/{command}")).await.0, 200, "A's other window finds it");
        // And B reads the same Bot's thread for itself.
        assert_eq!(b[1].advance(n.team(B, "server")).await.0, 200);
        assert_eq!(marker(&b[0].snapshot().await, &team).as_deref(), Some("msg_team_server"));
    }
    proved("server", &["private-isolation"], "neither_person_reads_or_moves_the_others_private_state");
}

#[tokio::test]
async fn no_credential_works_on_the_other_server() {
    let t = Topology::up().await;
    let [one, two] = &t.servers;
    let on_one: Vec<Session> = futures_util::future::join_all(KINDS.map(|k| sign_in(one, A, k))).await;
    let web_two = sign_in(two, A, Kind::Web).await;
    for s in &on_one {
        let what = s.kind.name();
        // A token or cookie from Server 1 is nobody at Server 2, though it's the same person.
        assert_eq!(s.on(two.port, "GET", "/api/v1/snapshot", V1, "").await.0, 401, "{what}");
        assert_eq!(s.on(two.port, "GET", "/api/auth/session", "", "").await.0, 401, "{what}");
        assert_eq!(s.on(one.port, "GET", "/api/v1/snapshot", V1, "").await.0, 200, "{what}: still good at home");
        // Its cursor names Server 1's partition.
        let cursor = s.snapshot().await["cursor"].as_str().unwrap().to_string();
        assert_eq!(Stream::open(&web_two, two.port, &cursor).await.err(), Some(410), "{what}: a foreign cursor");
    }
    // Server 1's CSRF token never authorises a write on Server 2's cookie.
    let web_one = &on_one[3];
    let mut mixed = web_two.clone();
    mixed.csrf = web_one.csrf.clone();
    assert_eq!(mixed.advance(two.team(A, "server")).await.0, 403);
    assert_eq!(web_two.advance(two.team(A, "server")).await.0, 200);
    proved("server", &["server-isolation"], "no_credential_works_on_the_other_server");
}

#[tokio::test]
async fn a_cookie_write_needs_its_own_sessions_csrf_token() {
    let t = Topology::up().await;
    let n = &t.servers[0];
    let a = sign_in(n, A, Kind::Web).await;
    let b = sign_in(n, B, Kind::Web).await;
    let a_again = sign_in(n, A, Kind::Web).await;
    assert_ne!(a.csrf, a_again.csrf, "a token per session, not per person");
    for (what, token) in [("none", None), ("B's", b.csrf.clone()), ("A's other session's", a_again.csrf.clone()), ("not one", Some("x".repeat(43)))] {
        let mut s = a.clone();
        s.csrf = token;
        let extra = match &s.csrf {
            Some(t) => format!("{V1}SuperBot-CSRF-Token: {t}\r\n"),
            None => V1.to_string(),
        };
        let body = json!({ "protocolVersion": "1.0", "commandId": format!("cmd_{}", random_hex(8)), "kind": "read.advance", "threadId": "thr_team_server", "messageId": "msg_team_server", "seq": n.team(A, "server").seq.to_string() });
        let (status, res) = s.on(n.port, "POST", "/api/v1/commands", &extra, &body.to_string()).await;
        assert_eq!((status, res["code"].as_str()), (403, Some("forbidden")), "{what}");
        assert_eq!(s.on(n.port, "DELETE", "/api/auth/session", &extra[V1.len()..], "").await.0, 403, "{what}: sign-out too");
    }
    // Reads need none; a cross-site write is refused even with the right token.
    assert_eq!(a.on(n.port, "GET", "/api/v1/snapshot", V1, "").await.0, 200);
    let evil = format!("{V1}SuperBot-CSRF-Token: {}\r\nOrigin: https://evil.example\r\n", a.csrf.as_deref().unwrap());
    assert_eq!(a.on(n.port, "POST", "/api/v1/commands", &evil, "{}").await.0, 403);
    assert_eq!(a.advance(n.team(A, "server")).await.0, 200);
    assert_eq!(a.end().await, 200);
    proved("server", &["csrf"], "a_cookie_write_needs_its_own_sessions_csrf_token");
}

#[tokio::test]
async fn signing_out_ends_that_session_and_its_streams_only() {
    let t = Topology::up().await;
    for n in &t.servers {
        let b = sign_in(n, B, Kind::Ios).await;
        for kind in KINDS {
            let s = sign_in(n, A, kind).await;
            let sibling = sign_in(n, A, if kind == Kind::Web { Kind::Windows } else { Kind::Web }).await;
            let cursor = s.snapshot().await["cursor"].as_str().unwrap().to_string();
            let mut stream = Stream::open(&s, n.port, &cursor).await.unwrap();
            stream.caught_up().await;
            assert_eq!(s.end().await, 200, "{}", kind.name());
            stream.ends().await;
            assert_eq!(s.get("/api/v1/snapshot").await.0, 401, "{}: revoked", kind.name());
            assert_eq!(s.on(n.port, "GET", "/api/auth/session", "", "").await.0, 401);
            assert_eq!(Stream::open(&s, n.port, &cursor).await.err(), Some(401));
            // A's other client and B carry on.
            assert_eq!(sibling.get("/api/v1/snapshot").await.0, 200);
            assert_eq!(b.get("/api/v1/snapshot").await.0, 200);
            assert_eq!(sibling.end().await, 200);
        }
    }
    proved("server", &["sign-out"], "signing_out_ends_that_session_and_its_streams_only");
}

// ---- The harness and the report ----

/// Serves the checkpoint's topology for the client suites until `<descriptor>.stop` appears,
/// after writing where everything is to `SUPERBOT_CHECKPOINT_HARNESS`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "serves the client suites; protocol/checkpoints/entra.sh runs it"]
async fn harness() {
    let path = std::env::var("SUPERBOT_CHECKPOINT_HARNESS").expect("SUPERBOT_CHECKPOINT_HARNESS names the descriptor to write");
    let t = Topology::up().await;
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&t.descriptor()).unwrap()).unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    let stop = std::path::PathBuf::from(format!("{path}.stop"));
    let limit: u64 = std::env::var("SUPERBOT_CHECKPOINT_HARNESS_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(1800);
    let until = std::time::Instant::now() + Duration::from_secs(limit);
    while !stop.exists() && std::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn manifest() -> Value {
    serde_json::from_str(MANIFEST).unwrap()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
}

/// Reads every surface's evidence from `SUPERBOT_CHECKPOINT_DIR` and writes the checkpoint's
/// report to `SUPERBOT_CHECKPOINT_REPORT` (and a table to the job summary). Fails unless every
/// surface proved every invariant the manifest gives it, and nothing else.
#[test]
#[ignore = "needs every suite's evidence; the entra-checkpoint workflow runs it"]
fn every_surface_proved_every_invariant() {
    let dir = std::path::PathBuf::from(std::env::var("SUPERBOT_CHECKPOINT_DIR").expect("SUPERBOT_CHECKPOINT_DIR holds the evidence"));
    let m = manifest();
    let all = m["invariants"].as_object().unwrap();
    let mut failures = Vec::new();
    let mut surfaces = Map::new();
    for (surface, spec) in m["surfaces"].as_object().unwrap() {
        let want = strings(&spec["invariants"]);
        let mut got = Map::new();
        for i in &want {
            let file = dir.join(surface).join(format!("{i}.json"));
            match std::fs::read(&file).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) {
                Some(e) if e["surface"] == surface.as_str() && e["invariant"] == i.as_str() && e["outcome"] == "proved" => {
                    got.insert(i.clone(), json!({ "outcome": "proved", "test": e["test"], "runner": e["runner"] }));
                }
                Some(e) => failures.push(format!("{surface}: {i}: unexpected evidence {e}")),
                None => failures.push(format!("{surface}: {i}: no evidence")),
            }
        }
        for f in std::fs::read_dir(dir.join(surface)).into_iter().flatten().flatten() {
            let name = f.file_name().to_string_lossy().trim_end_matches(".json").to_string();
            if !want.contains(&name) {
                failures.push(format!("{surface}: {name}: proved, but the manifest doesn't ask this surface for it"));
            }
        }
        let missing: Vec<&String> = want.iter().filter(|i| !got.contains_key(*i)).collect();
        surfaces.insert(surface.clone(), json!({ "client": spec["client"], "suite": spec["suite"], "result": if missing.is_empty() { "pass" } else { "fail" }, "invariants": got, "missing": missing }));
    }
    for f in std::fs::read_dir(&dir).unwrap().flatten() {
        let name = f.file_name().to_string_lossy().to_string();
        if f.path().is_dir() && !surfaces.contains_key(&name) {
            failures.push(format!("{name}: evidence from a surface the manifest doesn't list"));
        }
    }
    let env = |k: &str| std::env::var(k).ok();
    let run = match (env("GITHUB_SERVER_URL"), env("GITHUB_REPOSITORY"), env("GITHUB_RUN_ID")) {
        (Some(s), Some(r), Some(id)) => json!({ "id": id, "attempt": env("GITHUB_RUN_ATTEMPT"), "url": format!("{s}/{r}/actions/runs/{id}") }),
        _ => Value::Null,
    };
    let report = json!({
        "checkpoint": m["checkpoint"],
        "name": m["name"],
        "schemaVersion": m["schemaVersion"],
        "result": if failures.is_empty() { "pass" } else { "fail" },
        "commit": env("GITHUB_SHA"),
        "ref": env("GITHUB_REF"),
        "run": run,
        "generatedAt": db::now(),
        "protocolVersion": crate::protocol::VERSION,
        "topology": m["topology"],
        "invariants": m["invariants"],
        "surfaces": surfaces,
        "failures": failures,
    });
    if let Some(path) = env("SUPERBOT_CHECKPOINT_REPORT") {
        std::fs::write(path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    }
    if let Some(path) = env("GITHUB_STEP_SUMMARY") {
        let names: Vec<&String> = all.keys().collect();
        let mut md = format!("## C3 Entra checkpoint: {}\n\n| Surface | {} |\n|---|{}\n", report["result"].as_str().unwrap(), names.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" | "), "---|".repeat(names.len()));
        for (surface, s) in &surfaces {
            let wanted = strings(&m["surfaces"][surface]["invariants"]);
            let cells: Vec<&str> = names.iter().map(|i| if s["invariants"].get(i.as_str()).is_some() { "pass" } else if wanted.contains(i) { "**missing**" } else { "-" }).collect();
            md += &format!("| {surface} | {} |\n", cells.join(" | "));
        }
        for f in &failures {
            md += &format!("\n- {f}");
        }
        let mut file = std::fs::OpenOptions::new().append(true).create(true).open(path).unwrap();
        std::io::Write::write_all(&mut file, format!("{md}\n").as_bytes()).unwrap();
    }
    assert!(failures.is_empty(), "the checkpoint isn't proved:\n{}", failures.join("\n"));
}

#[test]
fn the_manifest_holds_together_and_every_suite_names_what_it_proves() {
    let m = manifest();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    assert_eq!((m["checkpoint"].as_str(), m["schemaVersion"].as_u64()), (Some("C3"), Some(1)));
    assert_eq!(strings(&m["topology"]["clients"]), ["ios", "macos", "windows", "web"]);
    assert_eq!(strings(&m["topology"]["people"]), PEOPLE.map(|p| p.key));
    assert_eq!(m["topology"]["bot"], BOT);
    assert!(root.join(m["adr"].as_str().unwrap()).is_file(), "the ADR");
    let invariants: Vec<&String> = m["invariants"].as_object().unwrap().keys().collect();
    let surfaces = m["surfaces"].as_object().unwrap();
    let mut keys: Vec<&String> = surfaces.keys().collect();
    keys.sort();
    let mut threads = THREADS.to_vec();
    threads.sort();
    assert_eq!(keys, threads, "each surface has its own shared thread");
    for i in &invariants {
        assert!(surfaces.values().any(|s| strings(&s["invariants"]).contains(i)), "{i}: no surface proves it");
    }
    for (surface, s) in surfaces {
        let suite = std::fs::read_to_string(root.join(s["suite"].as_str().unwrap())).unwrap_or_else(|e| panic!("{surface}'s suite: {e}"));
        for i in strings(&s["invariants"]) {
            assert!(invariants.contains(&&i), "{surface}: {i} isn't an invariant");
            assert!(suite.contains(&format!("\"{i}\"")), "{surface}: {} never records {i}", s["suite"]);
        }
    }
    let script = std::fs::read_to_string(root.join("protocol/checkpoints/entra.sh")).unwrap();
    for needle in ["checkpoint_http_tests::harness", "checkpoint_http_tests::every_surface_proved_every_invariant"] {
        assert!(script.contains(needle), "entra.sh runs {needle}");
    }
    for s in surfaces.values() {
        let stem = std::path::Path::new(s["suite"].as_str().unwrap()).file_stem().unwrap().to_str().unwrap();
        assert!(script.contains(stem), "entra.sh runs {}", s["suite"]);
    }
    let workflow = std::fs::read_to_string(root.join(".github/workflows/entra-checkpoint.yml")).unwrap();
    for command in ["server", "windows", "web", "apple", "report"] {
        assert!(workflow.lines().any(|l| l.contains("protocol/checkpoints/entra.sh") && l.trim_end().ends_with(&format!(" {command}"))), "the workflow runs entra.sh {command}");
    }
}
