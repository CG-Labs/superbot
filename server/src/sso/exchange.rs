//! Session exchange for Window Clients (ADR 0367): server-mediated sign-in at any provider
//! (Entra first), with redirect URIs from an explicit allow-list, the client's own `state`
//! and PKCE (`S256`), and a one-use code bound to all of them.
//!
//! 1. `GET /api/auth/session/start?provider&client&redirect_uri&code_challenge&code_challenge_method=S256&state`
//!    checks the client type, the redirect URI against `SSO_APP_REDIRECTS` and what that client
//!    may use, then runs the same sign-in as `/api/auth/sso/{id}/start?session=token`.
//! 2. The IdP comes back to botd's own callback, which sends a one-use `sbh_` code and the
//!    state to the redirect URI.
//! 3. `POST /api/auth/session/exchange {code, codeVerifier, redirectUri, state, client}` trades
//!    it, once, for a session: a token for the native apps, the HttpOnly `__Host-` cookie and
//!    a CSRF token for the web app.
//!
//! `GET /api/auth/session` names the session (and its CSRF token, on the cookie), and
//! `DELETE /api/auth/session` ends it. These are version-independent, like discovery: a
//! browser navigation can't carry `SuperBot-Protocol-Version`, and signing in or out isn't
//! interactive work (Q21).

use super::{Handoff, Return, Sso, no_store, redeem_bound, unreserved};
use crate::audit::{Source, Who};
use crate::protocol::csrf;
use crate::users::{self, Caller};
use crate::{AppState, Auth};
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use url::{Host, Url};

/// The fewest characters of a Window Client's state: 128 bits, as base64url.
const MIN_STATE: usize = 22;

/// The Window Client a code is for. Each may only use the redirect URIs that suit it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Client {
    /// `ASWebAuthenticationSession`: a custom scheme or a universal link.
    Ios,
    Macos,
    /// The system browser from Electron's main process: a custom scheme, or a loopback IP
    /// literal on any port (RFC 8252, 7.3).
    Windows,
    /// The web app at `/app/`: a page on this Server's own public origin, so the session
    /// cookie lands where it's used.
    Web,
}

impl Client {
    pub fn parse(s: &str) -> Option<Client> {
        Some(match s {
            "ios" => Client::Ios,
            "macos" => Client::Macos,
            "windows" => Client::Windows,
            "web" => Client::Web,
            _ => return None,
        })
    }

    /// Whether its session rides the HttpOnly cookie rather than a token.
    fn cookie(self) -> bool {
        self == Client::Web
    }
}

/// What the exchange names, which must be what the code was issued for.
pub struct Bound {
    client: Client,
    redirect: String,
    state: String,
}

impl Bound {
    /// A Window Client's code goes only to the exchange naming its client, redirect and
    /// state; any other code only to the older `POST /api/auth/login {sso, verifier}`.
    pub(super) fn matches(bound: Option<&Bound>, h: &Handoff) -> bool {
        match (bound, h.client) {
            (None, None) => true,
            (Some(b), Some(c)) => b.client == c && crate::same(b.redirect.as_bytes(), h.redirect.as_bytes()) && crate::same(b.state.as_bytes(), h.state.as_bytes()),
            _ => false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Shape {
    Custom,
    Https,
    /// `http://127.0.0.1` or `http://[::1]`. Not `localhost`, which a hosts file can point anywhere.
    Loopback,
    Other,
}

fn shape(u: &Url) -> Shape {
    match (u.scheme(), u.host()) {
        ("https", _) => Shape::Https,
        ("http", Some(Host::Ipv4(ip))) if ip.is_loopback() => Shape::Loopback,
        ("http", Some(Host::Ipv6(ip))) if ip.is_loopback() => Shape::Loopback,
        ("http", _) => Shape::Other,
        // Startup refuses javascript:, data:, file: and the like (`app_redirect_ok`).
        _ => Shape::Custom,
    }
}

/// Whether `client` may have its code sent to `r`: listed exactly in SSO_APP_REDIRECTS (a
/// listed loopback URL without a port takes any port, for Windows), and of a kind the client
/// uses. No query or fragment: botd adds the query.
pub(super) fn allowed(sso: &Sso, client: Client, r: &str) -> bool {
    let Ok(u) = Url::parse(r) else { return false };
    if r.contains(['?', '#']) || !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    let s = shape(&u);
    let fits = match client {
        Client::Ios | Client::Macos => matches!(s, Shape::Custom | Shape::Https),
        Client::Windows => matches!(s, Shape::Custom | Shape::Loopback),
        Client::Web => Url::parse(&sso.public_url).is_ok_and(|p| matches!(p.scheme(), "http" | "https") && p.origin() == u.origin()),
    };
    let listed = |l: &String| l == r || (client == Client::Windows && s == Shape::Loopback && u.as_str() == r && any_port(l, &u));
    fits && sso.app_redirects.iter().any(listed)
}

/// A listed loopback redirect with no port, and `u` the same but for its port.
fn any_port(listed: &str, u: &Url) -> bool {
    // From the text: `Url` drops a default port, so `:80` would look like no port at all.
    let authority = listed.strip_prefix("http://").and_then(|r| r.split('/').next()).unwrap_or("");
    let portless = authority.ends_with(']') || !authority.contains(':');
    portless && Url::parse(listed).is_ok_and(|l| shape(&l) == Shape::Loopback && l.port().is_none() && l.host() == u.host() && l.path() == u.path() && u.port().is_some())
}

/// The app flow's start parameters, for `/api/auth/sso/{id}/start?session=token`: `redirect`,
/// `challenge` and `state`, and for a Window Client also `client` and `challenge_method=S256`,
/// with stricter checks. Err: why not, for a 400.
pub(super) fn app_return(sso: &Sso, q: &HashMap<String, String>) -> Result<Return, &'static str> {
    let client = match q.get("client") {
        None => None,
        Some(c) => Some(Client::parse(c).ok_or("client must be ios, macos, windows or web")?),
    };
    match (client, q.get("challenge_method").map(String::as_str)) {
        (_, Some("S256")) | (None, None) => {}
        _ => return Err("code_challenge_method must be S256"),
    }
    let redirect = match client {
        None => q.get("redirect").filter(|r| sso.app_redirects.contains(r)).ok_or("redirect must be one of SSO_APP_REDIRECTS")?,
        Some(c) => q.get("redirect").filter(|r| allowed(sso, c, r)).ok_or("redirect_uri must be one of SSO_APP_REDIRECTS, of a kind this client uses")?,
    };
    // A Window Client's challenge is base64url SHA-256, and its state at least 128 bits.
    let challenge = q.get("challenge").filter(|c| c.len() == 43 && unreserved(c) && (client.is_none() || B64.decode(c.as_bytes()).is_ok_and(|b| b.len() == 32)));
    let least = if client.is_some() { MIN_STATE } else { 1 };
    let state = q.get("state").filter(|s| (least..=128).contains(&s.len()) && unreserved(s));
    let (Some(challenge), Some(state)) = (challenge, state) else {
        return Err(if client.is_some() { "code_challenge (base64url SHA-256) and state (22 to 128 URL-safe characters) are required" } else { "challenge (PKCE S256) and state are required" });
    };
    Ok(Return::App { redirect: redirect.clone(), challenge: challenge.clone(), state: state.clone(), client })
}

fn invalid(msg: &str) -> Response {
    no_store((StatusCode::BAD_REQUEST, Json(json!({ "code": "invalid_request", "error": msg }))).into_response())
}

/// `GET /api/auth/session/start`: off to the provider for a Window Client.
pub async fn start(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, headers: HeaderMap, uri: OriginalUri, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(provider) = q.get("provider").filter(|p| !p.is_empty()) else { return invalid("provider is required") };
    let Some(client) = q.get("client") else { return invalid("client is required") };
    let Some(method) = q.get("code_challenge_method") else { return invalid("code_challenge_method=S256 is required") };
    // The app flow's own names, so a chooser or discovery service that sends the browser back
    // to `/api/auth/sso/{id}/start` carries the same checks.
    let mut to = HashMap::from([("session".to_string(), "token".to_string()), ("client".into(), client.clone()), ("challenge_method".into(), method.clone())]);
    for (from, name) in [("redirect_uri", "redirect"), ("code_challenge", "challenge"), ("state", "state"), ("label", "label"), ("idp", "idp")] {
        if let Some(v) = q.get(from) {
            to.insert(name.into(), v.clone());
        }
    }
    if let Err(why) = app_return(&a.sso, &to) {
        return invalid(why);
    }
    super::start(Extension(a.clone()), Extension(source), headers, uri, Path(provider.clone()), Query(to)).await
}

/// The exchange's body. Every field is checked before use; a wrong type is a 400.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExchangeRequest {
    code: Option<String>,
    code_verifier: Option<String>,
    redirect_uri: Option<String>,
    state: Option<String>,
    client: Option<String>,
    #[serde(default)]
    label: Value,
}

fn string(v: &Option<String>, ok: impl Fn(&str) -> bool) -> Option<&str> {
    v.as_deref().filter(|s| ok(s))
}

/// `POST /api/auth/session/exchange`: a one-use code and its PKCE verifier for a session, once.
pub async fn exchange(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, headers: HeaderMap, body: Result<Json<ExchangeRequest>, JsonRejection>) -> Response {
    // JSON only: a page on another site can't post it without a CORS preflight.
    let json = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|t| t.split(';').next().is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json")));
    let (true, Ok(Json(v))) = (json, body) else { return invalid("Send JSON") };
    let code = string(&v.code, |s| s.starts_with(super::HANDOFF_PREFIX) && s.len() <= 128);
    // RFC 7636: 43 to 128 unreserved characters.
    let verifier = string(&v.code_verifier, |s| (43..=128).contains(&s.len()) && unreserved(s));
    let redirect = string(&v.redirect_uri, |s| !s.is_empty() && s.len() <= 2048);
    let state = string(&v.state, |s| (MIN_STATE..=128).contains(&s.len()) && unreserved(s));
    let client = v.client.as_deref().and_then(Client::parse);
    let (Some(code), Some(verifier), Some(redirect), Some(state), Some(client)) = (code, verifier, redirect, state, client) else {
        return invalid("code, codeVerifier, redirectUri, state and client are required");
    };
    // The web app exchanges from its own page, so a cross-site page can't sign a browser
    // into someone else's account with a code of theirs.
    if client.cookie() && !users::same_origin(&headers) {
        return no_store((StatusCode::FORBIDDEN, Json(json!({ "code": "forbidden", "error": "Cross-site request refused." }))).into_response());
    }
    let label = users::clean_label(&v.label);
    let bound = Bound { client, redirect: redirect.into(), state: state.into() };
    match redeem_bound(&a, source, code, verifier, Some(&bound), client.cookie(), label.as_deref()) {
        Ok((user, s, token)) => {
            let mut extra = json!({ "client": client });
            if client.cookie() {
                extra["csrfToken"] = json!(csrf::token(&token));
            }
            no_store(users::session_reply(&a, &user, &s, &token, extra))
        }
        Err(res) if res.status() == StatusCode::UNAUTHORIZED => {
            no_store((StatusCode::UNAUTHORIZED, Json(json!({ "code": "unauthorized", "error": "That sign-in expired or was already used. Sign in again." }))).into_response())
        }
        Err(res) => no_store(res),
    }
}

/// `GET /api/auth/session`: who this session is, and its CSRF token when it rides the cookie.
pub async fn current(Extension(a): Extension<Arc<Auth>>, Extension(c): Extension<Caller>, headers: HeaderMap) -> Response {
    let (Some(user), Some(s)) = (&c.user, &c.session) else {
        return no_store((StatusCode::NOT_FOUND, Json(json!({ "code": "not_found", "error": "This request has no session." }))).into_response());
    };
    let mut body = json!({ "user": users::user_view(user), "session": users::session_view(s, &a.sessions), "transport": "bearer" });
    if csrf::ambient(&headers)
        && let Some(t) = csrf::for_cookie(&headers)
    {
        body["transport"] = json!("cookie");
        body["csrfToken"] = json!(t);
    }
    no_store(Json(body).into_response())
}

/// `DELETE /api/auth/session`: ends this session, and clears the cookie. On the cookie it
/// needs the CSRF token, like every other write.
pub async fn end(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(c): Extension<Caller>, Extension(by): Extension<Who>, headers: HeaderMap) -> Response {
    if !csrf::allowed(&Method::DELETE, &headers) {
        return csrf::refused();
    }
    if c.session.is_none() {
        return no_store((StatusCode::NOT_FOUND, Json(json!({ "code": "not_found", "error": "This request has no session." }))).into_response());
    }
    no_store(users::logout(State(app), Extension(a), Extension(c), Extension(by)).await)
}

#[cfg(test)]
#[path = "exchange_http_tests.rs"]
mod http_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn sso(redirects: &str) -> Sso {
        let vars: HashMap<&str, &str> = HashMap::from([
            ("SSO_PROVIDERS", "entra"),
            ("SSO_PUBLIC_URL", "https://bot.example.com"),
            ("SSO_ENTRA_CLIENT_ID", "c1"),
            ("SSO_ENTRA_TENANT", "11111111-1111-1111-1111-111111111111"),
            ("SSO_APP_REDIRECTS", redirects),
        ]);
        Sso::from_vars(&|k| vars.get(k).map(|v| v.to_string())).unwrap()
    }

    const LISTED: &str = "superbot://auth,https://links.example.com/auth,http://127.0.0.1/callback,http://[::1]:7000/cb,http://127.0.0.1:80/eighty,http://[::1]:80/eighty6,https://bot.example.com/app/auth/callback,http://localhost/cb";

    #[test]
    fn each_client_takes_only_listed_redirects_of_its_own_kind() {
        let s = sso(LISTED);
        use Client::*;
        let cases: &[(Client, &str, bool)] = &[
            (Ios, "superbot://auth", true),
            (Macos, "superbot://auth", true),
            (Windows, "superbot://auth", true),
            (Web, "superbot://auth", false),
            (Ios, "https://links.example.com/auth", true),
            (Windows, "https://links.example.com/auth", false),
            (Web, "https://links.example.com/auth", false),
            (Web, "https://bot.example.com/app/auth/callback", true),
            (Ios, "https://bot.example.com/app/auth/callback", true),
            (Web, "https://bot.example.com/app/auth/other", false),
            // Loopback: any port for Windows when listed without one, only that port when listed with one.
            (Windows, "http://127.0.0.1/callback", true),
            (Windows, "http://127.0.0.1:53111/callback", true),
            (Windows, "http://127.0.0.1:53111/other", false),
            (Windows, "http://127.0.0.2:53111/callback", false),
            (Windows, "http://[::1]:7000/cb", true),
            (Windows, "http://[::1]:7001/cb", false),
            // An explicit :80 is a port, though URL parsing drops it.
            (Windows, "http://127.0.0.1:80/eighty", true),
            (Windows, "http://127.0.0.1/eighty", false),
            (Windows, "http://127.0.0.1:53111/eighty", false),
            (Windows, "http://[::1]:53111/eighty6", false),
            (Ios, "http://127.0.0.1:53111/callback", false),
            (Ios, "http://127.0.0.1/callback", false),
            (Web, "http://127.0.0.1:53111/callback", false),
            (Windows, "http://localhost/cb", false),
            (Windows, "http://localhost:9000/cb", false),
            // Never with a query, fragment, user info or a path that only normalises to the listed one.
            (Windows, "http://127.0.0.1:53111/callback?x=1", false),
            (Windows, "http://127.0.0.1:53111/callback#x", false),
            (Windows, "http://u@127.0.0.1:53111/callback", false),
            (Windows, "http://127.0.0.1:53111/x/../callback", false),
            (Ios, "superbot://auth/", false),
            (Ios, "SUPERBOT://auth", false),
            (Ios, "superbot://evil", false),
            (Ios, "https://evil.example/auth", false),
            (Ios, "not a url", false),
        ];
        for (c, r, want) in cases {
            assert_eq!(allowed(&s, *c, r), *want, "{c:?} {r}");
        }
        assert!(!allowed(&sso("superbot://auth"), Client::Web, "https://bot.example.com/app/auth/callback"), "the public origin alone isn't enough");
    }

    fn q(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn a_window_client_needs_s256_a_real_challenge_and_a_strong_state() {
        let s = sso(LISTED);
        let challenge = B64.encode([7u8; 32]);
        let state = "s".repeat(22);
        let good = [("client", "ios"), ("redirect", "superbot://auth"), ("challenge", challenge.as_str()), ("challenge_method", "S256"), ("state", state.as_str())];
        let Ok(Return::App { client, redirect, state: kept, .. }) = app_return(&s, &q(&good)) else { panic!() };
        assert_eq!((client, redirect.as_str(), kept.as_str()), (Some(Client::Ios), "superbot://auth", state.as_str()));
        let with = |k: &str, v: Option<&str>| {
            let mut m = q(&good);
            match v {
                Some(v) => m.insert(k.into(), v.into()),
                None => m.remove(k),
            };
            app_return(&s, &m).is_ok()
        };
        assert!(!with("challenge_method", None), "S256 must be named");
        assert!(!with("challenge_method", Some("plain")));
        assert!(!with("client", Some("android")));
        assert!(!with("challenge", Some(&"~".repeat(43))), "43 characters, but not base64url SHA-256");
        assert!(!with("challenge", Some(&challenge[..42])));
        assert!(!with("challenge", None));
        assert!(!with("state", Some(&"s".repeat(21))), "under 128 bits");
        assert!(!with("state", Some(&"s".repeat(129))));
        assert!(!with("state", Some("has space and more than 22 chars")));
        assert!(!with("state", None));
        assert!(!with("redirect", Some("http://127.0.0.1:5000/callback")), "a loopback is Windows's");
        assert!(with("state", Some(&"s".repeat(128))));
        // The older app flow is unchanged: no client, a short state, no method.
        let legacy = q(&[("redirect", "superbot://auth"), ("challenge", &"a".repeat(43)), ("state", "st-1")]);
        assert!(matches!(app_return(&s, &legacy), Ok(Return::App { client: None, .. })));
        let mut plain = legacy.clone();
        plain.insert("challenge_method".into(), "plain".into());
        assert!(app_return(&s, &plain).is_err());
    }
}
