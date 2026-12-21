//! Session exchange end to end (ADR 0367): the real router against the mock Entra tenant of
//! `sso_http_tests`, for each kind of Window Client.

use super::super::Sso;
use crate::sso_http_tests::{Idp, header, mock_idp, s256, set_cookies, to_callback};
use crate::tests::{call, call_with, serve_app_and_auth};
use crate::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use std::collections::HashMap;

const COMMAND: &str = r#"{"protocolVersion":"1.0","commandId":"cmd-00000001","kind":"read.advance","threadId":"t1","messageId":"m1","seq":"1"}"#;
const V1: &str = "SuperBot-Protocol-Version: 1.0\r\n";

/// botd with one Entra provider on `idp` that signs people up just in time, and `redirects`
/// (with `{PORT}` for botd's port) as SSO_APP_REDIRECTS. Its public URL is botd's own address.
async fn serve(idp: &Idp, redirects: &str) -> (u16, AppState, String, String, Arc<Auth>) {
    let id = format!("e{}", random_hex(4));
    let up = id.to_ascii_uppercase();
    crate::secrets::global().put(&format!("SSO_{up}_CLIENT_SECRET"), &idp.secret).unwrap();
    let mut vars: HashMap<String, String> = HashMap::from([
        ("SSO_PROVIDERS".into(), id.clone()),
        (format!("SSO_{up}_TYPE"), "entra".into()),
        (format!("SSO_{up}_CLIENT_ID"), crate::sso_http_tests::CLIENT.into()),
        (format!("SSO_{up}_TENANT"), crate::sso_http_tests::T1.into()),
        (format!("SSO_{up}_AUTHORITY"), idp.authority.clone()),
        (format!("SSO_{up}_JIT_ROLE"), "member".into()),
    ]);
    let (port, app, admin, _, _, auth) = serve_app_and_auth(|a| {
        let port = a.hosts[0].rsplit(':').next().unwrap().to_string();
        vars.insert("SSO_PUBLIC_URL".into(), format!("http://127.0.0.1:{port}"));
        vars.insert("SSO_APP_REDIRECTS".into(), redirects.replace("{PORT}", &port));
        a.sso = Sso::from_vars(&|k| vars.get(k).cloned()).unwrap();
        a.sso.refresh_gap = Duration::ZERO;
        // Some tests spend many codes on purpose from the one test IP.
        a.limiter = crate::users::Limiter::new(100, 60_000);
    })
    .await;
    (port, app, admin, id, auth)
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// A fresh PKCE verifier and a 128-bit state.
fn secrets() -> (String, String) {
    (B64.encode(random_bytes(32)), B64.encode(random_bytes(16)))
}

fn start_path(id: &str, client: &str, redirect: &str, verifier: &str, state: &str) -> String {
    format!("/api/auth/session/start?provider={id}&client={client}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&state={state}", enc(redirect), s256(verifier))
}

/// Starts a sign-in, signs in at the IdP, and follows botd's callback to the client's
/// redirect. Returns the callback path botd was sent to, where botd then sent the browser
/// (without its query), and that query.
async fn sign_in(port: u16, id: &str, client: &str, redirect: &str, verifier: &str, state: &str) -> (String, String, HashMap<String, String>) {
    let (path, binder) = to_callback(port, &start_path(id, client, redirect, verifier, state)).await;
    assert!(binder.is_empty(), "a Window Client's start sets no cookie");
    let (code, head, _) = call_with(port, "GET", &path, "", "", "").await;
    assert_eq!(code, 303, "{head}");
    let mut to = url::Url::parse(&header(&head, "location").unwrap()).unwrap();
    let q: HashMap<String, String> = to.query_pairs().into_owned().collect();
    to.set_query(None);
    (path, to.to_string(), q)
}

async fn exchange(port: u16, body: Value, extra: &str) -> (u16, String, Value) {
    let (code, head, body) = call_with(port, "POST", "/api/auth/session/exchange", "", extra, &body.to_string()).await;
    (code, head, serde_json::from_str(&body).unwrap_or(Value::Null))
}

fn body(code: &str, verifier: &str, redirect: &str, state: &str, client: &str) -> Value {
    json!({ "code": code, "codeVerifier": verifier, "redirectUri": redirect, "state": state, "client": client })
}

#[tokio::test]
async fn a_native_client_trades_its_one_use_code_once_for_a_token() {
    let idp = mock_idp().await;
    let (port, _, _, id, _) = serve(&idp, "superbot://auth").await;
    let (verifier, state) = secrets();
    let (callback, to, q) = sign_in(port, &id, "ios", "superbot://auth", &verifier, &state).await;
    assert_eq!((to.as_str(), q["state"].as_str()), ("superbot://auth", state.as_str()));
    let code = &q["code"];
    assert!(code.starts_with("sbh_"));

    // botd's own callback works once: the IdP's state was used up.
    let (status, head, _) = call_with(port, "GET", &callback, "", "", "").await;
    assert_eq!((status, header(&head, "location").as_deref()), (303, Some("/login?error=sso_expired")));

    let (status, head, res) = exchange(port, body(code, &verifier, "superbot://auth", &state, "ios"), "").await;
    assert_eq!(status, 200, "{res}");
    assert_eq!(header(&head, "cache-control").as_deref(), Some("no-store"));
    assert!(set_cookies(&head).is_empty(), "a native client gets no cookie");
    assert_eq!((res["client"].as_str(), res["session"]["kind"].as_str(), res["user"]["role"].as_str()), (Some("ios"), Some("token"), Some("member")));
    assert!(res["csrfToken"].is_null());
    let token = format!("Bearer {}", res["token"].as_str().unwrap());
    assert!(token.starts_with("Bearer sbs_"));

    // Used once: a replay, on either redeem route, finds nothing.
    let (status, _, again) = exchange(port, body(code, &verifier, "superbot://auth", &state, "ios"), "").await;
    assert_eq!((status, again["code"].as_str()), (401, Some("unauthorized")));
    let legacy = json!({ "sso": code, "verifier": verifier }).to_string();
    assert_eq!(call(port, "POST", "/api/auth/login", "", &legacy).await.0, 401);

    let (status, me) = call(port, "GET", "/api/auth/session", &token, "").await;
    let me: Value = serde_json::from_str(&me).unwrap();
    assert_eq!((status, me["transport"].as_str(), me["session"]["id"].clone()), (200, Some("bearer"), res["session"]["id"].clone()));
    assert!(me["csrfToken"].is_null(), "a token needs no CSRF token");
    // Writes on a Bearer token need no CSRF token: past the gate, to the command itself, whose
    // message doesn't exist.
    assert_eq!(call_with(port, "POST", "/api/v1/commands", &token, V1, COMMAND).await.0, 422);

    // Signing out ends the session.
    let (status, head, _) = call_with(port, "DELETE", "/api/auth/session", &token, "", "").await;
    assert_eq!(status, 200, "{head}");
    assert_eq!(call(port, "GET", "/api/auth/session", &token, "").await.0, 401);
    assert_eq!(call(port, "DELETE", "/api/auth/session", &token, "").await.0, 401);
}

#[tokio::test]
async fn a_code_is_bound_to_its_verifier_client_redirect_and_state_and_any_mismatch_spends_it() {
    let idp = mock_idp().await;
    let (port, _, _, id, _) = serve(&idp, "superbot://auth,com.example.superbot:/auth").await;
    let (verifier, state) = secrets();
    let (other_verifier, other_state) = secrets();
    let wrong: [(&str, Box<dyn Fn(&str) -> Value>); 5] = [
        ("verifier", Box::new(|c| body(c, &other_verifier, "superbot://auth", &state, "macos"))),
        ("redirect", Box::new(|c| body(c, &verifier, "com.example.superbot:/auth", &state, "macos"))),
        ("state", Box::new(|c| body(c, &verifier, "superbot://auth", &other_state, "macos"))),
        ("client", Box::new(|c| body(c, &verifier, "superbot://auth", &state, "ios"))),
        ("client", Box::new(|c| body(c, &verifier, "superbot://auth", &state, "windows"))),
    ];
    for (what, bad) in wrong.iter() {
        let (_, _, q) = sign_in(port, &id, "macos", "superbot://auth", &verifier, &state).await;
        let (status, _, res) = exchange(port, bad(&q["code"]), "").await;
        assert_eq!((status, res["code"].as_str()), (401, Some("unauthorized")), "wrong {what}");
        let (status, _, _) = exchange(port, body(&q["code"], &verifier, "superbot://auth", &state, "macos"), "").await;
        assert_eq!(status, 401, "a wrong {what} spends the code");
    }
    // A Window Client's code never goes to the older redeem, which names none of them.
    let (_, _, q) = sign_in(port, &id, "macos", "superbot://auth", &verifier, &state).await;
    let legacy = json!({ "sso": q["code"], "verifier": verifier }).to_string();
    assert_eq!(call(port, "POST", "/api/auth/login", "", &legacy).await.0, 401);
    assert_eq!(exchange(port, body(&q["code"], &verifier, "superbot://auth", &state, "macos"), "").await.0, 401, "spent there too");
    // Nor an older app code to the exchange.
    let old_start = format!("/api/auth/sso/{id}/start?session=token&redirect=superbot%3A%2F%2Fauth&challenge={}&state={state}", s256(&verifier));
    let (path, _) = to_callback(port, &old_start).await;
    let (_, head, _) = call_with(port, "GET", &path, "", "", "").await;
    let old = url::Url::parse(&header(&head, "location").unwrap()).unwrap().query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    assert_eq!(exchange(port, body(&old, &verifier, "superbot://auth", &state, "macos"), "").await.0, 401);
    assert_eq!(call(port, "POST", "/api/auth/login", "", &json!({ "sso": old, "verifier": verifier }).to_string()).await.0, 401, "spent");
    // After all that, the right exchange still works.
    let (_, _, q) = sign_in(port, &id, "macos", "superbot://auth", &verifier, &state).await;
    assert_eq!(exchange(port, body(&q["code"], &verifier, "superbot://auth", &state, "macos"), "").await.0, 200);
}

#[tokio::test]
async fn the_exchange_refuses_malformed_requests_without_spending_the_code() {
    let idp = mock_idp().await;
    let (port, _, _, id, _) = serve(&idp, "superbot://auth").await;
    let (verifier, state) = secrets();
    let (_, _, q) = sign_in(port, &id, "ios", "superbot://auth", &verifier, &state).await;
    let good = body(&q["code"], &verifier, "superbot://auth", &state, "ios");
    let without = |k: &str| {
        let mut b = good.clone();
        b.as_object_mut().unwrap().remove(k);
        b
    };
    let with = |k: &str, v: Value| {
        let mut b = good.clone();
        b[k] = v;
        b
    };
    for (what, b) in [
        ("no code", without("code")),
        ("no verifier", without("codeVerifier")),
        ("no redirect", without("redirectUri")),
        ("no state", without("state")),
        ("no client", without("client")),
        ("short verifier", with("codeVerifier", json!(&verifier[..42]))),
        ("verifier with a space", with("codeVerifier", json!(format!("{} x", &verifier[..42])))),
        ("long verifier", with("codeVerifier", json!("v".repeat(129)))),
        ("short state", with("state", json!("abc"))),
        ("unknown client", with("client", json!("android"))),
        ("not a code", with("code", json!("sbs_abc"))),
    ] {
        let (status, _, res) = exchange(port, b, "").await;
        assert_eq!((status, res["code"].as_str()), (400, Some("invalid_request")), "{what}");
    }
    assert_eq!(call_with(port, "POST", "/api/auth/session/exchange", "", "", "not json").await.0, 400);
    let (status, _, _) = call_with(port, "POST", "/api/auth/session/exchange", "", "Content-Type: text/plain\r\n", &good.to_string()).await;
    assert_eq!(status, 400, "JSON only, so a cross-site form can't post it");
    assert_eq!(exchange(port, good, "").await.0, 200, "none of those spent it");
}

#[tokio::test]
async fn codes_expire_and_expired_ones_are_purged() {
    let idp = mock_idp().await;
    let (port, _, _, id, auth) = serve(&idp, "superbot://auth").await;
    let (verifier, state) = secrets();
    let (_, _, first) = sign_in(port, &id, "ios", "superbot://auth", &verifier, &state).await;
    let (_, _, second) = sign_in(port, &id, "ios", "superbot://auth", &verifier, &state).await;
    {
        let mut held = auth.sso.handoffs.lock().unwrap();
        assert_eq!(held.len(), 2);
        let ttl = held.values().map(|h| h.expires - db::now()).max().unwrap();
        assert!((0..=super::super::HANDOFF_TTL_MS).contains(&ttl), "{ttl}");
        held.values_mut().for_each(|h| h.expires = db::now() - 1);
    }
    assert_eq!(exchange(port, body(&first["code"], &verifier, "superbot://auth", &state, "ios"), "").await.0, 401);
    assert!(auth.sso.handoffs.lock().unwrap().is_empty(), "the other expired code went too");
    assert_eq!(exchange(port, body(&second["code"], &verifier, "superbot://auth", &state, "ios"), "").await.0, 401);
}

#[tokio::test]
async fn the_start_takes_only_allow_listed_redirects_that_suit_the_client() {
    let idp = mock_idp().await;
    let (port, _, _, id, _) = serve(&idp, "superbot://auth,http://127.0.0.1/callback,http://127.0.0.1:{PORT}/app/auth/callback").await;
    let (verifier, state) = secrets();
    let refused = [
        ("ios", "https://evil.example/auth", "not listed"),
        ("ios", "superbot://auth/", "not exactly listed"),
        ("ios", "superbot://auth?x=1", "with a query"),
        ("web", "superbot://auth", "the web app takes only its own origin"),
        ("ios", "http://127.0.0.1:5000/callback", "a loopback is for Windows"),
        ("windows", "http://127.0.0.1:5000/other", "another path"),
        ("android", "superbot://auth", "unknown client"),
    ];
    for (client, redirect, why) in refused {
        let (status, head, res) = call_with(port, "GET", &start_path(&id, client, redirect, &verifier, &state), "", "", "").await;
        assert_eq!(status, 400, "{why}: {res}");
        assert!(header(&head, "location").is_none(), "{why}: never sent anywhere");
        assert_eq!(serde_json::from_str::<Value>(&res).unwrap()["code"].as_str(), Some("invalid_request"));
    }
    let good = start_path(&id, "ios", "superbot://auth", &verifier, &state);
    for (what, path) in [
        ("plain PKCE", good.replace("code_challenge_method=S256", "code_challenge_method=plain")),
        ("no method", good.replace("&code_challenge_method=S256", "")),
        ("no challenge", good.replace(&format!("&code_challenge={}", s256(&verifier)), "")),
        ("a challenge that isn't SHA-256", good.replace(&s256(&verifier), &"~".repeat(43))),
        ("a weak state", good.replace(&format!("state={state}"), "state=st-1")),
        ("no state", good.replace(&format!("&state={state}"), "")),
        ("no provider", good.replace(&format!("provider={id}&"), "")),
        ("no client", good.replace("client=ios&", "")),
    ] {
        assert_eq!(call(port, "GET", &path, "", "").await.0, 400, "{what}");
    }
    // An unknown provider goes back to the listed redirect, with the state, as an error.
    let (status, head, _) = call_with(port, "GET", &good.replace(&format!("provider={id}"), "provider=nope"), "", "", "").await;
    let to = header(&head, "location").unwrap();
    assert_eq!(status, 303);
    assert!(to.starts_with("superbot://auth?error=sso_unavailable&state="), "{to}");

    // Windows: a loopback listed without a port takes the one the app is listening on.
    let loopback = "http://127.0.0.1:53111/callback";
    let (_, to, q) = sign_in(port, &id, "windows", loopback, &verifier, &state).await;
    assert_eq!(to, loopback);
    assert_eq!(exchange(port, body(&q["code"], &verifier, loopback, &state, "windows"), "").await.0, 200);
    // Bound to that port: the code doesn't work for another one.
    let (_, _, q) = sign_in(port, &id, "windows", loopback, &verifier, &state).await;
    assert_eq!(exchange(port, body(&q["code"], &verifier, "http://127.0.0.1:53112/callback", &state, "windows"), "").await.0, 401);
}

#[tokio::test]
async fn the_web_app_gets_an_http_only_cookie_and_every_write_needs_its_csrf_token() {
    let idp = mock_idp().await;
    let (port, _, _, id, _) = serve(&idp, "http://127.0.0.1:{PORT}/app/auth/callback").await;
    let (verifier, state) = secrets();
    let redirect = format!("http://127.0.0.1:{port}/app/auth/callback");
    let origin = format!("Origin: http://127.0.0.1:{port}\r\n");

    // Exchanged from another site's page: refused, and the code is still good.
    let (_, to, q) = sign_in(port, &id, "web", &redirect, &verifier, &state).await;
    assert_eq!(to, redirect);
    let b = body(&q["code"], &verifier, &redirect, &state, "web");
    for evil in ["Origin: https://evil.example\r\n", "Sec-Fetch-Site: cross-site\r\n"] {
        let (status, head, res) = exchange(port, b.clone(), evil).await;
        assert_eq!((status, res["code"].as_str()), (403, Some("forbidden")), "{evil}");
        assert!(set_cookies(&head).is_empty());
    }
    let (status, head, res) = exchange(port, b, &origin).await;
    assert_eq!(status, 200, "{res}");
    assert!(res["token"].is_null(), "the token stays in the cookie, out of page scripts' reach");
    assert_eq!((res["client"].as_str(), res["session"]["kind"].as_str()), (Some("web"), Some("cookie")));
    let csrf = res["csrfToken"].as_str().unwrap().to_string();
    assert_eq!(csrf.len(), 43);
    let cookies = set_cookies(&head);
    let set = cookies.iter().find(|c| c.starts_with("__Host-superbot_session=sbs_")).expect("the session cookie");
    for attr in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/;"] {
        assert!(set.contains(attr), "{attr}: {set}");
    }
    assert!(!set.to_ascii_lowercase().contains("domain="), "__Host- cookies name no domain: {set}");
    let max_age: i64 = set.split("Max-Age=").nth(1).unwrap().parse().unwrap();
    assert!(max_age > 0, "{set}");
    let token = set.split(';').next().unwrap().trim_start_matches("__Host-superbot_session=").to_string();
    assert_eq!(csrf, crate::protocol::csrf::token(&token));
    let cookie = format!("Cookie: __Host-superbot_session={token}\r\n");

    // The page can ask for its CSRF token again (after a reload).
    let (status, _, me) = call_with(port, "GET", "/api/auth/session", "", &cookie, "").await;
    let me: Value = serde_json::from_str(&me).unwrap();
    assert_eq!((status, me["transport"].as_str(), me["csrfToken"].as_str()), (200, Some("cookie"), Some(csrf.as_str())));

    // Reads on the cookie need no token; writes need exactly this session's.
    let csrf_header = format!("SuperBot-CSRF-Token: {csrf}\r\n");
    assert_eq!(call_with(port, "GET", "/api/v1/snapshot", "", &format!("{cookie}{V1}"), "").await.0, 200);
    let (status, _, refused) = call_with(port, "POST", "/api/v1/commands", "", &format!("{cookie}{V1}"), COMMAND).await;
    assert_eq!((status, serde_json::from_str::<Value>(&refused).unwrap()["code"].as_str()), (403, Some("forbidden")));
    let another = crate::protocol::csrf::token(&users::new_secret(users::SESSION_PREFIX));
    for bad in [format!("SuperBot-CSRF-Token: {another}\r\n"), "SuperBot-CSRF-Token: \r\n".to_string(), format!("{csrf_header}{csrf_header}")] {
        assert_eq!(call_with(port, "POST", "/api/v1/commands", "", &format!("{cookie}{V1}{bad}"), COMMAND).await.0, 403, "{bad}");
    }
    assert_eq!(call_with(port, "POST", "/api/v1/cards/c1/challenges", "", &format!("{cookie}{V1}"), "{}").await.0, 403);
    assert_eq!(call_with(port, "POST", "/api/v1/commands", "", &format!("{cookie}{V1}{csrf_header}"), COMMAND).await.0, 422, "past the check");
    assert_eq!(call_with(port, "POST", "/api/v1/commands", "", &format!("{cookie}{V1}{csrf_header}{origin}"), COMMAND).await.0, 422);
    // The version gate still answers first.
    assert_eq!(call_with(port, "POST", "/api/v1/commands", "", &cookie, COMMAND).await.0, 426);
    // Cross-site writes stay refused before any of it, token or not.
    assert_eq!(call_with(port, "POST", "/api/v1/commands", "", &format!("{cookie}{V1}{csrf_header}Origin: https://evil.example\r\n"), COMMAND).await.0, 403);

    // Signing out needs the token too, then ends the session and clears the cookie.
    let (status, _, _) = call_with(port, "DELETE", "/api/auth/session", "", &cookie, "").await;
    assert_eq!(status, 403);
    assert_eq!(call_with(port, "GET", "/api/auth/session", "", &cookie, "").await.0, 200, "still signed in");
    let (status, head, _) = call_with(port, "DELETE", "/api/auth/session", "", &format!("{cookie}{csrf_header}"), "").await;
    assert_eq!(status, 200, "{head}");
    let cleared = set_cookies(&head);
    assert!(cleared.iter().any(|c| c.starts_with("__Host-superbot_session=;") && c.contains("Max-Age=0") && c.contains("HttpOnly")), "{cleared:?}");
    assert_eq!(call_with(port, "GET", "/api/auth/session", "", &cookie, "").await.0, 401);
    assert_eq!(call_with(port, "POST", "/api/v1/commands", "", &format!("{cookie}{V1}{csrf_header}"), COMMAND).await.0, 401, "revoked");
}

#[tokio::test]
async fn no_session_means_nothing_to_name_or_end() {
    let idp = mock_idp().await;
    let (port, _, admin, _, _) = serve(&idp, "superbot://auth").await;
    // The break-glass password and an API key sign each request in, with no session.
    assert_eq!(call(port, "GET", "/api/auth/session", &admin, "").await.0, 404);
    assert_eq!(call(port, "DELETE", "/api/auth/session", &admin, "").await.0, 404, "the break-glass password has no session to end");
    assert_eq!(call(port, "GET", "/api/auth/session", "", "").await.0, 401);
}
