//! The CSRF token a browser session sends on every state-changing Window Client request
//! (ADR 0367). Only a request carrying the HttpOnly session cookie needs it: a Bearer token is
//! never sent by the browser on its own, and the break-glass password has no session to bind a
//! token to, so it keeps the Origin check every ambient write already gets.
//!
//! The token is derived from the session token, so it needs no storage, lives exactly as
//! long as its session, and can't be worked out without the cookie, which page scripts and
//! other sites never see. The page learns it from the exchange or `GET /api/auth/session`,
//! whose answers no other origin can read.

use crate::users;
use axum::Json;
use axum::extract::Request;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::json;
use sha2::{Digest, Sha256};

/// The header a browser session names its CSRF token in.
pub const HEADER: &str = "superbot-csrf-token";

/// The CSRF token of the session whose token is `session_token`. Domain-separated from the
/// SHA-256 the sessions table keeps, so a database copy doesn't hold the CSRF tokens.
pub fn token(session_token: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"superbot csrf v1\0");
    h.update(session_token.as_bytes());
    B64.encode(h.finalize())
}

/// Whether credentials the browser adds by itself (the cookie, a cached password) carry this
/// request: true unless it sends a Bearer token, which is only ever sent on purpose.
pub fn ambient(headers: &HeaderMap) -> bool {
    !headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).is_some_and(|h| h.starts_with("Bearer "))
}

/// The CSRF token for this request's session cookie, if it has one.
pub fn for_cookie(headers: &HeaderMap) -> Option<String> {
    users::cookie_token(headers).map(|t| token(&t))
}

/// Exactly one CSRF header, equal to the token of the session cookie sent with it.
pub fn verified(headers: &HeaderMap) -> bool {
    let Some(want) = for_cookie(headers) else { return false };
    let mut sent = headers.get_all(HEADER).iter();
    match (sent.next(), sent.next()) {
        (Some(v), None) => crate::same(v.as_bytes(), want.as_bytes()),
        _ => false,
    }
}

/// Whether a request may change state: a safe method, a Bearer token, no session cookie, or
/// the cookie's verified token.
pub fn allowed(method: &Method, headers: &HeaderMap) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) || !ambient(headers) || users::cookie_token(headers).is_none() || verified(headers)
}

pub fn refused() -> Response {
    let mut res = (StatusCode::FORBIDDEN, Json(json!({ "code": "forbidden", "error": "Missing or wrong CSRF token. Reload and try again." }))).into_response();
    res.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    res
}

/// On `/api/v1/`, after the version gate: a write on the session cookie needs its CSRF token.
pub async fn check(req: Request, next: Next) -> Response {
    if allowed(req.method(), req.headers()) { next.run(req).await } else { refused() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn the_token_is_bound_to_its_session_and_never_the_stored_hash() {
        let (a, b) = (users::new_secret(users::SESSION_PREFIX), users::new_secret(users::SESSION_PREFIX));
        assert_eq!(token(&a), token(&a));
        assert_ne!(token(&a), token(&b));
        assert_eq!(token(&a).len(), 43);
        assert!(!token(&a).contains(&a[4..12]));
        assert_ne!(B64.decode(token(&a)).unwrap(), hex(&users::hash(&a)), "not the sessions table's hash");
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn writes_on_the_cookie_need_exactly_its_token() {
        let t = users::new_secret(users::SESSION_PREFIX);
        let cookie = format!("{}={t}", users::COOKIE);
        let good = token(&t);
        let other = token(&users::new_secret(users::SESSION_PREFIX));
        let post = Method::POST;
        assert!(allowed(&post, &headers(&[("cookie", &cookie), (HEADER, &good)])));
        assert!(!allowed(&post, &headers(&[("cookie", &cookie)])), "missing");
        assert!(!allowed(&post, &headers(&[("cookie", &cookie), (HEADER, &other)])), "another session's");
        assert!(!allowed(&post, &headers(&[("cookie", &cookie), (HEADER, "")])), "empty");
        assert!(!allowed(&post, &headers(&[("cookie", &cookie), (HEADER, &good), (HEADER, &good)])), "two headers");
        assert!(allowed(&post, &headers(&[("authorization", "Basic eDp5")])), "no session: the Origin check is the guard");
        assert!(!allowed(&Method::DELETE, &headers(&[("cookie", &cookie)])));
        assert!(!allowed(&post, &headers(&[("cookie", &cookie), ("authorization", "Basic eDp5")])), "a cookie next to a password still needs its token");
        assert!(allowed(&post, &headers(&[("cookie", &cookie), ("authorization", "Bearer sbs_x")])), "a Bearer token is sent on purpose");
        for m in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(allowed(&m, &headers(&[("cookie", &cookie)])), "{m}");
        }
    }
}
