//! People's API keys (ADR 0353): `sbk_` keys that act as their owner, with the owner's
//! permissions now, for botctl and scripts that shouldn't need a code. Shown once; only
//! their SHA-256 and last four characters are kept. They expire (never, only for admins
//! when API_KEY_MAX_DAYS allows), rotate with a grace period, and are revoked at once.
//! A key can't manage keys, change the password, or touch sign-in: those need a session.
//! Design: docs/design/account-sign-in-and-servers.md.

use crate::audit::Source;
use crate::db::{ApiKey, KeyRefused, NewApiKey, User};
use crate::rbac::{self, Role};
use crate::users::{self, Caller};
use crate::{bad, not_found, ApiError, AppState, Auth, Res};
use axum::extract::{Extension, Path, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;

pub const PREFIX: &str = "sbk_";
/// How a key's request authenticated, in the audit log's `authMethod`.
pub const METHOD: &str = "api_key";
/// Live keys per account.
pub const MAX_KEYS: usize = 20;
pub const DAYS: [i64; 3] = [30, 90, 365];
pub const GRACE_MINUTES: [i64; 3] = [0, 60, 24 * 60];
const DEFAULT_DAYS: i64 = 90;
const MINUTE: i64 = 60_000;
const DAY: i64 = 24 * 60 * MINUTE;

/// Which key sent a request, and whether it may only look.
#[derive(Clone, Debug)]
pub struct KeyCaller {
    pub id: String,
    pub read_only: bool,
}

/// API_KEY_MAX_DAYS: the longest a key may last. None ("none"): no cap, so admins may make
/// keys that never expire.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Settings {
    pub max_days: Option<i64>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { max_days: Some(365) }
    }
}

impl Settings {
    pub fn from_env(get: &dyn Fn(&str) -> String) -> Result<Settings, String> {
        let raw = get("API_KEY_MAX_DAYS");
        let max_days = match raw.trim().to_ascii_lowercase().as_str() {
            "" => Settings::default().max_days,
            "none" | "never" => None,
            n => Some(n.parse::<i64>().ok().filter(|d| (30..=3650).contains(d)).ok_or_else(|| format!("API_KEY_MAX_DAYS must be 30 to 3650 days, or none, not \"{raw}\""))?),
        };
        Ok(Settings { max_days })
    }

    /// The lifetimes, in days, a key may be made with.
    pub fn choices(&self) -> Vec<i64> {
        DAYS.into_iter().filter(|d| self.max_days.is_none_or(|m| *d <= m)).collect()
    }

    pub fn default_days(&self) -> i64 {
        self.choices().into_iter().filter(|d| *d <= DEFAULT_DAYS).max().unwrap_or(DAYS[0])
    }

    pub fn describe(&self) -> String {
        match self.max_days {
            Some(d) => format!("API keys last up to {d} days"),
            None => "API keys may last forever (admins)".into(),
        }
    }
}

// Authentication.

/// The caller a key makes, or why it makes none. Read on every request, so a revoked key
/// or a disabled owner stops working at once.
pub fn authenticate(app: &crate::App, key: &str, source: &Source, at: i64) -> Result<Caller, &'static str> {
    let k = app.db.api_key_by_hash(&users::hash(key)).ok_or("unknown_key")?;
    let id = k.id.clone();
    let c = caller(app, k, at)?;
    app.db.touch_api_key(&id, at, source.ip.as_deref());
    Ok(c)
}

/// The caller key `id` makes now, if any: for what outlives the request (the event stream).
pub fn recheck(app: &crate::App, id: &str, at: i64) -> Option<Caller> {
    caller(app, app.db.api_key(id)?, at).ok()
}

fn caller(app: &crate::App, k: ApiKey, at: i64) -> Result<Caller, &'static str> {
    if k.revoked_at.is_some() {
        return Err("revoked");
    }
    if k.expires_at.is_some_and(|e| e <= at) {
        return Err("expired");
    }
    if k.ends_at.is_some_and(|e| e <= at) {
        return Err("rotated");
    }
    let mut u = app.db.user(&k.user_id).filter(|u| u.active() && !u.service && u.erased_at.is_none()).ok_or("owner_inactive")?;
    if k.read_only {
        // The role, not just the permissions: Bot visibility and the event stream read it.
        u.role = Role::Readonly;
        u.role_id = None;
    }
    let mut c = Caller::person(&app.db, u, None, METHOD);
    if k.read_only {
        c.grants = rbac::Perms::NONE;
    }
    c.api_key = Some(KeyCaller { id: k.id, read_only: k.read_only });
    Ok(c)
}

/// The routes about credentials and sign-in, anyone's, under /api: `_` is any one segment,
/// a trailing `**` any rest. A test keeps every route naming one in here.
const SIGN_IN_ROUTES: [&[&str]; 25] = [
    &["auth", "**"],
    &["me", "password"],
    &["me", "identities"],
    &["me", "identities", "_"],
    &["me", "sessions"],
    &["me", "sessions", "_"],
    &["me", "api-keys"],
    &["me", "api-keys", "_"],
    &["me", "api-keys", "_", "rotate"],
    &["users", "_", "login-codes"],
    &["users", "_", "password-reset"],
    &["users", "_", "sessions"],
    &["users", "_", "mfa"],
    &["users", "_", "identities"],
    &["users", "_", "identities", "_"],
    &["users", "_", "machine", "enrollment"],
    &["users", "_", "machine", "certificates"],
    &["sessions"],
    &["sessions", "_"],
    &["service-accounts", "_", "tokens"],
    &["service-accounts", "_", "tokens", "_"],
    &["service-accounts", "_", "tokens", "_", "rotate"],
    &["scim", "tokens"],
    &["scim", "tokens", "_"],
    &["scim", "tokens", "_", "rotate"],
];

fn matches(pattern: &[&str], s: &[&str]) -> bool {
    match pattern.split_last() {
        Some((&"**", head)) => s.len() >= head.len() && matches(head, &s[..head.len()]),
        _ => pattern.len() == s.len() && pattern.iter().zip(s).all(|(p, seg)| *p == "_" || p == seg),
    }
}

/// What a key may not do whatever its owner may: anything about keys, passwords, sign-in
/// methods, sessions or tokens, anyone's, which need a session; and, for a read-only key,
/// anything but reading.
pub fn refused(c: &Caller, method: &Method, path: &str) -> Option<&'static str> {
    let k = c.api_key.as_ref()?;
    let m = if method == Method::HEAD { "GET" } else { method.as_str() };
    if sign_in_route(m, path) {
        return Some("An API key can't do this: sign in to the app for it.");
    }
    (k.read_only && !matches!(m, "GET" | "OPTIONS")).then_some("This API key is read-only.")
}

fn sign_in_route(m: &str, path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/") else { return false };
    let s: Vec<&str> = rest.split('/').collect();
    !(m == "GET" && s == ["auth", "me"]) && SIGN_IN_ROUTES.iter().any(|p| matches(p, &s))
}

// Your own keys.

pub fn view(k: &ApiKey) -> Value {
    json!({
        "id": k.id,
        "label": k.label,
        "last4": k.last4,
        "readOnly": k.read_only,
        "createdAt": k.created_at,
        "expiresAt": k.expires_at,
        "lastUsedAt": k.last_used_at,
        "lastUsedIp": k.last_used_ip,
        "endsAt": k.ends_at,
    })
}

/// Only a person, signed in some other way than with a key, manages keys.
fn person(c: &Caller) -> Res<User> {
    if c.method == METHOD || c.api_key.is_some() {
        return Err(ApiError(StatusCode::FORBIDDEN, "An API key can't manage API keys: sign in to the app for it.".into()));
    }
    c.user.clone().filter(|u| !u.service && c.service.is_none()).ok_or_else(|| ApiError(StatusCode::FORBIDDEN, "Only people have API keys.".into()))
}

fn shown_once(body: Value) -> Response {
    let mut res = (StatusCode::CREATED, Json(body)).into_response();
    res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn last4(key: &str) -> String {
    key[key.len() - 4..].to_string()
}

fn own(app: &AppState, u: &User, id: &str) -> Res<ApiKey> {
    app.db.api_key(id).filter(|k| k.user_id == u.id && k.live(crate::db::now())).ok_or_else(|| not_found("API key"))
}

/// `GET /api/me/api-keys`: the keys that still work, newest first, and the expiry choices
/// this server allows you. Never the keys themselves.
pub async fn list(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(c): Extension<Caller>) -> Res<Json<Value>> {
    let u = person(&c)?;
    let keys: Vec<Value> = app.db.live_api_keys(&u.id, crate::db::now()).iter().map(view).collect();
    let s = a.api_keys;
    Ok(Json(json!({
        "keys": keys,
        "max": MAX_KEYS,
        "expiryChoices": s.choices(),
        "neverExpires": s.max_days.is_none() && c.admin(),
        "defaultExpiryDays": s.default_days(),
    })))
}

fn not_saved(e: KeyRefused) -> ApiError {
    match e {
        KeyRefused::Full => ApiError(StatusCode::CONFLICT, format!("You have {MAX_KEYS} API keys, the most an account may, counting rotated ones still in their grace period. Revoke one first.")),
        KeyRefused::Gone => ApiError(StatusCode::CONFLICT, "This key was revoked, expired or rotated meanwhile.".into()),
        KeyRefused::Failed => ApiError(StatusCode::INTERNAL_SERVER_ERROR, "The key wasn't saved.".into()),
    }
}

/// `POST /api/me/api-keys {label, expiresInDays: 30 | 90 | 365 | null, readOnly?}`: 201 with
/// the key, shown once.
pub async fn create(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(c): Extension<Caller>, Extension(by): Extension<crate::audit::Who>, Json(v): Json<Value>) -> Res<Response> {
    let u = person(&c)?;
    let label: String = v["label"].as_str().map(str::trim).unwrap_or("").chars().filter(|c| !c.is_control()).take(100).collect();
    if label.is_empty() {
        return Err(bad("Give the key a label, like \"Laptop CLI\"."));
    }
    let at = crate::db::now();
    let max = a.api_keys.max_days;
    let too_long = |m: i64| bad(format!("Keys on this server expire within {m} days."));
    let expires_at = match v.get("expiresInDays") {
        None => Some(at + a.api_keys.default_days() * DAY),
        Some(Value::Null) => {
            if let Some(m) = max {
                return Err(too_long(m));
            }
            if !c.admin() {
                return Err(bad("Only admins can make a key that never expires."));
            }
            None
        }
        Some(d) => {
            let days = d.as_i64().filter(|d| DAYS.contains(d)).ok_or_else(|| bad("expiresInDays must be 30, 90 or 365."))?;
            if let Some(m) = max.filter(|m| days > *m) {
                return Err(too_long(m));
            }
            Some(at + days * DAY)
        }
    };
    let read_only = v["readOnly"].as_bool().unwrap_or(false);
    let key = users::new_secret(PREFIX);
    let hash = users::hash(&key);
    let tail = last4(&key);
    let k = app
        .db
        .create_api_key(&NewApiKey { user_id: &u.id, label: &label, key_hash: &hash, last4: &tail, read_only, created_at: at, expires_at }, MAX_KEYS)
        .map_err(not_saved)?;
    app.db.record(&by.event("api_key.created").target("api_key", &k.id).details(json!({ "label": k.label, "last4": k.last4, "readOnly": k.read_only, "expiresAt": k.expires_at })));
    let mut body = view(&k);
    body["key"] = json!(key);
    Ok(shown_once(body))
}

/// `POST /api/me/api-keys/{id}/rotate {graceMinutes: 0 | 60 | 1440}`: a new key with the
/// same label and scope, shown once; the old one ends after the grace period.
pub async fn rotate(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(c): Extension<Caller>, Extension(by): Extension<crate::audit::Who>, Path(id): Path<String>, Json(v): Json<Value>) -> Res<Response> {
    let u = person(&c)?;
    let old = own(&app, &u, &id)?;
    let grace = match v.get("graceMinutes") {
        None | Some(Value::Null) => 0,
        Some(g) => g.as_i64().filter(|g| GRACE_MINUTES.contains(g)).ok_or_else(|| bad("graceMinutes must be 0, 60 or 1440."))?,
    };
    let at = crate::db::now();
    let cap = a.api_keys.max_days.map(|m| at + m * DAY);
    let kept = old.expires_at.map(|e| at + (e - old.created_at)).or_else(|| (!c.admin()).then(|| at + a.api_keys.default_days() * DAY));
    let expires_at = match (kept, cap) {
        (Some(e), Some(cap)) => Some(e.min(cap)),
        (e, None) => e,
        (None, cap) => cap,
    };
    let key = users::new_secret(PREFIX);
    let hash = users::hash(&key);
    let tail = last4(&key);
    let ends_at = old.expires_at.map_or(at + grace * MINUTE, |e| e.min(at + grace * MINUTE));
    let new = NewApiKey { user_id: &u.id, label: &old.label, key_hash: &hash, last4: &tail, read_only: old.read_only, created_at: at, expires_at };
    let k = app.db.rotate_api_key(&old.id, &new, ends_at, MAX_KEYS).map_err(not_saved)?;
    app.db.record(&by.event("api_key.rotated").target("api_key", &old.id).details(json!({
        "label": old.label, "last4": old.last4, "endsAt": ends_at, "graceMinutes": grace, "newId": k.id, "newLast4": k.last4, "expiresAt": k.expires_at,
    })));
    let mut body = view(&k);
    body["key"] = json!(key);
    body["replaced"] = json!({ "id": old.id, "endsAt": ends_at });
    Ok(shown_once(body))
}

/// `DELETE /api/me/api-keys/{id}`: ends it now.
pub async fn revoke(State(app): State<AppState>, Extension(c): Extension<Caller>, Extension(by): Extension<crate::audit::Who>, Path(id): Path<String>) -> Res<Json<Value>> {
    let u = person(&c)?;
    let k = own(&app, &u, &id)?;
    if !app.db.revoke_api_key(&k.id) {
        return Err(not_found("API key"));
    }
    app.db.record(&by.event("api_key.revoked").target("api_key", &k.id).details(json!({ "label": k.label, "last4": k.last4 })));
    Ok(Json(json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> String + 'a {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string()).unwrap_or_default()
    }

    #[test]
    fn settings_from_env() {
        assert_eq!(Settings::from_env(&env(&[])).unwrap().max_days, Some(365));
        assert_eq!(Settings::from_env(&env(&[("API_KEY_MAX_DAYS", "90")])).unwrap().max_days, Some(90));
        assert_eq!(Settings::from_env(&env(&[("API_KEY_MAX_DAYS", "None")])).unwrap().max_days, None);
        for bad in ["7", "0", "-1", "forever", "4000"] {
            assert!(Settings::from_env(&env(&[("API_KEY_MAX_DAYS", bad)])).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_route_about_sign_in_is_refused_and_nothing_named_like_one() {
        const WORDS: [&str; 11] = ["auth", "password", "identities", "login-codes", "mfa", "sessions", "tokens", "api-keys", "enrollment", "certificates", "recovery-codes"];
        let routes = crate::auth_review_http_tests::routes();
        assert!(routes.len() >= 60, "{} routes", routes.len());
        let mut seen = 0;
        for (m, p) in &routes {
            let fixed = p.split('/').filter(|s| !s.starts_with('{'));
            if !fixed.into_iter().any(|s| WORDS.iter().any(|w| s.contains(w))) || (m == "GET" && p == "/api/auth/me") {
                continue;
            }
            seen += 1;
            let path: Vec<&str> = p.split('/').map(|s| if s.starts_with('{') { "x1" } else { s }).collect();
            assert!(sign_in_route(m, &path.join("/")), "{m} {p} is about sign-in but an API key may use it: add it to SIGN_IN_ROUTES");
        }
        assert!(seen >= 40, "only {seen} sign-in routes found");
        assert!(!sign_in_route("GET", "/api/auth/me"));
        for name in ["PASSWORD", "AUTH", "auth", "TOKENS", "sessions", "api-keys", "MFA"] {
            for p in [format!("/api/me/secrets/{name}"), format!("/api/bots/b1/secrets/{name}"), format!("/api/users/u1/secrets/{name}")] {
                assert!(!sign_in_route("PUT", &p) && !sign_in_route("DELETE", &p), "{p}");
            }
        }
    }

    #[test]
    fn keys_end_on_revoke_expiry_and_rotation() {
        let k = ApiKey {
            id: "ak1".into(),
            user_id: "u1".into(),
            label: "x".into(),
            last4: "abcd".into(),
            read_only: false,
            created_at: 0,
            expires_at: Some(100),
            last_used_at: None,
            last_used_ip: None,
            revoked_at: None,
            ends_at: None,
        };
        assert!(k.live(50) && !k.live(100));
        assert!(!ApiKey { revoked_at: Some(1), ..k.clone() }.live(50));
        assert!(!ApiKey { ends_at: Some(40), ..k.clone() }.live(50));
        assert!(ApiKey { expires_at: None, ..k }.live(i64::MAX));
    }
}
