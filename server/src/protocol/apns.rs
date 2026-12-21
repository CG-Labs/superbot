//! `/api/v1/push/apns` (ADR 0370): the Apple device of the session a native client signs in
//! with, for direct APNs. Behind the version gate and the usual sign-in; one device per
//! session, as `/api/me/push` (ADR 0080). The token never comes back out.

use crate::AppState;
use crate::audit::Who;
use crate::db::{PushDevice, PushPut, Session, User};
use crate::notify::apns::{self, Config};
use crate::rbac::Principal;
use crate::users::Caller;
use axum::extract::{Extension, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{Value, json};

fn answer(status: StatusCode, body: Value) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

fn refuse(status: StatusCode, code: &str, error: &str) -> Response {
    answer(status, json!({ "code": code, "error": error }))
}

fn invalid(error: &str) -> Response {
    refuse(StatusCode::BAD_REQUEST, "invalid_request", error)
}

/// APNs's settings, while push goes through it.
fn config(app: &AppState) -> Option<Config> {
    app.notifier.get().and_then(|n| n.push.as_ref()).and_then(|p| p.apns().cloned())
}

/// This session's device, if it's an APNs one.
fn mine(app: &AppState, s: &Session) -> Option<PushDevice> {
    app.db.session_push_device(&s.id).filter(|d| d.provider == apns::NAME)
}

fn view(cfg: Option<&Config>, d: Option<&PushDevice>) -> Value {
    json!({
        "available": cfg.is_some(),
        "environment": cfg.map(|c| c.environment.as_str()),
        "device": d.map(|d| json!({
            "id": d.id,
            "platform": d.platform,
            "approvals": d.approvals,
            "routines": d.routines,
            "createdAt": d.created_at,
            "updatedAt": d.updated_at,
        })),
    })
}

/// The person and the bearer session a device belongs to. Bots, callers without a session
/// and the web app's cookie don't get one: APNs reaches native apps only.
fn signed_in(c: &Caller) -> Result<(&User, &Session), Response> {
    if c.principal == Principal::Bot {
        return Err(refuse(StatusCode::FORBIDDEN, "forbidden", "Bots don't get push notifications."));
    }
    match (&c.user, &c.session) {
        (Some(u), Some(s)) if s.kind == "token" => Ok((u, s)),
        (Some(_), Some(_)) => Err(refuse(StatusCode::FORBIDDEN, "forbidden", "APNs devices register on a native client's bearer session, not the browser cookie.")),
        _ => Err(refuse(StatusCode::FORBIDDEN, "forbidden", "Push notifications need a signed-in session.")),
    }
}

fn flag(v: &Value, name: &str, or: bool) -> Result<bool, Response> {
    match v.get(name) {
        None | Some(Value::Null) => Ok(or),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(invalid(&format!("{name} must be true or false."))),
    }
}

/// `GET /api/v1/push/apns`: whether the server sends through APNs, and this session's device.
pub async fn get(State(app): State<AppState>, Extension(c): Extension<Caller>) -> Response {
    let s = match signed_in(&c) {
        Ok((_, s)) => s,
        Err(r) => return r,
    };
    answer(StatusCode::OK, view(config(&app).as_ref(), mine(&app, s).as_ref()))
}

/// `PUT /api/v1/push/apns` `{token, platform: "ios"|"macos", approvals?, routines?}`: this
/// session's device, in place of any it had. A new token on the same session is a rotation.
pub async fn put(State(app): State<AppState>, Extension(c): Extension<Caller>, Extension(by): Extension<Who>, body: Option<Json<Value>>) -> Response {
    let (u, s) = match signed_in(&c) {
        Ok(us) => us,
        Err(r) => return r,
    };
    let Some(cfg) = config(&app) else {
        return refuse(StatusCode::CONFLICT, "invalid_request", "APNs is off on this server. An admin can turn it on with PUSH_PROVIDER=apns.");
    };
    let Some(Json(v)) = body else {
        return invalid("The body must be a JSON object.");
    };
    let Some(token) = v["token"].as_str().map(|t| t.trim().to_ascii_lowercase()).filter(|t| apns::token_ok(t)) else {
        return invalid("token must be an APNs device token: hex, 64 to 200 characters.");
    };
    let platform = match v["platform"].as_str() {
        Some(p @ ("ios" | "macos")) => p,
        _ => return invalid("platform must be ios or macos."),
    };
    let had = app.db.session_push_device(&s.id);
    let was = had.as_ref().filter(|d| d.provider == apns::NAME);
    let (approvals, routines) = match (flag(&v, "approvals", was.is_none_or(|d| d.approvals)), flag(&v, "routines", was.is_none_or(|d| d.routines))) {
        (Ok(a), Ok(r)) => (a, r),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    let (d, change) = app.db.put_push_device(&u.id, &s.id, apns::NAME, &token, platform, approvals, routines);
    let mut details = json!({ "provider": d.provider, "platform": d.platform, "approvals": d.approvals, "routines": d.routines });
    let event = match change {
        PushPut::Added if was.is_some() => Some("push.rotated"),
        PushPut::Added => Some("push.registered"),
        PushPut::Moved => {
            details["moved"] = json!(true);
            Some("push.registered")
        }
        PushPut::Updated => Some("push.updated"),
        PushPut::Unchanged => None,
    };
    if let Some(e) = event {
        app.db.record(&by.event(e).target("push_device", &d.id).details(details));
    }
    answer(StatusCode::OK, view(Some(&cfg), Some(&d)))
}

/// `DELETE /api/v1/push/apns`: this session's Apple device stops getting pushes. An Expo
/// device on the same session is left alone.
pub async fn delete(State(app): State<AppState>, Extension(c): Extension<Caller>, Extension(by): Extension<Who>) -> Response {
    let s = match signed_in(&c) {
        Ok((_, s)) => s,
        Err(r) => return r,
    };
    // By ID and token in one statement, so an Expo device that replaced it meanwhile stays.
    if let Some(d) = mine(&app, s)
        && app.db.delete_push_device_with(&d.id, &crate::users::hash(&d.token))
    {
        app.db.record(&by.event("push.unregistered").target("push_device", &d.id).details(json!({ "provider": d.provider, "platform": d.platform, "reason": "user" })));
    }
    answer(StatusCode::OK, view(config(&app).as_ref(), None))
}
