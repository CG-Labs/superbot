//! `POST /api/v1/commands` and `GET /api/v1/commands/{commandId}` (ADR 0377). Each command
//! runs once per (Server, Account, command ID) through the ordered log (ADR 0363), which
//! keeps its receipt with its commit. The Account is the signed-in person's, never one the
//! body names. `draft.save` (R8, ADR 0381), `message.send` (R7, ADR 0376), `read.advance`
//! (R9) and `card.decide` (R10, in [`super::decisions`]) are served; `bots.arrange` answers
//! `501` until its slice lands.

use super::read;
use super::replay::{Reader, no_store};
use crate::audit::Who;
use crate::protocol_chat as chat;
use crate::protocol_log::{self as log, Answer};
use crate::users::Caller;
use crate::{AppState, db};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde_json::{Value, json};

fn invalid_request(error: &str) -> Response {
    no_store((StatusCode::BAD_REQUEST, Json(json!({ "code": "invalid_request", "error": error }))).into_response())
}

/// Nothing was kept, so a retry with the same command ID is judged afresh.
fn failed(e: log::Error) -> Response {
    crate::obs::log::log_warn!("protocol commands: {e}");
    no_store((StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "The Server couldn't take this command. Retry it with the same command ID." }))).into_response())
}

fn answer(a: log::Result<Answer>) -> Response {
    match a {
        Ok(a) => no_store((StatusCode::from_u16(a.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), Json(a.body)).into_response()),
        Err(e) => failed(e),
    }
}

/// `POST /api/v1/commands`.
pub async fn submit(State(app): State<AppState>, Extension(c): Extension<Caller>, Extension(by): Extension<Who>, body: Result<Json<Value>, JsonRejection>) -> Response {
    let reader = match Reader::of(&app, &c) {
        Ok(r) => r,
        Err(res) => return res,
    };
    let body = match body {
        Ok(Json(v @ Value::Object(_))) => v,
        _ => return invalid_request("A command is one JSON object."),
    };
    match body.get("kind").and_then(Value::as_str) {
        Some("read.advance") => {
            let cmd = match read::Advance::parse(&body, &app.protocol.version().to_string()) {
                Ok(cmd) => cmd,
                Err(why) => return invalid_request(why),
            };
            let at = db::now();
            answer(app.db.with_conn(|conn| log::submit(conn, &reader.scope, &body, at, |ctx| read::advance(ctx, &cmd))))
        }
        Some("message.send") => {
            let version = app.protocol.version().to_string();
            let res = answer(app.db.with_conn(|conn| log::submit(conn, &reader.scope, &body, db::now(), |ctx| chat::send(ctx, &version, &body))));
            // The briefing thread is botd's own (ADR 0385): it answers there, read-only.
            if res.status() == StatusCode::OK && body.get("threadId").and_then(Value::as_str) == Some(crate::briefing::thread_id(&reader.scope.account_id).as_str()) {
                crate::briefing::follow_up(app.clone(), reader.scope.account_id.clone());
            }
            res
        }
        Some("draft.save") => {
            let cmd = match chat::drafts::Save::parse(&body, &app.protocol.version().to_string()) {
                Ok(cmd) => cmd,
                Err(why) => return invalid_request(why),
            };
            answer(app.db.with_conn(|conn| log::submit(conn, &reader.scope, &body, db::now(), |ctx| chat::drafts::save(ctx, &cmd))))
        }
        Some("card.decide") => super::decisions::command(&app, &c, &by, &body).await,
        // Unless its command ID already has a receipt: then `submit` answers it as any reuse,
        // with the stored answer or `command_id_reused`.
        Some("bots.arrange") => {
            let id = body.get("commandId").and_then(Value::as_str).unwrap_or_default();
            match app.db.with_conn(|conn| log::lookup(conn, &reader.scope, id)) {
                Ok(Some(_)) => answer(app.db.with_conn(|conn| log::submit(conn, &reader.scope, &body, db::now(), |_| Err(log::Abort::Failed("not served yet".into()))))),
                Ok(None) => no_store(super::off().await),
                Err(e) => failed(e),
            }
        }
        _ => invalid_request("Unknown command kind."),
    }
}

/// `GET /api/v1/commands/{commandId}`: the receipt, to the Account that sent it only.
pub async fn lookup(State(app): State<AppState>, Extension(c): Extension<Caller>, Path(command_id): Path<String>) -> Response {
    let reader = match Reader::of(&app, &c) {
        Ok(r) => r,
        Err(res) => return res,
    };
    match app.db.with_conn(|conn| log::lookup(conn, &reader.scope, &command_id)) {
        Ok(Some(receipt)) => no_store(Json(receipt).into_response()),
        Ok(None) => no_store((StatusCode::NOT_FOUND, Json(json!({ "code": "not_found", "error": "No such command." }))).into_response()),
        Err(e) => failed(e),
    }
}
