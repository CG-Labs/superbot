//! Chat on protocol v1 (ADR 0376, slice R7): `POST /api/v1/commands` for `message.send`,
//! `GET /api/v1/commands/{id}` to look a receipt up after a lost response, and
//! `GET /api/v1/replies/{id}` for a streaming reply's whole prefix after a delta hole.
//!
//! A command runs through the ordered log's `submit` (ADR 0363), so its change, commits and
//! receipt are one transaction, and a retry with the same command ID gets the stored answer.
//! The other command kinds answer `501` until their slices land.

use super::replay::{Reader, error, failed, no_store};
use crate::protocol_chat as chat;
use crate::protocol_log as log;
use crate::users::Caller;
use crate::{AppState, db};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde_json::Value;

/// Command kinds the contract has and later slices serve.
const NOT_YET: [&str; 4] = ["draft.save", "read.advance", "card.decide", "bots.arrange"];

/// `POST /api/v1/commands`.
pub async fn command(
    State(app): State<AppState>,
    Extension(c): Extension<Caller>,
    body: Bytes,
) -> Response {
    let reader = match Reader::of(&app, &c) {
        Ok(r) => r,
        Err(res) => return res,
    };
    let Ok(Json(body @ Value::Object(_))) = Json::<Value>::from_bytes(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The body isn't a JSON command.",
        );
    };
    // A kind not served yet is `501`, unless its command ID already has a receipt: then
    // `submit` answers it as any reuse, with the stored answer or `command_id_reused`.
    if body
        .get("kind")
        .and_then(Value::as_str)
        .is_some_and(|k| NOT_YET.contains(&k))
    {
        let id = body
            .get("commandId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match app
            .db
            .with_conn(|conn| log::lookup(conn, &reader.scope, id))
        {
            Ok(Some(_)) => {}
            Ok(None) => return no_store(super::off().await),
            Err(e) => return failed(e),
        }
    }
    let version = app.protocol.version().to_string();
    let answer = app.db.with_conn(|conn| {
        log::submit(conn, &reader.scope, &body, db::now(), |ctx| {
            chat::send(ctx, &version, &body)
        })
    });
    match answer {
        Ok(a) => no_store(
            (
                StatusCode::from_u16(a.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(a.body),
            )
                .into_response(),
        ),
        Err(e) => failed(e),
    }
}

/// `GET /api/v1/commands/{commandId}`: only the Account that sent it finds it.
pub async fn lookup(
    State(app): State<AppState>,
    Extension(c): Extension<Caller>,
    Path(command_id): Path<String>,
) -> Response {
    let reader = match Reader::of(&app, &c) {
        Ok(r) => r,
        Err(res) => return res,
    };
    match app
        .db
        .with_conn(|conn| log::lookup(conn, &reader.scope, &command_id))
    {
        Ok(Some(receipt)) => no_store(Json(receipt).into_response()),
        Ok(None) => error(StatusCode::NOT_FOUND, "not_found", "No such command."),
        Err(e) => failed(e),
    }
}

/// `GET /api/v1/replies/{replyId}`: one of the reader's threads' reply, or `404`, the same
/// for one that doesn't exist as for another Account's.
pub async fn reply(
    State(app): State<AppState>,
    Extension(c): Extension<Caller>,
    Path(reply_id): Path<String>,
) -> Response {
    let reader = match Reader::of(&app, &c) {
        Ok(r) => r,
        Err(res) => return res,
    };
    match app
        .db
        .with_conn(|conn| chat::reply_state(conn, &reader.scope.account_id, &reply_id))
    {
        Ok(Some(state)) => no_store(Json(state).into_response()),
        Ok(None) => error(StatusCode::NOT_FOUND, "not_found", "No such reply."),
        Err(e) => failed(e),
    }
}
