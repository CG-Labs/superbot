//! Chat on protocol v1 (ADR 0376, slice R7): `GET /api/v1/replies/{id}` for a streaming
//! reply's whole prefix after a delta hole. `message.send` is served with the other
//! commands, in [`super::commands`].

use super::replay::{Reader, error, failed, no_store};
use crate::AppState;
use crate::protocol_chat as chat;
use crate::users::Caller;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};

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
