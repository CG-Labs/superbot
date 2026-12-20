//! The exact-match gate on `/api/v1/` (Q21), its `426 update_required` answer, and the
//! `update_required` record that ends an open stream when the Server's version changes.

use super::{Action, Claim, Gate, Match, Version};
use crate::AppState;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::sse::Event;
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::{Stream, StreamExt, stream};
use serde::Serialize;
use std::convert::Infallible;

/// Serves a request only when it names exactly the version this Server speaks. Anything
/// else, including no version or a misspelt one, gets 426 and is never partly served.
pub async fn check(State(app): State<AppState>, req: Request, next: Next) -> Response {
    let server = app.protocol.version();
    match Claim::of(req.headers()) {
        Claim::Sent(client) if client == server => next.run(req).await,
        claim => UpdateRequired::new(server, claim.version()).into_response(),
    }
}

/// The `UpdateRequired` body: both versions, which side is behind, and who must act.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateRequired {
    code: &'static str,
    error: String,
    server_version: Version,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_version: Option<Version>,
    direction: Direction,
    action: Action,
    read_only_formats: [&'static str; 0],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Direction {
    ClientOlder,
    ClientNewer,
    /// No usable version: missing negotiation fails closed, and the client updates.
    Missing,
}

impl UpdateRequired {
    /// For a client of version `client` (None when it sent none we can read) on a Server
    /// speaking `server`. The two must differ.
    pub fn new(server: Version, client: Option<Version>) -> UpdateRequired {
        debug_assert_ne!(Some(server), client);
        let (direction, action, error) = match client {
            None => (Direction::Missing, Action::UpdateClient, format!("This Server speaks protocol {server}.")),
            Some(c) => {
                let (direction, action) = match Match::of(server, c) {
                    Match::ClientNewer => (Direction::ClientNewer, Action::ContactServerAdmin),
                    Match::ClientOlder | Match::Exact => (Direction::ClientOlder, Action::UpdateClient),
                };
                (direction, action, format!("This Server speaks protocol {server}. This app speaks {c}."))
            }
        };
        UpdateRequired { code: "update_required", error, server_version: server, client_version: client, direction, action, read_only_formats: [] }
    }

    /// The stream's last record: `event: update_required` with this body as one line of JSON.
    pub fn event(&self) -> Event {
        Event::default().event("update_required").data(serde_json::to_string(self).expect("plain JSON"))
    }
}

impl IntoResponse for UpdateRequired {
    fn into_response(self) -> Response {
        let mut res = (StatusCode::UPGRADE_REQUIRED, Json(self)).into_response();
        res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        res
    }
}

/// `records` for as long as the Server speaks `client`'s version. When it switches, the
/// stream sends `update_required` and ends, as the contract's `UpdateRequiredRecord` says.
/// `GET /api/v1/events` (R6) wraps its records in this.
#[cfg_attr(not(test), allow(dead_code))]
pub fn until_switched<S>(gate: &Gate, client: Version, records: S) -> impl Stream<Item = Result<Event, Infallible>> + Send + use<S>
where
    S: Stream<Item = Result<Event, Infallible>> + Send + 'static,
{
    stream::unfold(Some((records.boxed(), gate.subscribe())), move |live| async move {
        let (mut records, mut versions) = live?;
        loop {
            let server = *versions.borrow_and_update();
            if server != client {
                return Some((Ok(UpdateRequired::new(server, Some(client)).event()), None));
            }
            tokio::select! {
                biased;
                changed = versions.changed() => if changed.is_err() {
                    // The Gate is gone, so the version can't change any more.
                    return records.next().await.map(|r| (r, Some((records, versions))));
                },
                record = records.next() => return record.map(|r| (r, Some((records, versions)))),
            }
        }
    })
}
