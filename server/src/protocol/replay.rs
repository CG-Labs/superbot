//! Replay (ADR 0369, slice R6): `GET /api/v1/snapshot` reads the Account's mirror and its
//! cursor in one consistent cut of the ordered log (ADR 0363), and `GET /api/v1/events`
//! resumes after a cursor, replays every commit strictly after it in order, sends one
//! `caught_up` at the head, then tails the same log. Both sit behind the version gate
//! (ADR 0362), and an open stream ends with `update_required` when the Server switches.
//!
//! The stream never keeps its own buffer: each read is "the commits after the last cursor
//! sent", from the durable log, so the hand-off from replay to live can neither skip nor
//! repeat a commit. A cursor the log can't resume gets `410 resnapshot_required` before the
//! stream opens, or a `reset` record that ends it once open.
//!
//! Chat (ADR 0376) fills the snapshot's chat sections inside its cut, and the stream sends
//! streaming replies' chunks as `delta` records, read in the same cut as the commits before
//! them: only once a read reached the head, so a delta never comes before its reply opened
//! or after it closed.

use super::Claim;
use super::gate::until_switched;
use crate::protocol_chat as chat;
use crate::protocol_log::{self as log, Page, Resnapshot, Scope};
use crate::rbac::Principal;
use crate::users::{Caller, SessionConfig};
use crate::{AppState, Auth, db};
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use futures_util::stream;
use serde_json::{Map, Value, json};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Instant;

/// Commits per read of the log.
const PAGE: usize = 256;

type Record = Result<SseEvent, Infallible>;

/// Whose mirror a request reads: a signed-in person's, in this Server's partition for them.
/// Commands are sent from the same partition.
pub(super) struct Reader {
    pub(super) scope: Scope,
    user: String,
    session: Option<String>,
    key: Option<String>,
}

impl Reader {
    /// Only people have a mirror. A Bot or a service account is refused, and so is a
    /// request with no person behind it.
    #[allow(clippy::result_large_err)]
    pub(super) fn of(app: &AppState, c: &Caller) -> Result<Reader, Response> {
        let user = match (&c.principal, &c.user) {
            (Principal::Bot, _) => return Err(error(StatusCode::FORBIDDEN, "forbidden", "Only a signed-in person has a mirror, not a Bot.")),
            (_, Some(u)) if u.service || c.service.is_some() => return Err(error(StatusCode::FORBIDDEN, "forbidden", "Only a signed-in person has a mirror, not a service account.")),
            (_, Some(u)) => u.id.clone(),
            (_, None) => return Err(error(StatusCode::FORBIDDEN, "forbidden", "Only a signed-in person has a mirror.")),
        };
        let scope = Scope::new(app.protocol.server_id(&app.db), &user).map_err(failed)?;
        Ok(Reader { scope, user, session: c.session.as_ref().map(|s| s.id.clone()), key: c.api_key.as_ref().map(|k| k.id.clone()) })
    }

    /// Whether the credentials the stream opened with would still be let in: an open
    /// stream closes within seconds of its session or key ending, or its person being
    /// disabled, as the legacy stream does.
    fn still_signed_in(&self, app: &AppState, sessions: SessionConfig) -> bool {
        let at = db::now();
        if let Some(k) = &self.key {
            return crate::api_keys::recheck(app, k, at).and_then(|c| c.user).is_some_and(|u| u.id == self.user);
        }
        if let Some(s) = &self.session {
            return app.db.session_is_live(s, at, sessions.idle_ms, sessions.max_ms);
        }
        app.db.user(&self.user).is_some_and(|u| u.active())
    }
}

pub(super) fn no_store(mut res: Response) -> Response {
    res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// The contract's `BasicError`.
pub(super) fn error(status: StatusCode, code: &str, message: &str) -> Response {
    no_store((status, Json(json!({ "code": code, "error": message }))).into_response())
}

pub(super) fn failed(e: impl std::fmt::Display) -> Response {
    crate::obs::log::log_warn!("protocol replay: {e}");
    no_store((StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "The Server couldn't read its log. Try again." }))).into_response())
}

/// `410 resnapshot_required`: fetch a fresh snapshot.
fn gone(why: Resnapshot) -> Response {
    no_store((StatusCode::GONE, Json(why.body())).into_response())
}

/// The mirrored sections of a snapshot, read inside its cut. Each slice that commits a kind
/// of change to the log (R7 chat, R8 Drafts, R9 Read Markers, R10 cards) fills its section
/// here, from the same connection, so the sections and the cursor always agree. Chat fills
/// threads, messages, history, Drafts, Runs, Steps and replies; the rest stay empty until
/// their slice commits them.
fn mirror(conn: &rusqlite::Connection, scope: &Scope, _head: &log::Head) -> rusqlite::Result<Map<String, Value>> {
    let Value::Object(mut m) = json!({
        "bots": [],
        "arrangement": { "rev": "0", "order": [], "pins": [] },
        "threads": [],
        "messages": [],
        "history": [],
        "drafts": [],
        "readMarkers": super::read::markers(conn, scope)?,
        "unread": super::read::unread(conn, scope)?,
        "runs": [],
        "steps": [],
        "replies": [],
        "cards": super::decisions::open_cards(conn, scope)?,
    }) else {
        unreachable!("an object")
    };
    m.extend(chat::sections(conn, &scope.account_id)?);
    Ok(m)
}

/// `GET /api/v1/snapshot`.
pub async fn snapshot(State(app): State<AppState>, Extension(c): Extension<Caller>) -> Response {
    let reader = match Reader::of(&app, &c) {
        Ok(r) => r,
        Err(res) => return res,
    };
    let at = db::now();
    let read = app.db.with_conn(|conn| log::snapshot(conn, &reader.scope, at, |conn, head| mirror(conn, &reader.scope, head)));
    let (head, sections) = match read {
        Ok(x) => x,
        Err(e) => return failed(e),
    };
    // Cohort flags carry their own revision (ADR 0366), so they needn't share the log's cut.
    let capabilities = match super::cohort::capabilities(&app, Some(&reader.user)) {
        Ok(c) => c,
        Err(e) => return failed(e),
    };
    let mut body = json!({
        "protocolVersion": app.protocol.version(),
        "scope": { "serverId": reader.scope.server_id, "accountId": reader.scope.account_id },
        "epoch": head.epoch,
        "head": head.seq.to_string(),
        "cursor": head.cursor,
        "generatedAt": at,
        "capabilities": capabilities,
    });
    body.as_object_mut().expect("an object").extend(sections);
    no_store(Json(body).into_response())
}

/// The cursor to resume after: `Last-Event-ID`, else `?cursor=`. Two of either, or one
/// that isn't text, is no cursor anyone can resume. An empty `Last-Event-ID` is none sent,
/// as an `EventSource` whose last record cleared its ID sends.
fn requested_cursor(headers: &HeaderMap, query: Option<&str>) -> Result<String, Resnapshot> {
    let mut sent = headers.get_all("last-event-id").iter();
    match (sent.next(), sent.next()) {
        (Some(_), Some(_)) => return Err(Resnapshot::CursorInvalid),
        (Some(v), None) => match v.to_str() {
            Ok("") => {}
            Ok(s) => return Ok(s.to_string()),
            Err(_) => return Err(Resnapshot::CursorInvalid),
        },
        (None, _) => {}
    }
    let mut cursors = url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()).filter(|(k, _)| k == "cursor").map(|(_, v)| v.into_owned());
    match (cursors.next(), cursors.next()) {
        (Some(c), None) if !c.is_empty() => Ok(c),
        // No cursor at all: a window starts from a snapshot's.
        _ => Err(Resnapshot::CursorInvalid),
    }
}

/// A page of commits after `cursor` and, when it reaches the head, the streaming replies'
/// chunks after `sent`, read in the same cut.
struct Read {
    page: Page,
    deltas: Option<(Vec<Value>, chat::Sent)>,
}

fn read(app: &AppState, scope: &Scope, cursor: &str, sent: &chat::Sent) -> log::Result<Result<Read, Resnapshot>> {
    let got = app.db.with_conn(|conn| {
        log::events_after_with(conn, scope, cursor, PAGE, |conn, page| {
            let reached = page.events.last().map_or(page.head.seq, |e| e.seq);
            if reached < page.head.seq { Ok(None) } else { chat::deltas(conn, &scope.account_id, sent).map(Some) }
        })
    })?;
    Ok(got.map(|(page, deltas)| Read { page, deltas }))
}

/// `GET /api/v1/events`.
pub async fn events(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(c): Extension<Caller>, headers: HeaderMap, RawQuery(query): RawQuery) -> Response {
    let client = Claim::of(&headers).version().unwrap_or_else(|| app.protocol.version());
    let reader = match Reader::of(&app, &c) {
        Ok(r) => r,
        Err(res) => return res,
    };
    let cursor = match requested_cursor(&headers, query.as_deref()) {
        Ok(c) => c,
        Err(why) => return gone(why),
    };
    let mut changes = log::watch();
    changes.borrow_and_update();
    let page = match read(&app, &reader.scope, &cursor, &chat::Sent::new()) {
        Ok(Ok(p)) => p,
        Ok(Err(why)) => return gone(why),
        Err(e) => return failed(e),
    };
    let mut check = tokio::time::interval(crate::SESSION_RECHECK);
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let tail = Tail {
        app: app.clone(),
        reader,
        sessions: a.sessions,
        cursor,
        sent: chat::Sent::new(),
        page: Some(page),
        pending: VecDeque::new(),
        checked: Instant::now(),
        live: false,
        behind: false,
        ended: false,
        changes,
        check,
    };
    let records = stream::unfold(tail, Tail::next);
    let sse = Sse::new(until_switched(&app.protocol, client, records)).keep_alive(KeepAlive::default());
    ([("x-accel-buffering", "no")], sse).into_response()
}

fn commit(e: &log::Event) -> Record {
    Ok(SseEvent::default().event("commit").id(&e.cursor).data(e.envelope().to_string()))
}

/// A provisional `delta`: no `id`, so it never moves the cursor.
fn delta(d: &Value) -> Record {
    Ok(SseEvent::default().event("delta").data(d.to_string()))
}

fn caught_up(epoch: &str, seq: u64) -> Record {
    Ok(SseEvent::default().event("caught_up").data(json!({ "epoch": epoch, "seq": seq.to_string() }).to_string()))
}

fn reset(why: Resnapshot) -> Record {
    Ok(SseEvent::default().event("reset").data(why.body().to_string()))
}

/// One open stream's place in the log.
struct Tail {
    app: AppState,
    reader: Reader,
    sessions: SessionConfig,
    /// The last commit sent, or the cursor the stream opened at.
    cursor: String,
    /// Where it is in each streaming reply.
    sent: chat::Sent,
    /// A page already read and not yet sent.
    page: Option<Read>,
    /// Records of the last page not yet sent.
    pending: VecDeque<Record>,
    /// When the caller's credentials were last checked.
    checked: Instant,
    /// `caught_up` was sent.
    live: bool,
    /// The last read stopped short of the head it saw.
    behind: bool,
    ended: bool,
    changes: tokio::sync::watch::Receiver<u64>,
    check: tokio::time::Interval,
}

impl Tail {
    /// The next record: a replayed or new commit, `caught_up` once at the head, or one
    /// `reset` and the end. Waits only when live and at the head. A page that takes a slow
    /// client long to drain is cut off once its credentials stop working.
    async fn next(mut self) -> Option<(Record, Tail)> {
        if !self.pending.is_empty() {
            if self.checked.elapsed() >= crate::SESSION_RECHECK {
                if !self.reader.still_signed_in(&self.app, self.sessions) {
                    return None;
                }
                self.checked = Instant::now();
            }
            let r = self.pending.pop_front()?;
            return Some((r, self));
        }
        if self.ended {
            return None;
        }
        loop {
            let page = match self.page.take() {
                Some(p) => p,
                None => {
                    if self.live && !self.behind {
                        tokio::select! {
                            _ = self.changes.changed() => {}
                            _ = self.check.tick() => {}
                        }
                    }
                    if !self.reader.still_signed_in(&self.app, self.sessions) {
                        return None;
                    }
                    self.checked = Instant::now();
                    self.changes.borrow_and_update();
                    match read(&self.app, &self.reader.scope, &self.cursor, &self.sent) {
                        Ok(Ok(p)) => p,
                        Ok(Err(why)) => {
                            self.ended = true;
                            return Some((reset(why), self));
                        }
                        // The window reconnects with its cursor and loses nothing.
                        Err(e) => {
                            crate::obs::log::log_warn!("protocol replay: ending a stream: {e}");
                            return None;
                        }
                    }
                }
            };
            let Read { page, deltas } = page;
            let mut out: VecDeque<Record> = page.events.iter().map(commit).collect();
            let reached = page.events.last().map_or(page.head.seq, |e| e.seq);
            if let Some(e) = page.events.last() {
                self.cursor = e.cursor.clone();
            }
            self.behind = reached < page.head.seq;
            if let Some((chunks, sent)) = deltas {
                out.extend(chunks.iter().map(delta));
                self.sent = sent;
            }
            if !self.live && !self.behind {
                out.push_back(caught_up(&page.head.epoch, page.head.seq));
                self.live = true;
            }
            if let Some(r) = out.pop_front() {
                self.pending = out;
                return Some((r, self));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &[u8])]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_bytes(v).unwrap());
        }
        h
    }

    #[test]
    fn the_header_wins_over_the_query() {
        let h = headers(&[("Last-Event-ID", b"1.a.ep_1.2")]);
        assert_eq!(requested_cursor(&h, Some("cursor=1.b.ep_1.3")), Ok("1.a.ep_1.2".into()));
        assert_eq!(requested_cursor(&HeaderMap::new(), Some("x=1&cursor=1.b.ep_1.3")), Ok("1.b.ep_1.3".into()));
        assert_eq!(requested_cursor(&headers(&[("last-event-id", b"")]), Some("cursor=c")), Ok("c".into()), "an empty header is none");
    }

    #[test]
    fn no_cursor_or_an_ambiguous_one_cant_resume() {
        for (h, q) in [
            (HeaderMap::new(), None),
            (HeaderMap::new(), Some("")),
            (HeaderMap::new(), Some("cursor=")),
            (HeaderMap::new(), Some("cursor=a&cursor=b")),
            (headers(&[("last-event-id", b"a"), ("last-event-id", b"a")]), None),
            (headers(&[("last-event-id", b"\xff")]), Some("cursor=a")),
        ] {
            assert_eq!(requested_cursor(&h, q), Err(Resnapshot::CursorInvalid), "{h:?} {q:?}");
        }
    }
}
