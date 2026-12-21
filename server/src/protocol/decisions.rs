//! Decisions (ADR 0378, slice R10): Q8's "first valid decision from any unlocked, signed-in
//! device on that Account wins", on the ordered log (ADR 0363) and its stream (ADR 0369).
//!
//! An Approval a Bot asks for is mirrored as an open card in its Requester's partition (the
//! Bot's owner). The card, in botd's own database beside the log, is the one arbiter of the
//! Approval: every path that can close it (a `card.decide` command, the legacy
//! `/api/approvals/{id}/approve|deny` routes, a timeout, a stop, a restart) closes the
//! card in one write transaction that also closes the Approval's row, writes the audit
//! event and commits `card.closed`. Only the transaction that finds the card open wins;
//! every other device then gets `already_resolved` naming the winner, and the stream closes
//! the card in every window at once. The Bot's waiting hook is woken only by the winner,
//! after it commits, so the action runs at most once.
//!
//! A decision names the revision and digest the person reviewed, and a challenge that only
//! this session holds, got after a local unlock: `POST /api/v1/cards/{id}/challenges`.

use super::Claim;
use crate::audit::{ActorKind, Event, Who};
use crate::db::{self, Approval, Bot, Db, NewRule};
use crate::protocol_log::{self as log, Abort, Append, Decision, EntityRef, Scope, canonical};
use crate::rbac::{self, Principal};
use crate::runner::App;
use crate::users::Caller;
use crate::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

/// How long a review challenge lasts, at most: a person reviews and decides in one go.
pub const CHALLENGE_TTL_MS: i64 = 5 * 60_000;

/// The contract's `Card.title` and `CardTerm.value` limits, in characters.
const TITLE_MAX: usize = 500;
const VALUE_MAX: usize = 10_000;

const CARD_COLS: &str = "server_id, account_id, card_id, approval_id, kind, thread_id, bot_id, run_id, rev, state, title, terms, options, digest, expires_at, created_at, resolution";

/// One card as stored: an Approval waiting on its Requester, or its single outcome.
#[derive(Clone, Debug, PartialEq)]
pub struct Card {
    pub scope: Scope,
    pub id: String,
    pub approval_id: String,
    pub kind: String,
    pub thread_id: String,
    pub bot_id: String,
    pub run_id: Option<String>,
    pub rev: u64,
    pub open: bool,
    pub title: String,
    pub terms: Value,
    pub options: Value,
    pub digest: String,
    pub expires_at: i64,
    pub created_at: i64,
    pub resolution: Option<Value>,
}

/// `sha256:` and the hex SHA-256 of the RFC 8785 JSON of exactly what a reviewer sees
/// (the contract's `Digest`).
pub fn digest(id: &str, kind: &str, rev: u64, title: &str, terms: &Value, options: &Value) -> String {
    let shown = json!({ "card": id, "kind": kind, "options": options, "rev": rev.to_string(), "terms": terms, "title": title });
    canonical::digest(&shown).expect("a card has no fractional numbers")
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('…');
    out
}

fn is_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 128 && b[0].is_ascii_alphanumeric() && b[1..].iter().all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(c))
}

fn is_counter(s: &str) -> bool {
    !s.is_empty() && s.len() <= 19 && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

fn is_digest(s: &str) -> bool {
    s.len() == 71 && s.starts_with("sha256:") && s[7..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_token(s: &str) -> bool {
    (1..=1024).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.~-".contains(&b))
}

impl Card {
    /// The card an Approval opens with: everything the call will do, exactly as stored.
    pub fn for_approval(scope: Scope, a: &Approval, bot: &Bot) -> Card {
        let id = format!("card_{}", a.id);
        let title = clip(&format!("{} asks to use {}", bot.name, a.tool), TITLE_MAX);
        let mut terms = vec![json!({ "label": "Bot", "value": clip(&bot.name, VALUE_MAX) }), json!({ "label": "Tool", "value": clip(&a.tool, VALUE_MAX) })];
        terms.push(json!({ "label": "Action", "value": clip(&a.subject, VALUE_MAX) }));
        if !a.reason.is_empty() {
            terms.push(json!({ "label": "Why it asks", "value": clip(&a.reason, VALUE_MAX) }));
        }
        let terms = Value::Array(terms);
        let options = json!([
            { "id": "approve", "label": "Approve", "effect": "approve" },
            { "id": "deny", "label": "Deny", "effect": "deny" },
        ]);
        let digest = digest(&id, "approval", 1, &title, &terms, &options);
        Card {
            scope,
            id,
            approval_id: a.id.clone(),
            kind: "approval".into(),
            thread_id: bot.id.clone(),
            bot_id: bot.id.clone(),
            run_id: a.run_id.clone().filter(|r| is_id(r)),
            rev: 1,
            open: true,
            title,
            terms,
            options,
            digest,
            expires_at: a.expires_at,
            created_at: a.created_at,
            resolution: None,
        }
    }

    /// The contract's `Card`.
    pub fn json(&self) -> Value {
        let mut c = json!({
            "id": self.id,
            "kind": self.kind,
            "threadId": self.thread_id,
            "botId": self.bot_id,
            "rev": self.rev.to_string(),
            "state": if self.open { "open" } else { "closed" },
            "title": self.title,
            "terms": self.terms,
            "options": self.options,
            "digest": self.digest,
            "expiresAt": self.expires_at,
            "createdAt": self.created_at,
        });
        if let Some(r) = &self.run_id {
            c["runId"] = json!(r);
        }
        if let Some(r) = &self.resolution {
            c["resolution"] = r.clone();
        }
        c
    }

    fn option(&self, id: &str) -> Option<&Value> {
        self.options.as_array()?.iter().find(|o| o["id"] == id)
    }

    fn insert(&self, c: &Connection) -> rusqlite::Result<()> {
        c.execute(
            &format!("INSERT INTO protocol_cards ({CARD_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)"),
            params![
                self.scope.server_id,
                self.scope.account_id,
                self.id,
                self.approval_id,
                self.kind,
                self.thread_id,
                self.bot_id,
                self.run_id,
                self.rev as i64,
                if self.open { "open" } else { "closed" },
                self.title,
                self.terms.to_string(),
                self.options.to_string(),
                self.digest,
                self.expires_at,
                self.created_at,
                self.resolution.as_ref().map(Value::to_string),
            ],
        )
        .map(|_| ())
    }

    /// Closes the open card with `resolution`, one revision on, and returns its
    /// `card.closed` change. The database refuses to change a closed card.
    fn close(&mut self, c: &Connection, resolution: Value) -> rusqlite::Result<Value> {
        let rev = self.rev + 1;
        let moved = c.execute(
            "UPDATE protocol_cards SET state = 'closed', rev = ?1, resolution = ?2 WHERE server_id = ?3 AND account_id = ?4 AND card_id = ?5 AND state = 'open' AND rev = ?6",
            params![rev as i64, resolution.to_string(), self.scope.server_id, self.scope.account_id, self.id, self.rev as i64],
        )?;
        if moved != 1 {
            return Err(rusqlite::Error::StatementChangedRows(moved));
        }
        self.rev = rev;
        self.open = false;
        self.resolution = Some(resolution.clone());
        Ok(json!({ "kind": "card.closed", "cardId": self.id, "rev": rev.to_string(), "resolution": resolution }))
    }
}

fn json_col(r: &Row<'_>, i: usize) -> rusqlite::Result<Value> {
    let text: String = r.get(i)?;
    serde_json::from_str(&text).map_err(|e| rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, Box::new(e)))
}

fn card_row(r: &Row<'_>) -> rusqlite::Result<Card> {
    let server: String = r.get(0)?;
    let account: String = r.get(1)?;
    let resolution: Option<String> = r.get(16)?;
    Ok(Card {
        scope: Scope { server_id: server, account_id: account },
        id: r.get(2)?,
        approval_id: r.get(3)?,
        kind: r.get(4)?,
        thread_id: r.get(5)?,
        bot_id: r.get(6)?,
        run_id: r.get(7)?,
        rev: r.get::<_, i64>(8)? as u64,
        open: r.get::<_, String>(9)? == "open",
        title: r.get(10)?,
        terms: json_col(r, 11)?,
        options: json_col(r, 12)?,
        digest: r.get(13)?,
        expires_at: r.get(14)?,
        created_at: r.get(15)?,
        resolution: resolution.and_then(|s| serde_json::from_str(&s).ok()),
    })
}

/// The card `id` in `scope`. Another Account's card is never found.
pub fn card(c: &Connection, scope: &Scope, id: &str) -> rusqlite::Result<Option<Card>> {
    c.query_row(&format!("SELECT {CARD_COLS} FROM protocol_cards WHERE server_id = ?1 AND account_id = ?2 AND card_id = ?3"), params![scope.server_id, scope.account_id, id], card_row)
        .optional()
}

/// The card mirroring an Approval, whichever Account it is in.
pub fn card_of_approval(c: &Connection, approval_id: &str) -> rusqlite::Result<Option<Card>> {
    c.query_row(&format!("SELECT {CARD_COLS} FROM protocol_cards WHERE approval_id = ?1"), [approval_id], card_row).optional()
}

/// The scope's open cards, oldest first: the snapshot's `cards`, read inside its cut.
pub fn open_cards(c: &Connection, scope: &Scope) -> rusqlite::Result<Vec<Value>> {
    let mut st = c.prepare(&format!(
        "SELECT {CARD_COLS} FROM protocol_cards WHERE server_id = ?1 AND account_id = ?2 AND state = 'open' ORDER BY created_at, card_id"
    ))?;
    let rows = st.query_map(params![scope.server_id, scope.account_id], card_row)?;
    rows.map(|r| r.map(|c| c.json())).collect()
}

/// The resolution an Approval's final status gives its card.
fn resolution(status: &str, option: Option<&str>, decision_id: &str, at: i64, by: &str) -> Value {
    let outcome = match status {
        "approved" => "approved",
        "denied" => "denied",
        "expired" => "expired",
        _ => "cancelled",
    };
    let mut r = json!({ "outcome": outcome, "decisionId": decision_id, "decidedAt": at, "by": by });
    if let Some(o) = option {
        r["optionId"] = json!(o);
    }
    r
}

/// Who a closing counts as, in the contract's words: a person on the Account, the clock, or botd.
fn decided_by(who: &Who, status: &str) -> &'static str {
    match (who.actor.kind, status) {
        (ActorKind::User, _) => "account",
        (_, "expired") => "timeout",
        _ => "server",
    }
}

fn new_decision_id() -> String {
    format!("dec_{}", crate::random_hex(12))
}

/// The Approval status a closed card's resolution stands for.
fn status_of(resolution: Option<&Value>) -> String {
    match resolution.and_then(|r| r["outcome"].as_str()) {
        Some(o @ ("approved" | "denied" | "expired" | "cancelled")) => o.to_string(),
        _ => "cancelled".to_string(),
    }
}

/// The partition an Approval of `bot` is mirrored to: its owner's, when that is a person
/// who can sign in. Bots from before ACLs (owned by `operator`) and service accounts have none.
fn requester_scope(app: &App, bot: &Bot) -> Option<Scope> {
    let owner = app.db.user(&bot.owner_id).filter(|u| !u.service && u.active())?;
    Scope::new(app.protocol.server_id(&app.db), &owner.id).ok()
}

/// Mirrors a new Approval as an open card in its Requester's partition, and commits
/// `card.upserted` so every window shows it. Best effort: without a card the Approval is
/// still decided through the legacy routes, a timeout or a stop.
///
/// An Approval kept in a regional chat store (ADR 0228) gets no card: the card and its log
/// live in botd's main database, and the Approval's text must stay in its region.
pub fn open(app: &App, a: &Approval, bot: &Bot) -> Option<Card> {
    let scope = requester_scope(app, bot)?;
    if app.db.place_of("approvals", &a.id) != Some(None) {
        return None;
    }
    let card = Card::for_approval(scope.clone(), a, bot);
    let at = db::now();
    let mut still_pending = false;
    let made = app.db.with_conn(|c| {
        log::append(c, at, |c| {
            // A stop or a legacy decision may have closed it since it was asked for.
            if Db::approval_in(c, &a.id)?.is_none_or(|now| now.status != "pending") {
                return Ok(Vec::new());
            }
            still_pending = true;
            card.insert(c)?;
            Ok(vec![Append { scope: scope.clone(), changes: vec![json!({ "kind": "card.upserted", "card": card.json() })] }])
        })
    });
    match made {
        Ok(_) if still_pending => Some(card),
        Ok(_) => None,
        Err(e) => {
            crate::obs::log::log_warn!("decisions: no card for approval {}: {e}", a.id);
            None
        }
    }
}

/// How a path other than `card.decide` closes an Approval.
pub struct Closing<'a> {
    /// `approved`, `denied`, `expired` or `cancelled`.
    pub status: &'a str,
    /// How an approval covers: `once` or `run`.
    pub scope: Option<&'a str>,
    pub note: Option<&'a str>,
    /// A "remember" decision's rule, saved with the decision or not at all.
    pub rule: Option<(&'a str, &'a NewRule<'a>)>,
    /// More details for the audit event.
    pub extra: Value,
}

/// Why a closing didn't win.
#[derive(Debug, PartialEq, Eq)]
pub enum Lost {
    NotFound,
    /// Already closed, with this status: another decision, a timeout or a stop won first.
    Closed(String),
    /// The database failed; nothing changed.
    Failed,
}

fn approval_event(by: &Who, a: &Approval, status: &str, note: Option<&str>, rule: Option<&str>, scope: Option<&str>, extra: Value) -> Event {
    let mut details = json!({ "subject": a.subject, "class": a.class, "tool": a.tool, "note": note, "rule": rule });
    if let Some(s) = scope {
        details["scope"] = json!(s);
    }
    if let (Some(d), Value::Object(x)) = (details.as_object_mut(), extra) {
        d.extend(x);
    }
    by.event(&format!("approval.{status}")).target("approval", &a.id).bot(&a.bot_id).details(details)
}

/// Closes Approval `id` for every path but `card.decide`: the legacy routes, a timeout, a
/// stop, a restart. In one transaction it closes the Approval's row (and saves a remembered
/// rule), closes its card, writes the audit event and commits `card.closed`, or does none of
/// it when the card or the row is already closed. Only the winner wakes the waiting Bot.
pub fn close(app: &App, id: &str, how: &Closing, by: &Who) -> Result<Approval, Lost> {
    let a = app.db.approval(id).ok_or(Lost::NotFound)?;
    if a.status != "pending" {
        return Err(Lost::Closed(a.status));
    }
    let at = db::now();
    let event = approval_event(by, &a, how.status, how.note, how.rule.map(|r| r.0), how.scope, how.extra.clone());
    let row = app.db.audit_row(&event, at);
    let decision_id = new_decision_id();
    let mut lost = None;
    let done = app.db.with_conn(|c| {
        log::append(c, at, |c| {
            let card = card_of_approval(c, id)?;
            if let Some(card) = card.as_ref().filter(|k| !k.open) {
                // The card's outcome stands. A row still pending here was left by a crash
                // between an attached chat store and the main database; it follows the card.
                let won = status_of(card.resolution.as_ref());
                app.db.close_approval_in(c, id, &won, "system", None, None, None, at)?;
                lost = Some(Lost::Closed(won));
                return Ok(Vec::new());
            }
            if !app.db.close_approval_in(c, id, how.status, by.actor.kind.as_str(), how.note, how.scope, how.rule, at)? {
                let now = Db::approval_in(c, id)?.map_or_else(|| "cancelled".to_string(), |a| a.status);
                lost = Some(Lost::Closed(now));
                return Ok(Vec::new());
            }
            Db::record_in(c, &row)?;
            let Some(mut card) = card else { return Ok(Vec::new()) };
            let option = match how.status {
                "approved" => Some("approve"),
                "denied" => Some("deny"),
                _ => None,
            };
            let closed = card.close(c, resolution(how.status, option, &decision_id, at, decided_by(by, how.status)))?;
            Ok(vec![Append { scope: card.scope, changes: vec![closed] }])
        })
    });
    if let Err(e) = done {
        crate::obs::log::log_warn!("decisions: closing approval {id}: {e}");
        return Err(Lost::Failed);
    }
    if let Some(l) = lost {
        return Err(l);
    }
    row.counted(&app.db);
    app.db.approval(id).ok_or(Lost::NotFound)
}

/// Closes every open card whose Approval is gone or already closed outside a card (a
/// restart, or a Bot deleted under it), so no window keeps a card nobody can decide.
pub fn sweep(app: &App) {
    let open: Vec<Card> = app
        .db
        .with_conn(|c| -> rusqlite::Result<Vec<Card>> {
            let mut st = c.prepare(&format!("SELECT {CARD_COLS} FROM protocol_cards WHERE state = 'open'"))?;
            let rows = st.query_map([], card_row)?;
            rows.collect()
        })
        .unwrap_or_default();
    for card in open {
        orphan(app, &card);
    }
}

/// Closes `card` to match its Approval when that is no longer pending. False when the
/// Approval is still pending (nothing to do) or the card was closed meanwhile.
fn orphan(app: &App, card: &Card) -> bool {
    let at = db::now();
    let decision_id = new_decision_id();
    let mut closed = false;
    let done = app.db.with_conn(|c| {
        log::append(c, at, |c| {
            let Some(mut now) = card_of_approval(c, &card.approval_id)?.filter(|k| k.open) else { return Ok(Vec::new()) };
            let status = match Db::approval_in(c, &card.approval_id)? {
                Some(a) if a.status == "pending" => return Ok(Vec::new()),
                Some(a) => a.status,
                None => "cancelled".to_string(),
            };
            let by = if status == "expired" { "timeout" } else { "server" };
            let change = now.close(c, resolution(&status, None, &decision_id, at, by))?;
            closed = true;
            Ok(vec![Append { scope: now.scope, changes: vec![change] }])
        })
    });
    if let Err(e) = done {
        crate::obs::log::log_warn!("decisions: closing card {}: {e}", card.id);
        return false;
    }
    closed
}

// ---- HTTP: /api/v1/cards/{id}/challenges, /api/v1/commands, /api/v1/commands/{id} ----

fn no_store(mut res: Response) -> Response {
    res.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    res
}

/// The contract's `BasicError`.
fn error(status: StatusCode, code: &str, message: &str) -> Response {
    no_store((status, Json(json!({ "code": code, "error": message }))).into_response())
}

fn invalid(message: &str) -> Response {
    error(StatusCode::BAD_REQUEST, "invalid_request", message)
}

fn failed(e: impl std::fmt::Display) -> Response {
    crate::obs::log::log_warn!("protocol decisions: {e}");
    no_store((StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "The Server couldn't record this. Try again with the same command ID." }))).into_response())
}

/// The person a request is from, in their partition. Anyone can look a command up; only
/// a device signed in with a session (a Window Client) may review or decide a card, never
/// an API key, the break-glass password, a Bot or a service account (Q8).
struct Device {
    scope: Scope,
    /// What a challenge is bound to: this session.
    holder: Option<String>,
}

/// Why a caller may not go on.
enum Refused {
    Forbidden(&'static str),
    Failed(String),
}

impl Refused {
    fn response(self) -> Response {
        match self {
            Refused::Forbidden(m) => error(StatusCode::FORBIDDEN, "forbidden", m),
            Refused::Failed(e) => failed(e),
        }
    }
}

impl Device {
    fn of(app: &App, c: &Caller) -> Result<Device, Refused> {
        let user = match (&c.principal, &c.user) {
            (Principal::Bot, _) => return Err(Refused::Forbidden("Only a signed-in person can do this, not a Bot.")),
            (_, Some(u)) if u.service || c.service.is_some() => return Err(Refused::Forbidden("Only a signed-in person can do this, not a service account.")),
            (_, Some(u)) => u.id.clone(),
            (_, None) => return Err(Refused::Forbidden("Only a signed-in person can do this.")),
        };
        let scope = Scope::new(app.protocol.server_id(&app.db), &user).map_err(|e| Refused::Failed(e.to_string()))?;
        let holder = match (&c.session, &c.api_key) {
            (Some(s), None) => Some(format!("ses:{}", s.id)),
            _ => None,
        };
        Ok(Device { scope, holder })
    }

    /// A device that may review and decide: a session, and the right to approve.
    fn reviewer(self, c: &Caller) -> Result<(Scope, String), Refused> {
        let Some(holder) = self.holder else {
            return Err(Refused::Forbidden("Only a signed-in device can review or decide a card, not an API key or password."));
        };
        if !rbac::allows(c.principal, rbac::Perm::Approve) {
            return Err(Refused::Forbidden("Your role can't approve or deny a Bot's actions."));
        }
        Ok((self.scope, holder))
    }
}

fn hash(token: &str) -> String {
    canonical::hex(&Sha256::digest(token.as_bytes()))
}

fn already_resolved(card: &Card) -> Value {
    let error = match card.resolution.as_ref().and_then(|r| r["outcome"].as_str()) {
        Some("approved") => "Approved on another device.",
        Some("denied") => "Denied on another device.",
        Some("expired") => "This approval expired.",
        _ => "This approval was cancelled.",
    };
    json!({ "code": "already_resolved", "error": error, "cardId": card.id, "rev": card.rev.to_string(), "resolution": card.resolution })
}

fn stale_review(card: &Card) -> Value {
    json!({ "code": "stale_review", "error": "The card changed. Review it again.", "cardId": card.id, "rev": card.rev.to_string(), "digest": card.digest })
}

fn challenge_invalid() -> Value {
    json!({ "code": "challenge_invalid", "error": "This review expired. Unlock and review the card again." })
}

/// The request body, when it is a JSON object.
fn object(body: &[u8]) -> Option<Value> {
    match Json::<Value>::from_bytes(body) {
        Ok(Json(v @ Value::Object(_))) => Some(v),
        _ => None,
    }
}

/// A JSON object with exactly these keys, each a string.
fn fields<'a>(v: &'a Value, keys: &[&str]) -> Option<Vec<&'a str>> {
    let o = v.as_object()?;
    if o.len() != keys.len() {
        return None;
    }
    keys.iter().map(|k| o.get(*k)?.as_str()).collect()
}

/// `POST /api/v1/cards/{cardId}/challenges`: a fresh challenge for one revision of an open
/// card, bound to this session, its revision and digest, used once.
pub async fn challenge(State(app): State<AppState>, Extension(c): Extension<Caller>, Path(card_id): Path<String>, body: axum::body::Bytes) -> Response {
    let (scope, holder) = match Device::of(&app, &c).and_then(|d| d.reviewer(&c)) {
        Ok(x) => x,
        Err(r) => return r.response(),
    };
    let Some(v) = object(&body) else { return invalid("The body must be a JSON object.") };
    let Some([version, rev, digest]) = fields(&v, &["protocolVersion", "rev", "digest"]).and_then(|f| <[&str; 3]>::try_from(f).ok()) else {
        return invalid("A challenge request is {protocolVersion, rev, digest}.");
    };
    if version != app.protocol.version().to_string() || !is_counter(rev) || !is_digest(digest) {
        return invalid("A challenge request is {protocolVersion, rev, digest} for this Protocol Version.");
    }
    let at = db::now();
    let token = format!("chl_{}", crate::random_hex(32));
    let made = app.db.with_conn(|conn| -> rusqlite::Result<Review> {
        let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let Some(card) = (if is_id(&card_id) { card(&tx, &scope, &card_id)? } else { None }) else {
            return Ok(Review::NotFound);
        };
        if !card.open {
            return Ok(Review::Refused(already_resolved(&card)));
        }
        if card.rev.to_string() != rev || card.digest != digest {
            return Ok(Review::Refused(stale_review(&card)));
        }
        tx.execute("DELETE FROM protocol_challenges WHERE server_id = ?1 AND account_id = ?2 AND (expires_at <= ?3 OR used_at IS NOT NULL)", params![scope.server_id, scope.account_id, at])?;
        let expires = (at + CHALLENGE_TTL_MS).min(card.expires_at).max(at);
        tx.execute(
            "INSERT INTO protocol_challenges (hash, server_id, account_id, card_id, rev, digest, holder, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![hash(&token), scope.server_id, scope.account_id, card.id, card.rev as i64, card.digest, holder, expires],
        )?;
        tx.commit()?;
        Ok(Review::Made(json!({ "challenge": token, "cardId": card.id, "rev": card.rev.to_string(), "digest": card.digest, "expiresAt": expires })))
    });
    match made {
        Ok(Review::Made(body)) => no_store((StatusCode::CREATED, Json(body)).into_response()),
        Ok(Review::NotFound) => error(StatusCode::NOT_FOUND, "not_found", "No such card."),
        Ok(Review::Refused(body)) => no_store((StatusCode::CONFLICT, Json(body)).into_response()),
        Err(e) => failed(e),
    }
}

/// What asking for a challenge came to.
enum Review {
    Made(Value),
    NotFound,
    /// `already_resolved` or `stale_review`.
    Refused(Value),
}

/// `POST /api/v1/commands`. `card.decide` is served (R10); the other kinds wait for their
/// slices (R7 to R9) and answer `501` before anything is kept.
pub async fn command(State(app): State<AppState>, Extension(c): Extension<Caller>, Extension(by): Extension<Who>, body: axum::body::Bytes) -> Response {
    let Some(v) = object(&body) else { return invalid("The body must be a JSON object.") };
    match v.get("kind").and_then(Value::as_str) {
        Some("card.decide") => {}
        Some("draft.save" | "message.send" | "read.advance" | "bots.arrange") => {
            return no_store((StatusCode::NOT_IMPLEMENTED, Json(json!({ "error": "This Server doesn't serve this yet." }))).into_response());
        }
        _ => return invalid("Unknown command kind."),
    }
    let (scope, holder) = match Device::of(&app, &c).and_then(|d| d.reviewer(&c)) {
        Ok(x) => x,
        Err(r) => return r.response(),
    };
    decide(&app, &scope, &holder, &by, &v).await
}

/// One `card.decide`: the first valid decision on the card wins, in one transaction with
/// the Approval's row, the audit event, `card.closed` and the receipt.
async fn decide(app: &AppState, scope: &Scope, holder: &str, by: &Who, v: &Value) -> Response {
    const KEYS: [&str; 8] = ["protocolVersion", "commandId", "kind", "cardId", "rev", "digest", "optionId", "challenge"];
    let Some([version, _, _, card_id, rev, digest, option_id, challenge]) = fields(v, &KEYS).and_then(|f| <[&str; 8]>::try_from(f).ok()) else {
        return invalid("card.decide is {protocolVersion, commandId, kind, cardId, rev, digest, optionId, challenge}.");
    };
    if version != app.protocol.version().to_string() || !is_id(card_id) || !is_counter(rev) || !is_digest(digest) || !is_id(option_id) || !is_token(challenge) {
        return invalid("card.decide's fields don't match the contract.");
    }
    let at = db::now();
    let decision_id = new_decision_id();
    let command_id = v["commandId"].as_str().unwrap_or_default().to_string();
    // What the audit event needs is read before the write lock; the transaction checks it
    // again, so a stale read only ever refuses.
    let seen = app.db.with_conn(|c| card(c, scope, card_id)).ok().flatten();
    let approval = seen.as_ref().and_then(|k| app.db.approval(&k.approval_id));
    let effect = seen.as_ref().and_then(|k| k.option(option_id)).and_then(|o| o["effect"].as_str()).map(str::to_string);
    let row = match (&approval, status_for(effect.as_deref())) {
        (Some(a), Some(s)) => {
            let extra = json!({ "cardId": card_id, "decisionId": decision_id, "commandId": command_id, "via": "protocol_v1" });
            Some(app.db.audit_row(&approval_event(by, a, s, None, None, (s == "approved").then_some("once"), extra), at))
        }
        _ => None,
    };
    let mut orphaned = None;
    let answer = app.db.with_conn(|c| {
        log::submit(c, scope, v, at, |ctx| {
            let target = |m: &str| Abort::Refuse { status: 422, body: json!({ "code": "invalid_target", "error": m }) };
            let Some(mut card) = card(ctx.conn, scope, card_id)? else { return Err(target("No such card.")) };
            if !card.open {
                return Ok(Decision::Reject(already_resolved(&card)));
            }
            if card.rev.to_string() != rev || card.digest != digest {
                return Ok(Decision::Reject(stale_review(&card)));
            }
            let Some(option) = card.option(option_id) else { return Err(target("No such option on this card.")) };
            let status = match option["effect"].as_str() {
                Some("approve") => "approved",
                Some("deny") => "denied",
                _ => return Err(target("This option can't be chosen here.")),
            };
            let used = ctx.conn.execute(
                "UPDATE protocol_challenges SET used_at = ?1 WHERE hash = ?2 AND server_id = ?3 AND account_id = ?4 AND card_id = ?5 AND rev = ?6 AND digest = ?7 AND holder = ?8 AND expires_at > ?1 AND used_at IS NULL",
                params![at, hash(challenge), scope.server_id, scope.account_id, card.id, card.rev as i64, card.digest, holder],
            )?;
            if used != 1 {
                return Ok(Decision::Reject(challenge_invalid()));
            }
            let scope_once = (status == "approved").then_some("once");
            if !app.db.close_approval_in(ctx.conn, &card.approval_id, status, "user", None, scope_once, None, at)? {
                orphaned = Some(card.clone());
                return Err(target("This card no longer has a decision to make."));
            }
            let Some(row) = row.as_ref().filter(|_| Some(status) == status_for(effect.as_deref())) else {
                return Err(Abort::Failed("the card changed between its read and the decision".into()));
            };
            Db::record_in(ctx.conn, row)?;
            let closed = card.close(ctx.conn, resolution(status, Some(option_id), &decision_id, at, "account"))?;
            Ok(Decision::Commit {
                appends: vec![Append { scope: scope.clone(), changes: vec![closed] }],
                entity: Some(EntityRef { kind: "card".into(), id: card.id.clone(), rev: card.rev }),
                decision_id: Some(decision_id.clone()),
            })
        })
    });
    if let Some(card) = orphaned {
        orphan(app, &card);
    }
    let answer = match answer {
        Ok(a) => a,
        Err(e) => return failed(e),
    };
    if answer.status == 200 && !answer.committed.is_empty() {
        if let Some(row) = &row {
            row.counted(&app.db);
        }
        if let Some(a) = seen.and_then(|k| app.db.approval(&k.approval_id)) {
            app.approval_closed(&a);
        }
    }
    let status = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    no_store((status, Json(answer.body)).into_response())
}

fn status_for(effect: Option<&str>) -> Option<&'static str> {
    match effect {
        Some("approve") => Some("approved"),
        Some("deny") => Some("denied"),
        _ => None,
    }
}

/// `GET /api/v1/commands/{commandId}`: the stored receipt, for the Account that sent it only.
pub async fn lookup(State(app): State<AppState>, Extension(c): Extension<Caller>, Path(command_id): Path<String>) -> Response {
    let device = match Device::of(&app, &c) {
        Ok(d) => d,
        Err(r) => return r.response(),
    };
    match app.db.with_conn(|conn| log::lookup(conn, &device.scope, &command_id)) {
        Ok(Some(receipt)) => no_store(Json(receipt).into_response()),
        Ok(None) => error(StatusCode::NOT_FOUND, "not_found", "No such command."),
        Err(e) => failed(e),
    }
}

/// Whether a legacy request speaks protocol v1: a Window Client decides only with
/// `card.decide`, so its challenge, revision, digest and session checks can't be skipped.
pub fn speaks_v1(headers: &axum::http::HeaderMap) -> bool {
    Claim::of(headers) != Claim::Missing
}

#[cfg(test)]
mod tests;
