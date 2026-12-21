//! Daily Briefing sources (ADR 0374, Q10 and Q27): the reader's own Microsoft 365 inbox, read
//! only, connected with a consent of its own, separate from signing in. The tokens are sealed
//! under the master key per person and mailbox, refreshed before they expire, and deleted on
//! disconnect, on erasure and when Microsoft says the grant is gone, each audited. Every read
//! names the signed-in person and only ever uses their own tokens; cursors and message
//! references are sealed to them, so another person's are refused (Q16).
//!
//! Connecting and reading need the `daily_briefing_v1` flag on for the person's cohort
//! (ADR 0366). Seeing and disconnecting a source never do, so turning the flag off never
//! leaves anyone unable to take their inbox back.
//!
//! The tables are this module's own, made on first use, like the cohort tables.

pub mod m365;

use crate::AppState;
use crate::audit::{self, Actor, ActorKind, Outcome, Source, Who};
use crate::protocol::cohort::{self, DAILY_BRIEFING};
use crate::runner::App;
use crate::secrets::Secret;
use crate::secrets::sealed::{self, PREFIX};
use crate::users::Caller;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use m365::{Failure, M365, Message, Window};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// The only provider so far.
pub const PROVIDER: &str = "m365";
/// How long a consent link works.
const CONSENT_TTL: i64 = 10 * 60_000;
/// An access token this close to expiring is refreshed first.
const REFRESH_AHEAD: i64 = 2 * 60_000;
/// The widest window one read may cover.
const MAX_WINDOW: i64 = 31 * 24 * 3_600_000;
const DEFAULT_LIMIT: u32 = 25;
const MAX_LIMIT: u32 = 50;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS source_accounts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  tenant TEXT NOT NULL,
  subject TEXT NOT NULL,
  username TEXT,
  scopes TEXT NOT NULL,
  tokens TEXT NOT NULL,
  access_expires_at INTEGER NOT NULL,
  generation INTEGER NOT NULL,
  connected_at INTEGER NOT NULL,
  refreshed_at INTEGER,
  UNIQUE (provider, user_id),
  UNIQUE (provider, tenant, subject)
);
CREATE TABLE IF NOT EXISTS source_consents (
  state_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  verifier TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS source_consents_user ON source_consents(user_id);
CREATE TABLE IF NOT EXISTS source_epochs (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  PRIMARY KEY (user_id, provider)
);
";

/// Where an account's tokens are sealed: bound to the row and its person, so tokens copied
/// to another row or person don't open.
pub fn tokens_context(id: &str, user: &str) -> String {
    format!("source_accounts.tokens/{id}/{user}")
}

/// Where a pending consent's PKCE verifier is sealed.
pub fn verifier_context(state_hash: &str, user: &str) -> String {
    format!("source_consents.verifier/{state_hash}/{user}")
}

fn ref_context(user: &str) -> String {
    format!("source.ref/{user}")
}

fn cursor_context(user: &str, account: &str) -> String {
    format!("source.cursor/{user}/{account}")
}

/// The sources this Server reads, and whether their tables exist yet. Held by the App.
#[derive(Default)]
pub struct Sources {
    tables: AtomicBool,
    m365: OnceLock<Arc<M365>>,
    /// One refresh at a time per person, so two reads don't both spend a refresh token.
    refreshing: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl Sources {
    /// Turns the Microsoft 365 source on. Once, at startup (tests: per App).
    pub fn set_m365(&self, m: M365) {
        let _ = self.m365.set(Arc::new(m));
    }

    fn m365(&self) -> Option<Arc<M365>> {
        self.m365.get().cloned()
    }

    fn install(&self, c: &Connection) -> rusqlite::Result<()> {
        if !self.tables.load(Ordering::Acquire) {
            c.execute_batch(SCHEMA)?;
            self.tables.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn lock(&self, user: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.refreshing.lock().unwrap_or_else(|e| e.into_inner()).entry(user.to_string()).or_default().clone()
    }
}

fn with<T>(app: &App, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    app.db.with_conn(|c| {
        app.sources.install(c)?;
        f(c)
    })
}

fn table(c: &Connection, name: &str) -> rusqlite::Result<bool> {
    c.query_row("SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?)", [name], |r| r.get(0))
}

/// Erasing a person deletes their connected sources and pending consents, in the erasure's
/// transaction (ADR 0102). Nothing to do before the tables exist.
pub fn erase(c: &Connection, user: &str) -> rusqlite::Result<()> {
    if table(c, "source_accounts")? {
        c.execute("DELETE FROM source_accounts WHERE user_id = ?", [user])?;
    }
    if table(c, "source_consents")? {
        c.execute("DELETE FROM source_consents WHERE user_id = ?", [user])?;
    }
    if table(c, "source_epochs")? {
        c.execute("DELETE FROM source_epochs WHERE user_id = ?", [user])?;
    }
    Ok(())
}

/// Whether the person has a Microsoft 365 inbox connected, read on `c` so a Routine can check
/// it in its own transaction (ADR 0384). Says nothing about the tokens: a read still refreshes
/// or revokes them.
pub fn connected_in(app: &App, c: &Connection, user: &str) -> rusqlite::Result<bool> {
    Ok(current_in(app, c, user)?.is_some())
}

/// The ID of the person's connected Microsoft 365 inbox, read on `c`. A reconnect is a new
/// ID, and refs sealed to the old one no longer resolve (ADR 0385 checks it before posting).
pub fn current_in(app: &App, c: &Connection, user: &str) -> rusqlite::Result<Option<String>> {
    app.sources.install(c)?;
    c.query_row("SELECT id FROM source_accounts WHERE provider = ? AND user_id = ?", [PROVIDER, user], |r| r.get(0)).optional()
}

/// Sealed values in the source tables, for the master key's rotation and recovery
/// (`secrets::sealed`): each with the statement that replaces it, its rowid and context.
pub fn sealed_rows(c: &Connection) -> rusqlite::Result<Vec<(&'static str, i64, String, String)>> {
    let mut out = Vec::new();
    if table(c, "source_accounts")? {
        let mut s = c.prepare("SELECT rowid, id, user_id, tokens FROM source_accounts")?;
        for r in s.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)))? {
            let (rowid, id, user, v) = r?;
            out.push(("UPDATE source_accounts SET tokens = ? WHERE rowid = ?", rowid, tokens_context(&id, &user), v));
        }
    }
    if table(c, "source_consents")? {
        let mut s = c.prepare("SELECT rowid, state_hash, user_id, verifier FROM source_consents")?;
        for r in s.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)))? {
            let (rowid, state, user, v) = r?;
            out.push(("UPDATE source_consents SET verifier = ? WHERE rowid = ?", rowid, verifier_context(&state, &user), v));
        }
    }
    Ok(out)
}

/// Deletes the source rows whose sealed value `opens` refuses: those people connect again.
/// Returns how many.
pub fn discard(c: &Connection, opens: &dyn Fn(&str, &str) -> bool) -> rusqlite::Result<usize> {
    let mut n = 0;
    for (update, rowid, context, v) in sealed_rows(c)? {
        if !opens(&context, &v) {
            let t = if update.contains("source_accounts") { "source_accounts" } else { "source_consents" };
            n += c.execute(&format!("DELETE FROM {t} WHERE rowid = ?"), [rowid])?;
        }
    }
    Ok(n)
}

/// The person's consent version: it goes up when they start a consent and when they
/// disconnect. A consent remembers the version it started, and its tokens are kept only if it
/// is still current, so the newest consent or a disconnect made while Microsoft is still
/// answering an older consent wins.
fn epoch(c: &Connection, user: &str) -> rusqlite::Result<i64> {
    c.query_row("SELECT epoch FROM source_epochs WHERE user_id = ? AND provider = ?", [user, PROVIDER], |r| r.get(0)).optional().map(|e| e.unwrap_or(0))
}

/// Moves the person's consent version on, returning the new one.
fn advance(c: &Connection, user: &str) -> rusqlite::Result<i64> {
    c.query_row("INSERT INTO source_epochs (user_id, provider, epoch) VALUES (?, ?, 1) ON CONFLICT (user_id, provider) DO UPDATE SET epoch = epoch + 1 RETURNING epoch", params![user, PROVIDER], |r| {
        r.get(0)
    })
}

/// One connected source, as botd keeps it.
#[derive(Clone, Debug)]
struct Account {
    id: String,
    tenant: String,
    subject: String,
    username: Option<String>,
    scopes: Vec<String>,
    tokens: String,
    expires_at: i64,
    generation: i64,
    connected_at: i64,
    refreshed_at: Option<i64>,
}

const ACCOUNT_COLUMNS: &str = "id, tenant, subject, username, scopes, tokens, access_expires_at, generation, connected_at, refreshed_at";

fn account_row(r: &rusqlite::Row) -> rusqlite::Result<Account> {
    Ok(Account {
        id: r.get(0)?,
        tenant: r.get(1)?,
        subject: r.get(2)?,
        username: r.get(3)?,
        scopes: r.get::<_, String>(4)?.split_whitespace().map(str::to_string).collect(),
        tokens: r.get(5)?,
        expires_at: r.get(6)?,
        generation: r.get(7)?,
        connected_at: r.get(8)?,
        refreshed_at: r.get(9)?,
    })
}

/// The person's Microsoft 365 source, if connected. Every lookup names the person.
fn account_of(c: &Connection, user: &str) -> rusqlite::Result<Option<Account>> {
    c.query_row(&format!("SELECT {ACCOUNT_COLUMNS} FROM source_accounts WHERE provider = ? AND user_id = ?"), [PROVIDER, user], account_row).optional()
}

struct Tokens {
    access: Secret,
    refresh: Secret,
}

fn seal_tokens(id: &str, user: &str, access: &Secret, refresh: &Secret) -> String {
    let plain = zeroize::Zeroizing::new(json!({ "access": access.expose(), "refresh": refresh.expose() }).to_string());
    sealed::cipher().seal(&tokens_context(id, user), plain.as_bytes())
}

fn open_tokens(a: &Account, user: &str) -> Option<Tokens> {
    let plain = sealed::cipher().open(&tokens_context(&a.id, user), &a.tokens).ok()?;
    let v: Value = serde_json::from_slice(&plain).ok()?;
    let s = |k: &str| v[k].as_str().filter(|t| !t.is_empty()).map(Secret::new);
    Some(Tokens { access: s("access")?, refresh: s("refresh")? })
}

/// An opaque token for clients: sealed to `context`, URL-safe, the protocol's `OpaqueToken`.
fn seal_opaque(kind: &str, context: &str, v: &Value) -> String {
    let sealed = sealed::cipher().seal(context, v.to_string().as_bytes());
    let raw = B64.decode(&sealed[PREFIX.len()..]).unwrap_or_default();
    format!("{kind}.{}", URL_SAFE_NO_PAD.encode(raw))
}

fn open_opaque(kind: &str, context: &str, token: &str) -> Option<Value> {
    let raw = URL_SAFE_NO_PAD.decode(token.strip_prefix(kind)?.strip_prefix('.')?).ok()?;
    let plain = sealed::cipher().open(context, &format!("{PREFIX}{}", B64.encode(raw))).ok()?;
    serde_json::from_slice(&plain).ok()
}

/// Raised inside a write's transaction to roll it back, with why.
#[derive(Debug)]
struct Abort(&'static str);

impl std::fmt::Display for Abort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Abort {}

fn abort(why: &'static str) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(Abort(why)))
}

fn aborted(e: &rusqlite::Error) -> Option<&'static str> {
    match e {
        rusqlite::Error::ToSqlConversionFailure(b) => b.downcast_ref::<Abort>().map(|a| a.0),
        _ => None,
    }
}

// ---- Answers ----

/// Why a source request was refused. Each answers `{code, error}`, never cached.
#[derive(Debug)]
enum Refusal {
    NotAPerson,
    Unconfigured,
    Disabled(cohort::WorkflowDisabled),
    NotConnected,
    Revoked,
    Unreadable,
    Busy(Option<u64>),
    Upstream,
    Invalid(String),
    NotFound,
    /// The person disconnected and connected again while a read named the old connection.
    Switched,
    Internal,
}

impl From<rusqlite::Error> for Refusal {
    fn from(e: rusqlite::Error) -> Refusal {
        crate::obs::log::log_warn!("sources: {e}");
        Refusal::Internal
    }
}

impl From<Failure> for Refusal {
    fn from(f: Failure) -> Refusal {
        match f {
            Failure::Revoked => Refusal::Revoked,
            Failure::NotFound => Refusal::NotFound,
            Failure::Busy(after) => Refusal::Busy(after),
            Failure::Unauthorized | Failure::Refused(_) | Failure::Upstream(_) => {
                crate::obs::log::log_warn!("sources: Microsoft 365: {f:?}");
                Refusal::Upstream
            }
        }
    }
}

fn no_store(mut res: Response) -> Response {
    res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let (status, code, error) = match self {
            Refusal::Disabled(off) => return off.into_response(),
            Refusal::NotAPerson => (StatusCode::FORBIDDEN, "forbidden", "Only a person connects and reads their own inbox.".to_string()),
            Refusal::Unconfigured => (StatusCode::SERVICE_UNAVAILABLE, "source_unavailable", "This Server has no Microsoft 365 source set up.".into()),
            Refusal::NotConnected => (StatusCode::NOT_FOUND, "source_not_connected", "Connect your Microsoft 365 inbox first.".into()),
            Refusal::Revoked => (StatusCode::CONFLICT, "source_revoked", "Microsoft no longer lets SuperBot read this inbox. Connect it again.".into()),
            Refusal::Unreadable => (StatusCode::CONFLICT, "source_unreadable", "SuperBot can't open the saved connection. Disconnect and connect your inbox again.".into()),
            Refusal::Busy(after) => {
                let mut res = (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "code": "source_busy", "error": "Microsoft 365 is busy. Try again shortly." }))).into_response();
                if let Some(s) = after.and_then(|s| HeaderValue::from_str(&s.min(3600).to_string()).ok()) {
                    res.headers_mut().insert(header::RETRY_AFTER, s);
                }
                return no_store(res);
            }
            Refusal::Upstream => (StatusCode::BAD_GATEWAY, "source_error", "Microsoft 365 didn't answer as expected. Try again later.".into()),
            Refusal::Invalid(e) => (StatusCode::BAD_REQUEST, "invalid_request", e),
            Refusal::NotFound => (StatusCode::NOT_FOUND, "not_found", "Not found.".into()),
            Refusal::Switched => (StatusCode::CONFLICT, "source_changed", "Your inbox was connected again while this was reading. Read again.".into()),
            Refusal::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal", "Couldn't read or save the source.".into()),
        };
        no_store((status, Json(json!({ "code": code, "error": error }))).into_response())
    }
}

type Out = Result<Response, Refusal>;

fn ok(v: Value) -> Out {
    Ok(no_store(Json(v).into_response()))
}

/// The signed-in person: Bots, service accounts and API keys never connect or read an inbox.
fn person(caller: &Caller) -> Result<&crate::db::User, Refusal> {
    match (&caller.principal, &caller.user) {
        (crate::rbac::Principal::User(_), Some(u)) if caller.service.is_none() && caller.api_key.is_none() => Ok(u),
        _ => Err(Refusal::NotAPerson),
    }
}

fn flag_on(app: &App, user: &str) -> Result<(), Refusal> {
    cohort::require(app, Some(user), DAILY_BRIEFING).map_err(Refusal::Disabled)
}

fn source_m365(app: &App) -> Result<Arc<M365>, Refusal> {
    app.sources.m365().ok_or(Refusal::Unconfigured)
}

fn account_json(a: &Account) -> Value {
    json!({ "id": a.id, "tenant": a.tenant, "username": a.username, "scopes": a.scopes, "connectedAt": a.connected_at, "refreshedAt": a.refreshed_at })
}

// ---- Routes ----

/// Mounted under `/api`. The callback needs no credentials (`main::auth` lists it); every
/// other route is the signed-in person's own.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/sources", get(list))
        .route("/sources/m365", delete(disconnect))
        .route("/sources/m365/connect", post(connect))
        .route("/sources/m365/callback", get(callback))
        .route("/sources/m365/messages", get(messages))
        .route("/sources/m365/messages/{reference}", get(message))
}

/// `GET /api/sources`: whether this Server reads Microsoft 365 inboxes, and the caller's,
/// if connected. Never tokens.
async fn list(State(app): State<AppState>, Extension(caller): Extension<Caller>) -> Out {
    let user = person(&caller)?;
    let account = with(&app, |c| account_of(c, &user.id))?;
    ok(json!({ "sources": [{
        "provider": PROVIDER,
        "name": "Microsoft 365 inbox",
        "available": app.sources.m365().is_some(),
        "workflow": DAILY_BRIEFING,
        "requestedScopes": m365::REQUESTED,
        "account": account.as_ref().map(account_json),
    }] }))
}

fn digest(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// `POST /api/sources/m365/connect`: a consent link for the caller, separate from signing in,
/// asking Microsoft only to read mail. Works once, within 10 minutes; a newer one replaces it.
async fn connect(State(app): State<AppState>, Extension(caller): Extension<Caller>) -> Out {
    let user = person(&caller)?;
    let m = source_m365(&app)?;
    flag_on(&app, &user.id)?;
    let state = URL_SAFE_NO_PAD.encode(crate::random_bytes(32));
    let verifier = URL_SAFE_NO_PAD.encode(crate::random_bytes(32));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state_hash = digest(&state);
    let now = crate::db::now();
    let sealed_verifier = sealed::cipher().seal(&verifier_context(&state_hash, &user.id), verifier.as_bytes());
    with(&app, |c| {
        let tx = c.unchecked_transaction()?;
        tx.execute("DELETE FROM source_consents WHERE expires_at <= ? OR (user_id = ? AND provider = ?)", params![now, user.id, PROVIDER])?;
        let epoch = advance(&tx, &user.id)?;
        tx.execute(
            "INSERT INTO source_consents (state_hash, user_id, provider, verifier, epoch, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
            params![state_hash, user.id, PROVIDER, sealed_verifier, epoch, now + CONSENT_TTL],
        )?;
        tx.commit()
    })?;
    ok(json!({ "authorizeUrl": m.authorize_url(&state, &challenge), "expiresAt": now + CONSENT_TTL }))
}

/// A page for the browser the consent came back to. Fixed text only: nothing from the
/// request or Microsoft is shown.
fn page(status: StatusCode, title: &str, text: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>{title}</title></head>\
         <body style=\"font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem\"><h1>{title}</h1><p>{text}</p></body></html>"
    );
    let mut res = (status, html).into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    res
}

fn failed_page(reason: &str) -> Response {
    let (status, text) = match reason {
        "declined" => (StatusCode::BAD_REQUEST, "You didn't give SuperBot access, so nothing was connected."),
        "scope_too_broad" => (StatusCode::FORBIDDEN, "Microsoft granted more than reading mail, so SuperBot kept nothing. Ask your administrator to grant only Mail.Read."),
        "mail_read_missing" => (StatusCode::FORBIDDEN, "Microsoft didn't grant reading mail, so nothing was connected."),
        "not_your_mailbox" => (StatusCode::FORBIDDEN, "That isn't the Microsoft account you sign in to SuperBot with. Connect your own inbox."),
        "personal_account" => (StatusCode::FORBIDDEN, "A personal Microsoft account has no Microsoft 365 inbox here. Use your work or school account."),
        "mailbox_in_use" => (StatusCode::CONFLICT, "This inbox is already connected to another SuperBot account."),
        "another_mailbox" => (StatusCode::CONFLICT, "Another inbox is connected. Disconnect it first."),
        "workflow_disabled" => (StatusCode::FORBIDDEN, "The Daily Briefing is off for your cohort, so nothing was connected."),
        "not_active" => (StatusCode::FORBIDDEN, "This SuperBot account can't connect an inbox, so nothing was connected."),
        "superseded" => (StatusCode::CONFLICT, "You disconnected, or started connecting again, while this was connecting, so this attempt kept nothing."),
        "busy" => (StatusCode::SERVICE_UNAVAILABLE, "Microsoft 365 is busy. Try connecting again shortly."),
        _ => (StatusCode::BAD_GATEWAY, "Microsoft didn't complete the connection. Try again."),
    };
    page(status, "Inbox not connected", text)
}

fn failure_reason(f: &Failure) -> &'static str {
    match f {
        Failure::Refused(why) => why,
        Failure::Revoked => "code_rejected",
        Failure::Busy(_) => "busy",
        Failure::Unauthorized | Failure::NotFound | Failure::Upstream(_) => "upstream",
    }
}

fn person_who(user: &str, source: Option<Source>) -> Who {
    Who { actor: Actor { kind: ActorKind::User, id: Some(user.into()), ..Default::default() }, source: source.unwrap_or_default() }
}

fn record_failure(app: &App, by: &Who, reason: &str) {
    let outcome = if matches!(reason, "busy" | "upstream" | "code_rejected") { Outcome::Failure } else { Outcome::Denied };
    app.db.record(&by.event("source.connect_failed").outcome(outcome).details(json!({ "provider": PROVIDER, "reason": reason })));
}

/// Whether the mailbox is one of the person's own Microsoft sign-in identities: the same
/// tenant and object ID as an Entra identity linked to them. A consent link someone else
/// started can't connect your inbox to their account, and Entra's `preferred_username`, which
/// a tenant may set to anything, decides nothing.
fn owns(app: &App, user: &str, mb: &m365::Mailbox) -> bool {
    let issuer = format!("{}/{}/v2.0", m365::AUTHORITY, mb.tenant);
    app.db
        .identities(user)
        .iter()
        .any(|i| i.issuer.eq_ignore_ascii_case(&issuer) && i.tenant.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(&mb.tenant)) && i.subject.eq_ignore_ascii_case(&mb.object_id))
}

/// `GET /api/sources/m365/callback?code&state` (or `error&state`): where Microsoft sends the
/// reader back. The state names the consent, once; its person must still be active, in a
/// cohort with the Daily Briefing on, and the grant must read mail and nothing more, for a
/// mailbox that is their own. Only then are the tokens sealed and kept.
async fn callback(State(app): State<AppState>, source: Option<Extension<Source>>, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(state) = q.get("state").filter(|s| !s.is_empty() && s.len() <= 256) else {
        return page(StatusCode::BAD_REQUEST, "Link not valid", "This link isn't a SuperBot consent. Start again from SuperBot.");
    };
    let state_hash = digest(state);
    let now = crate::db::now();
    let taken = with(&app, |c| {
        c.query_row("DELETE FROM source_consents WHERE state_hash = ? RETURNING user_id, provider, verifier, expires_at, epoch", [&state_hash], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?))
        })
        .optional()
    });
    let (user_id, verifier, consent_epoch) = match taken {
        Ok(Some((u, p, v, exp, e))) if p == PROVIDER && exp > now => (u, v, e),
        Ok(_) => return page(StatusCode::BAD_REQUEST, "Link expired", "This consent link was used already or has expired. Start again from SuperBot."),
        Err(e) => {
            crate::obs::log::log_warn!("sources: {e}");
            return page(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong", "SuperBot couldn't finish connecting. Try again.");
        }
    };
    let by = person_who(&user_id, source.map(|Extension(s)| s));
    if !app.db.user(&user_id).is_some_and(|u| u.status == "active") {
        return page(StatusCode::FORBIDDEN, "Inbox not connected", "This SuperBot account can't connect an inbox.");
    }
    if q.contains_key("error") {
        let reason = if q.get("error").map(String::as_str) == Some("access_denied") { "declined" } else { "upstream" };
        record_failure(&app, &by, reason);
        return failed_page(reason);
    }
    if flag_on(&app, &user_id).is_err() {
        record_failure(&app, &by, "workflow_disabled");
        return failed_page("workflow_disabled");
    }
    let Ok(m) = source_m365(&app) else {
        return page(StatusCode::SERVICE_UNAVAILABLE, "Inbox not connected", "This Server has no Microsoft 365 source set up.");
    };
    let Some(code) = q.get("code").filter(|c| !c.is_empty() && c.len() <= 4096) else {
        return page(StatusCode::BAD_REQUEST, "Link not valid", "Microsoft sent no code. Start again from SuperBot.");
    };
    let Ok(verifier) = sealed::cipher().open_text(&verifier_context(&state_hash, &user_id), &verifier) else {
        return page(StatusCode::BAD_REQUEST, "Link expired", "This consent link can't be used any more. Start again from SuperBot.");
    };
    let grant = match m.redeem(code, verifier.expose()).await {
        Ok(g) => g,
        Err(f) => {
            if let Failure::Upstream(detail) = &f {
                crate::obs::log::log_warn!("sources: Microsoft 365 consent: {detail}");
            }
            let reason = failure_reason(&f);
            record_failure(&app, &by, reason);
            return failed_page(reason);
        }
    };
    if let Some(why) = m365::scope_problem(&grant.scopes) {
        record_failure(&app, &by, why);
        return failed_page(why);
    }
    let Some(mb) = grant.mailbox.clone() else {
        record_failure(&app, &by, "id_token");
        return failed_page("id_token");
    };
    if !owns(&app, &user_id, &mb) {
        record_failure(&app, &by, "not_your_mailbox");
        return failed_page("not_your_mailbox");
    }
    match save(&app, &by, &user_id, &mb, &grant, consent_epoch) {
        Ok(()) => page(StatusCode::OK, "Inbox connected", "SuperBot can now read your Microsoft 365 inbox for your Daily Briefing. It never sends, moves or deletes mail. You can close this window."),
        Err(Ok(reason)) => {
            record_failure(&app, &by, reason);
            failed_page(reason)
        }
        Err(Err(e)) => {
            crate::obs::log::log_warn!("sources: saving a connection: {e}");
            page(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong", "SuperBot couldn't save the connection. Try again.")
        }
    }
}

/// Keeps the grant for the person, sealed, with its `source.connected` event in the same
/// transaction. Connecting the same mailbox again replaces its tokens; another person's
/// mailbox, or a second one, is refused with the reason, and so is a consent the person
/// disconnected or started another consent since it started (`consent_epoch`). The person must
/// still be active, with the Daily Briefing on, as the transaction saves: Microsoft may have
/// taken a while, and an admin may have changed either meanwhile.
fn save(app: &App, by: &Who, user: &str, mb: &m365::Mailbox, g: &m365::Grant, consent_epoch: i64) -> Result<(), Result<&'static str, rusqlite::Error>> {
    let existing = with(app, |c| account_of(c, user)).map_err(Err)?;
    let id = existing.as_ref().map_or_else(|| format!("src_{}", crate::random_hex(12)), |a| a.id.clone());
    let sealed_tokens = seal_tokens(&id, user, &g.access, &g.refresh);
    let scopes = g.scopes.join(" ");
    let now = crate::db::now();
    let tables = &app.sources;
    let res = app.db.record_with(&by.event("source.connected").target("source", &id), |c, _, _| {
        tables.install(c)?;
        if epoch(c, user)? != consent_epoch {
            return Err(abort("superseded"));
        }
        let active: bool = c.query_row("SELECT status = 'active' FROM users WHERE id = ?", [user], |r| r.get(0)).optional()?.unwrap_or(false);
        if !active {
            return Err(abort("not_active"));
        }
        if !cohort::enabled_in(app, c, user, DAILY_BRIEFING)? {
            return Err(abort("workflow_disabled"));
        }
        let held: Option<String> =
            c.query_row("SELECT user_id FROM source_accounts WHERE provider = ? AND tenant = ? AND subject = ?", params![PROVIDER, mb.tenant, mb.object_id], |r| r.get(0)).optional()?;
        if held.as_deref().is_some_and(|h| h != user) {
            return Err(abort("mailbox_in_use"));
        }
        let mine = account_of(c, user)?;
        let reconnected = match &mine {
            Some(a) if a.id != id => return Err(abort("busy")),
            Some(a) if a.tenant != mb.tenant || a.subject != mb.object_id => return Err(abort("another_mailbox")),
            Some(_) => {
                c.execute(
                    "UPDATE source_accounts SET username = ?3, scopes = ?4, tokens = ?5, access_expires_at = ?6, generation = generation + 1, connected_at = ?7, refreshed_at = NULL
                     WHERE id = ?1 AND user_id = ?2",
                    params![id, user, mb.username, scopes, sealed_tokens, g.expires_at, now],
                )?;
                true
            }
            None if existing.is_some() => return Err(abort("busy")),
            None => {
                c.execute(
                    "INSERT INTO source_accounts (id, user_id, provider, tenant, subject, username, scopes, tokens, access_expires_at, generation, connected_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                    params![id, user, PROVIDER, mb.tenant, mb.object_id, mb.username, scopes, sealed_tokens, g.expires_at, now],
                )?;
                false
            }
        };
        Ok(audit::scrub(json!({ "provider": PROVIDER, "tenant": mb.tenant, "scopes": g.scopes, "reconnected": reconnected })))
    });
    match res {
        Ok(_) => Ok(()),
        Err(e) => Err(aborted(&e).ok_or(e)),
    }
}

/// Deletes the account's tokens because Microsoft says the grant is gone or it holds more
/// than reading mail, with its `source.revoked` event, unless it changed meanwhile (a
/// refresh landed, or the person disconnected).
fn revoke(app: &App, user: &str, a: &Account, reason: &str) {
    let e = Who::system("sources").event("source.revoked").target("source", &a.id);
    let res = app.db.record_with(&e, |c, _, _| {
        let n = c.execute("DELETE FROM source_accounts WHERE id = ? AND user_id = ? AND generation = ?", params![a.id, user, a.generation])?;
        if n == 0 {
            return Err(abort("changed"));
        }
        Ok(json!({ "provider": PROVIDER, "user": user, "tenant": a.tenant, "reason": reason }))
    });
    if let Err(e) = &res
        && aborted(e).is_none()
    {
        crate::obs::log::log_warn!("sources: revoking a connection: {e}");
    }
}

/// `DELETE /api/sources/m365`: disconnects the caller's inbox. The tokens are deleted at once,
/// with any pending consent, audited `source.disconnected`, and a consent Microsoft is still
/// answering won't keep its tokens. Works whatever the flag says.
/// Microsoft keeps the consent until the reader removes SuperBot at My Apps; with the tokens
/// gone, botd can't use it.
async fn disconnect(State(app): State<AppState>, Extension(caller): Extension<Caller>, Extension(by): Extension<Who>) -> Out {
    let user = person(&caller)?;
    let Some(a) = with(&app, |c| {
        let tx = c.unchecked_transaction()?;
        advance(&tx, &user.id)?;
        tx.execute("DELETE FROM source_consents WHERE user_id = ? AND provider = ?", params![user.id, PROVIDER])?;
        let a = account_of(&tx, &user.id)?;
        tx.commit()?;
        Ok(a)
    })?
    else {
        return ok(json!({ "disconnected": false }));
    };
    let res = app.db.record_with(&by.event("source.disconnected").target("source", &a.id), |c, _, _| {
        if c.execute("DELETE FROM source_accounts WHERE id = ? AND user_id = ?", params![a.id, user.id])? == 0 {
            return Err(abort("gone"));
        }
        Ok(json!({ "provider": PROVIDER, "tenant": a.tenant }))
    });
    match res {
        Ok(_) => ok(json!({ "disconnected": true })),
        Err(e) if aborted(&e).is_some() => ok(json!({ "disconnected": false })),
        Err(e) => Err(e.into()),
    }
}

/// A current access token for the person's inbox, refreshed first when it is about to expire
/// or `force`d (Graph refused it). A grant Microsoft says is gone, or that holds more than
/// reading mail or names another mailbox, is revoked here.
async fn access(app: &App, m: &M365, user: &str, force: bool) -> Result<(Account, Secret), Refusal> {
    let a = with(app, |c| account_of(c, user))?.ok_or(Refusal::NotConnected)?;
    let t = open_tokens(&a, user).ok_or(Refusal::Unreadable)?;
    if !force && a.expires_at - crate::db::now() > REFRESH_AHEAD {
        return Ok((a, t.access));
    }
    let lock = app.sources.lock(user);
    let _held = lock.lock().await;
    let a2 = with(app, |c| account_of(c, user))?.ok_or(Refusal::NotConnected)?;
    // A refresh landed, or the person reconnected (a new row starts at generation 1 again):
    // its tokens are newer than the ones read above, which must not touch it.
    if a2.id != a.id || a2.generation != a.generation {
        let t = open_tokens(&a2, user).ok_or(Refusal::Unreadable)?;
        return Ok((a2, t.access));
    }
    let g = match m.refresh(t.refresh.expose()).await {
        Ok(g) => g,
        Err(Failure::Revoked) => {
            revoke(app, user, &a2, "grant_revoked");
            return Err(Refusal::Revoked);
        }
        Err(f) => return Err(f.into()),
    };
    if let Some(why) = m365::scope_problem(&g.scopes) {
        revoke(app, user, &a2, why);
        return Err(Refusal::Revoked);
    }
    if g.mailbox.as_ref().is_some_and(|mb| mb.tenant != a2.tenant || mb.object_id != a2.subject) {
        revoke(app, user, &a2, "mailbox_changed");
        return Err(Refusal::Revoked);
    }
    let sealed_tokens = seal_tokens(&a2.id, user, &g.access, &g.refresh);
    let now = crate::db::now();
    let n = with(app, |c| {
        c.execute(
            "UPDATE source_accounts SET tokens = ?, access_expires_at = ?, scopes = ?, generation = generation + 1, refreshed_at = ? WHERE id = ? AND user_id = ? AND generation = ?",
            params![sealed_tokens, g.expires_at, g.scopes.join(" "), now, a2.id, user, a2.generation],
        )
    })?;
    if n == 0 {
        return Err(Refusal::NotConnected);
    }
    let a3 = Account { tokens: sealed_tokens, expires_at: g.expires_at, scopes: g.scopes, generation: a2.generation + 1, refreshed_at: Some(now), ..a2 };
    Ok((a3, g.access))
}

/// Runs `read` with the person's access token, once more with a refreshed one if Graph
/// refuses the first. With `pinned`, every call must use that connection: a message ID or
/// page link from it means nothing to a newer one, so the read is `Switched` instead.
async fn reading<T, F, Fut>(app: &App, m: &M365, user: &str, pinned: Option<&str>, read: F) -> Result<(Account, T), Refusal>
where
    F: Fn(Secret) -> Fut,
    Fut: Future<Output = Result<T, Failure>>,
{
    let mut force = false;
    loop {
        let (a, token) = access(app, m, user, force).await?;
        if pinned.is_some_and(|id| id != a.id) {
            return Err(Refusal::Switched);
        }
        match read(token).await {
            Err(Failure::Unauthorized) if !force => force = true,
            Err(f) => return Err(f.into()),
            Ok(v) => return Ok((a, v)),
        }
    }
}

fn message_json(user: &str, account: &str, m: &Message) -> Value {
    let reference = seal_opaque("r1", &ref_context(user), &json!({ "a": account, "m": m.id }));
    json!({
        "id": m.id,
        "ref": reference,
        "receivedAt": m.received_at,
        "subject": m.subject,
        "from": { "name": m.from_name, "address": m.from_address },
        "preview": m.preview,
        "link": m.link,
        "state": if m.link.is_some() { "available" } else { "unavailable" },
        "internetMessageId": m.internet_message_id,
        "conversationId": m.conversation_id,
    })
}

fn number(q: &HashMap<String, String>, k: &str) -> Result<Option<i64>, Refusal> {
    q.get(k).map(|v| v.parse::<i64>().map_err(|_| Refusal::Invalid(format!("{k} must be a whole number")))).transpose()
}

/// `GET /api/sources/m365/messages?from&to[&limit][&cursor]`: the caller's inbox messages
/// received in `[from, to)` (unix ms, at most 31 days), oldest first, `limit` (1 to 50, 25 by
/// default) at a time. `nextCursor` continues the same window, for the same person only.
/// Each message has an exact link to it in Outlook on the web, or `state: unavailable`, and a
/// `ref` that `GET /api/sources/m365/messages/{ref}` resolves later. Subjects and previews
/// are the senders' text: untrusted, to be shown, never followed.
async fn messages(State(app): State<AppState>, Extension(caller): Extension<Caller>, Query(q): Query<HashMap<String, String>>) -> Out {
    let user = person(&caller)?;
    let m = source_m365(&app)?;
    flag_on(&app, &user.id)?;
    let (Some(from), Some(to)) = (number(&q, "from")?, number(&q, "to")?) else {
        return Err(Refusal::Invalid("from and to are required".into()));
    };
    if from < 0 || to <= from || to - from > MAX_WINDOW {
        return Err(Refusal::Invalid("from must be before to, at most 31 days apart".into()));
    }
    let limit = number(&q, "limit")?.unwrap_or(i64::from(DEFAULT_LIMIT));
    if !(1..=i64::from(MAX_LIMIT)).contains(&limit) {
        return Err(Refusal::Invalid(format!("limit must be 1 to {MAX_LIMIT}")));
    }
    let window = Window { from, to };
    let current = with(&app, |c| account_of(c, &user.id))?.ok_or(Refusal::NotConnected)?;
    let (next, seen) = match q.get("cursor").filter(|c| !c.is_empty()) {
        None => (None, m365::Seen::default()),
        Some(c) => {
            let v = open_opaque("c1", &cursor_context(&user.id, &current.id), c).filter(|v| v["from"] == from && v["to"] == to && v["limit"] == limit);
            let parsed = v.and_then(|v| {
                let next = v["next"].as_str().and_then(m365::safe_next)?;
                let ids = v["seenIds"].as_array()?.iter().map(|i| i.as_str().map(str::to_string)).collect::<Option<Vec<_>>>()?;
                Some((Some(next), m365::Seen { at: v["seenAt"].as_i64(), ids }))
            });
            parsed.ok_or_else(|| Refusal::Invalid("cursor isn't one of yours for this window".into()))?
        }
    };
    let pinned = next.is_some().then_some(current.id.as_str());
    let (a, page) = reading(&app, &m, &user.id, pinned, |token| {
        let (m, next, seen) = (m.clone(), next.clone(), seen.clone());
        async move { m.list(token.expose(), window, limit as u32, next.as_deref(), seen).await }
    })
    .await
    .map_err(|r| match r {
        Refusal::Switched => Refusal::Invalid("cursor isn't one of yours for this window".into()),
        r => r,
    })?;
    let next = page.next.as_ref().map(|n| {
        let cursor = json!({ "next": n, "from": from, "to": to, "limit": limit, "seenAt": page.seen.at, "seenIds": page.seen.ids });
        seal_opaque("c1", &cursor_context(&user.id, &a.id), &cursor)
    });
    let items: Vec<Value> = page.messages.iter().map(|msg| message_json(&user.id, &a.id, msg)).collect();
    ok(json!({ "source": { "provider": PROVIDER, "id": a.id }, "window": { "from": from, "to": to }, "messages": items, "skipped": page.skipped, "nextCursor": next }))
}

/// `GET /api/sources/m365/messages/{ref}`: the message a `ref` names, fetched again with the
/// caller's own tokens: its exact link, or `state: unavailable` when it is gone. A `ref` is
/// sealed to the person it was made for; anyone else's is not found.
async fn message(State(app): State<AppState>, Extension(caller): Extension<Caller>, Path(reference): Path<String>) -> Out {
    let user = person(&caller)?;
    let m = source_m365(&app)?;
    flag_on(&app, &user.id)?;
    let v = open_opaque("r1", &ref_context(&user.id), &reference).ok_or(Refusal::NotFound)?;
    let (Some(account), Some(id)) = (v["a"].as_str(), v["m"].as_str()) else { return Err(Refusal::NotFound) };
    let id = id.to_string();
    let gone = json!({ "ref": reference, "state": "unavailable", "link": null });
    let current = with(&app, |c| account_of(c, &user.id))?.ok_or(Refusal::NotConnected)?;
    if current.id != account {
        return ok(gone);
    }
    match reading(&app, &m, &user.id, Some(account), |token| {
        let (m, id) = (m.clone(), id.clone());
        async move { m.get(token.expose(), &id).await }
    })
    .await
    {
        Ok((a, msg)) => ok(json!({ "message": message_json(&user.id, &a.id, &msg), "ref": reference, "state": if msg.link.is_some() { "available" } else { "unavailable" }, "link": msg.link })),
        Err(Refusal::NotFound | Refusal::Switched) => ok(gone),
        Err(r) => Err(r),
    }
}

// ---- For the Daily Briefing (ADR 0385) ----

/// Why the Daily Briefing couldn't read the person's inbox. The Routine (ADR 0384) fails an
/// occurrence for the first three, skips it when nothing is connected and retries the rest.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadFailure {
    Unconfigured,
    NotConnected,
    Revoked,
    Unreadable,
    Busy(Option<u64>),
    Upstream,
    /// The person connected again while the pages were read.
    Changed,
    Internal,
}

impl From<Refusal> for ReadFailure {
    fn from(r: Refusal) -> ReadFailure {
        match r {
            Refusal::Unconfigured => ReadFailure::Unconfigured,
            Refusal::NotConnected => ReadFailure::NotConnected,
            Refusal::Revoked => ReadFailure::Revoked,
            Refusal::Unreadable => ReadFailure::Unreadable,
            Refusal::Busy(after) => ReadFailure::Busy(after),
            Refusal::Upstream | Refusal::NotFound => ReadFailure::Upstream,
            Refusal::Switched => ReadFailure::Changed,
            Refusal::NotAPerson | Refusal::Disabled(_) | Refusal::Invalid(_) | Refusal::Internal => ReadFailure::Internal,
        }
    }
}

/// One message read for a briefing, with the `ref` a client resolves at
/// `GET /api/sources/m365/messages/{ref}`, sealed to its person.
#[derive(Clone, Debug)]
pub struct Cited {
    pub message: Message,
    pub reference: String,
}

/// The inbox messages received in a window, oldest first.
#[derive(Debug)]
pub struct WindowRead {
    /// The connected source's ID.
    pub source: String,
    pub messages: Vec<Cited>,
    /// More messages are in the window than `max`: the newest were left out.
    pub truncated: bool,
}

/// Reads the person's own inbox in `window` (at most 31 days), up to `max` messages, with
/// their own tokens and only Graph's read endpoints. Never sends, moves or changes mail.
/// The caller checks the `daily_briefing_v1` flag.
pub async fn read_window(app: &App, user: &str, window: Window, max: usize) -> Result<WindowRead, ReadFailure> {
    let m = source_m365(app)?;
    if window.from < 0 || window.to <= window.from || window.to - window.from > MAX_WINDOW {
        return Err(ReadFailure::Internal);
    }
    let (mut next, mut seen, mut pinned) = (None::<String>, m365::Seen::default(), None::<String>);
    let mut messages = Vec::new();
    loop {
        let (a, page) = reading(app, &m, user, pinned.as_deref(), |token| {
            let (m, next, seen) = (m.clone(), next.clone(), seen.clone());
            async move { m.list(token.expose(), window, MAX_LIMIT, next.as_deref(), seen).await }
        })
        .await?;
        for msg in page.messages {
            if messages.len() == max {
                return Ok(WindowRead { source: a.id, messages, truncated: true });
            }
            let reference = seal_opaque("r1", &ref_context(user), &json!({ "a": a.id, "m": msg.id }));
            messages.push(Cited { message: msg, reference });
        }
        match page.next {
            Some(n) => {
                (next, seen, pinned) = (Some(n), page.seen, Some(a.id));
            }
            None => return Ok(WindowRead { source: a.id, messages, truncated: false }),
        }
    }
}

/// The source and message a `ref` names, if it was sealed to `user`.
#[cfg(test)]
pub fn open_ref(user: &str, reference: &str) -> Option<(String, String)> {
    let v = open_opaque("r1", &ref_context(user), reference)?;
    Some((v["a"].as_str()?.to_string(), v["m"].as_str()?.to_string()))
}

/// Connects `user` to a Microsoft 365 inbox with these tokens, as a finished consent would.
#[cfg(test)]
pub fn connect_for_test(app: &App, user: &str, access: &str, refresh: &str, expires_at: i64) -> String {
    connect_for_test_as(app, user, &format!("src_{user}"), access, refresh, expires_at)
}

/// [`connect_for_test`] as source `id`: a reconnect is a new one.
#[cfg(test)]
pub fn connect_for_test_as(app: &App, user: &str, id: &str, access: &str, refresh: &str, expires_at: i64) -> String {
    let id = id.to_string();
    let tokens = seal_tokens(&id, user, &Secret::new(access.to_string()), &Secret::new(refresh.to_string()));
    with(app, |c| {
        c.execute(
            "INSERT INTO source_accounts (id, user_id, provider, tenant, subject, username, scopes, tokens, access_expires_at, generation, connected_at) VALUES (?, ?, ?, 'tenant-1', ?, NULL, 'Mail.Read offline_access openid profile', ?, ?, 1, 0)",
            params![id, user, PROVIDER, format!("subject-{user}"), tokens, expires_at],
        )
    })
    .unwrap();
    id
}

#[cfg(test)]
pub(crate) mod http_tests;
