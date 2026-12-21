//! Pilot workflow flags (ADR 0366, Q20): one server-side flag per core workflow and cohort,
//! off by default. `GET /api/v1/capabilities` shows a person their cohort's flags, [`require`]
//! refuses a workflow that's off with `403 workflow_disabled` whatever a client shows, and
//! admins change flags and cohort members under `/api/admin/cohorts`, each change written in
//! the same transaction as its audit event.
//!
//! The tables are this module's own, made on first use, so the protocol slices stay out of
//! botd's migration list.

use crate::audit::{self, Who};
use crate::rbac::Principal;
use crate::runner::App;
use crate::users::Caller;
use crate::{ApiError, AppState, Res, bad, not_found};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};

/// The Daily Briefing, the first pilot workflow (product plan, section 3).
pub const DAILY_BRIEFING: &str = "daily_briefing_v1";

/// The core workflows botd has flags for. A workflow ships here, off for every cohort.
pub const WORKFLOWS: [&str; 1] = [DAILY_BRIEFING];

/// The longest reason an admin may give for a change.
const MAX_REASON: usize = 500;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS protocol_cohort_revision (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  revision INTEGER NOT NULL CHECK (revision > 0)
);
CREATE TABLE IF NOT EXISTS protocol_cohort_members (
  account TEXT PRIMARY KEY,
  cohort TEXT NOT NULL,
  revision INTEGER NOT NULL,
  changed_at INTEGER NOT NULL,
  changed_by TEXT
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS protocol_cohort_members_cohort ON protocol_cohort_members(cohort, account);
CREATE TABLE IF NOT EXISTS protocol_cohort_flags (
  workflow TEXT NOT NULL,
  cohort TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  revision INTEGER NOT NULL,
  changed_at INTEGER NOT NULL,
  changed_by TEXT,
  PRIMARY KEY (workflow, cohort)
) WITHOUT ROWID;
";

/// Whether this Server's cohort tables exist yet. Held by the App's protocol [`super::Gate`].
#[derive(Default)]
pub struct Tables(AtomicBool);

impl Tables {
    fn install(&self, c: &Connection) -> rusqlite::Result<()> {
        if !self.0.load(Ordering::Acquire) {
            c.execute_batch(SCHEMA)?;
            self.0.store(true, Ordering::Release);
        }
        Ok(())
    }
}

/// Runs `f` on botd's connection with the cohort tables in place.
fn with<T>(app: &App, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    app.db.with_conn(|c| {
        app.protocol.cohorts.install(c)?;
        f(c)
    })
}

/// A Counter: a decimal string on the wire.
fn counter<S: Serializer>(n: &i64, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(n)
}

/// The contract's `Capabilities`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Capabilities {
    #[serde(serialize_with = "counter")]
    pub revision: i64,
    pub workflows: Vec<WorkflowFlag>,
}

/// The contract's `WorkflowFlag`. A flag nobody has set is off at revision 0.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkflowFlag {
    pub id: String,
    #[serde(serialize_with = "counter")]
    pub revision: i64,
    pub cohort: String,
    pub enabled: bool,
}

/// The revision of every cohort's state: it goes up by one with each flag or member change,
/// so a window keeps the newest capabilities it has seen and ignores a slower, older answer.
fn revision(c: &Connection) -> rusqlite::Result<i64> {
    Ok(c.query_row("SELECT revision FROM protocol_cohort_revision WHERE id = 1", [], |r| r.get(0)).optional()?.unwrap_or(0))
}

fn bump(c: &Connection) -> rusqlite::Result<i64> {
    c.query_row(
        "INSERT INTO protocol_cohort_revision (id, revision) VALUES (1, 1)
         ON CONFLICT (id) DO UPDATE SET revision = revision + 1 RETURNING revision",
        [],
        |r| r.get(0),
    )
}

fn cohort_of(c: &Connection, account: &str) -> rusqlite::Result<Option<String>> {
    c.query_row("SELECT cohort FROM protocol_cohort_members WHERE account = ?", [account], |r| r.get(0)).optional()
}

/// `(enabled, revision)`; off at revision 0 when never set.
fn flag(c: &Connection, workflow: &str, cohort: &str) -> rusqlite::Result<(bool, i64)> {
    let got = c.query_row("SELECT enabled, revision FROM protocol_cohort_flags WHERE workflow = ? AND cohort = ?", [workflow, cohort], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    Ok(got.unwrap_or((false, 0)))
}

fn capabilities_in(c: &Connection, account: Option<&str>) -> rusqlite::Result<Capabilities> {
    let revision = revision(c)?;
    let Some(cohort) = account.map(|a| cohort_of(c, a)).transpose()?.flatten() else {
        return Ok(Capabilities { revision, workflows: Vec::new() });
    };
    let workflows = WORKFLOWS
        .iter()
        .map(|w| flag(c, w, &cohort).map(|(enabled, revision)| WorkflowFlag { id: (*w).into(), revision, cohort: cohort.clone(), enabled }))
        .collect::<rusqlite::Result<_>>()?;
    Ok(Capabilities { revision, workflows })
}

/// What `account` may see switched on: its cohort's flag for each core workflow, or none
/// when it's in no cohort. R6's snapshot carries the same value.
pub fn capabilities(app: &App, account: Option<&str>) -> rusqlite::Result<Capabilities> {
    with(app, |c| capabilities_in(c, account))
}

/// Whose cohort a request counts in: the signed-in person, or for a Bot the teammate its
/// token is bound to, else its owner, since a Bot acts with their access (ADR 0017, 0048).
pub fn account(app: &App, caller: &Caller) -> Option<String> {
    match caller.principal {
        Principal::Bot => caller.bot_for.clone().or_else(|| caller.bot.as_deref().and_then(|b| app.db.bot(b)).map(|b| b.owner_id)),
        Principal::User(_) => caller.user.as_ref().map(|u| u.id.clone()),
    }
}

/// The contract's `WorkflowDisabled`, answered `403`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkflowDisabled {
    code: &'static str,
    error: String,
    workflow: String,
    #[serde(serialize_with = "counter")]
    revision: i64,
}

impl WorkflowDisabled {
    fn new(workflow: &str, revision: i64) -> WorkflowDisabled {
        WorkflowDisabled { code: "workflow_disabled", error: format!("{workflow} is off for your cohort."), workflow: workflow.into(), revision }
    }
}

impl IntoResponse for WorkflowDisabled {
    fn into_response(self) -> Response {
        let mut res = (StatusCode::FORBIDDEN, Json(self)).into_response();
        res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        res
    }
}

/// Passes only when `workflow` is on for `account`'s cohort right now. No account, no cohort,
/// a workflow botd doesn't know, or a database it can't read: refused, so it fails closed.
/// Every handler and job that starts a flagged workflow calls this (or [`check`]) first:
/// capabilities only describe, they never grant (ADR 0366).
pub fn require(app: &App, account: Option<&str>, workflow: &str) -> Result<(), WorkflowDisabled> {
    let got = with(app, |c| {
        let revision = revision(c)?;
        let on = match account {
            Some(a) => on(c, a, workflow)?,
            None => false,
        };
        Ok((on, revision))
    });
    match got {
        Ok((true, _)) => Ok(()),
        Ok((false, revision)) => Err(WorkflowDisabled::new(workflow, revision)),
        Err(e) => {
            crate::obs::log::log_warn!("cohort: refusing {workflow}, can't read its flag: {e}");
            Err(WorkflowDisabled::new(workflow, 0))
        }
    }
}

fn on(c: &Connection, account: &str, workflow: &str) -> rusqlite::Result<bool> {
    if !WORKFLOWS.contains(&workflow) {
        return Ok(false);
    }
    Ok(match cohort_of(c, account)? {
        Some(cohort) => flag(c, workflow, &cohort)?.0,
        None => false,
    })
}

/// [`require`]'s answer read on `c`, so a write can check the flag in its own transaction.
pub fn enabled_in(app: &App, c: &Connection, account: &str, workflow: &str) -> rusqlite::Result<bool> {
    app.protocol.cohorts.install(c)?;
    on(c, account, workflow)
}

/// Middleware for the routes of one workflow, after sign-in and the version gate:
/// `.route_layer(middleware::from_fn_with_state((app, DAILY_BRIEFING), cohort::check))`.
#[cfg_attr(not(test), allow(dead_code))]
pub async fn check(State((app, workflow)): State<(AppState, &'static str)>, req: Request, next: Next) -> Response {
    let account = req.extensions().get::<Caller>().and_then(|c| account(&app, c));
    match require(&app, account.as_deref(), workflow) {
        Ok(()) => next.run(req).await,
        Err(off) => off.into_response(),
    }
}

/// `GET /api/v1/capabilities`: the caller's cohort flags. Per person, so never cached.
pub async fn get_capabilities(State(app): State<AppState>, Extension(caller): Extension<Caller>) -> Response {
    let account = account(&app, &caller);
    match capabilities(&app, account.as_deref()) {
        Ok(caps) => {
            let mut res = Json(caps).into_response();
            res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            res
        }
        Err(e) => internal(e).into_response(),
    }
}

// ---- Admin ----

fn internal(e: rusqlite::Error) -> ApiError {
    crate::obs::log::log_warn!("cohort: {e}");
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, "Couldn't read or save cohort flags.".into())
}

/// The contract's `Id`: `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`.
fn valid_cohort(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty() && b.len() <= 128 && b[0].is_ascii_alphanumeric() && b.iter().all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(c))
}

fn cohort_param(id: &str) -> Result<(), ApiError> {
    if valid_cohort(id) { Ok(()) } else { Err(bad("A cohort is 1 to 128 letters, digits, '_', '.', ':' or '-', starting with a letter or digit")) }
}

fn workflow_param(id: &str) -> Result<&'static str, ApiError> {
    WORKFLOWS.iter().copied().find(|w| *w == id).ok_or_else(|| not_found("Workflow"))
}

/// A reason from the body: required for flag changes, at most [`MAX_REASON`] characters.
fn reason(body: &Value, required: bool) -> Result<Option<String>, ApiError> {
    let r = match body.get("reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Some(_) => return Err(bad("reason must be text")),
    };
    if r.as_ref().is_some_and(|s| s.chars().count() > MAX_REASON) {
        return Err(bad(format!("reason must be at most {MAX_REASON} characters")));
    }
    if required && r.is_none() {
        return Err(bad("Say why in reason: it goes in the audit log"));
    }
    Ok(r)
}

fn body_json(body: &Bytes) -> Result<Value, ApiError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(json!({}));
    }
    match Json::<Value>::from_bytes(body) {
        Ok(Json(v @ Value::Object(_))) => Ok(v),
        _ => Err(bad("The body must be a JSON object")),
    }
}

/// One cohort as admins see it: its members and every core workflow's flag.
fn cohort_view(c: &Connection, cohort: &str) -> rusqlite::Result<Value> {
    let mut st = c.prepare("SELECT account, changed_at FROM protocol_cohort_members WHERE cohort = ? ORDER BY account")?;
    let rows = st.query_map([cohort], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let mut flags = Vec::new();
    for w in WORKFLOWS {
        let row: Option<(bool, i64, i64, Option<String>)> = c
            .query_row("SELECT enabled, revision, changed_at, changed_by FROM protocol_cohort_flags WHERE workflow = ? AND cohort = ?", [w, cohort], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .optional()?;
        let (enabled, revision, at, by) = row.map_or((false, 0, None, None), |(e, r, at, by)| (e, r, Some(at), by));
        flags.push(json!({ "id": w, "enabled": enabled, "revision": revision.to_string(), "changedAt": at, "changedBy": by }));
    }
    Ok(json!({ "id": cohort, "members": rows, "workflows": flags }))
}

/// Fills in each member's email and name. `app.db.user` takes the connection's lock, so
/// this runs after [`cohort_view`] has let it go.
fn people(app: &App, mut view: Value) -> Value {
    let members: Vec<(String, i64)> = serde_json::from_value(view["members"].take()).unwrap_or_default();
    view["members"] = members
        .into_iter()
        .map(|(id, since)| {
            let u = app.db.user(&id);
            json!({ "id": id, "email": u.as_ref().and_then(|u| u.email.clone()), "name": u.map(|u| u.name), "since": since })
        })
        .collect();
    view
}

fn cohorts_in(c: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare("SELECT cohort FROM protocol_cohort_members UNION SELECT cohort FROM protocol_cohort_flags ORDER BY 1")?;
    st.query_map([], |r| r.get(0))?.collect()
}

/// `GET /api/admin/cohorts`: every cohort with a member or a flag, its members, and each
/// core workflow's flag there, with who changed it last and when.
pub async fn list(State(app): State<AppState>) -> Res {
    let (revision, views) = with(&app, |c| {
        let views = cohorts_in(c)?.iter().map(|id| cohort_view(c, id)).collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((revision(c)?, views))
    })
    .map_err(internal)?;
    let cohorts: Vec<Value> = views.into_iter().map(|v| people(&app, v)).collect();
    Ok(Json(json!({ "revision": revision.to_string(), "workflows": WORKFLOWS, "cohorts": cohorts })))
}

/// What an admin's change answers: the revision now, whether anything changed, and the cohort.
fn answer(app: &App, cohort: &str, changed: bool) -> Res {
    let (revision, view) = with(app, |c| Ok((revision(c)?, cohort_view(c, cohort)?))).map_err(internal)?;
    Ok(Json(json!({ "revision": revision.to_string(), "changed": changed, "cohort": people(app, view) })))
}

/// Raised inside a change's transaction to roll it back: the state it was planned on moved.
#[derive(Debug)]
struct Stale;

impl std::fmt::Display for Stale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cohort state changed while saving")
    }
}

impl std::error::Error for Stale {}

/// A change planned on the state seen: its audit action and target, or None for no change.
type Plan = Option<(&'static str, (&'static str, String))>;

/// How often [`change`] plans again when other changes keep landing first.
const TRIES: usize = 8;

/// Plans one change on the state `read` sees, then makes it and records its audit event in
/// one transaction under the audit log's write lock, but only if `read` still sees that
/// state there; if not, it rolls back and plans again. Only a real change moves the revision
/// and records an event. `write` makes the change at the given revision and returns the
/// event's details. Answers whether anything changed.
fn change<S: PartialEq>(
    app: &App,
    by: &Who,
    read: impl Fn(&Connection) -> rusqlite::Result<S>,
    plan: impl Fn(&S) -> Result<Plan, ApiError>,
    write: impl Fn(&Connection, &S, i64) -> rusqlite::Result<Value>,
) -> Result<bool, ApiError> {
    let tables = &app.protocol.cohorts;
    for _ in 0..TRIES {
        let seen = with(app, &read).map_err(internal)?;
        let Some((action, (kind, id))) = plan(&seen)? else {
            return Ok(false);
        };
        let res = app.db.record_with(&by.event(action).target(kind, &id), |c, _, _| {
            tables.install(c)?;
            if read(c)? != seen {
                return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(Stale)));
            }
            let revision = bump(c)?;
            write(c, &seen, revision).map(audit::scrub)
        });
        match res {
            Ok(_) => return Ok(true),
            Err(rusqlite::Error::ToSqlConversionFailure(e)) if e.is::<Stale>() => continue,
            Err(e) => return Err(internal(e)),
        }
    }
    Err(ApiError(StatusCode::CONFLICT, "Cohorts kept changing while saving. Try again.".into()))
}

/// `PUT /api/admin/cohorts/{cohort}/workflows/{workflow} {enabled, reason}`: turns a workflow
/// on or off for one cohort, audited `cohort.workflow_enabled` or `cohort.workflow_disabled`
/// with the state before and after and the reason. Turning it off is the rollback.
pub async fn set_flag(State(app): State<AppState>, Extension(by): Extension<Who>, Path((cohort, workflow)): Path<(String, String)>, body: Bytes) -> Res {
    cohort_param(&cohort)?;
    let workflow = workflow_param(&workflow)?;
    let body = body_json(&body)?;
    let enabled = body.get("enabled").and_then(Value::as_bool).ok_or_else(|| bad("enabled must be true or false"))?;
    let reason = reason(&body, true)?;
    let action = if enabled { "cohort.workflow_enabled" } else { "cohort.workflow_disabled" };
    let actor = by.actor.id.clone();
    let now = crate::db::now();
    let changed = change(
        &app,
        &by,
        |c| flag(c, workflow, &cohort),
        |&(was, _)| Ok((was != enabled).then(|| (action, ("cohort", cohort.clone())))),
        |c, &(from, from_rev), revision| {
            c.execute(
                "INSERT INTO protocol_cohort_flags (workflow, cohort, enabled, revision, changed_at, changed_by) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (workflow, cohort) DO UPDATE SET enabled = ?3, revision = ?4, changed_at = ?5, changed_by = ?6",
                params![workflow, cohort, enabled, revision, now, actor],
            )?;
            Ok(json!({
                "cohort": cohort,
                "workflow": workflow,
                "from": { "enabled": from, "revision": from_rev.to_string() },
                "to": { "enabled": enabled, "revision": revision.to_string() },
                "reason": reason,
            }))
        },
    )?;
    answer(&app, &cohort, changed)
}

/// What joining depends on: the person's cohort, and whether they still exist unerased, so an
/// erasure that lands mid-request can't put them back ([`erase`]).
fn joining(c: &Connection, account: &str) -> rusqlite::Result<(Option<String>, bool)> {
    let present = c.query_row("SELECT 1 FROM users WHERE id = ? AND erased_at IS NULL", [account], |_| Ok(())).optional()?.is_some();
    Ok((cohort_of(c, account)?, present))
}

fn plan_join((was, present): &(Option<String>, bool), cohort: &str, account: &str) -> Result<Plan, ApiError> {
    if !present {
        return Err(not_found("User"));
    }
    Ok(match was {
        Some(w) if w == cohort => None,
        Some(_) => Some(("cohort.member_moved", ("user", account.into()))),
        None => Some(("cohort.member_added", ("user", account.into()))),
    })
}

/// `PUT /api/admin/cohorts/{cohort}/members/{user} {reason?}`: puts a person (by id or
/// email) in a cohort, moving them out of any other, audited `cohort.member_added` or
/// `cohort.member_moved`. A person is in at most one cohort.
pub async fn add_member(State(app): State<AppState>, Extension(by): Extension<Who>, Path((cohort, user)): Path<(String, String)>, body: Bytes) -> Res {
    cohort_param(&cohort)?;
    let reason = reason(&body_json(&body)?, false)?;
    let u = app.db.find_user(&user).ok_or_else(|| not_found("User"))?;
    let actor = by.actor.id.clone();
    let now = crate::db::now();
    let changed = change(
        &app,
        &by,
        |c| joining(c, &u.id),
        |seen| plan_join(seen, &cohort, &u.id),
        |c, (from, _), revision| {
            c.execute(
                "INSERT INTO protocol_cohort_members (account, cohort, revision, changed_at, changed_by) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (account) DO UPDATE SET cohort = ?2, revision = ?3, changed_at = ?4, changed_by = ?5",
                params![u.id, cohort, revision, now, actor],
            )?;
            Ok(json!({ "account": u.id, "from": from, "to": cohort, "revision": revision.to_string(), "reason": reason }))
        },
    )?;
    answer(&app, &cohort, changed)
}

/// `DELETE /api/admin/cohorts/{cohort}/members/{user}`: takes a person out of the cohort,
/// so every flagged workflow is off for them, audited `cohort.member_removed`. Erased people
/// are found too, though erasure already takes them out ([`erase`]).
pub async fn remove_member(State(app): State<AppState>, Extension(by): Extension<Who>, Path((cohort, user)): Path<(String, String)>, body: Bytes) -> Res {
    cohort_param(&cohort)?;
    let reason = reason(&body_json(&body)?, false)?;
    let u = app.db.find_user_any(&user).ok_or_else(|| not_found("User"))?;
    change(
        &app,
        &by,
        |c| cohort_of(c, &u.id),
        |was| match was {
            Some(w) if *w == cohort => Ok(Some(("cohort.member_removed", ("user", u.id.clone())))),
            _ => Err(not_found("Cohort member")),
        },
        |c, from, revision| {
            c.execute("DELETE FROM protocol_cohort_members WHERE account = ?", [&u.id])?;
            Ok(json!({ "account": u.id, "from": from, "to": Value::Null, "revision": revision.to_string(), "reason": reason }))
        },
    )?;
    answer(&app, &cohort, true)
}

/// Takes an erased person out of their cohort, inside `Db::erase_user`'s transaction
/// (ADR 0102), moving the revision if they were in one. Nothing to do on a Server whose
/// cohort tables don't exist yet. The erasure's own audit event covers it.
pub fn erase(c: &Connection, account: &str) -> rusqlite::Result<()> {
    let table = |name: &str| c.query_row("SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?)", [name], |r| r.get::<_, bool>(0));
    if table("protocol_cohort_members")? && c.execute("DELETE FROM protocol_cohort_members WHERE account = ?", [account])? > 0 && table("protocol_cohort_revision")? {
        bump(c)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> std::sync::Arc<App> {
        crate::runner::test_app()
    }

    #[test]
    fn everything_is_off_until_an_admin_turns_it_on() {
        let app = app();
        assert_eq!(capabilities(&app, None).unwrap(), Capabilities { revision: 0, workflows: vec![] });
        assert_eq!(capabilities(&app, Some("u_ana")).unwrap(), Capabilities { revision: 0, workflows: vec![] }, "in no cohort");
        assert_eq!(require(&app, Some("u_ana"), DAILY_BRIEFING), Err(WorkflowDisabled::new(DAILY_BRIEFING, 0)));
        assert_eq!(require(&app, None, DAILY_BRIEFING), Err(WorkflowDisabled::new(DAILY_BRIEFING, 0)));
        with(&app, |c| c.execute("INSERT INTO protocol_cohort_members (account, cohort, revision, changed_at) VALUES ('u_ana', 'pilot_a', 1, 0)", []).map(drop)).unwrap();
        let caps = capabilities(&app, Some("u_ana")).unwrap();
        assert_eq!(caps.workflows, vec![WorkflowFlag { id: DAILY_BRIEFING.into(), revision: 0, cohort: "pilot_a".into(), enabled: false }], "a member sees every core workflow, off");
        assert!(require(&app, Some("u_ana"), DAILY_BRIEFING).is_err());
    }

    #[test]
    fn a_flag_counts_for_its_cohort_only() {
        let app = app();
        with(&app, |c| {
            c.execute_batch(
                "INSERT INTO protocol_cohort_members (account, cohort, revision, changed_at) VALUES ('u_ana', 'pilot_a', 1, 0), ('u_bo', 'pilot_b', 2, 0);
                 INSERT INTO protocol_cohort_flags (workflow, cohort, enabled, revision, changed_at) VALUES ('daily_briefing_v1', 'pilot_a', 1, 3, 0);
                 INSERT INTO protocol_cohort_revision (id, revision) VALUES (1, 3);",
            )
        })
        .unwrap();
        assert_eq!(require(&app, Some("u_ana"), DAILY_BRIEFING), Ok(()));
        assert_eq!(require(&app, Some("u_bo"), DAILY_BRIEFING), Err(WorkflowDisabled::new(DAILY_BRIEFING, 3)));
        assert_eq!(require(&app, Some("u_cy"), DAILY_BRIEFING), Err(WorkflowDisabled::new(DAILY_BRIEFING, 3)));
        assert_eq!(require(&app, Some("u_ana"), "live_mode_v1"), Err(WorkflowDisabled::new("live_mode_v1", 3)), "unknown workflows are off");
        let caps = capabilities(&app, Some("u_ana")).unwrap();
        assert_eq!(serde_json::to_value(&caps).unwrap(), json!({ "revision": "3", "workflows": [{ "id": "daily_briefing_v1", "revision": "3", "cohort": "pilot_a", "enabled": true }] }));
    }

    fn events(app: &App) -> Vec<crate::db::AuditEvent> {
        app.db.audit_events(&crate::audit::Filter { actions: vec!["cohort.*".into()], ..Default::default() }, 100, true)
    }

    fn sql(app: &App, s: &str) {
        with(app, |c| c.execute_batch(s)).unwrap();
    }

    /// `plan` runs between the read it plans on and the transaction, so a write there is a
    /// competing admin's change landing in that gap.
    fn competing(once: &std::cell::Cell<bool>, app: &App, s: &str) {
        if once.replace(false) {
            sql(app, s);
        }
    }

    #[test]
    fn someone_erased_while_being_added_stays_out() {
        let app = app();
        let ana = app.db.create_user(None, Some("ana@example.com"), "Ana", crate::rbac::Role::Member).unwrap().id;
        let once = std::cell::Cell::new(true);
        let got = change(
            &app,
            &Who::system("test"),
            |c| joining(c, &ana),
            |seen| {
                if once.replace(false) {
                    app.db.erase_user(&ana, "erased-1", None, &[]).unwrap();
                }
                plan_join(seen, "pilot_a", &ana)
            },
            |c, _, revision| {
                c.execute("INSERT INTO protocol_cohort_members (account, cohort, revision, changed_at) VALUES (?1, 'pilot_a', ?2, 0)", params![ana, revision])?;
                Ok(json!({}))
            },
        );
        assert_eq!(got.err().map(|e| e.0), Some(StatusCode::NOT_FOUND), "planned again after the erasure");
        assert_eq!(with(&app, |c| cohort_of(c, &ana)).unwrap(), None, "not put back");
        assert_eq!(with(&app, revision).unwrap(), 0);
        assert!(events(&app).iter().all(|e| !e.action.starts_with("cohort.")), "no cohort event");
    }

    #[test]
    fn a_removal_planned_on_stale_state_records_nothing() {
        let app = app();
        sql(&app, "INSERT INTO protocol_cohort_members (account, cohort, revision, changed_at) VALUES ('u_ana', 'pilot_a', 1, 0); INSERT INTO protocol_cohort_revision VALUES (1, 1);");
        let once = std::cell::Cell::new(true);
        let got = change(
            &app,
            &Who::system("test"),
            |c| cohort_of(c, "u_ana"),
            |was| {
                competing(&once, &app, "UPDATE protocol_cohort_members SET cohort = 'pilot_b', revision = 2; UPDATE protocol_cohort_revision SET revision = 2;");
                match was.as_deref() {
                    Some("pilot_a") => Ok(Some(("cohort.member_removed", ("user", "u_ana".into())))),
                    _ => Err(not_found("Cohort member")),
                }
            },
            |c, _, _| c.execute("DELETE FROM protocol_cohort_members WHERE account = 'u_ana'", []).map(|_| json!({})),
        );
        assert_eq!(got.err().map(|e| e.0), Some(StatusCode::NOT_FOUND), "planned again on pilot_b, where there's nothing to remove from pilot_a");
        assert_eq!(with(&app, |c| cohort_of(c, "u_ana")).unwrap().as_deref(), Some("pilot_b"), "the competing move stands");
        assert_eq!(with(&app, revision).unwrap(), 2, "no revision for a change that didn't happen");
        assert!(events(&app).is_empty(), "and no event");
    }

    #[test]
    fn a_change_someone_else_already_made_is_a_no_op() {
        let app = app();
        let once = std::cell::Cell::new(true);
        let got = change(
            &app,
            &Who::system("test"),
            |c| flag(c, DAILY_BRIEFING, "pilot_a"),
            |&(on, _)| {
                competing(&once, &app, "INSERT INTO protocol_cohort_revision VALUES (1, 1); INSERT INTO protocol_cohort_flags (workflow, cohort, enabled, revision, changed_at) VALUES ('daily_briefing_v1', 'pilot_a', 1, 1, 0);");
                Ok((!on).then(|| ("cohort.workflow_enabled", ("cohort", "pilot_a".into()))))
            },
            |_, _, _| panic!("nothing to write"),
        );
        assert!(!got.ok().unwrap(), "unchanged");
        assert_eq!(with(&app, revision).unwrap(), 1, "only the competing change's revision");
        assert!(events(&app).is_empty());
    }

    #[test]
    fn the_event_names_the_state_it_replaced() {
        let app = app();
        let once = std::cell::Cell::new(true);
        let got = change(
            &app,
            &Who::system("test"),
            |c| cohort_of(c, "u_ana"),
            |was| {
                competing(&once, &app, "INSERT INTO protocol_cohort_revision VALUES (1, 1); INSERT INTO protocol_cohort_members (account, cohort, revision, changed_at) VALUES ('u_ana', 'pilot_b', 1, 0);");
                Ok(Some((if was.is_some() { "cohort.member_moved" } else { "cohort.member_added" }, ("user", "u_ana".into()))))
            },
            |c, from, revision| {
                c.execute("INSERT INTO protocol_cohort_members (account, cohort, revision, changed_at) VALUES ('u_ana', 'pilot_c', ?1, 0) ON CONFLICT (account) DO UPDATE SET cohort = 'pilot_c', revision = ?1", [revision])?;
                Ok(json!({ "from": from, "revision": revision }))
            },
        );
        assert!(got.ok().unwrap());
        let log = events(&app);
        assert_eq!(log.len(), 1);
        assert_eq!((log[0].action.as_str(), &log[0].details), ("cohort.member_moved", &json!({ "from": "pilot_b", "revision": 2 })), "planned again: a move from pilot_b, not an add");
    }

    #[test]
    fn erasing_someone_takes_them_out_of_their_cohort() {
        let app = app();
        let gone = |c: &Connection| c.query_row("SELECT count(*) FROM sqlite_master WHERE name LIKE 'protocol_cohort%'", [], |r| r.get::<_, i64>(0));
        assert_eq!(app.db.with_conn(gone).unwrap(), 0);
        app.db.with_conn(|c| erase(c, "u_ana")).unwrap();
        assert_eq!(app.db.with_conn(gone).unwrap(), 0, "no tables yet: nothing to do, and none made");
        sql(&app, "INSERT INTO protocol_cohort_members (account, cohort, revision, changed_at) VALUES ('u_ana', 'pilot_a', 1, 0), ('u_bo', 'pilot_a', 2, 0); INSERT INTO protocol_cohort_revision VALUES (1, 2);");
        app.db.with_conn(|c| erase(c, "u_ana")).unwrap();
        assert_eq!(with(&app, |c| Ok((cohort_of(c, "u_ana")?, cohort_of(c, "u_bo")?, revision(c)?))).unwrap(), (None, Some("pilot_a".into()), 3));
        app.db.with_conn(|c| erase(c, "u_ana")).unwrap();
        assert_eq!(with(&app, revision).unwrap(), 3, "not a member: no new revision");
    }

    #[test]
    fn the_revision_only_goes_up() {
        let app = app();
        let got: Vec<i64> = (0..3).map(|_| with(&app, bump).unwrap()).collect();
        assert_eq!(got, [1, 2, 3]);
        assert_eq!(with(&app, revision).unwrap(), 3);
        assert!(with(&app, |c| c.execute("UPDATE protocol_cohort_revision SET revision = 0", [])).is_err(), "never back to 0");
    }

    #[test]
    fn workflow_disabled_is_the_contracts_body() {
        let res = WorkflowDisabled::new(DAILY_BRIEFING, 7);
        assert_eq!(
            serde_json::to_value(&res).unwrap(),
            json!({ "code": "workflow_disabled", "error": "daily_briefing_v1 is off for your cohort.", "workflow": "daily_briefing_v1", "revision": "7" })
        );
        assert_eq!(res.into_response().status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn cohorts_are_contract_ids_and_workflows_are_known() {
        for ok in ["pilot_a", "A", "dogfood.team-1:eu", &"x".repeat(128)] {
            assert!(valid_cohort(ok), "{ok}");
        }
        for no in ["", "_a", "-a", "a b", "a/b", "ä", &"x".repeat(129)] {
            assert!(!valid_cohort(no), "{no:?}");
        }
        for w in WORKFLOWS {
            assert!(w.len() <= 64 && w.starts_with(|c: char| c.is_ascii_lowercase()) && w.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'), "{w}: the contract's WorkflowFlag.id");
        }
        assert!(workflow_param("daily_briefing_v1").is_ok());
        assert!(workflow_param("nope").is_err());
    }

    #[test]
    fn reasons_are_short_text() {
        assert_eq!(reason(&json!({ "reason": "  pilot passed  " }), true).unwrap().as_deref(), Some("pilot passed"));
        assert_eq!(reason(&json!({}), false).unwrap(), None);
        assert!(reason(&json!({}), true).is_err());
        assert!(reason(&json!({ "reason": "  " }), true).is_err());
        assert!(reason(&json!({ "reason": 3 }), false).is_err());
        assert!(reason(&json!({ "reason": "x".repeat(MAX_REASON + 1) }), false).is_err());
        assert!(reason(&json!({ "reason": "é".repeat(MAX_REASON) }), true).is_ok(), "characters, not bytes");
    }
}
