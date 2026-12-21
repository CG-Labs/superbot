//! The Daily Briefing Routine's routes (ADR 0384) on the real router: set, pause, resume and
//! remove your own Routine, each audited; the flag gates setting and resuming but never seeing,
//! pausing or removing; only a person, never a Bot, has one.

use super::{HOUR, MINUTE, Outcome, tick};
use crate::protocol::cohort::DAILY_BRIEFING;
use crate::tests::{call, call_with, serve_app};
use crate::users_http_tests::{parse, user_with};
use serde_json::{Value, json};

async fn flag(port: u16, admin: &str, on: bool) {
    let (code, body) = call(port, "PUT", &format!("/api/admin/cohorts/pilot_a/workflows/{DAILY_BRIEFING}"), admin, &json!({ "enabled": on, "reason": "R13" }).to_string()).await;
    assert_eq!(code, 200, "{body}");
}

async fn member(port: u16, admin: &str, email: &str, in_pilot: bool) -> (String, String) {
    let (id, auth) = user_with(port, admin, email, "member").await;
    if in_pilot {
        let (code, body) = call(port, "PUT", &format!("/api/admin/cohorts/pilot_a/members/{id}"), admin, "").await;
        assert_eq!(code, 200, "{body}");
    }
    (id, auth)
}

async fn req(port: u16, method: &str, path: &str, auth: &str, body: Value) -> (u16, Value) {
    let body = if body.is_null() { String::new() } else { body.to_string() };
    let (code, head, text) = call_with(port, method, path, auth, "", &body).await;
    assert!(head.to_ascii_lowercase().contains("cache-control: no-store"), "{head}");
    (code, parse(&text))
}

const PATH: &str = "/api/briefing/routine";

#[tokio::test]
async fn a_reader_sets_pauses_resumes_and_removes_their_routine() {
    let (port, app, admin, _) = serve_app().await;
    flag(port, &admin, true).await;
    let (ana_id, ana) = member(port, &admin, "ana@example.com", true).await;

    let (code, v) = req(port, "GET", PATH, &ana, Value::Null).await;
    assert_eq!((code, &v["routine"], &v["workflow"]), (200, &Value::Null, &json!(DAILY_BRIEFING)));

    let (code, v) = req(port, "PUT", PATH, &ana, json!({ "time": "07:30", "timezone": "Europe/Zurich" })).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!((v["changed"].as_bool(), v["routine"]["time"].as_str(), v["routine"]["timezone"].as_str()), (Some(true), Some("07:30"), Some("Europe/Zurich")));
    assert_eq!(v["routine"]["paused"], false);
    let next = &v["routine"]["next"];
    assert!(next["dueAt"].as_i64().unwrap() > crate::db::now(), "{next}");
    assert_eq!(next["window"]["to"], next["dueAt"]);
    let revision = v["routine"]["revision"].as_i64().unwrap();

    let (_, v) = req(port, "PUT", PATH, &ana, json!({ "time": "07:30", "timezone": "Europe/Zurich" })).await;
    assert_eq!((v["changed"].as_bool(), v["routine"]["revision"].as_i64()), (Some(false), Some(revision)), "same again changes nothing");
    let (_, v) = req(port, "PUT", PATH, &ana, json!({ "time": "06:45", "timezone": "America/New_York" })).await;
    assert_eq!((v["changed"].as_bool(), v["routine"]["timezone"].as_str()), (Some(true), Some("America/New_York")));

    let (code, v) = req(port, "POST", &format!("{PATH}/pause"), &ana, Value::Null).await;
    assert_eq!((code, &v["routine"]["paused"], &v["routine"]["next"]), (200, &json!(true), &Value::Null), "{v}");
    let (_, v) = req(port, "POST", &format!("{PATH}/pause"), &ana, Value::Null).await;
    assert_eq!(v["changed"], false);
    let (code, v) = req(port, "POST", &format!("{PATH}/resume"), &ana, Value::Null).await;
    assert_eq!((code, &v["routine"]["paused"], v["changed"].as_bool()), (200, &json!(false), Some(true)));
    assert!(v["routine"]["next"].is_object());

    let (code, v) = req(port, "DELETE", PATH, &ana, Value::Null).await;
    assert_eq!((code, v), (200, json!({ "removed": true })));
    let (_, v) = req(port, "DELETE", PATH, &ana, Value::Null).await;
    assert_eq!(v, json!({ "removed": false }));
    assert_eq!(req(port, "GET", PATH, &ana, Value::Null).await.1["routine"], Value::Null);

    let mut events = app.db.audit_events(&crate::audit::Filter { actions: vec!["briefing.*".into()], ..Default::default() }, 20, false);
    events.sort_by_key(|e| e.id);
    let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["briefing.routine_set", "briefing.routine_set", "briefing.routine_paused", "briefing.routine_resumed", "briefing.routine_removed"]);
    assert!(events.iter().all(|e| e.target_id.as_deref() == Some(ana_id.as_str()) && e.actor_id.as_deref() == Some(ana_id.as_str())));
    assert_eq!(events[1].details["from"], json!({ "time": "07:30", "timezone": "Europe/Zurich" }));
}

#[tokio::test]
async fn the_flag_gates_setting_and_resuming_only() {
    let (port, _app, admin, _) = serve_app().await;
    flag(port, &admin, true).await;
    let (_, out) = member(port, &admin, "out@example.com", false).await;
    let (code, v) = req(port, "PUT", PATH, &out, json!({ "time": "07:30", "timezone": "Europe/London" })).await;
    assert_eq!((code, v["code"].as_str(), v["workflow"].as_str()), (403, Some("workflow_disabled"), Some(DAILY_BRIEFING)));
    assert_eq!(req(port, "GET", PATH, &out, Value::Null).await.0, 200);

    let (_, ana) = member(port, &admin, "ana@example.com", true).await;
    assert_eq!(req(port, "PUT", PATH, &ana, json!({ "time": "07:30", "timezone": "Europe/London" })).await.0, 200);
    flag(port, &admin, false).await;
    assert_eq!(req(port, "PUT", PATH, &ana, json!({ "time": "08:00", "timezone": "Europe/London" })).await.0, 403);
    assert_eq!(req(port, "POST", &format!("{PATH}/pause"), &ana, Value::Null).await.0, 200, "pausing never needs the flag");
    assert_eq!(req(port, "POST", &format!("{PATH}/resume"), &ana, Value::Null).await.0, 403);
    assert_eq!(req(port, "GET", PATH, &ana, Value::Null).await.0, 200);
    assert_eq!(req(port, "DELETE", PATH, &ana, Value::Null).await, (200, json!({ "removed": true })));
}

#[tokio::test]
async fn bad_times_zones_and_callers_are_refused() {
    let (port, app, admin, key) = serve_app().await;
    flag(port, &admin, true).await;
    let (_, ana) = member(port, &admin, "ana@example.com", true).await;
    for body in [
        json!({ "time": "7:30", "timezone": "Europe/Zurich" }),
        json!({ "time": "24:00", "timezone": "Europe/Zurich" }),
        json!({ "time": "07:30", "timezone": "Mars/Olympus" }),
        json!({ "time": "07:30", "timezone": "+01:00" }),
        json!({ "time": "07:30" }),
        json!({ "timezone": "Europe/Zurich" }),
        json!("07:30"),
    ] {
        let (code, v) = req(port, "PUT", PATH, &ana, body.clone()).await;
        assert_eq!((code, v["code"].as_str()), (400, Some("invalid_request")), "{body}");
    }
    let (code, v) = req(port, "POST", &format!("{PATH}/pause"), &ana, Value::Null).await;
    assert_eq!((code, v["code"].as_str()), (404, Some("routine_not_found")));
    assert_eq!(req(port, "POST", &format!("{PATH}/resume"), &ana, Value::Null).await.0, 404);

    let bot = key.auth(&app.db.create_bot("A", "#fff", "waddle", "claude", None, true).id);
    let (code, v) = req(port, "PUT", PATH, &bot, json!({ "time": "07:30", "timezone": "Europe/Zurich" })).await;
    assert_eq!((code, v["code"].as_str()), (403, Some("forbidden")), "{v}");
    assert_eq!(call(port, "GET", PATH, "", "").await.0, 401);
}

#[tokio::test]
async fn a_new_routine_waits_for_tomorrow_and_pausing_holds_it() {
    let (port, app, admin, _) = serve_app().await;
    flag(port, &admin, true).await;
    let (ana_id, ana) = member(port, &admin, "ana@example.com", true).await;
    super::tests::connect(&app, &ana_id);
    // A time an hour ago, in UTC: set now, it is past for today.
    let now = crate::db::now();
    let past = chrono::DateTime::from_timestamp_millis(now - HOUR).unwrap().format("%H:%M").to_string();
    let (_, v) = req(port, "PUT", PATH, &ana, json!({ "time": past, "timezone": "UTC" })).await;
    let due = v["routine"]["next"]["dueAt"].as_i64().unwrap();
    assert!(due > now + 22 * HOUR, "tomorrow's: {v}");
    assert!(tick(&app, now).await.unwrap().is_empty(), "nothing today");

    req(port, "POST", &format!("{PATH}/pause"), &ana, Value::Null).await;
    assert!(tick(&app, due + MINUTE).await.unwrap().is_empty(), "paused through tomorrow's");
    req(port, "POST", &format!("{PATH}/resume"), &ana, Value::Null).await;
    // The day after, it runs (no briefer yet: skipped as unavailable); the date it was paused
    // through is past its grace, so it is only noted as missed.
    let outcomes = tick(&app, due + 24 * HOUR).await.unwrap();
    assert_eq!(outcomes, vec![Outcome::Skip { reason: "briefing_unavailable".into() }]);
    let (_, v) = req(port, "GET", PATH, &ana, Value::Null).await;
    let reasons: Vec<&str> = v["occurrences"].as_array().unwrap().iter().map(|o| o["reason"].as_str().unwrap()).collect();
    assert_eq!(reasons, ["briefing_unavailable", "missed"], "{v}");
}

#[tokio::test]
async fn rescheduling_drops_an_occurrence_that_never_started() {
    let (port, app, admin, _) = serve_app().await;
    flag(port, &admin, true).await;
    let (ana_id, ana) = member(port, &admin, "ana@example.com", true).await;
    super::tests::connect(&app, &ana_id);
    let now = crate::db::now();
    let hhmm = |at: i64| chrono::DateTime::from_timestamp_millis(at).unwrap().format("%H:%M").to_string();
    req(port, "PUT", PATH, &ana, json!({ "time": hhmm(now - HOUR), "timezone": "UTC" })).await;
    // As if set yesterday: today's occurrence is made, but no scheduler has claimed it yet.
    app.db.with_conn(|c| c.execute("UPDATE daily_routines SET active_from = ?", [now - 2 * HOUR])).unwrap();
    assert_eq!(super::schedule(&app, now).unwrap(), 1);
    let (_, v) = req(port, "PUT", PATH, &ana, json!({ "time": hhmm(now - 30 * MINUTE), "timezone": "UTC" })).await;
    assert_eq!(v["occurrences"], json!([]), "{v}");
    assert!(tick(&app, now).await.unwrap().is_empty(), "no briefing for a time already past when it was set");
}
