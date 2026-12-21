//! Cohort flags (ADR 0366) on the real router: capabilities per cohort and off by default,
//! admin-only changes audited with the state before and after, a workflow refused server-side
//! while it's off, and the Q20 trace replayed.

use super::cohort::{self, DAILY_BRIEFING};
use super::gate;
use crate::AppState;
use crate::acl::Visibility;
use crate::audit::Filter;
use crate::tests::{BotKey, call, call_with, serve_app, serve_app_and_auth};
use crate::users_http_tests::{parse, user_with};
use axum::routing::post;
use axum::{Json, Router, middleware};
use serde_json::{Value, json};
use std::net::SocketAddr;

const Q20: &str = include_str!("../../../protocol/v1/fixtures/q20-cohort-flag.json");
const V: &str = "SuperBot-Protocol-Version: 1.0\r\n";

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim()))
}

async fn capabilities(port: u16, auth: &str) -> Value {
    let (code, head, body) = call_with(port, "GET", "/api/v1/capabilities", auth, V, "").await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(header(&head, "cache-control"), Some("no-store"), "per person: {head}");
    parse(&body)
}

async fn set_flag(port: u16, admin: &str, cohort: &str, enabled: bool, reason: &str) -> Value {
    let (code, body) = call(port, "PUT", &format!("/api/admin/cohorts/{cohort}/workflows/{DAILY_BRIEFING}"), admin, &json!({ "enabled": enabled, "reason": reason }).to_string()).await;
    assert_eq!(code, 200, "{body}");
    parse(&body)
}

async fn add_member(port: u16, admin: &str, cohort: &str, user: &str) -> Value {
    let (code, body) = call(port, "PUT", &format!("/api/admin/cohorts/{cohort}/members/{user}"), admin, "").await;
    assert_eq!(code, 200, "{body}");
    parse(&body)
}

fn events(app: &AppState) -> Vec<crate::db::AuditEvent> {
    app.db.audit_events(&Filter { actions: vec!["cohort.*".into()], ..Default::default() }, 1000, true)
}

#[tokio::test]
async fn capabilities_are_empty_until_someone_is_in_a_cohort() {
    let (port, app, admin, key) = serve_app().await;
    let (_, member) = user_with(port, &admin, "m@example.com", "member").await;
    let (_, reader) = user_with(port, &admin, "r@example.com", "readonly").await;
    let bot = key.auth(&app.db.create_bot("A", "#fff", "waddle", "claude", None, true).id);
    for (who, auth) in [("admin", &admin), ("member", &member), ("readonly", &reader), ("bot", &bot)] {
        assert_eq!(capabilities(port, auth).await, json!({ "revision": "0", "workflows": [] }), "{who}");
    }
    assert_eq!(call_with(port, "GET", "/api/v1/capabilities", "", V, "").await.0, 401);
    assert_eq!(call_with(port, "GET", "/api/v1/capabilities", &member, "SuperBot-Protocol-Version: 0.9\r\n", "").await.0, 426, "behind the version gate");
    let (code, body) = call(port, "GET", "/api/admin/cohorts", &admin, "").await;
    assert_eq!((code, parse(&body)), (200, json!({ "revision": "0", "workflows": ["daily_briefing_v1"], "cohorts": [] })));
}

#[tokio::test]
async fn a_member_sees_their_cohorts_flags_off_by_default() {
    let (port, app, admin, key) = serve_app().await;
    let (ana_id, ana) = user_with(port, &admin, "ana@example.com", "member").await;
    let (_, bo) = user_with(port, &admin, "bo@example.com", "member").await;
    let got = add_member(port, &admin, "pilot_a", "ana@example.com").await;
    assert_eq!(got["changed"], true);
    assert_eq!(got["revision"], "1");
    assert_eq!(got["cohort"]["members"][0]["id"], ana_id.as_str());
    assert_eq!(got["cohort"]["members"][0]["email"], "ana@example.com");
    assert_eq!(got["cohort"]["workflows"], json!([{ "id": "daily_briefing_v1", "enabled": false, "revision": "0", "changedAt": null, "changedBy": null }]));
    let off = json!({ "revision": "1", "workflows": [{ "id": "daily_briefing_v1", "revision": "0", "cohort": "pilot_a", "enabled": false }] });
    assert_eq!(capabilities(port, &ana).await, off);
    assert_eq!(capabilities(port, &bo).await, json!({ "revision": "1", "workflows": [] }), "not in a cohort");
    let mine = key.auth(&app.db.create_bot_owned("Mine", "#fff", "waddle", "claude", None, false, &ana_id, Visibility::Private).id);
    assert_eq!(capabilities(port, &mine).await, off, "a Bot counts in its owner's cohort");
}

#[tokio::test]
async fn enable_disable_and_rollback_are_audited_in_order() {
    let (port, app, admin, _) = serve_app().await;
    let (ana_id, ana) = user_with(port, &admin, "ana@example.com", "member").await;
    add_member(port, &admin, "pilot_a", &ana_id).await;

    let on = set_flag(port, &admin, "pilot_a", true, "All four clients passed the journey").await;
    assert_eq!((on["changed"].clone(), on["revision"].clone()), (json!(true), json!("2")));
    let flag = &on["cohort"]["workflows"][0];
    assert_eq!((flag["enabled"].clone(), flag["revision"].clone(), flag["changedBy"].clone()), (json!(true), json!("2"), json!("operator")));
    assert!(flag["changedAt"].as_i64().is_some_and(|t| t > 0));
    assert_eq!(capabilities(port, &ana).await["workflows"][0], json!({ "id": "daily_briefing_v1", "revision": "2", "cohort": "pilot_a", "enabled": true }));

    let again = set_flag(port, &admin, "pilot_a", true, "Again").await;
    assert_eq!((again["changed"].clone(), again["revision"].clone()), (json!(false), json!("2")), "no change, no new revision");

    let off = set_flag(port, &admin, "pilot_a", false, "Rollback: regression on Windows").await;
    assert_eq!((off["changed"].clone(), off["revision"].clone()), (json!(true), json!("3")));
    assert_eq!(capabilities(port, &ana).await, json!({ "revision": "3", "workflows": [{ "id": "daily_briefing_v1", "revision": "3", "cohort": "pilot_a", "enabled": false }] }));

    let log = events(&app);
    let summary: Vec<(&str, Option<&str>, Option<&str>, Option<&str>)> =
        log.iter().map(|e| (e.action.as_str(), e.actor_id.as_deref(), e.target_type.as_deref(), e.target_id.as_deref())).collect();
    assert_eq!(
        summary,
        [
            ("cohort.member_added", Some("operator"), Some("user"), Some(ana_id.as_str())),
            ("cohort.workflow_enabled", Some("operator"), Some("cohort"), Some("pilot_a")),
            ("cohort.workflow_disabled", Some("operator"), Some("cohort"), Some("pilot_a")),
        ],
        "one event per change, none for the repeat"
    );
    assert_eq!(log[0].details, json!({ "account": ana_id, "from": null, "to": "pilot_a", "revision": "1", "reason": null }));
    assert_eq!(
        log[1].details,
        json!({ "cohort": "pilot_a", "workflow": "daily_briefing_v1", "from": { "enabled": false, "revision": "0" }, "to": { "enabled": true, "revision": "2" }, "reason": "All four clients passed the journey" })
    );
    assert_eq!(
        log[2].details,
        json!({ "cohort": "pilot_a", "workflow": "daily_briefing_v1", "from": { "enabled": true, "revision": "2" }, "to": { "enabled": false, "revision": "3" }, "reason": "Rollback: regression on Windows" })
    );
    assert!(log.iter().all(|e| e.outcome == "success" && e.at > 0 && e.actor_kind == "user"));
    assert!(log.windows(2).all(|w| w[0].at <= w[1].at && w[0].id < w[1].id));

    let (code, body) = call(port, "GET", "/api/audit?action=cohort.*", &admin, "").await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(parse(&body)["events"].as_array().map(Vec::len), Some(3), "and in the audit log admins read: {body}");
}

#[tokio::test]
async fn one_cohorts_flag_history_can_be_asked_for_in_full() {
    let (port, _, admin, _) = serve_app().await;
    let long = format!("pilot.{}", "a".repeat(122));
    for cohort in ["pilot_a", long.as_str(), "pilot_b"] {
        set_flag(port, &admin, cohort, true, "Go").await;
    }
    set_flag(port, &admin, &long, false, "Rollback").await;
    let (code, body) = call(port, "GET", &format!("/api/audit?target=cohort:{long}"), &admin, "").await;
    assert_eq!(code, 200, "{body}");
    let got: Vec<(String, String)> = parse(&body)["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["action"].as_str().unwrap().into(), e["targetId"].as_str().unwrap().into()))
        .collect();
    let want = |a: &str| (a.to_string(), long.clone());
    assert_eq!(got, [want("cohort.workflow_disabled"), want("cohort.workflow_enabled")], "newest first, nothing from other cohorts, the id in full");
}

#[tokio::test]
async fn people_move_between_cohorts_and_leave() {
    let (port, app, admin, _) = serve_app().await;
    let (ana_id, ana) = user_with(port, &admin, "ana@example.com", "member").await;
    add_member(port, &admin, "pilot_a", &ana_id).await;
    set_flag(port, &admin, "pilot_a", true, "Passed").await;
    assert_eq!(capabilities(port, &ana).await["workflows"][0]["enabled"], true);

    let moved = add_member(port, &admin, "pilot_b", &ana_id).await;
    assert_eq!((moved["revision"].clone(), moved["cohort"]["id"].clone()), (json!("3"), json!("pilot_b")));
    assert_eq!(capabilities(port, &ana).await, json!({ "revision": "3", "workflows": [{ "id": "daily_briefing_v1", "revision": "0", "cohort": "pilot_b", "enabled": false }] }), "one cohort at a time");
    assert_eq!(add_member(port, &admin, "pilot_b", &ana_id).await["changed"], false);

    let (code, body) = call(port, "DELETE", &format!("/api/admin/cohorts/pilot_a/members/{ana_id}"), &admin, "").await;
    assert_eq!(code, 404, "not in pilot_a any more: {body}");
    let (code, body) = call(port, "DELETE", &format!("/api/admin/cohorts/pilot_b/members/{ana_id}"), &admin, r#"{"reason":"Left the pilot"}"#).await;
    assert_eq!((code, parse(&body)["cohort"]["members"].clone()), (200, json!([])), "{body}");
    assert_eq!(capabilities(port, &ana).await, json!({ "revision": "4", "workflows": [] }));

    let (_, list) = call(port, "GET", "/api/admin/cohorts", &admin, "").await;
    let list = parse(&list);
    assert_eq!(list["revision"], "4");
    let ids: Vec<&str> = list["cohorts"].as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["pilot_a"], "pilot_a keeps its flag; pilot_b has nothing left");
    assert_eq!(list["cohorts"][0]["workflows"][0]["enabled"], true);

    let log = events(&app);
    let actions: Vec<&str> = log.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["cohort.member_added", "cohort.workflow_enabled", "cohort.member_moved", "cohort.member_removed"]);
    assert_eq!(log[2].details, json!({ "account": ana_id, "from": "pilot_a", "to": "pilot_b", "revision": "3", "reason": null }));
    assert_eq!(log[3].details, json!({ "account": ana_id, "from": "pilot_b", "to": null, "revision": "4", "reason": "Left the pilot" }));
}

#[tokio::test]
async fn only_admins_see_or_change_cohorts() {
    let (port, app, admin, key) = serve_app().await;
    let (ana_id, member) = user_with(port, &admin, "ana@example.com", "member").await;
    let (_, reader) = user_with(port, &admin, "r@example.com", "readonly").await;
    let bot = key.auth(&app.db.create_bot_owned("Mine", "#fff", "waddle", "claude", None, false, &ana_id, Visibility::Private).id);
    let writes = [
        ("GET", "/api/admin/cohorts".to_string(), String::new()),
        ("PUT", format!("/api/admin/cohorts/pilot_a/workflows/{DAILY_BRIEFING}"), r#"{"enabled":true,"reason":"Me"}"#.to_string()),
        ("PUT", format!("/api/admin/cohorts/pilot_a/members/{ana_id}"), String::new()),
        ("DELETE", format!("/api/admin/cohorts/pilot_a/members/{ana_id}"), String::new()),
    ];
    for (method, path, body) in &writes {
        for (who, auth) in [("member", &member), ("readonly", &reader), ("bot", &bot)] {
            let (code, res) = call(port, method, path, auth, body).await;
            assert_eq!(code, 403, "{who} {method} {path}: {res}");
        }
        assert_eq!(call(port, method, path, "", body).await.0, 401, "{method} {path}");
    }
    assert!(events(&app).is_empty(), "nothing changed");
    assert_eq!(capabilities(port, &member).await, json!({ "revision": "0", "workflows": [] }));
    let denied = app.db.audit_events(&Filter { actions: vec!["access.denied".into()], ..Default::default() }, 100, true);
    assert!(denied.iter().any(|e| e.details["path"] == "/api/admin/cohorts/pilot_a/workflows/daily_briefing_v1" && e.actor_id.as_deref() == Some(ana_id.as_str())), "refusals are audited too");
}

#[tokio::test]
async fn admins_get_clear_refusals_for_bad_changes() {
    let (port, app, admin, _) = serve_app().await;
    let (ana_id, _) = user_with(port, &admin, "ana@example.com", "member").await;
    let flag = |cohort: &str, workflow: &str| format!("/api/admin/cohorts/{cohort}/workflows/{workflow}");
    for (method, path, body, want) in [
        ("PUT", flag("pilot_a", "live_mode_v1"), r#"{"enabled":true,"reason":"x"}"#.to_string(), 404),
        ("PUT", flag("_pilot", DAILY_BRIEFING), r#"{"enabled":true,"reason":"x"}"#.to_string(), 400),
        ("PUT", flag("pilot_a", DAILY_BRIEFING), r#"{"reason":"x"}"#.to_string(), 400),
        ("PUT", flag("pilot_a", DAILY_BRIEFING), r#"{"enabled":"yes","reason":"x"}"#.to_string(), 400),
        ("PUT", flag("pilot_a", DAILY_BRIEFING), r#"{"enabled":true}"#.to_string(), 400),
        ("PUT", flag("pilot_a", DAILY_BRIEFING), r#"{"enabled":true,"reason":"   "}"#.to_string(), 400),
        ("PUT", flag("pilot_a", DAILY_BRIEFING), format!(r#"{{"enabled":true,"reason":"{}"}}"#, "x".repeat(501)), 400),
        ("PUT", flag("pilot_a", DAILY_BRIEFING), "[true]".to_string(), 400),
        ("PUT", flag("pilot_a", DAILY_BRIEFING), String::new(), 400),
        ("PUT", "/api/admin/cohorts/pilot_a/members/nobody@example.com".to_string(), String::new(), 404),
        ("PUT", format!("/api/admin/cohorts/a%20b/members/{ana_id}"), String::new(), 400),
        ("PUT", format!("/api/admin/cohorts/pilot_a/members/{ana_id}"), r#"{"reason":7}"#.to_string(), 400),
        ("DELETE", format!("/api/admin/cohorts/pilot_a/members/{ana_id}"), String::new(), 404),
    ] {
        let (code, res) = call(port, method, &path, &admin, &body).await;
        assert_eq!(code, want, "{method} {path} {body}: {res}");
        assert!(parse(&res)["error"].is_string(), "{res}");
    }
    assert!(events(&app).is_empty(), "nothing changed");
    let (_, list) = call(port, "GET", "/api/admin/cohorts", &admin, "").await;
    assert_eq!(parse(&list)["revision"], "0");
}

// ---- Server-side enforcement ----

/// A workflow's command route, as R6 will mount one, behind the real sign-in, the version
/// gate and the cohort check, served beside the real router on the same App and Auth.
async fn serve_flagged_command() -> (u16, u16, AppState, String, BotKey) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let flagged = listener.local_addr().unwrap().port();
    let (port, app, admin, key, _, auth) = serve_app_and_auth(|a| a.hosts.extend(crate::allowed_hosts("127.0.0.1", flagged, ""))).await;
    let router = Router::new()
        .route("/api/v1/commands", post(|| async { Json(json!({ "ran": true })) }))
        .route_layer(middleware::from_fn_with_state((app.clone(), DAILY_BRIEFING), cohort::check))
        .layer(middleware::from_fn_with_state(app.clone(), gate::check))
        .layer(middleware::from_fn_with_state(auth, crate::auth))
        .with_state(app.clone());
    tokio::spawn(async move { axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
    (port, flagged, app, admin, key)
}

const COMMAND: &str = r#"{"protocolVersion":"1.0","commandId":"cmd_00000001","kind":"draft.save","threadId":"th_1","baseRev":"1","text":"hi"}"#;

fn disabled(revision: &str) -> Value {
    json!({ "code": "workflow_disabled", "error": "daily_briefing_v1 is off for your cohort.", "workflow": "daily_briefing_v1", "revision": revision })
}

#[tokio::test]
async fn a_workflow_that_is_off_is_refused_whatever_the_client_shows() {
    let (port, flagged, app, admin, key) = serve_flagged_command().await;
    let (ana_id, ana) = user_with(port, &admin, "ana@example.com", "member").await;
    let (_, bo) = user_with(port, &admin, "bo@example.com", "member").await;
    let (_, reader) = user_with(port, &admin, "r@example.com", "readonly").await;
    let mine = key.auth(&app.db.create_bot_owned("Mine", "#fff", "waddle", "claude", None, false, &ana_id, Visibility::Private).id);
    let send = |auth: String, extra: &'static str| async move { call_with(flagged, "POST", "/api/v1/commands", &auth, extra, COMMAND).await };

    let (code, head, body) = send(ana.clone(), V).await;
    assert_eq!((code, parse(&body)), (403, disabled("0")), "in no cohort: off");
    assert_eq!(header(&head, "cache-control"), Some("no-store"));

    add_member(port, &admin, "pilot_a", &ana_id).await;
    let (code, _, body) = send(ana.clone(), V).await;
    assert_eq!((code, parse(&body)), (403, disabled("1")), "in a cohort, off by default");

    set_flag(port, &admin, "pilot_a", true, "Passed").await;
    let (code, _, body) = send(ana.clone(), V).await;
    assert_eq!((code, parse(&body)), (200, json!({ "ran": true })), "on for pilot_a");
    assert_eq!(send(mine.clone(), V).await.0, 200, "and for a Bot acting for a member of it");
    let (code, _, body) = send(bo.clone(), V).await;
    assert_eq!((code, parse(&body)), (403, disabled("2")), "still off for someone outside pilot_a");

    assert_eq!(send(ana.clone(), "SuperBot-Protocol-Version: 0.9\r\n").await.0, 426, "the version gate comes first");
    assert_eq!(send(String::new(), V).await.0, 401, "and sign-in before that");
    assert_eq!(send(reader.clone(), V).await.0, 403, "and roles: read-only people send no commands");

    set_flag(port, &admin, "pilot_a", false, "Rollback").await;
    let (code, _, body) = send(ana.clone(), V).await;
    assert_eq!((code, parse(&body)), (403, disabled("3")), "rolled back: refused at once");
    assert_eq!(send(mine, V).await.0, 403);
}

// ---- The Q20 trace ----

/// Replays `protocol/v1/fixtures/q20-cohort-flag.json` on the real router. Ana starts in
/// `pilot_a` with the workflow turned on and off again, which leaves revision 3 as in the trace.
/// Each commit's `capabilities.changed` is an admin's change here, and the capabilities botd
/// answers afterwards must be that change's. The snapshot and stream (R6) still answer `501`
/// behind the gate; the trace's last, slow response is the one botd gave at revision 4.
#[tokio::test]
async fn q20_replays() {
    let (port, app, admin, _) = serve_app().await;
    let (ana_id, ana) = user_with(port, &admin, "ana@example.com", "member").await;
    add_member(port, &admin, "pilot_a", &ana_id).await;
    set_flag(port, &admin, "pilot_a", true, "Rehearsal").await;
    set_flag(port, &admin, "pilot_a", false, "Rehearsed rollback").await;

    let trace: Value = serde_json::from_str(Q20).unwrap();
    assert_eq!(trace["protocolVersion"], super::VERSION.to_string());
    let mut answered = std::collections::BTreeMap::new();
    let mut applied = None;
    let mut checked = 0;
    for step in trace["steps"].as_array().unwrap() {
        let note = step["note"].as_str().unwrap_or_default();
        if let Some(records) = step.get("sse") {
            for r in records.as_array().unwrap() {
                if r["event"] != "commit" {
                    continue;
                }
                let id = r["id"].as_str().unwrap();
                for change in r["data"]["changes"].as_array().unwrap() {
                    assert_eq!(change["kind"], "capabilities.changed", "{note}");
                    let want = &change["capabilities"];
                    if applied != Some(id.to_string()) {
                        let flag = &want["workflows"][0];
                        assert_eq!(flag["cohort"], "pilot_a");
                        let got = set_flag(port, &admin, "pilot_a", flag["enabled"].as_bool().unwrap(), note).await;
                        assert_eq!(got["revision"], want["revision"], "{note}");
                    }
                    let got = capabilities(port, &ana).await;
                    assert_eq!(&got, want, "{note}");
                    answered.insert(got["revision"].as_str().unwrap().to_string(), got);
                }
                applied = Some(id.to_string());
            }
            checked += 1;
            continue;
        }
        let req = &step["request"];
        let (method, path) = (req["method"].as_str().unwrap(), req["path"].as_str().unwrap());
        let extra: String = req["headers"].as_object().into_iter().flatten().map(|(k, v)| format!("{k}: {}\r\n", v.as_str().unwrap())).collect();
        let want = &step["response"];
        let (code, _, got) = call_with(port, method, path, &ana, &extra, "").await;
        if path == "/api/v1/capabilities" {
            let want_body = &want["body"];
            let revision = want_body["revision"].as_str().unwrap();
            let now = parse(&got);
            assert_eq!(code, want["status"].as_u64().unwrap() as u16, "{note}");
            match answered.get(revision) {
                // Older than what the window has: botd gave exactly this then, and has newer now.
                Some(then) if now["revision"] != revision => {
                    assert_eq!(then, want_body, "{note}");
                    assert!(now["revision"].as_str().unwrap().parse::<u64>().unwrap() > revision.parse::<u64>().unwrap(), "{note}: the window ignores it");
                }
                _ => assert_eq!(&now, want_body, "{note}"),
            }
            answered.insert(now["revision"].as_str().unwrap().to_string(), now);
        } else if path == "/api/v1/snapshot" {
            // The trace's Bots and threads come with R7; the flags are this slice's.
            assert_eq!(code, 200, "{note}: {got}");
            assert_eq!(parse(&got)["capabilities"], want["body"]["capabilities"], "{note}");
        } else {
            // The trace's cursor names its own log, not this Server's; replay_http_tests resumes real ones.
            assert_eq!((path, want["status"].as_u64()), ("/api/v1/events", Some(200)), "{note}");
            assert_eq!((code, parse(&got)["reason"].as_str()), (410, Some("cursor_invalid")), "{note}: {got}");
        }
        checked += 1;
    }
    assert_eq!(checked, trace["steps"].as_array().unwrap().len());
    for (window, expect) in trace["expect"].as_object().unwrap() {
        assert_eq!(capabilities(port, &ana).await["workflows"][0]["enabled"], expect["workflows"][DAILY_BRIEFING], "{window}");
    }
    let actions: Vec<String> = events(&app).into_iter().map(|e| e.action).collect();
    assert_eq!(actions, ["cohort.member_added", "cohort.workflow_enabled", "cohort.workflow_disabled", "cohort.workflow_enabled", "cohort.workflow_disabled"]);
}

// ---- Erasure and concurrency ----

#[tokio::test]
async fn erasing_a_person_takes_them_out_of_their_cohort() {
    let (port, app, admin, _) = serve_app().await;
    let (ana_id, _) = user_with(port, &admin, "ana@example.com", "member").await;
    let tables = |app: &AppState| app.db.with_conn(|c| c.query_row("SELECT count(*) FROM sqlite_master WHERE name LIKE 'protocol_cohort%'", [], |r| r.get::<_, i64>(0)).unwrap());
    assert_eq!(tables(&app), 0, "nobody has touched cohorts");
    app.db.erase_user(&ana_id, "erased-1", None, &[]).expect("erasure works before the cohort tables exist");
    assert_eq!(tables(&app), 0, "and makes none");

    let (bo_id, _) = user_with(port, &admin, "bo@example.com", "member").await;
    let (cy_id, _) = user_with(port, &admin, "cy@example.com", "member").await;
    add_member(port, &admin, "pilot_a", &bo_id).await;
    add_member(port, &admin, "pilot_a", &cy_id).await;
    app.db.erase_user(&bo_id, "erased-2", None, &[]).unwrap();
    let (_, list) = call(port, "GET", "/api/admin/cohorts", &admin, "").await;
    let list = parse(&list);
    assert_eq!(list["revision"], "3", "leaving moves the revision");
    let members: Vec<&str> = list["cohorts"][0]["members"].as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap()).collect();
    assert_eq!(members, [cy_id.as_str()], "the erased person is gone from the cohort");

    // A row left by a botd from before this cleanup can still be removed.
    app.db.with_conn(|c| c.execute("INSERT INTO protocol_cohort_members (account, cohort, revision, changed_at) VALUES (?, 'pilot_a', 3, 0)", [&ana_id])).unwrap();
    let (code, body) = call(port, "DELETE", &format!("/api/admin/cohorts/pilot_a/members/{ana_id}"), &admin, "").await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(parse(&body)["cohort"]["members"].as_array().map(Vec::len), Some(1));
}

/// Admins racing each other: every request either changes something and records exactly
/// that, or changes nothing and records nothing, so the history replays to the end state.
#[tokio::test]
async fn racing_admins_leave_a_history_that_adds_up() {
    let (port, app, admin, _) = serve_app().await;
    let (ana_id, ana) = user_with(port, &admin, "ana@example.com", "member").await;
    add_member(port, &admin, "pilot_a", &ana_id).await;
    let mut tasks = Vec::new();
    for i in 0..48 {
        let (admin, ana_id) = (admin.clone(), ana_id.clone());
        tasks.push(tokio::spawn(async move {
            let (method, path, body) = match i % 4 {
                0 => ("PUT", format!("/api/admin/cohorts/pilot_a/workflows/{DAILY_BRIEFING}"), r#"{"enabled":true,"reason":"on"}"#.to_string()),
                1 => ("PUT", format!("/api/admin/cohorts/pilot_a/workflows/{DAILY_BRIEFING}"), r#"{"enabled":false,"reason":"off"}"#.to_string()),
                2 => ("PUT", format!("/api/admin/cohorts/{}/members/{ana_id}", if i % 8 == 2 { "pilot_a" } else { "pilot_b" }), String::new()),
                _ => ("DELETE", format!("/api/admin/cohorts/{}/members/{ana_id}", if i % 8 == 3 { "pilot_a" } else { "pilot_b" }), String::new()),
            };
            let (code, res) = call(port, method, &path, &admin, &body).await;
            assert!(code == 200 || (method == "DELETE" && code == 404), "{method} {path}: {code} {res}");
            (code == 200).then(|| parse(&res)["changed"] == true).unwrap_or(false)
        }));
    }
    let mut changed = 0;
    for t in tasks {
        changed += usize::from(t.await.unwrap());
    }
    let log = events(&app);
    assert_eq!(log.len(), changed + 1, "one event per real change, plus the first add");
    let mut flag = (false, "0".to_string());
    let mut member: Option<String> = None;
    for (i, e) in log.iter().enumerate() {
        let d = &e.details;
        let revision = if e.action.starts_with("cohort.workflow_") { &d["to"]["revision"] } else { &d["revision"] };
        assert_eq!(revision, &json!((i + 1).to_string()), "{}: revisions in order, no gaps", e.action);
        if e.action.starts_with("cohort.workflow_") {
            assert_eq!((d["from"]["enabled"].as_bool().unwrap(), d["from"]["revision"].as_str().unwrap().to_string()), flag, "{i}: from what was there");
            assert_ne!(d["to"]["enabled"].as_bool(), Some(flag.0), "{i}: a real change");
            flag = (d["to"]["enabled"].as_bool().unwrap(), d["to"]["revision"].as_str().unwrap().to_string());
        } else {
            assert_eq!(d["from"].as_str(), member.as_deref(), "{i}: {} from where they were", e.action);
            let to = d["to"].as_str().map(String::from);
            assert_ne!(to, member, "{i}: a real change");
            let want = match (&member, &to) {
                (_, None) => "cohort.member_removed",
                (None, Some(_)) => "cohort.member_added",
                (Some(_), Some(_)) => "cohort.member_moved",
            };
            assert_eq!(e.action, want, "{i}");
            member = to;
        }
    }
    let (_, list) = call(port, "GET", "/api/admin/cohorts", &admin, "").await;
    assert_eq!(parse(&list)["revision"], json!(log.len().to_string()));
    let caps = capabilities(port, &ana).await;
    assert_eq!(caps["revision"], json!(log.len().to_string()));
    match &member {
        Some(c) if c == "pilot_a" => assert_eq!(caps["workflows"][0]["enabled"], flag.0),
        Some(c) => assert_eq!(caps["workflows"][0]["cohort"], c.as_str()),
        None => assert_eq!(caps["workflows"], json!([])),
    }
}
