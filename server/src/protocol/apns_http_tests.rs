//! `/api/v1/push/apns` on the real router (ADR 0370): Apple devices registered, rotated and
//! removed behind the version gate and sign-in, and sent to through a stand-in APNs that
//! speaks HTTP/2, beside Expo, with devices APNs calls gone forgotten.

use crate::notify::apns::tests::{Mock, T1, T2, T3, apns, p8};
use crate::notify::{self, push};
use crate::tests::{call, call_with, serve_app};
use crate::users_http_tests::{parse, signed_in, user_with};
use crate::*;

const V1: &str = "SuperBot-Protocol-Version: 1.0\r\n";
const PATH: &str = "/api/v1/push/apns";

/// Push through a recording Expo and a stand-in APNs.
async fn with_both(app: &App) -> (push::fake::Recorder, Mock) {
    let rec = push::fake::Recorder::default();
    let mock = Mock::start().await;
    let (pem, _) = p8();
    let mut p = push::Push::new(Box::new(rec.clone()), users::SessionConfig::default()).with_apns(apns(&mock, Some(pem)));
    p.routine_window = Duration::ZERO;
    p.set_server_id(app.protocol.server_id(&app.db));
    let n = notify::Notifier::new(None, Some("https://bots.example.com".into())).with_push(p);
    assert!(app.notifier.set(Arc::new(n)).is_ok());
    (rec, mock)
}

async fn v1(port: u16, method: &str, auth: &str, body: Value) -> (u16, Value) {
    let body = if body.is_null() { String::new() } else { body.to_string() };
    let (code, _, res) = call_with(port, method, PATH, auth, V1, &body).await;
    (code, serde_json::from_str(&res).unwrap_or(Value::Null))
}

async fn session_of(port: u16, auth: &str) -> String {
    let (_, me) = call(port, "GET", "/api/auth/me", auth, "").await;
    parse(&me)["session"]["id"].as_str().unwrap().to_string()
}

async fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..500 {
        if let Some(v) = f() {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

fn push_events(app: &App) -> Vec<db::AuditEvent> {
    let f = audit::Filter::from_query(&HashMap::from([("action".to_string(), "push.*".to_string())])).unwrap();
    app.db.audit_events(&f, 100, true)
}

#[tokio::test]
async fn apns_is_off_until_an_operator_turns_it_on() {
    let (port, app, admin, key) = serve_app().await;
    let (_, ada) = user_with(port, &admin, "apns-off@example.com", "member").await;
    let (code, v) = v1(port, "GET", &ada, Value::Null).await;
    assert_eq!((code, v["available"].as_bool(), v["environment"].is_null(), v["device"].is_null()), (200, Some(false), true, true), "{v}");
    let (code, v) = v1(port, "PUT", &ada, json!({ "token": T1, "platform": "ios" })).await;
    assert_eq!((code, v["code"].as_str()), (409, Some("invalid_request")), "{v}");
    assert!(v["error"].as_str().unwrap().contains("PUSH_PROVIDER=apns"), "{v}");
    // Without the version, the gate answers first.
    assert_eq!(call(port, "GET", PATH, &ada, "").await.0, 426);
    assert_eq!(call_with(port, "GET", PATH, "", V1, "").await.0, 401);
    let (code, v) = v1(port, "GET", &admin, Value::Null).await;
    assert_eq!((code, v["code"].as_str()), (403, Some("forbidden")), "the shared password has no session: {v}");
    let bot = key.auth(&app.db.create_bot("A", "#fff", "waddle", "claude", None, false).id);
    assert_eq!(v1(port, "GET", &bot, Value::Null).await.0, 403);
}

#[tokio::test]
async fn an_apple_device_is_registered_rotated_and_removed_per_session() {
    let (port, app, admin, _) = serve_app().await;
    with_both(&app).await;
    let (ada_id, ada) = user_with(port, &admin, "apns-reg@example.com", "member").await;
    let (_, rae) = user_with(port, &admin, "apns-rae@example.com", "readonly").await;
    assert_eq!(v1(port, "PUT", &rae, json!({ "token": T3, "platform": "ios" })).await.0, 403, "read-only people add no device");
    assert_eq!(v1(port, "DELETE", &rae, Value::Null).await.0, 200, "but anyone can remove theirs");

    let (code, v) = v1(port, "GET", &ada, Value::Null).await;
    assert_eq!((code, v["available"].as_bool(), v["environment"].as_str(), v["device"].is_null()), (200, Some(true), Some("sandbox"), true), "{v}");
    for (bad, why) in [
        (json!({ "token": "ExponentPushToken[x]", "platform": "ios" }), "an Expo token"),
        (json!({ "token": &T1[..60], "platform": "ios" }), "too short"),
        (json!({ "token": T1, "platform": "android" }), "not Apple"),
        (json!({ "token": T1, "platform": "ios", "routines": "yes" }), "routines"),
        (json!("just a string"), "not an object"),
    ] {
        let (code, v) = v1(port, "PUT", &ada, bad).await;
        assert_eq!((code, v["code"].as_str()), (400, Some("invalid_request")), "{why}: {v}");
    }
    let (code, _, res) = call_with(port, "PUT", PATH, &ada, V1, "not json").await;
    assert_eq!(code, 400, "{res}");

    let upper = "AB".repeat(32);
    let (code, v) = v1(port, "PUT", &ada, json!({ "token": upper, "platform": "macos" })).await;
    assert_eq!(code, 200, "{v}");
    let d = v["device"].clone();
    assert_eq!((d["platform"].as_str(), d["approvals"].as_bool(), d["routines"].as_bool()), (Some("macos"), Some(true), Some(true)));
    assert!(!v.to_string().to_ascii_lowercase().contains(&"ab".repeat(8)), "the token never comes back: {v}");
    let s = session_of(port, &ada).await;
    let stored = app.db.session_push_device(&s).unwrap();
    assert_eq!((stored.provider.as_str(), stored.token.as_str()), ("apns", "ab".repeat(32).as_str()), "kept lowercase");

    let (_, again) = v1(port, "PUT", &ada, json!({ "token": "ab".repeat(32), "platform": "macos" })).await;
    assert_eq!(again["device"]["id"], d["id"], "the same device, unchanged");
    let (_, v) = v1(port, "PUT", &ada, json!({ "token": "ab".repeat(32), "platform": "macos", "approvals": false })).await;
    assert_eq!((v["device"]["approvals"].as_bool(), v["device"]["routines"].as_bool()), (Some(false), Some(true)));

    // The OS hands the app a new token: same device, new token, switches kept.
    let (code, v) = v1(port, "PUT", &ada, json!({ "token": T1, "platform": "macos" })).await;
    assert_eq!((code, &v["device"]["id"], v["device"]["approvals"].as_bool()), (200, &d["id"], Some(false)), "{v}");
    assert_eq!(app.db.session_push_device(&s).unwrap().token, T1);

    // The same token from another session of hers moves there.
    let ada2 = signed_in(port, &admin, &ada_id).await.unwrap();
    let (code, _) = v1(port, "PUT", &ada2, json!({ "token": T1, "platform": "ios" })).await;
    assert_eq!(code, 200);
    assert!(app.db.session_push_device(&s).is_none(), "one token, one session");
    let s2 = session_of(port, &ada2).await;

    // Removing only touches an Apple device: an Expo one on the session stays.
    let (code, v) = v1(port, "DELETE", &ada2, Value::Null).await;
    assert_eq!((code, v["device"].is_null()), (200, true), "{v}");
    assert!(app.db.session_push_device(&s2).is_none());
    let (code, _) = call(port, "PUT", "/api/me/push", &ada2, &json!({ "token": "ExponentPushToken[ada-2]", "platform": "ios" }).to_string()).await;
    assert_eq!(code, 200);
    let (_, v) = v1(port, "GET", &ada2, Value::Null).await;
    assert!(v["device"].is_null(), "the Expo device isn't APNs's: {v}");
    v1(port, "DELETE", &ada2, Value::Null).await;
    assert_eq!(app.db.session_push_device(&s2).map(|d| d.provider).as_deref(), Some("expo"));

    let events = push_events(&app);
    let actions: Vec<&str> = events.iter().filter(|e| e.actor_id.as_deref() == Some(ada_id.as_str())).map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["push.registered", "push.updated", "push.rotated", "push.registered", "push.unregistered", "push.registered"]);
    let all = serde_json::to_string(&events.iter().map(|e| &e.details).collect::<Vec<_>>()).unwrap();
    assert!(!all.contains(T1) && !all.to_ascii_lowercase().contains(&"ab".repeat(8)), "no token in the audit log: {all}");
}

#[tokio::test]
async fn expo_and_apns_both_deliver_and_dead_apple_tokens_are_forgotten() {
    let (port, app, admin, _) = serve_app().await;
    let (rec, mock) = with_both(&app).await;
    let (ada_id, phone) = user_with(port, &admin, "apns-both@example.com", "member").await;
    let mac = signed_in(port, &admin, &ada_id).await.unwrap();
    let old_ipad = signed_in(port, &admin, &ada_id).await.unwrap();
    let wrong_app = signed_in(port, &admin, &ada_id).await.unwrap();
    let (code, _) = call(port, "PUT", "/api/me/push", &phone, &json!({ "token": "ExponentPushToken[ada-phone]", "platform": "android" }).to_string()).await;
    assert_eq!(code, 200);
    for (auth, token, platform) in [(&mac, T1, "macos"), (&old_ipad, T2, "ios"), (&wrong_app, T3, "ios")] {
        assert_eq!(v1(port, "PUT", auth, json!({ "token": token, "platform": platform })).await.0, 200);
    }
    mock.answer(T2, 410, "Unregistered");
    mock.answer(T3, 400, "BadDeviceToken");

    let bot = app.db.create_bot_owned("Payroll runner", "#fff", "waddle", "claude", None, false, &ada_id, acl::Visibility::Private);
    let m = app.db.add_message(&bot.id, "routine", "R: wire $9,400 to alice@example.com", None, false, Some("queued"));
    notify::routine_done(&app, &bot, &m);

    until("Expo's push", || (!rec.to("ExponentPushToken[ada-phone]").is_empty()).then_some(())).await;
    until("APNs's pushes", || (mock.seen().len() == 3).then_some(())).await;
    let (s2, s3) = (session_of(port, &old_ipad).await, session_of(port, &wrong_app).await);
    until("the dead devices to go", || (app.db.session_push_device(&s2).is_none() && app.db.session_push_device(&s3).is_none()).then_some(())).await;
    assert_eq!(app.db.session_push_device(&session_of(port, &mac).await).map(|d| d.token).as_deref(), Some(T1), "the live Mac stays");

    // Expo still gets its title and link; APNs only the fixed sentence and IDs.
    let expo = &rec.to("ExponentPushToken[ada-phone]")[0];
    assert!(expo.body.contains("Payroll runner") || expo.title.contains("Payroll runner"), "{expo:?}");
    let server_id = app.protocol.server_id(&app.db).to_string();
    for s in mock.seen() {
        assert_eq!(s.version, axum::http::Version::HTTP_2);
        let text = s.body.to_string();
        for w in ["Payroll", "9,400", "alice@example.com", "R: ", "bots.example.com", "/home"] {
            assert!(!text.contains(w), "{w} reached APNs: {text}");
        }
        assert_eq!((s.body["sb"]["kind"].as_str(), s.body["sb"]["thread"].as_str(), s.body["sb"]["server"].as_str()), (Some("routine"), Some(bot.id.as_str()), Some(server_id.as_str())));
        assert_eq!(s.body["aps"]["alert"]["body"], "A scheduled routine finished.");
    }

    let gone = until("the audit events", || {
        let e: Vec<_> = push_events(&app).into_iter().filter(|e| e.action == "push.unregistered").collect();
        (e.len() == 2).then_some(e)
    })
    .await;
    let mut codes: Vec<&str> = gone.iter().map(|e| e.details["code"].as_str().unwrap()).collect();
    codes.sort();
    assert_eq!(codes, ["BadDeviceToken", "Unregistered"]);
    for e in &gone {
        assert_eq!((e.actor_id.as_deref(), e.details["reason"].as_str(), e.details["provider"].as_str()), (Some("notifications"), Some("provider_gone"), Some("apns")));
    }
}
