//! HTTP tests for people's API keys (ADR 0353), on the real router.

use crate::tests::{audit_list, call, serve_app_with};
use crate::users_http_tests::{parse, user_with};
use crate::*;

async fn post(port: u16, path: &str, auth: &str, body: Value) -> (u16, Value) {
    let (code, res) = call(port, "POST", path, auth, &body.to_string()).await;
    (code, parse(&res))
}

/// A new key for whoever `auth` is: its id and its Authorization.
async fn key_for(port: u16, auth: &str, body: Value) -> (String, String) {
    let (code, res) = post(port, "/api/me/api-keys", auth, body).await;
    assert_eq!(code, 201, "{res}");
    (res["id"].as_str().unwrap().to_string(), format!("Bearer {}", res["key"].as_str().unwrap()))
}

async fn me(port: u16, auth: &str) -> u16 {
    call(port, "GET", "/api/auth/me", auth, "").await.0
}

#[tokio::test]
async fn a_key_is_shown_once_and_signs_in_as_its_owner() {
    let (port, _, admin, _) = serve_app_with(|_| {}).await;
    let (uid, member) = user_with(port, &admin, "ada@example.com", "member").await;
    let (code, made) = post(port, "/api/me/api-keys", &member, json!({ "label": "Laptop CLI", "expiresInDays": 30 })).await;
    assert_eq!(code, 201, "{made}");
    let key = made["key"].as_str().unwrap().to_string();
    assert!(key.starts_with("sbk_") && key.len() == 4 + 64, "{key}");
    assert_eq!(made["last4"].as_str(), Some(&key[key.len() - 4..]));
    assert_eq!((made["label"].as_str(), made["readOnly"].as_bool()), (Some("Laptop CLI"), Some(false)));
    let id = made["id"].as_str().unwrap().to_string();
    let auth = format!("Bearer {key}");

    let (code, body) = call(port, "GET", "/api/auth/me", &auth, "").await;
    let v = parse(&body);
    assert_eq!(code, 200, "{body}");
    assert_eq!((v["user"]["id"].as_str(), v["method"].as_str(), v["apiKey"]["id"].as_str()), (Some(uid.as_str()), Some("api_key"), Some(id.as_str())), "{v}");

    let (code, body) = call(port, "GET", "/api/me/api-keys", &member, "").await;
    assert_eq!(code, 200, "{body}");
    assert!(!body.contains(&key) && !body.contains("sbk_"), "the list never shows a key: {body}");
    let keys = parse(&body)["keys"].as_array().cloned().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!((keys[0]["id"].as_str(), keys[0]["lastUsedAt"].is_i64()), (Some(id.as_str()), true), "{body}");

    // The audit log names the key by id, never the key.
    let (code, body) = call(port, "PUT", "/api/me/secrets/OPENAI_API_KEY", &auth, &json!({ "value": "sk-test" }).to_string()).await;
    assert!(code < 300, "{code} {body}");
    let (_, body) = call(port, "GET", "/api/audit?limit=1000", &admin, "").await;
    assert!(!body.contains(&key), "audit leaks the key");
    let ev = audit_list(&body);
    assert!(ev.iter().any(|e| e["action"] == "api_key.created" && e["targetId"] == id.as_str() && e["details"]["last4"] == made["last4"]), "{ev:?}");
    assert!(ev.iter().any(|e| e["authMethod"] == "api_key" && e["sessionId"] == id.as_str() && e["actorId"] == uid.as_str()), "{ev:?}");

    // A wrong key is a failed sign-in.
    assert_eq!(me(port, &format!("Bearer sbk_{}", "0".repeat(64))).await, 401);
    let (_, body) = call(port, "GET", "/api/audit?limit=1000", &admin, "").await;
    assert!(audit_list(&body).iter().any(|e| e["action"] == "auth.login_failed" && e["details"]["method"] == "api_key"));
}

#[tokio::test]
async fn a_key_cant_manage_keys_change_the_password_or_touch_sign_in() {
    let (port, _, admin, _) = serve_app_with(|_| {}).await;
    let (_, member) = user_with(port, &admin, "ada@example.com", "member").await;
    let (id, key) = key_for(port, &member, json!({ "label": "Script" })).await;
    assert_eq!(call(port, "GET", "/api/me/api-keys", &key, "").await.0, 403);
    assert_eq!(post(port, "/api/me/api-keys", &key, json!({ "label": "Another" })).await.0, 403);
    assert_eq!(post(port, &format!("/api/me/api-keys/{id}/rotate"), &key, json!({})).await.0, 403);
    assert_eq!(call(port, "DELETE", &format!("/api/me/api-keys/{id}"), &key, "").await.0, 403);
    assert_eq!(call(port, "PUT", "/api/me/password", &key, &json!({ "password": "correct horse battery" }).to_string()).await.0, 403);
    assert_eq!(post(port, "/api/auth/mfa/enroll", &key, json!({})).await.0, 403);
    assert_eq!(call(port, "GET", "/api/me/sessions", &key, "").await.0, 403);
    assert_eq!(call(port, "DELETE", "/api/me/sessions/s1", &key, "").await.0, 403);
    assert_eq!(me(port, &key).await, 200);
}

#[tokio::test]
async fn read_only_keys_only_read_and_never_more_than_the_readonly_role() {
    let (port, _, admin, _) = serve_app_with(|_| {}).await;
    let (_, ro) = key_for(port, &admin, json!({ "label": "Dashboards", "readOnly": true })).await;
    let (_, full) = key_for(port, &admin, json!({ "label": "Ops" })).await;
    assert_eq!(call(port, "GET", "/api/state", &ro, "").await.0, 200);
    let (code, body) = call(port, "PUT", "/api/me/secrets/OPENAI_API_KEY", &ro, &json!({ "value": "sk-x" }).to_string()).await;
    assert_eq!(code, 403, "{body}");
    assert!(body.contains("read-only"), "{body}");
    // Its owner is an admin; the key still can't read the audit log.
    assert_eq!(call(port, "GET", "/api/audit", &ro, "").await.0, 403);
    assert_eq!(call(port, "GET", "/api/audit", &full, "").await.0, 200);
    let (_, body) = call(port, "GET", "/api/auth/me", &ro, "").await;
    let perms = parse(&body)["permissions"].clone();
    assert_eq!(perms, json!(["account", "read", "review"]), "{body}");
}

#[tokio::test]
async fn revoked_expired_and_disabled_owners_keys_are_refused() {
    let (port, app, admin, _) = serve_app_with(|_| {}).await;
    let (uid, member) = user_with(port, &admin, "ada@example.com", "member").await;
    let (a, key_a) = key_for(port, &member, json!({ "label": "A" })).await;
    let (b, key_b) = key_for(port, &member, json!({ "label": "B" })).await;
    let (_, key_c) = key_for(port, &member, json!({ "label": "C" })).await;

    let (code, _) = call(port, "DELETE", &format!("/api/me/api-keys/{a}"), &member, "").await;
    assert_eq!(code, 200);
    assert_eq!(me(port, &key_a).await, 401);
    assert_eq!(call(port, "DELETE", &format!("/api/me/api-keys/{a}"), &member, "").await.0, 404, "twice is once");

    app.db.set_api_key_times(&b, Some(db::now() - 1), None, None);
    assert_eq!(me(port, &key_b).await, 401);
    let (_, body) = call(port, "GET", "/api/me/api-keys", &member, "").await;
    assert_eq!(parse(&body)["keys"].as_array().map(Vec::len), Some(1), "only live keys are listed: {body}");

    assert_eq!(me(port, &key_c).await, 200);
    assert_eq!(call(port, "PATCH", &format!("/api/users/{uid}"), &admin, &json!({ "status": "disabled" }).to_string()).await.0, 200);
    assert_eq!(me(port, &key_c).await, 401);

    let (_, body) = call(port, "GET", "/api/audit?limit=1000", &admin, "").await;
    let ev = audit_list(&body);
    assert!(ev.iter().any(|e| e["action"] == "api_key.revoked" && e["targetId"] == a.as_str()));
    assert!(ev.iter().any(|e| e["action"] == "auth.login_failed" && e["details"]["method"] == "api_key" && e["details"]["reason"] == "revoked"), "{ev:?}");
}

#[tokio::test]
async fn rotating_keeps_the_old_key_for_the_grace_period_only() {
    let (port, app, admin, _) = serve_app_with(|_| {}).await;
    let (_, member) = user_with(port, &admin, "ada@example.com", "member").await;
    let (old, old_key) = key_for(port, &member, json!({ "label": "CI", "readOnly": true, "expiresInDays": 365 })).await;

    assert_eq!(post(port, &format!("/api/me/api-keys/{old}/rotate"), &member, json!({ "graceMinutes": 5 })).await.0, 400);
    let (code, r) = post(port, &format!("/api/me/api-keys/{old}/rotate"), &member, json!({ "graceMinutes": 60 })).await;
    assert_eq!(code, 201, "{r}");
    let new_key = format!("Bearer {}", r["key"].as_str().unwrap());
    assert_eq!((r["label"].as_str(), r["readOnly"].as_bool(), r["replaced"]["id"].as_str()), (Some("CI"), Some(true), Some(old.as_str())), "{r}");
    assert_eq!(me(port, &old_key).await, 200, "within the grace period");
    assert_eq!(me(port, &new_key).await, 200);
    assert_eq!(post(port, &format!("/api/me/api-keys/{old}/rotate"), &member, json!({})).await.0, 409, "once");

    let ends = app.db.api_key(&old).unwrap().ends_at.unwrap();
    app.db.set_api_key_times(&old, app.db.api_key(&old).unwrap().expires_at, Some(db::now() - 1), None);
    assert!(ends > db::now() + 59 * 60_000);
    assert_eq!(me(port, &old_key).await, 401, "after the grace period");

    // No grace: the old one ends now.
    let new = r["id"].as_str().unwrap();
    let (code, r2) = post(port, &format!("/api/me/api-keys/{new}/rotate"), &member, json!({ "graceMinutes": 0 })).await;
    assert_eq!(code, 201, "{r2}");
    assert_eq!(me(port, &new_key).await, 401);
    assert_eq!(me(port, &format!("Bearer {}", r2["key"].as_str().unwrap())).await, 200);

    // The grace period never outlasts the old key's own expiry.
    let soon = r2["id"].as_str().unwrap();
    let expires = db::now() + 10 * 60_000;
    app.db.set_api_key_times(soon, Some(expires), None, None);
    let (code, r3) = post(port, &format!("/api/me/api-keys/{soon}/rotate"), &member, json!({ "graceMinutes": 1440 })).await;
    assert_eq!((code, r3["replaced"]["endsAt"].as_i64()), (201, Some(expires)), "{r3}");
    assert_eq!(app.db.api_key(soon).unwrap().ends_at, Some(expires));

    let (_, body) = call(port, "GET", "/api/audit?limit=1000", &admin, "").await;
    assert!(!body.contains(r["key"].as_str().unwrap()) && !body.contains(r2["key"].as_str().unwrap()), "audit leaks a key");
    assert!(audit_list(&body).iter().any(|e| e["action"] == "api_key.rotated" && e["targetId"] == old.as_str() && e["details"]["graceMinutes"] == 60));
}

#[tokio::test]
async fn expiry_choices_and_the_limit_of_twenty() {
    let (port, _, admin, _) = serve_app_with(|_| {}).await;
    let (_, member) = user_with(port, &admin, "ada@example.com", "member").await;
    for bad in [json!({ "label": "" }), json!({ "label": "x", "expiresInDays": 7 }), json!({ "label": "x", "expiresInDays": null })] {
        assert_eq!(post(port, "/api/me/api-keys", &member, bad.clone()).await.0, 400, "{bad}");
    }
    // Never expiring needs API_KEY_MAX_DAYS=none, even for admins.
    assert_eq!(post(port, "/api/me/api-keys", &admin, json!({ "label": "x", "expiresInDays": null })).await.0, 400);
    for i in 0..20 {
        key_for(port, &member, json!({ "label": format!("key {i}"), "expiresInDays": 90 })).await;
    }
    let (code, res) = post(port, "/api/me/api-keys", &member, json!({ "label": "one too many" })).await;
    assert_eq!(code, 409, "{res}");
}

#[tokio::test]
async fn parallel_creates_stop_at_twenty() {
    let (port, app, admin, _) = serve_app_with(|_| {}).await;
    let (uid, member) = user_with(port, &admin, "ada@example.com", "member").await;
    for i in 0..19 {
        key_for(port, &member, json!({ "label": format!("key {i}") })).await;
    }
    let tries = (0..6).map(|i| post(port, "/api/me/api-keys", &member, json!({ "label": format!("race {i}") })));
    let codes: Vec<u16> = futures_util::future::join_all(tries).await.into_iter().map(|r| r.0).collect();
    assert_eq!(codes.iter().filter(|c| **c == 201).count(), 1, "{codes:?}");
    assert_eq!(app.db.live_api_keys(&uid, crate::db::now()).len(), 20);
}

#[tokio::test]
async fn api_key_max_days_caps_keys_and_none_lets_admins_skip_expiry() {
    let (port, _, admin, _) = serve_app_with(|a| a.api_keys = api_keys::Settings { max_days: Some(90) }).await;
    assert_eq!(post(port, "/api/me/api-keys", &admin, json!({ "label": "x", "expiresInDays": 365 })).await.0, 400);
    assert_eq!(post(port, "/api/me/api-keys", &admin, json!({ "label": "x", "expiresInDays": 90 })).await.0, 201);

    let (port, _, admin, _) = serve_app_with(|a| a.api_keys = api_keys::Settings { max_days: None }).await;
    let (_, member) = user_with(port, &admin, "ada@example.com", "member").await;
    assert_eq!(post(port, "/api/me/api-keys", &member, json!({ "label": "x", "expiresInDays": null })).await.0, 400);
    let (code, res) = post(port, "/api/me/api-keys", &admin, json!({ "label": "x", "expiresInDays": null })).await;
    assert_eq!((code, res["expiresAt"].is_null()), (201, true), "{res}");
}

#[tokio::test]
async fn a_demoted_admin_cant_rotate_a_key_into_never_expiring() {
    let (port, _, admin, _) = serve_app_with(|a| a.api_keys = api_keys::Settings { max_days: None }).await;
    let (uid, bo) = user_with(port, &admin, "bo@example.com", "admin").await;
    let (id, _) = key_for(port, &bo, json!({ "label": "x", "expiresInDays": null })).await;
    let (code, res) = post(port, &format!("/api/me/api-keys/{id}/rotate"), &bo, json!({})).await;
    assert_eq!((code, res["expiresAt"].is_null()), (201, true), "an admin keeps it: {res}");
    let id = res["id"].as_str().unwrap().to_string();
    assert_eq!(call(port, "PATCH", &format!("/api/users/{uid}"), &admin, &json!({ "role": "member" }).to_string()).await.0, 200);
    let (code, res) = post(port, &format!("/api/me/api-keys/{id}/rotate"), &bo, json!({})).await;
    assert_eq!(code, 201, "{res}");
    assert!(res["expiresAt"].as_i64().is_some(), "a member's rotated key expires: {res}");
}

#[tokio::test]
async fn erasure_deletes_the_keys() {
    let (port, app, admin, _) = serve_app_with(|_| {}).await;
    let (uid, member) = user_with(port, &admin, "ada@example.com", "member").await;
    let (id, key) = key_for(port, &member, json!({ "label": "Laptop" })).await;
    let (code, body) = call(port, "POST", &format!("/api/users/{uid}/erase"), &admin, "{}").await;
    assert_eq!(code, 200, "{body}");
    assert!(app.db.api_key(&id).is_none());
    assert_eq!(me(port, &key).await, 401);
}

#[tokio::test]
async fn a_key_cant_mint_credentials_or_change_anyones_sign_in() {
    let (port, _, admin, _) = serve_app_with(|_| {}).await;
    let (uid, _) = user_with(port, &admin, "ada@example.com", "member").await;
    let (_, key) = key_for(port, &admin, json!({ "label": "Ops" })).await;
    let routes = [
        ("POST", format!("/api/users/{uid}/login-codes"), "{}"),
        ("POST", format!("/api/users/{uid}/password-reset"), "{}"),
        ("GET", format!("/api/users/{uid}/identities"), ""),
        ("POST", format!("/api/users/{uid}/identities"), r#"{"provider":"x","subject":"y"}"#),
        ("DELETE", format!("/api/users/{uid}/identities/i1"), ""),
        ("DELETE", format!("/api/users/{uid}/sessions"), ""),
        ("DELETE", format!("/api/users/{uid}/mfa"), ""),
        ("POST", format!("/api/users/{uid}/machine/enrollment"), "{}"),
        ("DELETE", format!("/api/users/{uid}/machine/certificates"), ""),
        ("GET", "/api/sessions".into(), ""),
        ("DELETE", "/api/sessions/s1".into(), ""),
        ("POST", "/api/service-accounts/sa1/tokens".into(), "{}"),
        ("POST", "/api/service-accounts/sa1/tokens/t1/rotate".into(), "{}"),
        ("POST", "/api/scim/tokens".into(), "{}"),
        ("POST", "/api/scim/tokens/t1/rotate".into(), "{}"),
        ("PUT", "/api/auth/mfa/policy".into(), "{}"),
        ("POST", "/api/auth/logout".into(), ""),
    ];
    for (i, (m, path, body)) in routes.into_iter().enumerate() {
        let (code, res) = call(port, m, &path, &key, body).await;
        assert_eq!(code, 403, "route {i}: {res}");
        assert!(res.contains("sign in to the app"), "route {i}: {res}");
    }
    assert_eq!(call(port, "GET", &format!("/api/users/{uid}"), &key, "").await.0, 200, "the rest of what its owner may do");
    for name in ["PASSWORD", "AUTH", "TOKENS"] {
        let (code, res) = call(port, "PUT", &format!("/api/me/secrets/{name}"), &key, &json!({ "value": "v" }).to_string()).await;
        assert!(code < 300, "a secret named {name}: {code} {res}");
        let (code, res) = call(port, "DELETE", &format!("/api/me/secrets/{name}"), &key, "").await;
        assert!(code < 300, "a secret named {name}: {code} {res}");
    }
}

#[tokio::test]
async fn an_admins_read_only_key_sees_only_what_the_readonly_role_does() {
    let (port, _, admin, _) = serve_app_with(|_| {}).await;
    let (_, ada) = user_with(port, &admin, "ada@example.com", "member").await;
    let (code, made) = call(port, "POST", "/api/bots", &ada, r#"{"name":"Diary","visibility":"private"}"#).await;
    assert_eq!(code, 201, "{made}");
    let id = parse(&made)["id"].as_str().unwrap().to_string();
    let (_, ro) = key_for(port, &admin, json!({ "label": "Dashboards", "readOnly": true })).await;
    let (_, full) = key_for(port, &admin, json!({ "label": "Ops" })).await;
    for path in ["/api/state", "/api/bots"] {
        let (code, body) = call(port, "GET", path, &full, "").await;
        assert!(code == 200 && body.contains(&id), "{path}: {body}");
        let (code, body) = call(port, "GET", path, &ro, "").await;
        assert_eq!(code, 200, "{path}: {body}");
        assert!(!body.contains(&id), "{path} shows another's private Bot to a read-only key: {body}");
    }
    assert!(matches!(call(port, "GET", &format!("/api/bots/{id}"), &ro, "").await.0, 403 | 404));
    let (_, body) = call(port, "GET", "/api/auth/me", &ro, "").await;
    assert_eq!(parse(&body)["user"]["role"], "readonly", "{body}");
}

#[tokio::test]
async fn keys_in_their_grace_period_count_toward_the_limit() {
    let (port, _, admin, _) = serve_app_with(|_| {}).await;
    let (_, member) = user_with(port, &admin, "ada@example.com", "member").await;
    let (first, _) = key_for(port, &member, json!({ "label": "key 0" })).await;
    for i in 1..20 {
        key_for(port, &member, json!({ "label": format!("key {i}") })).await;
    }
    let (code, res) = post(port, &format!("/api/me/api-keys/{first}/rotate"), &member, json!({ "graceMinutes": 60 })).await;
    assert_eq!(code, 409, "a grace period would make 21: {res}");
    let (code, res) = post(port, &format!("/api/me/api-keys/{first}/rotate"), &member, json!({ "graceMinutes": 0 })).await;
    assert_eq!(code, 201, "{res}");
    let (_, body) = call(port, "GET", "/api/me/api-keys", &member, "").await;
    let keys = parse(&body)["keys"].as_array().cloned().unwrap();
    let (code, res) = post(port, &format!("/api/me/api-keys/{}/rotate", keys[1]["id"].as_str().unwrap()), &member, json!({ "graceMinutes": 1440 })).await;
    assert_eq!(code, 409, "{res}");

    let (_, other) = user_with(port, &admin, "bo@example.com", "member").await;
    let (k, _) = key_for(port, &other, json!({ "label": "key 0" })).await;
    for i in 1..19 {
        key_for(port, &other, json!({ "label": format!("key {i}") })).await;
    }
    assert_eq!(post(port, &format!("/api/me/api-keys/{k}/rotate"), &other, json!({ "graceMinutes": 60 })).await.0, 201);
    let (code, res) = post(port, "/api/me/api-keys", &other, json!({ "label": "one too many" })).await;
    assert_eq!(code, 409, "the rotated key still counts: {res}");
}

#[tokio::test]
async fn the_list_offers_the_expiry_choices_the_server_allows() {
    let choices = |v: &Value| (v["expiryChoices"].clone(), v["neverExpires"].clone(), v["defaultExpiryDays"].clone());
    let (port, _, admin, _) = serve_app_with(|_| {}).await;
    let (_, member) = user_with(port, &admin, "ada@example.com", "member").await;
    let (_, body) = call(port, "GET", "/api/me/api-keys", &member, "").await;
    assert_eq!(choices(&parse(&body)), (json!([30, 90, 365]), json!(false), json!(90)), "{body}");

    let (port, _, admin, _) = serve_app_with(|a| a.api_keys = api_keys::Settings { max_days: Some(60) }).await;
    let (_, body) = call(port, "GET", "/api/me/api-keys", &admin, "").await;
    assert_eq!(choices(&parse(&body)), (json!([30]), json!(false), json!(30)), "{body}");
    let (code, res) = post(port, "/api/me/api-keys", &admin, json!({ "label": "x" })).await;
    assert_eq!(code, 201, "the default is one of the choices: {res}");
    assert!(res["expiresAt"].as_i64().unwrap() - res["createdAt"].as_i64().unwrap() == 30 * 86_400_000, "{res}");

    let (port, _, admin, _) = serve_app_with(|a| a.api_keys = api_keys::Settings { max_days: None }).await;
    let (_, member) = user_with(port, &admin, "ada@example.com", "member").await;
    let (_, body) = call(port, "GET", "/api/me/api-keys", &admin, "").await;
    assert_eq!(choices(&parse(&body)), (json!([30, 90, 365]), json!(true), json!(90)), "{body}");
    let (_, body) = call(port, "GET", "/api/me/api-keys", &member, "").await;
    assert_eq!(parse(&body)["neverExpires"], json!(false), "{body}");
}
