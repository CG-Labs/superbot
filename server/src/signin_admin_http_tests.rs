//! Settings → Sign-in for admins (ADR 0353), on the real router against the mock Entra tenant.

use crate::sso_http_tests::{header, mock_idp, s256, serve_with, to_callback};
use crate::tests::{audit_list, call, call_with};
use crate::users_http_tests::{parse, user_with};
use crate::*;

fn by_id<'a>(v: &'a Value, id: &str) -> &'a Value {
    v["providers"].as_array().unwrap().iter().find(|p| p["id"] == id).unwrap_or_else(|| panic!("{id} in {v}"))
}

#[tokio::test]
async fn admins_see_each_provider_and_what_it_lacks_but_never_a_secret() {
    let idp = mock_idp().await;
    let (port, _, admin, id) = serve_with(&idp, &[], |_| {}).await;
    let (code, body) = call(port, "GET", "/api/admin/sign-in", &admin, "").await;
    assert_eq!(code, 200, "{body}");
    assert!(!body.contains(&idp.secret), "{body}");
    let v = parse(&body);
    let ids: Vec<&str> = v["providers"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["entra", "google", "github", "apple", id.as_str()]);

    let mine = by_id(&v, &id);
    assert_eq!((mine["on"].as_bool(), mine["hidden"].as_bool(), mine["type"].as_str()), (Some(true), Some(false), Some("entra")));
    assert_eq!(mine["missing"], json!([]));
    assert_eq!(mine["redirectUri"], format!("http://127.0.0.1:{port}/api/auth/sso/{id}/callback"));

    let google = by_id(&v, "google");
    assert_eq!((google["on"].as_bool(), google["label"].as_str()), (Some(false), Some("Google")));
    let missing: Vec<&str> = google["missing"].as_array().unwrap().iter().map(|m| m.as_str().unwrap()).collect();
    assert!(missing.contains(&"SSO_PROVIDERS") && missing.contains(&"SSO_GOOGLE_CLIENT_ID"), "{missing:?}");
    assert_eq!(google["redirectUri"], format!("http://127.0.0.1:{port}/api/auth/sso/google/callback"));
    let apple = by_id(&v, "apple");
    assert!(apple["missing"].as_array().unwrap().iter().any(|m| m == "SSO_APPLE_TEAM_ID"), "{apple}");

    assert_eq!(v["signup"], json!({ "policy": "off", "role": "member", "domains": [] }));
    assert_eq!((v["password"].as_bool(), v["email"].as_bool(), v["pending"].as_u64()), (Some(true), Some(false), Some(0)));

    let (_, member) = user_with(port, &admin, "m@example.com", "member").await;
    assert_eq!(call(port, "GET", "/api/admin/sign-in", &member, "").await.0, 403);
    assert_eq!(call(port, "PUT", &format!("/api/admin/sign-in/providers/{id}"), &member, r#"{"hidden":true}"#).await.0, 403);
}

#[tokio::test]
async fn a_hidden_provider_is_off_for_new_sign_ins_and_links() {
    let idp = mock_idp().await;
    let (port, _, admin, id) = serve_with(&idp, &[], |_| {}).await;
    let (_, member) = user_with(port, &admin, "m@example.com", "member").await;
    let put = |hidden: Value| format!("{{\"hidden\":{hidden}}}");
    let path = format!("/api/admin/sign-in/providers/{id}");
    assert_eq!(call(port, "PUT", &path, &admin, r#"{"hidden":"yes"}"#).await.0, 400);
    assert_eq!(call(port, "PUT", "/api/admin/sign-in/providers/nope", &admin, &put(json!(true))).await.0, 404);

    let (code, body) = call(port, "PUT", &path, &admin, &put(json!(true))).await;
    assert_eq!((code, parse(&body)["hidden"].as_bool()), (200, Some(true)), "{body}");
    assert_eq!(app_setting(port, &admin, &id).await, Some(true));

    let (_, list) = call(port, "GET", "/api/auth/sso", "", "").await;
    assert_eq!(parse(&list)["providers"], json!([]));
    let (_, options) = call(port, "GET", "/api/auth/options", "", "").await;
    assert_eq!(parse(&options)["providers"], json!([]));
    let (_, mine) = call(port, "GET", "/api/me/identities", &member, "").await;
    assert_eq!(parse(&mine)["providers"], json!([]));
    assert_eq!(call(port, "POST", "/api/me/identities/link", &member, &json!({ "provider": id }).to_string()).await.0, 404);

    // Refused as a provider that isn't set up is.
    let start = |id: &str| format!("/api/auth/sso/{id}/start");
    let (hidden_code, hidden_head, _) = call_with(port, "GET", &start(&id), "", "", "").await;
    let (unknown_code, unknown_head, _) = call_with(port, "GET", &start("nope"), "", "", "").await;
    assert_eq!((hidden_code, header(&hidden_head, "location")), (unknown_code, header(&unknown_head, "location")));

    // Hiding twice records once; showing brings it back.
    assert_eq!(call(port, "PUT", &path, &admin, &put(json!(true))).await.0, 200);
    assert_eq!(call(port, "PUT", &path, &admin, &put(json!(false))).await.0, 200);
    let (_, list) = call(port, "GET", "/api/auth/sso", "", "").await;
    assert_eq!(parse(&list)["providers"][0]["id"], json!(id));
    let (code, head, _) = call_with(port, "GET", &start(&id), "", "", "").await;
    assert!(code == 303 && header(&head, "location").is_some_and(|l| l.starts_with(&idp.authority)), "{head}");

    for action in ["sso.provider_hidden", "sso.provider_shown"] {
        let audit = audit_list(&call(port, "GET", &format!("/api/audit?action={action}"), &admin, "").await.1);
        assert_eq!(audit.len(), 1, "{action}: {audit:?}");
        assert_eq!((audit[0]["targetType"].as_str(), audit[0]["targetId"].as_str()), (Some("sso_provider"), Some(id.as_str())), "{audit:?}");
    }
}

#[tokio::test]
async fn a_sign_in_started_before_hiding_is_refused_on_its_way_back() {
    let idp = mock_idp().await;
    let (port, _, admin, id) = serve_with(&idp, &[], |_| {}).await;
    let (_, head, _) = call_with(port, "GET", &format!("/api/auth/sso/{id}/start"), "", "", "").await;
    let to = url::Url::parse(&header(&head, "location").unwrap()).unwrap();
    let state = to.query_pairs().find(|(k, _)| k == "state").unwrap().1.into_owned();
    assert_eq!(call(port, "PUT", &format!("/api/admin/sign-in/providers/{id}"), &admin, r#"{"hidden":true}"#).await.0, 200);

    let (code, head, _) = call_with(port, "GET", &format!("/api/auth/sso/{id}/callback?code=c&state={state}"), "", "", "").await;
    assert_eq!((code, header(&head, "location").as_deref()), (303, Some("/login?error=sso_unavailable")), "{head}");
    let audit = audit_list(&call(port, "GET", "/api/audit?action=auth.login_failed", &admin, "").await.1);
    assert!(audit.iter().any(|e| e["details"]["reason"] == "provider_hidden"), "{audit:?}");
}

#[tokio::test]
async fn an_identity_at_a_hidden_provider_isnt_a_way_in_to_keep() {
    let idp = mock_idp().await;
    let (port, app, admin, id) = serve_with(&idp, &[], |_| {}).await;
    let (uid, auth) = user_with(port, &admin, "grace@corp.example", "member").await;
    let link = |subject: &str| {
        let new = db::NewIdentity { provider: &id, issuer: "https://login.example/t1/v2.0", subject, tenant: None, email: None, created_by: None };
        app.db.link_identity(&uid, &new).unwrap().id
    };
    let (one, two) = (link("s1"), link("s2"));
    assert_eq!(call(port, "PUT", &format!("/api/admin/sign-in/providers/{id}"), &admin, r#"{"hidden":true}"#).await.0, 200);
    assert_eq!(call(port, "DELETE", &format!("/api/me/identities/{one}"), &auth, "").await.0, 409, "the other one signs nobody in while hidden");
    let ids = parse(&call(port, "GET", "/api/me/identities", &auth, "").await.1);
    assert!(ids["identities"].as_array().unwrap().iter().all(|i| i["working"] == false), "{ids}");
    assert_eq!(call(port, "PUT", &format!("/api/admin/sign-in/providers/{id}"), &admin, r#"{"hidden":false}"#).await.0, 200);
    assert_eq!(call(port, "DELETE", &format!("/api/me/identities/{one}"), &auth, "").await.0, 200);
    assert_eq!(app.db.identities(&uid).iter().map(|i| i.id.clone()).collect::<Vec<_>>(), vec![two]);
}

#[tokio::test]
async fn an_app_code_from_before_hiding_makes_no_session() {
    let idp = mock_idp().await;
    let (port, app, admin, id) = serve_with(&idp, &[("SSO_{ID}_JIT_ROLE", "member"), ("SSO_APP_REDIRECTS", "superbot://auth")], |_| {}).await;
    let (uid, auth) = user_with(port, &admin, "grace@corp.example", "member").await;
    let (_, t) = call(port, "POST", "/api/me/identities/link", &auth, &json!({ "provider": id }).to_string()).await;
    let ticket = parse(&t)["ticket"].as_str().unwrap().to_string();
    let verifier = random_hex(32);
    let challenge = s256(&verifier);
    let (id_, challenge) = (&id, &challenge);
    let handoff = |extra: String| async move {
        let start = format!("/api/auth/sso/{id_}/start?session=token&redirect=superbot%3A%2F%2Fauth&challenge={challenge}&state=st-1{extra}");
        let (path, _) = to_callback(port, &start).await;
        let (code, head, _) = call_with(port, "GET", &path, "", "", "").await;
        assert_eq!(code, 303, "{head}");
        let back = url::Url::parse(&header(&head, "location").unwrap()).unwrap();
        back.query_pairs().find(|(k, _)| k == "code").unwrap().1.into_owned()
    };
    let (sign_in, link) = (handoff(String::new()).await, handoff(format!("&link={ticket}")).await);

    assert_eq!(call(port, "PUT", &format!("/api/admin/sign-in/providers/{id}"), &admin, r#"{"hidden":true}"#).await.0, 200);
    for code in [sign_in, link] {
        let body = json!({ "sso": code, "verifier": verifier }).to_string();
        assert_eq!(call(port, "POST", "/api/auth/login", "", &body).await.0, 401);
    }
    assert!(app.db.identities(&uid).is_empty(), "the link wasn't made either");
}

async fn pending(port: u16, admin: &str) -> Option<u64> {
    parse(&call(port, "GET", "/api/admin/sign-in", admin, "").await.1)["pending"].as_u64()
}

async fn app_setting(port: u16, admin: &str, id: &str) -> Option<bool> {
    let (_, body) = call(port, "GET", "/api/admin/sign-in", admin, "").await;
    parse(&body)["providers"].as_array()?.iter().find(|p| p["id"] == id)?["hidden"].as_bool()
}

#[tokio::test]
async fn pending_accounts_are_listed_counted_and_rejected_by_erasing() {
    let idp = mock_idp().await;
    let (port, app, admin, _) = serve_with(&idp, &[], |_| {}).await;
    let waiting = app.db.create_signup("ada@example.com", "Ada", Role::Member, None, false, true).unwrap();
    let other = app.db.create_signup("bo@example.com", "Bo", Role::Member, None, false, true).unwrap();
    user_with(port, &admin, "m@example.com", "member").await;

    let (code, body) = call(port, "GET", "/api/users?pending=1", &admin, "").await;
    let list = parse(&body);
    let ids: Vec<&str> = list.as_array().unwrap().iter().map(|u| u["id"].as_str().unwrap()).collect();
    assert_eq!((code, ids.len()), (200, 2), "{body}");
    assert!(ids.contains(&waiting.id.as_str()) && list[0]["pendingApproval"] == json!(true));
    assert!(parse(&call(port, "GET", "/api/users", &admin, "").await.1).as_array().unwrap().len() > 2);
    assert_eq!(pending(port, &admin).await, Some(2));

    assert_eq!(call(port, "PATCH", &format!("/api/users/{}", waiting.id), &admin, r#"{"status":"active"}"#).await.0, 200);
    let reject = |id: String| {
        let admin = admin.clone();
        async move { call(port, "POST", &format!("/api/users/{id}/erase"), &admin, r#"{"pendingOnly":true}"#).await }
    };
    assert_eq!(reject(waiting.id.clone()).await.0, 409, "approved meanwhile: not erased");
    assert!(app.db.user(&waiting.id).is_some_and(|u| u.erased_at.is_none()));
    let (code, body) = reject(other.id.clone()).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(pending(port, &admin).await, Some(0));
    assert_eq!(parse(&call(port, "GET", "/api/users?pending=1", &admin, "").await.1), json!([]));
    assert!(app.db.find_user("bo@example.com").is_none(), "the email is free again");
}
