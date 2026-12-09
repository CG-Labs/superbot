//! SSO sign-up under ACCOUNT_SIGNUP and linking your own sign-in methods (ADR 0353), on the
//! real router against the mock Entra tenant.

use crate::passwords::{Accounts, Signup};
use crate::sso_http_tests::{OID, T1, header, mock_idp, s256, serve_with, to_callback, to_callback_with, web_sign_in};
use crate::tests::{audit_list, call, call_with};
use crate::users_http_tests::{parse, user_with};
use crate::*;

fn signup(policy: Signup) -> impl FnOnce(&mut Auth) {
    move |a| a.accounts = Accounts { signup: policy, domains: vec!["example.com".into()], ..Accounts::default() }
}

fn location(head: &str) -> Option<String> {
    header(head, "location")
}

#[tokio::test]
async fn sign_up_off_keeps_unknown_identities_out() {
    let idp = mock_idp().await;
    let (port, app, _, id) = serve_with(&idp, &[], signup(Signup::Off)).await;
    assert_eq!(location(&web_sign_in(port, &id).await.1).as_deref(), Some("/login?error=sso_not_linked"));
    assert!(app.db.find_user("ada@example.com").is_none());
}

#[tokio::test]
async fn approval_makes_a_waiting_account_an_admin_turns_on() {
    let idp = mock_idp().await;
    let (port, app, admin, id) = serve_with(&idp, &[], signup(Signup::Approval)).await;
    assert_eq!(location(&web_sign_in(port, &id).await.1).as_deref(), Some("/login?error=sso_signup_pending"));
    let u = app.db.find_user("ada@example.com").expect("an account");
    assert!(!u.active() && app.db.password_account(&u.id).pending);
    let made = audit_list(&call(port, "GET", "/api/audit?action=user.signed_up", &admin, "").await.1);
    assert_eq!((made[0]["details"]["method"].as_str(), made[0]["details"]["pending"].as_bool()), (Some("sso"), Some(true)));

    // Again before approval: still waiting, and no second account.
    assert_eq!(location(&web_sign_in(port, &id).await.1).as_deref(), Some("/login?error=sso_signup_pending"));

    assert_eq!(call(port, "PATCH", &format!("/api/users/{}", u.id), &admin, &json!({ "status": "active" }).to_string()).await.0, 200);
    assert_eq!(web_sign_in(port, &id).await.0, 200, "in once approved");
}

#[tokio::test]
async fn open_sign_up_is_in_at_once_but_never_takes_an_existing_email() {
    let idp = mock_idp().await;
    let (port, app, _, id) = serve_with(&idp, &[], signup(Signup::Open)).await;
    app.db.create_user(None, Some("ada@example.com"), "Ada", Role::Member).unwrap();
    assert_eq!(location(&web_sign_in(port, &id).await.1).as_deref(), Some("/login?error=sso_email_in_use"));
    assert!(app.db.identity(&format!("{}/{T1}/v2.0", idp.authority), OID).is_none());

    *idp.next.lock().unwrap() = (json!({ "email": "grace@example.com", "name": "Grace" }), 0);
    assert_eq!(web_sign_in(port, &id).await.0, 200);
    let (_, u) = app.db.identity(&format!("{}/{T1}/v2.0", idp.authority), OID).unwrap();
    assert_eq!((u.email.as_deref(), u.name.as_str(), u.active()), (Some("grace@example.com"), "Grace", true));
}

#[tokio::test]
async fn domains_need_a_verified_email_there() {
    let idp = mock_idp().await;
    let (port, app, _, id) = serve_with(&idp, &[], signup(Signup::Domains)).await;
    for claims in [json!({ "email": "ada@elsewhere.test" }), json!({ "xms_edov": false })] {
        *idp.next.lock().unwrap() = (claims, 0);
        assert_eq!(location(&web_sign_in(port, &id).await.1).as_deref(), Some("/login?error=sso_wrong_account"));
    }
    *idp.next.lock().unwrap() = (json!({}), 0);
    assert_eq!(web_sign_in(port, &id).await.0, 200);
    assert!(app.db.find_user("ada@example.com").is_some_and(|u| u.active()));
}

#[tokio::test]
async fn people_link_and_unlink_their_own_sign_in_methods() {
    let idp = mock_idp().await;
    let (port, app, admin, id) = serve_with(&idp, &[], signup(Signup::Off)).await;
    let (uid, auth) = user_with(port, &admin, "grace@corp.example", "member").await;

    let (code, res) = call(port, "GET", "/api/me/identities", &auth, "").await;
    let res = parse(&res);
    assert_eq!((code, res["identities"].as_array().map(Vec::len), res["providers"][0]["id"].as_str()), (200, Some(0), Some(id.as_str())));

    assert_eq!(call(port, "POST", "/api/me/identities/link", &auth, r#"{"provider":"nope"}"#).await.0, 404);
    let ticket = |auth: String| {
        let id = id.clone();
        async move {
            let (code, t) = call(port, "POST", "/api/me/identities/link", &auth, &json!({ "provider": id }).to_string()).await;
            assert_eq!(code, 200, "{t}");
            parse(&t)["ticket"].as_str().unwrap().to_string()
        }
    };
    let t = ticket(auth.clone()).await;
    assert!(t.starts_with("sbl_"));

    // A made-up or spent ticket only fails.
    let (code, head, _) = call_with(port, "GET", &format!("/api/auth/sso/{id}/start?link=sbl_nope"), "", "", "").await;
    assert_eq!((code, location(&head).as_deref()), (303, Some("/login?error=sso_expired")));

    let (path, binder) = to_callback_with(port, &format!("/api/auth/sso/{id}/start?link={t}"), &browser(&auth)).await;
    let (code, head, _) = call_with(port, "GET", &path, "", &binder, "").await;
    assert_eq!(code, 200, "{head}");
    let (identity, owner) = app.db.identity(&format!("{}/{T1}/v2.0", idp.authority), OID).unwrap();
    assert_eq!(owner.id, uid, "linked to the account that asked, whatever the email");
    let linked = audit_list(&call(port, "GET", "/api/audit?action=user.identity_linked", &admin, "").await.1);
    assert_eq!(linked[0]["details"]["self"].as_bool(), Some(true));
    assert_eq!(location(&call_with(port, "GET", &format!("/api/auth/sso/{id}/start?link={t}"), "", "", "").await.1).as_deref(), Some("/login?error=sso_expired"), "used once");

    // Signing in with it now works without a ticket.
    assert_eq!(web_sign_in(port, &id).await.0, 200);

    // Someone else can't take that identity.
    let (_, other) = user_with(port, &admin, "eve@corp.example", "member").await;
    let t2 = ticket(other.clone()).await;
    let (path, binder) = to_callback_with(port, &format!("/api/auth/sso/{id}/start?link={t2}"), &browser(&other)).await;
    let (_, head, _) = call_with(port, "GET", &path, "", &binder, "").await;
    assert_eq!(location(&head).as_deref(), Some("/login?error=sso_identity_taken"));

    // Their only way in can't go; with a password set it can.
    assert_eq!(call(port, "DELETE", &format!("/api/me/identities/{}", identity.id), &auth, "").await.0, 409);
    assert!(app.db.add_first_password(&uid, &crate::passwords::hash_password(&crate::random_hex(8))));
    assert_eq!(call(port, "DELETE", "/api/me/identities/nope", &auth, "").await.0, 404);
    assert_eq!(call(port, "DELETE", &format!("/api/me/identities/{}", identity.id), &auth, "").await.0, 200);
    assert!(app.db.identity(&format!("{}/{T1}/v2.0", idp.authority), OID).is_none());
}

/// A browser signed in with session `auth` (a bearer header value), as a `Cookie:` header line.
fn browser(auth: &str) -> String {
    format!("Cookie: {}={}\r\n", crate::users::COOKIE, auth.trim_start_matches("Bearer "))
}

#[tokio::test]
async fn a_link_sent_to_someone_else_links_nothing() {
    let idp = mock_idp().await;
    let (port, app, admin, id) = serve_with(&idp, &[("SSO_APP_REDIRECTS", "superbot://auth")], signup(Signup::Off)).await;
    let (attacker, auth) = user_with(port, &admin, "eve@corp.example", "member").await;
    let ticket = || async { parse(&call(port, "POST", "/api/me/identities/link", &auth, &json!({ "provider": id }).to_string()).await.1)["ticket"].as_str().unwrap().to_string() };

    // In a browser: someone else's, or one signed in to nobody.
    let (_, victim) = user_with(port, &admin, "grace@corp.example", "member").await;
    for cookies in [browser(&victim), String::new()] {
        let (code, head, _) = call_with(port, "GET", &format!("/api/auth/sso/{id}/start?link={}", ticket().await), "", &cookies, "").await;
        assert_eq!((code, location(&head).as_deref()), (303, Some("/login?error=sso_expired")), "{cookies}");
    }

    // In an app: the code comes back to whoever followed the link; without the verifier it links nothing.
    let verifier = crate::random_hex(32);
    let start = format!("/api/auth/sso/{id}/start?link={}&session=token&redirect=superbot%3A%2F%2Fauth&challenge={}&state=s1", ticket().await, s256(&verifier));
    let (path, _) = to_callback(port, &start).await;
    let (code, head, _) = call_with(port, "GET", &path, "", "", "").await;
    assert_eq!(code, 303, "{head}");
    assert!(app.db.identities(&attacker).is_empty(), "nothing linked before redeem");
    let code_of = |head: &str| url::Url::parse(&header(head, "location").unwrap()).unwrap().query_pairs().find(|(k, _)| k == "code").unwrap().1.into_owned();
    let other = crate::random_hex(32);
    assert_eq!(call(port, "POST", "/api/auth/login", "", &json!({ "sso": code_of(&head), "verifier": other }).to_string()).await.0, 401);
    assert!(app.db.identities(&attacker).is_empty());

    // The app that asked holds the verifier: it links, and signs in.
    let start = format!("/api/auth/sso/{id}/start?link={}&session=token&redirect=superbot%3A%2F%2Fauth&challenge={}&state=s1", ticket().await, s256(&verifier));
    let (path, _) = to_callback(port, &start).await;
    let (_, head, _) = call_with(port, "GET", &path, "", "", "").await;
    let (code, res) = call(port, "POST", "/api/auth/login", "", &json!({ "sso": code_of(&head), "verifier": verifier }).to_string()).await;
    assert_eq!(code, 200, "{res}");
    assert_eq!(app.db.identities(&attacker).len(), 1);

    // Someone else's app linking that identity is told it's taken, not to try again.
    let theirs = parse(&call(port, "POST", "/api/me/identities/link", &victim, &json!({ "provider": id }).to_string()).await.1)["ticket"].as_str().unwrap().to_string();
    let start = format!("/api/auth/sso/{id}/start?link={theirs}&session=token&redirect=superbot%3A%2F%2Fauth&challenge={}&state=s1", s256(&verifier));
    let (path, _) = to_callback(port, &start).await;
    let (_, head, _) = call_with(port, "GET", &path, "", "", "").await;
    let (code, res) = call(port, "POST", "/api/auth/login", "", &json!({ "sso": code_of(&head), "verifier": verifier }).to_string()).await;
    assert_eq!((code, parse(&res)["code"].as_str()), (409, Some("sso_identity_taken")), "{res}");
}

/// A bearer session for `uid`, made `ago_ms` ago.
fn session(app: &AppState, uid: &str, ago_ms: i64) -> String {
    let token = crate::users::new_secret(crate::users::SESSION_PREFIX);
    let s = db::NewSession {
        user_id: uid,
        token_hash: &crate::users::hash(&token),
        kind: "token",
        method: "code",
        idp_subject: None,
        idp_provider: None,
        label: None,
        ip: None,
        user_agent: None,
        expires_at: db::now() + 86_400_000,
        mfa: None,
    };
    app.db.create_session_at(&s, db::now() - ago_ms);
    format!("Bearer {token}")
}

#[tokio::test]
async fn a_link_ticket_needs_a_recent_sign_in() {
    let idp = mock_idp().await;
    let (port, app, admin, id) = serve_with(&idp, &[], signup(Signup::Off)).await;
    let (uid, _) = user_with(port, &admin, "grace@corp.example", "member").await;
    let (code, res) = call(port, "POST", "/api/me/identities/link", &session(&app, &uid, 11 * 60_000), &json!({ "provider": id }).to_string()).await;
    assert_eq!((code, parse(&res)["code"].as_str()), (403, Some("reauth_required")));
}

#[tokio::test]
async fn a_link_under_way_ends_with_a_password_change_or_revoked_sessions() {
    let idp = mock_idp().await;
    let (port, app, admin, id) = serve_with(&idp, &[], signup(Signup::Off)).await;
    let (uid, auth) = user_with(port, &admin, "grace@corp.example", "member").await;
    let start = || async {
        let (_, t) = call(port, "POST", "/api/me/identities/link", &auth, &json!({ "provider": id }).to_string()).await;
        to_callback_with(port, &format!("/api/auth/sso/{id}/start?link={}", parse(&t)["ticket"].as_str().unwrap()), &browser(&auth)).await
    };

    let (path, binder) = start().await;
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    assert!(app.db.add_first_password(&uid, &crate::passwords::hash_password(&crate::random_hex(8))));
    let (_, head, _) = call_with(port, "GET", &path, "", &binder, "").await;
    assert_eq!(location(&head).as_deref(), Some("/login?error=sso_expired"));

    let (path, binder) = start().await;
    assert_eq!(call(port, "DELETE", &format!("/api/users/{uid}/sessions"), &admin, "").await.0, 200);
    let (_, head, _) = call_with(port, "GET", &path, "", &binder, "").await;
    assert_eq!(location(&head).as_deref(), Some("/login?error=sso_expired"));
    assert!(app.db.identities(&uid).is_empty(), "nothing linked");
}

#[tokio::test]
async fn the_last_working_way_in_stays() {
    let idp = mock_idp().await;
    let (port, app, admin, id) = serve_with(&idp, &[], signup(Signup::Off)).await;
    let (uid, auth) = user_with(port, &admin, "grace@corp.example", "member").await;
    let link = |user: &str, provider: &str, subject: &str| {
        let new = db::NewIdentity { provider, issuer: "https://login.example/t1/v2.0", subject, tenant: None, email: None, created_by: None };
        app.db.link_identity(user, &new).unwrap().id
    };
    let (here, gone) = (link(&uid, &id, "s1"), link(&uid, "removed", "s2"));
    let unlink = |auth: String, identity: String| async move { call(port, "DELETE", &format!("/api/me/identities/{identity}"), &auth, "").await.0 };
    let working: Vec<_> = parse(&call(port, "GET", "/api/me/identities", &auth, "").await.1)["identities"].as_array().unwrap().iter().map(|i| (i["id"].as_str().unwrap().to_string(), i["working"].as_bool())).collect();
    assert!(working.contains(&(here.clone(), Some(true))) && working.contains(&(gone.clone(), Some(false))), "{working:?}");
    assert_eq!(unlink(auth.clone(), here.clone()).await, 409, "an identity at a provider no longer set up doesn't sign anyone in");
    assert_eq!(unlink(auth.clone(), gone).await, 200);
    assert_eq!(unlink(auth.clone(), here.clone()).await, 409);

    // The owner may drop theirs only while break-glass sign-in is on.
    let mine = link(users::OPERATOR, &id, "s3");
    let owner = session(&app, users::OPERATOR, 0);
    let says = |auth: String| async move { parse(&call(port, "GET", "/api/me/identities", &auth, "").await.1)["breakGlass"].clone() };
    assert_eq!((says(owner.clone()).await, says(auth.clone()).await), (json!(true), json!(false)));
    let (port2, app2, _, id2) = serve_with(&idp, &[], |a| a.break_glass = false).await;
    let theirs = app2.db.link_identity(users::OPERATOR, &db::NewIdentity { provider: &id2, issuer: "https://login.example/t1/v2.0", subject: "s4", tenant: None, email: None, created_by: None }).unwrap().id;
    let (code, _) = call(port2, "DELETE", &format!("/api/me/identities/{theirs}"), &session(&app2, users::OPERATOR, 0), "").await;
    assert_eq!(code, 409, "break-glass off");
    assert_eq!(unlink(owner, mine).await, 200, "break-glass on");
}

#[tokio::test]
async fn sso_sign_ups_count_toward_the_per_ip_limit() {
    let idp = mock_idp().await;
    let (port, app, _, id) = serve_with(&idp, &[], |a| a.accounts = Accounts { signup: Signup::Open, per_ip: crate::users::Limiter::new(1, 3_600_000), ..Accounts::default() }).await;
    assert_eq!(web_sign_in(port, &id).await.0, 200);
    *idp.next.lock().unwrap() = (json!({ "oid": "33333333-3333-3333-3333-333333333333", "email": "grace@example.com" }), 0);
    assert_eq!(location(&web_sign_in(port, &id).await.1).as_deref(), Some("/login?error=sso_too_many"));
    assert!(app.db.find_user("grace@example.com").is_none());
    *idp.next.lock().unwrap() = (json!({}), 0);
    assert_eq!(web_sign_in(port, &id).await.0, 200, "signing in to an account made already isn't a sign-up");
}
