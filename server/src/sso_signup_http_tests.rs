//! SSO sign-up under ACCOUNT_SIGNUP and linking your own sign-in methods (ADR 0353), on the
//! real router against the mock Entra tenant.

use crate::passwords::{Accounts, Signup};
use crate::sso_http_tests::{OID, T1, header, mock_idp, serve_with, to_callback, web_sign_in};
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

    let (path, binder) = to_callback(port, &format!("/api/auth/sso/{id}/start?link={t}")).await;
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
    let t2 = ticket(other).await;
    let (path, binder) = to_callback(port, &format!("/api/auth/sso/{id}/start?link={t2}")).await;
    let (_, head, _) = call_with(port, "GET", &path, "", &binder, "").await;
    assert_eq!(location(&head).as_deref(), Some("/login?error=sso_identity_taken"));

    // Their only way in can't go; with a password set it can.
    assert_eq!(call(port, "DELETE", &format!("/api/me/identities/{}", identity.id), &auth, "").await.0, 409);
    app.db.set_password(&uid, &crate::passwords::hash_password("correct horse battery"));
    assert_eq!(call(port, "DELETE", "/api/me/identities/nope", &auth, "").await.0, 404);
    assert_eq!(call(port, "DELETE", &format!("/api/me/identities/{}", identity.id), &auth, "").await.0, 200);
    assert!(app.db.identity(&format!("{}/{T1}/v2.0", idp.authority), OID).is_none());
}

#[tokio::test]
async fn a_link_ticket_needs_a_recent_sign_in() {
    let idp = mock_idp().await;
    let (port, app, admin, id) = serve_with(&idp, &[], signup(Signup::Off)).await;
    let (uid, _) = user_with(port, &admin, "grace@corp.example", "member").await;
    let token = crate::users::new_secret(crate::users::SESSION_PREFIX);
    let s = db::NewSession {
        user_id: &uid,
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
    app.db.create_session_at(&s, db::now() - 11 * 60_000);
    let (code, res) = call(port, "POST", "/api/me/identities/link", &format!("Bearer {token}"), &json!({ "provider": id }).to_string()).await;
    assert_eq!((code, parse(&res)["code"].as_str()), (403, Some("reauth_required")));
}
