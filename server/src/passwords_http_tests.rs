//! HTTP tests for email and password accounts (ADR 0353), on the real router.

use crate::billing_mail::Mailer;
use crate::notify::smtp::Mail;
use crate::passwords::{Accounts, Signup};
use crate::tests::{audit_list, call, serve_app_with};
use crate::users_http_tests::{parse, user_with};
use crate::*;
use futures_util::future::BoxFuture;
use std::sync::Mutex;

/// Test passwords, made at run time: 0 is the usual one.
fn pw(n: usize) -> String {
    static ALL: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    ALL.get_or_init(|| (0..6).map(|_| format!("pw-{}", crate::random_hex(8))).collect())[n].clone()
}

#[derive(Default)]
struct Outbox(Mutex<Vec<Mail>>);

impl Mailer for Outbox {
    fn deliver<'a>(&'a self, mail: &'a Mail) -> BoxFuture<'a, Result<(), String>> {
        self.0.lock().unwrap().push(Mail { to: mail.to.clone(), subject: mail.subject.clone(), body: mail.body.clone() });
        Box::pin(async { Ok(()) })
    }
}

impl Outbox {
    /// Waits for the `n`th mail (mail goes out in the background).
    async fn nth(&self, n: usize) -> Mail {
        for _ in 0..200 {
            if let Some(m) = self.0.lock().unwrap().get(n) {
                return Mail { to: m.to.clone(), subject: m.subject.clone(), body: m.body.clone() };
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("no mail #{n}");
    }

    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

fn token_in(body: &str, prefix: &str) -> String {
    let i = body.find(prefix).expect("a token in the mail");
    body[i..i + prefix.len() + 64].to_string()
}

async fn serve(signup: Signup, outbox: Option<Arc<Outbox>>) -> (u16, AppState, String) {
    let (port, app, basic, _) = serve_app_with(|a| {
        a.accounts = Accounts {
            signup,
            domains: vec!["example.com".into()],
            mailer: outbox.map(|o| o as Arc<dyn Mailer>),
            base: Some("https://bot.example.com".into()),
            ..Accounts::default()
        };
    })
    .await;
    (port, app, basic)
}

async fn post(port: u16, path: &str, auth: &str, body: Value) -> (u16, Value) {
    let (code, res) = call(port, "POST", path, auth, &body.to_string()).await;
    (code, parse(&res))
}

async fn sign_in(port: u16, email: &str, password: &str) -> (u16, Value) {
    post(port, "/api/auth/login", "", json!({ "email": email, "password": password })).await
}

fn bearer(res: &Value) -> String {
    format!("Bearer {}", res["token"].as_str().expect("a token"))
}

#[tokio::test]
async fn options_say_how_people_get_in_without_signing_in() {
    let (port, _, _) = serve(Signup::Off, None).await;
    let (code, res) = call(port, "GET", "/api/auth/options", "", "").await;
    let v = parse(&res);
    assert_eq!(code, 200, "{res}");
    assert_eq!((v["password"].as_bool(), v["signup"].as_str(), v["email"].as_bool(), v["breakGlass"].as_bool()), (Some(true), Some("off"), Some(false), Some(true)), "{v}");
    assert_eq!(v["providers"], json!([]));
    let (code, res) = post(port, "/api/auth/signup", "", json!({ "name": "Ada", "email": "ada@example.com", "password": pw(0) })).await;
    assert_eq!(code, 404, "{res}");
}

#[tokio::test]
async fn approval_signups_wait_for_an_admin_then_sign_in_with_their_password() {
    let (port, _, basic) = serve(Signup::Approval, None).await;
    let (code, res) = post(port, "/api/auth/signup", "", json!({ "name": "Ada", "email": "ada@example.com", "password": crate::random_hex(2) })).await;
    assert_eq!(code, 400, "{res}");
    let (code, res) = post(port, "/api/auth/signup", "", json!({ "name": "Ada", "email": "Ada@Example.com", "password": pw(0) })).await;
    assert_eq!((code, res["status"].as_str()), (202, Some("pending")), "{res}");

    let (code, res) = sign_in(port, "ada@example.com", &pw(0)).await;
    assert_eq!((code, res["code"].as_str()), (403, Some("account_pending")), "{res}");
    // A wrong password learns nothing about the account.
    let (code, res) = sign_in(port, "ada@example.com", &pw(1)).await;
    assert_eq!((code, res["error"].as_str()), (401, Some("Wrong email or password.")), "{res}");

    let (_, u) = call(port, "GET", "/api/users/ada@example.com", &basic, "").await;
    let u = parse(&u);
    assert_eq!((u["status"].as_str(), u["pendingApproval"].as_bool(), u["password"]["set"].as_bool()), (Some("disabled"), Some(true), Some(true)), "{u}");
    let id = u["id"].as_str().unwrap();
    let (code, res) = call(port, "PATCH", &format!("/api/users/{id}"), &basic, &json!({ "status": "active" }).to_string()).await;
    assert_eq!(code, 200, "{res}");

    let (code, res) = sign_in(port, "ada@example.com", &pw(0)).await;
    assert_eq!(code, 200, "{res}");
    let (_, me) = call(port, "GET", "/api/auth/me", &bearer(&res), "").await;
    let me = parse(&me);
    assert_eq!((me["user"]["email"].as_str(), me["password"]["set"].as_bool(), me["session"]["method"].as_str()), (Some("ada@example.com"), Some(true), Some("email")), "{me}");
    let (_, u) = call(port, "GET", &format!("/api/users/{id}"), &basic, "").await;
    assert_eq!(parse(&u)["pendingApproval"], json!(false));

    let (_, body) = call(port, "GET", "/api/audit?limit=1000", &basic, "").await;
    let ev = audit_list(&body);
    assert!(ev.iter().any(|e| e["action"] == "user.signed_up" && e["details"]["pending"] == true && e["details"]["policy"] == "approval"));
    assert!(ev.iter().any(|e| e["action"] == "auth.login" && e["details"]["method"] == "email"));
    assert!(ev.iter().any(|e| e["action"] == "auth.login_failed" && e["details"]["method"] == "email"));
    assert!(!body.contains(&pw(0)) && !body.contains("$argon2"), "audit leaks the password");
}

#[tokio::test]
async fn open_signups_verify_their_email_first() {
    let outbox = Arc::new(Outbox::default());
    let (port, app, basic) = serve(Signup::Open, Some(outbox.clone())).await;
    let seats = app.db.active_seats();
    let (code, res) = post(port, "/api/auth/signup", "", json!({ "name": "Ada", "email": "ada@example.com", "password": pw(0) })).await;
    assert_eq!((code, res["status"].as_str()), (202, Some("verify")), "{res}");
    assert_eq!(app.db.active_seats(), seats, "an unverified address takes no seat");
    let mail = outbox.nth(0).await;
    assert_eq!(mail.to, "ada@example.com");
    assert!(mail.body.contains("https://bot.example.com/app/verify#token=sbv_"), "{}", mail.body);
    let token = token_in(&mail.body, "sbv_");

    let (code, res) = sign_in(port, "ada@example.com", &pw(0)).await;
    assert_eq!((code, res["code"].as_str()), (403, Some("email_unverified")), "{res}");
    let (code, res) = post(port, "/api/auth/verify", "", json!({ "token": token })).await;
    assert_eq!((code, res["pending"].as_bool()), (200, Some(false)), "{res}");
    assert_eq!(app.db.active_seats(), seats + 1, "confirmed, it takes one");
    let (code, _) = post(port, "/api/auth/verify", "", json!({ "token": token })).await;
    assert_eq!(code, 400, "a link works once");
    assert_eq!(sign_in(port, "ada@example.com", &pw(0)).await.0, 200);

    // A taken email gets the same answer, and its owner hears someone tried.
    let (code, res) = post(port, "/api/auth/signup", "", json!({ "name": "Eve", "email": "ada@example.com", "password": pw(2) })).await;
    assert_eq!((code, res["status"].as_str()), (202, Some("verify")), "{res}");
    let mail = outbox.nth(1).await;
    assert_eq!((mail.to.as_str(), mail.subject.as_str()), ("ada@example.com", "Someone tried to sign up with your email"));
    assert_eq!(sign_in(port, "ada@example.com", &pw(2)).await.0, 401);
    assert!(app.db.find_user("ada@example.com").is_some_and(|u| u.name == "Ada"));

    let (_, body) = call(port, "GET", "/api/audit?limit=1000", &basic, "").await;
    assert!(audit_list(&body).iter().any(|e| e["action"] == "user.email_verified"));
    assert!(!body.contains(&token), "audit leaks the link");
}

#[tokio::test]
async fn domain_signups_take_only_listed_domains() {
    let outbox = Arc::new(Outbox::default());
    let (port, _, _) = serve(Signup::Domains, Some(outbox)).await;
    let (code, res) = post(port, "/api/auth/signup", "", json!({ "name": "Eve", "email": "eve@elsewhere.org", "password": pw(0) })).await;
    assert_eq!((code, res["code"].as_str()), (403, Some("signup_domain")), "{res}");
    let (code, res) = post(port, "/api/auth/signup", "", json!({ "name": "Ada", "email": "ada@example.com", "password": pw(0) })).await;
    assert_eq!((code, res["status"].as_str()), (202, Some("verify")), "{res}");
    let (_, res) = call(port, "GET", "/api/auth/options", "", "").await;
    assert_eq!(parse(&res)["signupDomains"], json!(["example.com"]));
}

#[tokio::test]
async fn open_signups_without_smtp_wait_for_an_admin() {
    let (port, _, _) = serve(Signup::Open, None).await;
    let (code, res) = post(port, "/api/auth/signup", "", json!({ "name": "Ada", "email": "ada@example.com", "password": pw(0) })).await;
    assert_eq!((code, res["status"].as_str()), (202, Some("pending")), "{res}");
    let (code, res) = post(port, "/api/auth/password/forgot", "", json!({ "email": "ada@example.com" })).await;
    assert_eq!((code, res["emailed"].as_bool()), (202, Some(false)), "{res}");
}

#[tokio::test]
async fn forgotten_passwords_reset_by_email_and_end_every_session() {
    let outbox = Arc::new(Outbox::default());
    let (port, _, basic) = serve(Signup::Open, Some(outbox.clone())).await;
    let (_, member) = user_with(port, &basic, "ada@example.com", "member").await;
    assert_eq!(call(port, "PUT", "/api/me/password", &member, &json!({ "password": pw(0) }).to_string()).await.0, 200);
    let (code, signed) = sign_in(port, "ada@example.com", &pw(0)).await;
    assert_eq!(code, 200, "{signed}");

    let (code, res) = post(port, "/api/auth/password/forgot", "", json!({ "email": "nobody@example.com" })).await;
    assert_eq!((code, res["emailed"].as_bool()), (202, Some(true)), "{res}");
    let (code, _) = post(port, "/api/auth/password/forgot", "", json!({ "email": "ada@example.com" })).await;
    assert_eq!(code, 202);
    let mail = outbox.nth(0).await;
    assert_eq!(outbox.count(), 1, "nothing goes to an unknown email");
    assert!(mail.body.contains("/app/reset#token=sbr_"), "{}", mail.body);
    let token = token_in(&mail.body, "sbr_");

    let (code, _) = post(port, "/api/auth/password/reset", "", json!({ "token": token, "password": crate::random_hex(2) })).await;
    assert_eq!(code, 400);
    let (code, res) = post(port, "/api/auth/password/reset", "", json!({ "token": token, "password": pw(3) })).await;
    assert_eq!((code, res["email"].as_str()), (200, Some("ada@example.com")), "{res}");
    assert_eq!(call(port, "GET", "/api/auth/me", &bearer(&signed), "").await.0, 401, "the reset ends sessions");
    assert_eq!(call(port, "GET", "/api/auth/me", &member, "").await.0, 401);
    assert_eq!(sign_in(port, "ada@example.com", &pw(0)).await.0, 401);
    assert_eq!(sign_in(port, "ada@example.com", &pw(3)).await.0, 200);
    assert_eq!(post(port, "/api/auth/password/reset", "", json!({ "token": token, "password": pw(4) })).await.0, 400);

    // Changing the password ends reset links mailed before.
    post(port, "/api/auth/password/forgot", "", json!({ "email": "ada@example.com" })).await;
    let old = token_in(&outbox.nth(1).await.body, "sbr_");
    let (_, signed) = sign_in(port, "ada@example.com", &pw(3)).await;
    let (code, res) = call(port, "PUT", "/api/me/password", &bearer(&signed), &json!({ "password": pw(5), "current": pw(3) }).to_string()).await;
    assert_eq!(code, 200, "{res}");
    assert_eq!(post(port, "/api/auth/password/reset", "", json!({ "token": old, "password": pw(4) })).await.0, 400);
    assert_eq!(sign_in(port, "ada@example.com", &pw(5)).await.0, 200);
}

#[tokio::test]
async fn the_owner_adds_an_email_and_password_with_break_glass() {
    let (port, _, basic) = serve(Signup::Off, None).await;
    let (code, res) = call(port, "PUT", "/api/me/password", &basic, &json!({ "password": pw(0) }).to_string()).await;
    assert_eq!(code, 400, "the owner needs an email to sign in with: {res}");
    let (code, res) = call(port, "PUT", "/api/me/password", &basic, &json!({ "password": pw(0), "email": "owner@example.com" }).to_string()).await;
    assert_eq!(code, 200, "{res}");
    let (code, res) = sign_in(port, "owner@example.com", &pw(0)).await;
    assert_eq!((code, res["user"]["id"].as_str()), (200, Some(users::OPERATOR)), "{res}");
    let owner = bearer(&res);
    let (_, second) = sign_in(port, "owner@example.com", &pw(0)).await;

    // Changing it needs the current one, and ends the other sessions.
    let (code, res) = call(port, "PUT", "/api/me/password", &owner, &json!({ "password": pw(5) }).to_string()).await;
    assert_eq!((code, parse(&res)["code"].as_str()), (403, Some("wrong_password")), "{res}");
    let (code, res) = call(port, "PUT", "/api/me/password", &owner, &json!({ "password": pw(5), "current": pw(0) }).to_string()).await;
    assert_eq!((code, parse(&res)["sessionsRevoked"].as_u64()), (200, Some(1)), "{res}");
    assert_eq!(call(port, "GET", "/api/auth/me", &owner, "").await.0, 200);
    assert_eq!(call(port, "GET", "/api/auth/me", &bearer(&second), "").await.0, 401);
    // Break-glass still works alongside.
    assert_eq!(call(port, "GET", "/api/auth/me", &basic, "").await.0, 200);

    let (_, body) = call(port, "GET", "/api/audit?limit=1000", &basic, "").await;
    let ev = audit_list(&body);
    assert!(ev.iter().any(|e| e["action"] == "user.password_set"));
    assert!(ev.iter().any(|e| e["action"] == "user.password_changed" && e["details"]["sessionsRevoked"] == 1));
}

#[tokio::test]
async fn admins_hand_over_reset_links_when_there_is_no_smtp() {
    let (port, _, basic) = serve(Signup::Off, None).await;
    let (id, member) = user_with(port, &basic, "ada@example.com", "member").await;
    let (code, res) = post(port, &format!("/api/users/{id}/password-reset"), &member, json!({})).await;
    assert_eq!(code, 403, "{res}");
    let (code, res) = post(port, &format!("/api/users/{id}/password-reset"), &basic, json!({})).await;
    assert_eq!(code, 201, "{res}");
    let url = res["url"].as_str().unwrap();
    assert!(url.starts_with("https://bot.example.com/app/reset#token=sbr_"), "{url}");
    let token = res["token"].as_str().unwrap();
    let (code, _) = post(port, "/api/auth/password/reset", "", json!({ "token": token, "password": pw(0) })).await;
    assert_eq!(code, 200);
    assert_eq!(sign_in(port, "ada@example.com", &pw(0)).await.0, 200);
}

#[tokio::test]
async fn password_sign_in_can_be_turned_off() {
    let (port, _, basic, _) = serve_app_with(|a| a.accounts = Accounts { email_signin: false, ..Accounts::default() }).await;
    assert_eq!(call(port, "PUT", "/api/me/password", &basic, &json!({ "password": pw(0), "email": "owner@example.com" }).to_string()).await.0, 200);
    let (code, res) = sign_in(port, "owner@example.com", &pw(0)).await;
    assert_eq!(code, 401, "{res}");
    let (_, res) = call(port, "GET", "/api/auth/options", "", "").await;
    assert_eq!(parse(&res)["password"], json!(false));
}

#[tokio::test]
async fn an_admin_disabled_signup_stays_off_after_its_verify_link() {
    let outbox = Arc::new(Outbox::default());
    let (port, app, basic) = serve(Signup::Open, Some(outbox.clone())).await;
    for (n, email) in ["ada@example.com", "bea@example.com"].into_iter().enumerate() {
        let (code, res) = post(port, "/api/auth/signup", "", json!({ "name": "Ada", "email": email, "password": pw(0) })).await;
        assert_eq!((code, res["status"].as_str()), (202, Some("verify")), "{res}");
        let token = token_in(&outbox.nth(n).await.body, "sbv_");
        let id = app.db.find_user(email).unwrap().id;
        // The second is turned on by hand first, then off.
        if n == 1 {
            assert_eq!(call(port, "PATCH", &format!("/api/users/{id}"), &basic, &json!({ "status": "active" }).to_string()).await.0, 200);
        }
        let (code, res) = call(port, "PATCH", &format!("/api/users/{id}"), &basic, &json!({ "status": "disabled" }).to_string()).await;
        assert_eq!(code, 200, "{res}");
        assert_eq!(post(port, "/api/auth/verify", "", json!({ "token": token })).await.0, 400);
        assert!(!app.db.user(&id).unwrap().active(), "{email} stays off");
        assert_eq!(sign_in(port, email, &pw(0)).await.0, 401);
    }
}

#[tokio::test]
async fn smtp_without_a_public_url_mails_no_account_links() {
    let outbox = Arc::new(Outbox::default());
    let mailer = outbox.clone() as Arc<dyn Mailer>;
    let (port, _, _, _) = serve_app_with(move |a| {
        let mut acc = Accounts { signup: Signup::Open, ..Accounts::default() };
        assert!(acc.set_mail(Some(mailer.clone()), None).is_some(), "it warns");
        a.accounts = acc;
    })
    .await;
    let (_, res) = call(port, "GET", "/api/auth/options", "", "").await;
    assert_eq!(parse(&res)["email"], json!(false), "{res}");
    let (code, res) = post(port, "/api/auth/signup", "", json!({ "name": "Ada", "email": "ada@example.com", "password": pw(0) })).await;
    assert_eq!((code, res["status"].as_str()), (202, Some("pending")), "an admin approves instead: {res}");
    let (code, res) = post(port, "/api/auth/password/forgot", "", json!({ "email": "ada@example.com" })).await;
    assert_eq!((code, res["emailed"].as_bool()), (202, Some(false)), "{res}");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(outbox.0.lock().unwrap().iter().all(|m| !m.body.contains("#token=")), "no relative links go out");
}

#[tokio::test]
async fn ids_dont_dodge_the_per_email_limit() {
    let (port, _, basic, _) = serve_app_with(|a| a.accounts = Accounts { per_account: users::Limiter::new(2, 60_000), ..Accounts::default() }).await;
    let (id, member) = user_with(port, &basic, "ada@example.com", "member").await;
    assert_eq!(call(port, "PUT", "/api/me/password", &member, &json!({ "password": pw(0) }).to_string()).await.0, 200);
    assert_eq!(sign_in(port, &id, &pw(0)).await.0, 401, "an id isn't an email");
    for _ in 0..2 {
        assert_eq!(sign_in(port, "ada@example.com", &pw(1)).await.0, 401);
    }
    assert_eq!(sign_in(port, "ada@example.com", &pw(0)).await.0, 429);
    let (code, res) = sign_in(port, &id, &pw(0)).await;
    assert_eq!((code, res["error"].as_str()), (401, Some("Wrong email or password.")), "{res}");
}
