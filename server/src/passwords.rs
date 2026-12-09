//! People's own email and password sign-in (ADR 0353): Argon2id hashes, sign-up under
//! ACCOUNT_SIGNUP, email verification and password resets with one-time links, and the
//! fallbacks for a server with no SMTP (an admin approves, or hands over a reset link).
//! Answers never say whether an email has an account. Design:
//! docs/design/account-sign-in-and-servers.md.

use crate::audit::{Actor, Source, Who};
use crate::billing_mail::Mailer;
use crate::db::{self, TokenPurpose, User, UserError, UserPatch};
use crate::notify::smtp::Mail;
use crate::rbac::Role;
use crate::users::{self, Caller, Limiter};
use crate::{bad, ApiError, AppState, Auth, Res};
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::sync::{Arc, OnceLock};

pub const VERIFY_PREFIX: &str = "sbv_";
pub const RESET_PREFIX: &str = "sbr_";

pub const MIN_LEN: usize = 12;
pub const MAX_LEN: usize = 256;

const MINUTE: i64 = 60_000;
const VERIFY_TTL_MS: i64 = 24 * 60 * MINUTE;
const RESET_TTL_MS: i64 = 60 * MINUTE;
/// A reset link an admin hands over by hand takes longer to arrive.
const ADMIN_RESET_TTL_MS: i64 = 3 * 24 * 60 * MINUTE;
/// How recent a sign-in must be to add a password to an account that has none.
pub const FRESH_MS: i64 = 10 * MINUTE;

const WRONG: &str = "Wrong email or password.";
const BAD_LINK: &str = "This link is wrong, used, or expired. Ask for a new one.";

/// Who may make their own account (ACCOUNT_SIGNUP).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signup {
    Off,
    /// Anyone, but an admin turns the account on.
    Approval,
    /// People with an email at ACCOUNT_SIGNUP_DOMAINS, once they verify it.
    Domains,
    /// Anyone who verifies their email.
    Open,
}

impl Signup {
    pub fn as_str(self) -> &'static str {
        match self {
            Signup::Off => "off",
            Signup::Approval => "approval",
            Signup::Domains => "domains",
            Signup::Open => "open",
        }
    }
}

pub struct Accounts {
    pub signup: Signup,
    /// The role a self-made account gets. Never admin.
    pub role: Role,
    /// Lowercase, for `Signup::Domains`.
    pub domains: Vec<String>,
    /// PASSWORD_SIGNIN: email and password sign-in. On unless set to 0.
    pub email_signin: bool,
    /// None: no SMTP, so no links are mailed.
    pub mailer: Option<Arc<dyn Mailer>>,
    /// PUBLIC_URL, for links in mail.
    pub base: Option<String>,
    /// Wrong passwords per account, whatever IP they come from.
    pub(crate) per_account: Limiter,
    /// Sign-ups and mailed links per IP.
    pub(crate) per_ip: Limiter,
}

impl Default for Accounts {
    fn default() -> Self {
        Accounts {
            signup: Signup::Off,
            role: Role::Member,
            domains: Vec::new(),
            email_signin: true,
            mailer: None,
            base: None,
            per_account: Limiter::new(10, 15 * MINUTE),
            per_ip: Limiter::new(5, 60 * MINUTE),
        }
    }
}

impl Accounts {
    pub fn from_env(get: &dyn Fn(&str) -> String) -> Result<Accounts, String> {
        let raw = get("ACCOUNT_SIGNUP");
        let signup = match raw.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "0" | "no" => Signup::Off,
            "approval" => Signup::Approval,
            "domains" => Signup::Domains,
            "open" => Signup::Open,
            _ => return Err(format!("ACCOUNT_SIGNUP must be off, approval, domains, or open, not \"{raw}\"")),
        };
        let raw_role = get("ACCOUNT_SIGNUP_ROLE");
        let role = match raw_role.trim() {
            "" => Role::Member,
            r => match Role::parse(&r.to_ascii_lowercase()) {
                Some(Role::Admin) => return Err("ACCOUNT_SIGNUP_ROLE can't be admin: make admins by hand".into()),
                Some(role) => role,
                None => return Err(format!("ACCOUNT_SIGNUP_ROLE must be member or readonly, not \"{raw_role}\"")),
            },
        };
        let domains: Vec<String> = get("ACCOUNT_SIGNUP_DOMAINS").split(',').map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase()).filter(|d| !d.is_empty()).collect();
        if let Some(d) = domains.iter().find(|d| !d.contains('.') || d.contains('@') || d.contains(char::is_whitespace)) {
            return Err(format!("ACCOUNT_SIGNUP_DOMAINS: \"{d}\" isn't a domain"));
        }
        if signup == Signup::Domains && domains.is_empty() {
            return Err("ACCOUNT_SIGNUP=domains needs ACCOUNT_SIGNUP_DOMAINS (example.com,example.org)".into());
        }
        let raw_signin = get("PASSWORD_SIGNIN");
        let email_signin = match raw_signin.trim().to_ascii_lowercase().as_str() {
            "" | "1" | "true" | "on" | "yes" => true,
            "0" | "false" | "off" | "no" => false,
            _ => return Err(format!("PASSWORD_SIGNIN must be 1 or 0, not \"{raw_signin}\"")),
        };
        Ok(Accounts { signup, role, domains, email_signin, ..Accounts::default() })
    }

    pub fn describe(&self) -> String {
        let signup = match self.signup {
            Signup::Domains => format!("domains ({})", self.domains.join(", ")),
            s => s.as_str().to_string(),
        };
        format!(
            "email and password {}, sign-up {signup}, email links {}",
            if self.email_signin { "on" } else { "off" },
            if self.mailer.is_some() { "by SMTP" } else { "off (no SMTP)" }
        )
    }

    /// Wires SMTP and the public address. Mailed links must be absolute, so with SMTP but no
    /// address, email is off for accounts: sign-ups wait for an admin and admins hand over
    /// reset links. Returns the warning to log then.
    pub fn set_mail(&mut self, mailer: Option<Arc<dyn Mailer>>, base: Option<String>) -> Option<&'static str> {
        let base = base.map(|b| b.trim().trim_end_matches('/').to_string()).filter(|b| b.starts_with("https://") || b.starts_with("http://"));
        let warn = (mailer.is_some() && base.is_none())
            .then_some("Accounts: SMTP is set but PUBLIC_URL isn't, so account emails are off: sign-ups wait for an admin, and admins hand over reset links. Set PUBLIC_URL.");
        self.mailer = mailer.filter(|_| base.is_some());
        self.base = base;
        warn
    }

    fn link(&self, page: &str, token: &str) -> String {
        format!("{}/app/{page}#token={token}", self.base.as_deref().unwrap_or(""))
    }

    /// Sends in the background, so a reply takes as long whether or not mail went.
    fn send(&self, to: &str, subject: &'static str, body: String) {
        let Some(m) = self.mailer.clone() else { return };
        let mail = Mail { to: to.to_string(), subject: subject.to_string(), body };
        tokio::spawn(async move {
            if let Err(e) = m.deliver(&mail).await {
                crate::obs::log::log_warn!("Account email \"{subject}\" failed: {e}");
            }
        });
    }
}

// Hashing.

fn argon() -> Argon2<'static> {
    // OWASP's Argon2id floor is 19 MiB; 64 MiB, 3 passes. Tests use the smallest cost.
    #[cfg(not(test))]
    let params = Params::new(64 * 1024, 3, 1, None);
    #[cfg(test)]
    let params = Params::new(8, 1, 1, None);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params.expect("Argon2 parameters"))
}

/// A PHC string for `password`.
pub fn hash_password(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    argon().hash_password(password.as_bytes(), &salt).expect("Argon2 hash").to_string()
}

/// Whether `password` matches `phc`, and whether the hash should be redone with today's cost.
pub fn verify_password(password: &str, phc: &str) -> (bool, bool) {
    let Ok(parsed) = PasswordHash::new(phc) else { return (false, false) };
    let ok = argon().verify_password(password.as_bytes(), &parsed).is_ok();
    let current = argon();
    let p = current.params();
    let stale = parsed.algorithm.as_str() != "argon2id"
        || Params::try_from(&parsed).map_or(true, |old| old.m_cost() < p.m_cost() || old.t_cost() < p.t_cost() || old.p_cost() != p.p_cost());
    (ok, ok && stale)
}

/// A hash no password matches, checked when there's no account, so a wrong email takes
/// as long as a wrong password.
fn dummy_hash() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| hash_password(&crate::random_hex(16)))
}

/// Each hash takes 64 MiB, so only a few run at once, whoever asks; the rest wait their turn.
const HASHING_AT_ONCE: usize = 4;
const HASH_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

async fn hash_slot() -> Res<tokio::sync::SemaphorePermit<'static>> {
    static SLOTS: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    let slots = SLOTS.get_or_init(|| tokio::sync::Semaphore::new(HASHING_AT_ONCE));
    match tokio::time::timeout(HASH_WAIT, slots.acquire()).await {
        Ok(Ok(permit)) => Ok(permit),
        _ => Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "The server is busy. Try again in a moment.".into())),
    }
}

async fn verify_blocking(password: String, phc: Option<String>) -> Res<(bool, bool)> {
    let _slot = hash_slot().await?;
    Ok(tokio::task::spawn_blocking(move || {
        let real = phc.is_some();
        let (ok, stale) = verify_password(&password, phc.as_deref().unwrap_or_else(|| dummy_hash()));
        (ok && real, stale && real)
    })
    .await
    .unwrap_or((false, false)))
}

async fn hash_blocking(password: String) -> Res<String> {
    let _slot = hash_slot().await?;
    tokio::task::spawn_blocking(move || hash_password(&password)).await.map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

/// Common passwords long enough to pass the length rule, lowercased.
const COMMON: &[&str] = &[
    "password1234", "password12345", "password123456", "password1234567", "password12345678", "passwordpassword",
    "123456789012", "1234567890123", "12345678901234", "123456789abc", "1q2w3e4r5t6y", "1qaz2wsx3edc", "1qaz2wsx3edc4rfv",
    "qwertyuiop12", "qwertyuiop123", "qwerty123456", "qwertyuiopasdf", "qwertyuiopasdfgh", "asdfghjkl123", "zxcvbnm12345",
    "iloveyou1234", "letmein12345", "welcome12345", "welcome123456", "administrator", "administrator1", "changeme1234",
    "superbot1234", "superbot12345", "correcthorsebatterystaple", "correct horse battery staple", "trustno1trustno1",
    "abcdefghijkl", "abcdefghijklm", "abc123abc123", "football1234", "baseball1234", "princess1234", "sunshine1234",
    "monkey123456", "dragon123456", "master123456", "computer1234", "internet1234", "michael12345", "starwars1234",
];

/// Whether `p` is a run of one character or a straight sequence like `abcdefghijkl` or `987654321098`.
fn trivial(p: &str) -> bool {
    let c: Vec<u32> = p.chars().map(|c| c as u32).collect();
    let same = c.windows(2).all(|w| w[0] == w[1]);
    let up = c.windows(2).all(|w| w[1] == w[0] + 1 || (w[0] == '9' as u32 && w[1] == '0' as u32));
    let down = c.windows(2).all(|w| w[0] == w[1] + 1 || (w[0] == '0' as u32 && w[1] == '9' as u32));
    same || up || down
}

/// 12 to 256 characters, not only spaces.
pub fn check_password(p: &str) -> Result<(), String> {
    let n = p.chars().count();
    if n < MIN_LEN {
        return Err(format!("Use at least {MIN_LEN} characters."));
    }
    if n > MAX_LEN {
        return Err(format!("Use at most {MAX_LEN} characters."));
    }
    if p.trim().is_empty() {
        return Err("A password can't be only spaces.".into());
    }
    let low = p.to_lowercase();
    if COMMON.contains(&low.as_str()) || trivial(&low) {
        return Err("That password is too common. Try a few words that don't go together.".into());
    }
    Ok(())
}

fn clean_email(v: &Value) -> Option<String> {
    v.as_str().map(|e| e.trim().to_ascii_lowercase()).filter(|e| users::valid_email(e))
}

fn coded(status: StatusCode, msg: &str, code: &str) -> Response {
    (status, Json(json!({ "error": msg, "code": code }))).into_response()
}

fn accepted(body: Value) -> Response {
    (StatusCode::ACCEPTED, Json(body)).into_response()
}

fn who_for(a: &Auth, u: &User, source: Source) -> Who {
    Who { actor: users::actor(a, u, None, "email"), source }
}

fn system(source: Source) -> Who {
    Who { actor: Actor::system("accounts"), source }
}

/// Mails a new verify link to `u`'s email.
fn send_verify(a: &Auth, u: &User) {
    let (Some(email), Some(_)) = (&u.email, &a.accounts.mailer) else { return };
    let Some(app) = &a.app else { return };
    let token = users::new_secret(VERIFY_PREFIX);
    app.db.add_account_token(&users::hash(&token), &u.id, TokenPurpose::Verify, Some(email), None, VERIFY_TTL_MS);
    let body = format!(
        "Hi {},\n\nConfirm your email to finish making your SuperBot account:\n\n{}\n\nThe link works once, for 24 hours. If you didn't sign up, ignore this email.\n",
        u.name,
        a.accounts.link("verify", &token)
    );
    a.accounts.send(email, "Confirm your email for SuperBot", body);
}

pub(crate) fn tell_admins(a: &Auth, u: &User) {
    let Some(app) = &a.app else { return };
    for to in app.db.admin_emails() {
        let body = format!(
            "{} ({}) made an account and is waiting for you to turn it on.\n\nReview it in Users: {}/app/admin/users\n",
            u.name,
            u.email.as_deref().unwrap_or(""),
            a.accounts.base.as_deref().unwrap_or("")
        );
        a.accounts.send(&to, "A SuperBot account is waiting for you", body);
    }
}

/// An admin turned a waiting account on: tell its owner.
/// Sends an account email when SMTP is set; nothing otherwise.
pub(crate) fn mail(a: &Auth, to: &str, subject: &'static str, body: String) {
    a.accounts.send(to, subject, body);
}

pub fn approved(a: &Auth, u: &User) {
    let Some(email) = &u.email else { return };
    let body = format!("Hi {},\n\nAn admin turned your SuperBot account on. Sign in here: {}/app/\n", u.name, a.accounts.base.as_deref().unwrap_or(""));
    a.accounts.send(email, "Your SuperBot account is ready", body);
}

// Sign-in.

/// `POST /api/auth/login {email, password, session?, label?, totp? | recoveryCode?}`.
/// Wrong emails and wrong passwords get the same answer, after the same work.
pub async fn login(a: &Arc<Auth>, source: Source, v: &Value, cookie: bool, label: Option<&str>) -> Response {
    let Some(app) = a.app.as_ref() else {
        return ApiError(StatusCode::SERVICE_UNAVAILABLE, "No database".into()).into_response();
    };
    if !a.accounts.email_signin {
        a.login_failed(&source, "email", Some("password_signin_off"));
        return ApiError(StatusCode::UNAUTHORIZED, "Email and password sign-in is off on this server.".into()).into_response();
    }
    let ip = source.ip.clone().unwrap_or_default();
    let email = v["email"].as_str().map(|e| e.trim().to_ascii_lowercase()).unwrap_or_default();
    let password = v["password"].as_str().map(str::to_owned).unwrap_or_default();
    if email.is_empty() || password.is_empty() {
        return bad("Send your email and password").into_response();
    }
    let at = db::now();
    if let Some(retry) = a.accounts.per_account.blocked(&email, at) {
        return users::too_many(retry);
    }
    // Only an email: `find_user` also takes ids, which would dodge the per-email limit.
    let user = app.db.find_user(&email).filter(|_| email.contains('@'));
    let phc = user.as_ref().and_then(|u| app.db.password_account(&u.id).hash);
    let (ok, stale) = match verify_blocking(password.clone(), phc.clone()).await {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    // A reset or change while this was checked: the old password no longer counts.
    let ok = ok && user.as_ref().is_some_and(|u| app.db.password_account(&u.id).hash == phc);
    let Some(user) = user.filter(|_| ok) else {
        a.limiter.fail(&ip, at);
        a.accounts.per_account.fail(&email, at);
        a.login_failed(&source, "email", None);
        return ApiError(StatusCode::UNAUTHORIZED, WRONG.into()).into_response();
    };
    let account = app.db.password_account(&user.id);
    if account.pending {
        return coded(StatusCode::FORBIDDEN, "Your account is waiting for an admin to turn it on.", "account_pending");
    }
    if account.unverified {
        return coded(StatusCode::FORBIDDEN, "Confirm your email first: open the link we sent you.", "email_unverified");
    }
    if !user.active() || user.service {
        a.login_failed(&source, "email", Some("disabled"));
        return ApiError(StatusCode::UNAUTHORIZED, WRONG.into()).into_response();
    }
    if stale && let (Ok(h), Some(old)) = (hash_blocking(password).await, phc.as_deref())
        && !app.db.replace_password(&user.id, old, &h)
    {
        a.login_failed(&source, "email", Some("password_changed"));
        return ApiError(StatusCode::UNAUTHORIZED, WRONG.into()).into_response();
    }
    match crate::mfa::gate(a, &user, "email", v, &source) {
        Ok(Some(kind)) => return crate::mfa::signed_in(a, &user, "email", kind, cookie, label, source, None),
        Ok(None) => {}
        Err(res) => return res,
    }
    let (s, token) = users::start_session(a, &user, "email", None, None, cookie, label, &source);
    let who = Who { actor: users::actor(a, &user, Some(&s), "email"), source };
    app.db.record(&who.event("auth.login").target("session", &s.id).details(json!({ "method": "email", "kind": s.kind, "label": s.label })));
    users::session_response(a, &user, &s, &token)
}

/// `GET /api/auth/options` (no auth): how this server lets people in, for the sign-in screen.
pub async fn options(Extension(a): Extension<Arc<Auth>>) -> Response {
    let acc = &a.accounts;
    let providers: Vec<Value> = a.sso.providers.iter().filter(|p| crate::signin_admin::offered(&a, p)).map(|p| json!({ "id": p.id, "label": p.label, "type": p.type_name() })).collect();
    let mut v = json!({
        "password": acc.email_signin,
        "signup": if acc.email_signin || !providers.is_empty() { acc.signup.as_str() } else { "off" },
        "email": acc.mailer.is_some(),
        "breakGlass": a.break_glass && !a.password.is_empty(),
        "passwordMinLength": MIN_LEN,
        "providers": providers,
    });
    if acc.signup == Signup::Domains {
        v["signupDomains"] = json!(acc.domains);
    }
    let mut res = Json(v).into_response();
    res.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    res
}

// Sign-up.

/// `POST /api/auth/signup {name, email, password}`: 202 `{status: "verify" | "pending"}`.
/// A taken email gets the same answer, and its owner an email saying someone tried.
pub async fn signup(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, Json(v): Json<Value>) -> Res<Response> {
    let app = a.app.as_ref().ok_or_else(|| ApiError(StatusCode::SERVICE_UNAVAILABLE, "No database".into()))?;
    let acc = &a.accounts;
    if acc.signup == Signup::Off || !acc.email_signin {
        return Err(ApiError(StatusCode::NOT_FOUND, "Sign-up is off on this server. Ask an admin to invite you.".into()));
    }
    let email = clean_email(&v["email"]).ok_or_else(|| bad("Enter a valid email."))?;
    let name: String = v["name"].as_str().map(str::trim).unwrap_or("").chars().filter(|c| !c.is_control()).take(100).collect();
    if name.is_empty() {
        return Err(bad("Enter your name."));
    }
    let password = v["password"].as_str().map(str::to_owned).unwrap_or_default();
    check_password(&password).map_err(bad)?;
    if acc.signup == Signup::Domains {
        let domain = email.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
        if !acc.domains.iter().any(|d| d == domain) {
            return Ok(coded(StatusCode::FORBIDDEN, &format!("Sign-up is open to emails at {} only.", acc.domains.join(", ")), "signup_domain"));
        }
    }
    let ip = source.ip.clone().unwrap_or_default();
    if let Some(retry) = acc.per_ip.hit(&ip, db::now()) {
        return Ok(users::too_many(retry));
    }
    // Approval, or no SMTP to verify with: an admin turns it on.
    let pending = acc.signup == Signup::Approval || acc.mailer.is_none();
    let status = |pending: bool| json!({ "status": if pending { "pending" } else { "verify" } });
    let hash = hash_blocking(password).await?;
    if let Some(existing) = app.db.find_user_any(&email) {
        if let Some(to) = existing.email.as_deref().filter(|_| existing.erased_at.is_none()) {
            let body = "Someone tried to make a SuperBot account with this email, which already has one.\n\nIf it was you, sign in, or use \"Forgot password?\". If not, you can ignore this email.\n";
            acc.send(to, "Someone tried to sign up with your email", body.into());
        }
        return Ok(accepted(status(pending)));
    }
    let made = match app.db.create_signup(&email, &name, acc.role, Some(&hash), !pending, pending) {
        // No seat free: an admin decides, as with approval.
        Err(UserError::NoSeat) => app.db.create_signup(&email, &name, acc.role, Some(&hash), false, true),
        r => r,
    };
    let user = match made {
        Ok(u) => u,
        Err(UserError::EmailTaken) => return Ok(accepted(status(pending))),
        Err(e) => return Err(ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    };
    let pending = app.db.password_account(&user.id).pending;
    app.db.record(&who_for(&a, &user, source).event("user.signed_up").target("user", &user.id).details(json!({
        "email": user.email, "name": user.name, "role": user.role, "method": "email", "policy": acc.signup.as_str(), "pending": pending,
    })));
    if pending {
        tell_admins(&a, &user);
    } else {
        send_verify(&a, &user);
    }
    Ok(accepted(status(pending)))
}

/// `POST /api/auth/verify {token}`: the link in the "Confirm your email" mail.
pub async fn verify(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, Json(v): Json<Value>) -> Res<Response> {
    let app = a.app.as_ref().ok_or_else(|| ApiError(StatusCode::SERVICE_UNAVAILABLE, "No database".into()))?;
    let ip = source.ip.clone().unwrap_or_default();
    let at = db::now();
    if let Some(retry) = a.limiter.blocked(&ip, at) {
        return Ok(users::too_many(retry));
    }
    let token = v["token"].as_str().unwrap_or("").trim();
    let Some((user, email)) = app.db.take_account_token(&users::hash(token), TokenPurpose::Verify, at) else {
        a.limiter.fail(&ip, at);
        return Err(bad(BAD_LINK));
    };
    if email.is_some() && email != user.email {
        return Err(bad(BAD_LINK));
    }
    let waiting = confirmed(&a, &user);
    app.db.record(&who_for(&a, &user, source).event("user.email_verified").target("user", &user.id).details(json!({ "email": user.email, "pending": waiting })));
    Ok(Json(json!({ "ok": true, "pending": waiting })).into_response())
}

/// `POST /api/auth/verify/resend {email}`: 202 whether or not the email has an account.
pub async fn resend(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, Json(v): Json<Value>) -> Res<Response> {
    let app = a.app.as_ref().ok_or_else(|| ApiError(StatusCode::SERVICE_UNAVAILABLE, "No database".into()))?;
    if let Some(retry) = a.accounts.per_ip.hit(source.ip.as_deref().unwrap_or(""), db::now()) {
        return Ok(users::too_many(retry));
    }
    let user = clean_email(&v["email"]).and_then(|e| app.db.find_user(&e));
    if let Some(u) = user.filter(|u| app.db.password_account(&u.id).unverified) {
        send_verify(&a, &u);
    }
    Ok(accepted(json!({ "emailed": a.accounts.mailer.is_some() })))
}

/// The email is proven: an unverified account takes its seat and turns on, or, with none
/// free, waits for an admin. True if it waits.
fn confirmed(a: &Auth, u: &User) -> bool {
    let Some(app) = &a.app else { return false };
    let waiting = app.db.confirm_email(&u.id) == crate::db::Confirmed::Waiting;
    if waiting {
        tell_admins(a, u);
    }
    waiting
}

// Resets.

fn send_reset(a: &Auth, u: &User, source: Source) {
    let (Some(email), Some(app)) = (&u.email, &a.app) else { return };
    let token = users::new_secret(RESET_PREFIX);
    app.db.add_account_token(&users::hash(&token), &u.id, TokenPurpose::Reset, Some(email), None, RESET_TTL_MS);
    let body = format!(
        "Hi {},\n\nSomeone asked to reset the password of your SuperBot account. Choose a new one here:\n\n{}\n\nThe link works once, for 1 hour. If it wasn't you, ignore this email: your password stays as it is.\n",
        u.name,
        a.accounts.link("reset", &token)
    );
    a.accounts.send(email, "Reset your SuperBot password", body);
    app.db.record(&system(source).event("user.password_reset_requested").target("user", &u.id).details(json!({ "by": "email" })));
}

/// `POST /api/auth/password/forgot {email}`: 202 `{emailed}` whether or not the email has
/// an account. Only accounts with a password get a link: SSO-only people use their provider.
pub async fn forgot(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, Json(v): Json<Value>) -> Res<Response> {
    let app = a.app.as_ref().ok_or_else(|| ApiError(StatusCode::SERVICE_UNAVAILABLE, "No database".into()))?;
    if let Some(retry) = a.accounts.per_ip.hit(source.ip.as_deref().unwrap_or(""), db::now()) {
        return Ok(users::too_many(retry));
    }
    if a.accounts.mailer.is_some() && a.accounts.email_signin {
        let user = clean_email(&v["email"]).and_then(|e| app.db.find_user(&e)).filter(|u| !u.service);
        if let Some(u) = user.filter(|u| {
            let p = app.db.password_account(&u.id);
            p.hash.is_some() && !p.pending
        }) {
            send_reset(&a, &u, source);
        }
    }
    Ok(accepted(json!({ "emailed": a.accounts.mailer.is_some() })))
}

/// `POST /api/auth/password/reset {token, password}`: sets the password and ends every
/// session of the account. The app then signs in with the new password.
pub async fn reset(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, Json(v): Json<Value>) -> Res<Response> {
    let app = a.app.as_ref().ok_or_else(|| ApiError(StatusCode::SERVICE_UNAVAILABLE, "No database".into()))?;
    let ip = source.ip.clone().unwrap_or_default();
    let at = db::now();
    if let Some(retry) = a.limiter.blocked(&ip, at) {
        return Ok(users::too_many(retry));
    }
    let password = v["password"].as_str().map(str::to_owned).unwrap_or_default();
    check_password(&password).map_err(bad)?;
    let token_hash = users::hash(v["token"].as_str().unwrap_or("").trim());
    // The link is spent only once the new hash is ready, so a busy server doesn't waste it.
    let Some((user, email)) = app.db.peek_account_token(&token_hash, TokenPurpose::Reset, at) else {
        a.limiter.fail(&ip, at);
        return Err(bad(BAD_LINK));
    };
    if email.is_some() && email != user.email {
        app.db.take_account_token(&token_hash, TokenPurpose::Reset, at);
        return Err(bad(BAD_LINK));
    }
    let h = hash_blocking(password).await?;
    if !app.db.use_reset_token(&token_hash, &user.id, &h, db::now()) {
        return Err(bad(BAD_LINK));
    }
    // Opening the mailed link proves the email, too.
    if email.is_some() {
        confirmed(&a, &user);
    }
    // Second-factor sign-ins begun with the old password end with it.
    a.mfa.forget_user(&user.id);
    let ended = app.db.revoke_user_sessions(&user.id, &user.id, "password reset");
    a.sso.forget_user(&user.id);
    app.db.record(&who_for(&a, &user, source).event("user.password_reset").target("user", &user.id).details(json!({ "sessionsRevoked": ended.len() })));
    Ok(Json(json!({ "ok": true, "email": user.email })).into_response())
}

/// `POST /api/users/{key}/password-reset`: a reset link for an admin to hand over, shown
/// once, for 3 days. How someone gets a password on a server with no SMTP.
pub async fn admin_reset_link(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(c): Extension<Caller>, Extension(by): Extension<Who>, Path(key): Path<String>) -> Res<Response> {
    let u = users::need_user_key(&app, &key)?;
    users::Delegate::new(&app, &c, &by).may_manage(&u)?;
    if u.email.is_none() {
        return Err(ApiError(StatusCode::CONFLICT, "Give them an email first: they sign in with it.".into()));
    }
    let token = users::new_secret(RESET_PREFIX);
    let expires = app.db.add_account_token(&users::hash(&token), &u.id, TokenPurpose::Reset, None, by.actor.id.as_deref(), ADMIN_RESET_TTL_MS);
    app.db.record(&by.event("user.password_reset_requested").target("user", &u.id).details(json!({ "by": "admin", "expiresAt": expires })));
    let mut res = (StatusCode::CREATED, Json(json!({ "url": a.accounts.link("reset", &token), "token": token, "expiresAt": expires }))).into_response();
    res.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    Ok(res)
}

// Your own password.

/// `PUT /api/me/password {password, current?, email?}`. Changing a password needs the
/// current one; adding the first needs a sign-in from the last 10 minutes, or break-glass.
/// The owner, who may have no email, adds one here. Other sessions end.
pub async fn put_mine(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(c): Extension<Caller>, Extension(by): Extension<Who>, Json(v): Json<Value>) -> Res<Response> {
    let user = c.user.clone().filter(|u| !u.service && c.service.is_none()).ok_or_else(|| ApiError(StatusCode::FORBIDDEN, "Only people have passwords.".into()))?;
    let password = v["password"].as_str().map(str::to_owned).unwrap_or_default();
    check_password(&password).map_err(bad)?;
    let at = db::now();
    let had = app.db.password_account(&user.id).hash;
    match &had {
        Some(phc) => {
            if let Some(retry) = a.accounts.per_account.blocked(&user.id, at) {
                return Ok(users::too_many(retry));
            }
            let current = v["current"].as_str().map(str::to_owned).unwrap_or_default();
            let (ok, _) = verify_blocking(current, Some(phc.clone())).await?;
            if !ok {
                a.accounts.per_account.fail(&user.id, at);
                return Ok(coded(StatusCode::FORBIDDEN, "Your current password is wrong.", "wrong_password"));
            }
        }
        None => {
            let fresh = c.method == "password" || c.session.as_ref().is_some_and(|s| at - s.created_at <= FRESH_MS);
            if !fresh {
                return Ok(coded(StatusCode::FORBIDDEN, "Sign in again, then add your password within 10 minutes.", "reauth_required"));
            }
        }
    }
    let mut user = user;
    if user.email.is_none() {
        let email = clean_email(&v["email"]).ok_or_else(|| bad("Add your email too: you'll sign in with it."))?;
        app.db.update_user(&user.id, UserPatch { email: Some(Some(email.clone())), ..Default::default() }).map_err(|e| match e {
            UserError::EmailTaken => ApiError(StatusCode::CONFLICT, "Another account uses that email.".into()),
            e => ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        })?;
        user = app.db.user(&user.id).unwrap_or(user);
        app.db.record(&by.event("user.updated").target("user", &user.id).details(json!({ "email": email, "reason": "added with a password" })));
    }
    let h = hash_blocking(password).await?;
    let written = match &had {
        Some(old) => app.db.replace_password(&user.id, old, &h),
        None => app.db.add_first_password(&user.id, &h),
    };
    if !written {
        return Ok(coded(StatusCode::CONFLICT, "Your password changed meanwhile. Sign in again and retry.", "password_changed"));
    }
    app.db.forget_account_tokens_for(&user.id, TokenPurpose::Reset);
    a.mfa.forget_user(&user.id);
    a.sso.forget_user(&user.id);
    let mut ended = 0;
    for s in app.db.user_live_sessions(&user.id, at, a.sessions.idle_ms, a.sessions.max_ms) {
        if c.session.as_ref().is_none_or(|mine| mine.id != s.id) && app.db.revoke_session(&s.id, &user.id, "password changed") {
            ended += 1;
        }
    }
    let event = if had.is_some() { "user.password_changed" } else { "user.password_set" };
    app.db.record(&by.event(event).target("user", &user.id).details(json!({ "sessionsRevoked": ended })));
    Ok(Json(json!({ "ok": true, "email": user.email, "sessionsRevoked": ended })).into_response())
}

/// What `GET /api/auth/me` and the admin's user list say about a password.
pub fn summary(app: &AppState, user_id: &str) -> Value {
    let p = app.db.password_account(user_id);
    json!({ "set": p.hash.is_some(), "setAt": p.set_at, "emailVerified": !p.unverified, "pendingApproval": p.pending })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> String + 'a {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string()).unwrap_or_default()
    }

    #[test]
    fn hashes_verify_and_are_argon2id() {
        let (pw, wrong) = (crate::random_hex(8), crate::random_hex(8));
        let h = hash_password(&pw);
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password(&pw, &h).0);
        assert!(!verify_password(&wrong, &h).0);
        assert_eq!(verify_password(&wrong, "not a hash"), (false, false));
        assert_ne!(hash_password(&pw), h, "salted");
    }

    #[test]
    fn weaker_hashes_are_redone() {
        let pw = crate::random_hex(8);
        let weak = Argon2::new(Algorithm::Argon2i, Version::V0x13, Params::new(8, 1, 1, None).unwrap());
        let salt = SaltString::generate(&mut OsRng);
        let h = weak.hash_password(pw.as_bytes(), &salt).unwrap().to_string();
        assert_eq!(verify_password(&pw, &h), (true, true));
        assert_eq!(verify_password(&crate::random_hex(8), &h), (false, false));
        let good = hash_password(&pw);
        assert_eq!(verify_password(&pw, &good), (true, false));
    }

    #[test]
    fn password_rules() {
        assert!(check_password("short").is_err());
        assert!(check_password(&" ".repeat(20)).is_err());
        assert!(check_password(&"a".repeat(257)).is_err());
        assert!(check_password("twelve chars").is_ok());
        assert!(check_password(&"éà".repeat(6)).is_ok(), "counts characters, not bytes");
        for common in ["Password123456", "qwertyuiop123", "aaaaaaaaaaaa", "abcdefghijklmn", "123456789012", "9876543210987", "ZYXWVUTSRQPO"] {
            assert!(check_password(common).is_err(), "{common}");
        }
    }

    #[test]
    fn settings_from_env() {
        let d = Accounts::from_env(&env(&[])).unwrap();
        assert_eq!((d.signup, d.role, d.email_signin), (Signup::Off, Role::Member, true));
        let a = Accounts::from_env(&env(&[("ACCOUNT_SIGNUP", "Domains"), ("ACCOUNT_SIGNUP_DOMAINS", "Example.com, @example.org"), ("ACCOUNT_SIGNUP_ROLE", "readonly")])).unwrap();
        assert_eq!((a.signup, a.role), (Signup::Domains, Role::Readonly));
        assert_eq!(a.domains, ["example.com", "example.org"]);
        assert!(Accounts::from_env(&env(&[("ACCOUNT_SIGNUP", "domains")])).is_err());
        assert!(Accounts::from_env(&env(&[("ACCOUNT_SIGNUP", "maybe")])).is_err());
        assert!(Accounts::from_env(&env(&[("ACCOUNT_SIGNUP_ROLE", "admin")])).is_err());
        assert!(Accounts::from_env(&env(&[("ACCOUNT_SIGNUP_DOMAINS", "nodot")])).is_err());
        assert!(!Accounts::from_env(&env(&[("PASSWORD_SIGNIN", "0")])).unwrap().email_signin);
        assert!(Accounts::from_env(&env(&[("PASSWORD_SIGNIN", "sometimes")])).is_err());
    }

    #[test]
    fn mail_needs_an_address_for_its_links() {
        let mailer = || Some(Arc::new(crate::billing_mail::fake::Mailer::default()) as Arc<dyn Mailer>);
        let mut a = Accounts::default();
        assert!(a.set_mail(mailer(), None).is_some());
        assert!(a.mailer.is_none() && a.base.is_none());
        assert!(a.set_mail(mailer(), Some("bot.example.com".into())).is_some(), "no scheme, no link");
        assert!(a.mailer.is_none());
        assert!(a.set_mail(mailer(), Some("https://bot.example.com/".into())).is_none());
        assert!(a.mailer.is_some());
        assert_eq!(a.link("reset", "t"), "https://bot.example.com/app/reset#token=t");
        assert!(a.set_mail(None, None).is_none(), "no SMTP, nothing to warn about");
    }
}
