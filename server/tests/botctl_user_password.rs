//! End to end (ADR 0353): `botctl user password` against the real `botd`. The owner, signed
//! in with the break-glass password, adds an email and a password and then signs in with
//! them; changing it needs the current one. A member sets their own after `botctl login`.
//! For anyone else it only ever makes a one-time reset link, and a member gets not even that.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const PASSWORD: &str = "e2e-password";

struct Botd {
    child: Child,
    port: u16,
    dir: PathBuf,
}

impl Drop for Botd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start() -> Botd {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let dir = std::env::temp_dir().join(format!("botd-user-password-{}-{port}", std::process::id()));
    for d in ["data", "workspace", "home"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let child = Command::new(env!("CARGO_BIN_EXE_botd"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", dir.join("home"))
        .env("HOST", "127.0.0.1")
        .env("PORT", port.to_string())
        .env("AUTH_PASSWORD", PASSWORD)
        .env("SUPERBOT_MASTER_KEY", "ab".repeat(32))
        .env("DATA_DIR", dir.join("data"))
        .env("WORKSPACE_DIR", dir.join("workspace"))
        .env("DEFAULT_HARNESS", "claude")
        .env("SCREENS", "off")
        .env("TESTING_MODE", "on")
        .stdout(std::fs::File::create(dir.join("stdout.log")).unwrap())
        .stderr(std::fs::File::create(dir.join("stderr.log")).unwrap())
        .stdin(Stdio::null())
        .spawn()
        .expect("start botd");
    let mut b = Botd { child, port, dir };
    let deadline = Instant::now() + Duration::from_secs(30);
    while http(&b, None, "GET", "/healthz", "").0 != 200 {
        assert!(b.child.try_wait().unwrap().is_none() && Instant::now() < deadline, "botd didn't start:\n{}", b.log());
        std::thread::sleep(Duration::from_millis(50));
    }
    b
}

impl Botd {
    fn log(&self) -> String {
        ["stdout.log", "stderr.log"].map(|f| std::fs::read_to_string(self.dir.join(f)).unwrap_or_default()).join("\n")
    }
}

/// One request: with the break-glass password when `basic`, else with no credentials.
fn http(b: &Botd, basic: Option<&str>, method: &str, path: &str, body: &str) -> (u16, String) {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", b.port)) else { return (0, String::new()) };
    use base64::Engine;
    let auth = basic.map(|p| format!("Authorization: Basic {}\r\n", base64::engine::general_purpose::STANDARD.encode(format!("superbot:{p}")))).unwrap_or_default();
    let req = format!("{method} {path} HTTP/1.0\r\nHost: 127.0.0.1:{}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", b.port, body.len());
    s.write_all(req.as_bytes()).unwrap();
    let mut res = String::new();
    let _ = s.read_to_string(&mut res);
    let (head, body) = res.split_once("\r\n\r\n").unwrap_or((&res, ""));
    (head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0), body.to_string())
}

fn admin(b: &Botd, method: &str, path: &str, body: Value) -> Value {
    let (code, text) = http(b, Some(PASSWORD), method, path, &body.to_string());
    assert!((200..300).contains(&code), "{method} {path}: {code} {text}");
    serde_json::from_str(&text).unwrap()
}

enum As<'a> {
    Owner,
    Token(&'a str),
}

/// What `botctl` printed on stdout, or on stderr when it failed, and whether it succeeded.
fn botctl(b: &Botd, who: &As, args: &[&str], stdin: &str) -> (bool, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_botctl"));
    cmd.env_clear().env("PATH", std::env::var("PATH").unwrap_or_default()).env("BOT_API", format!("http://127.0.0.1:{}", b.port));
    match who {
        As::Owner => cmd.env("SUPERBOT_PASSWORD", PASSWORD),
        As::Token(t) => cmd.env("SUPERBOT_TOKEN", t),
    };
    let mut child = cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("run botctl");
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let ok = out.status.success();
    (ok, String::from_utf8_lossy(if ok { &out.stdout } else { &out.stderr }).trim().to_string())
}

fn ok(b: &Botd, who: &As, args: &[&str], stdin: &str) -> String {
    let (ok, out) = botctl(b, who, args, stdin);
    assert!(ok, "botctl {args:?}: {out}");
    out
}

fn refused(b: &Botd, who: &As, args: &[&str], stdin: &str) -> String {
    let (ok, out) = botctl(b, who, args, stdin);
    assert!(!ok, "botctl {args:?} should fail: {out}");
    out
}

fn signs_in(b: &Botd, email: &str, password: &str) -> bool {
    http(b, None, "POST", "/api/auth/login", &json!({ "email": email, "password": password, "session": "token" }).to_string()).0 == 200
}

fn audited(b: &Botd, action: &str) -> Vec<Value> {
    admin(b, "GET", &format!("/api/audit?action={action}&limit=50"), Value::Null)["events"].as_array().cloned().unwrap_or_default()
}

/// A passphrase made at run time, so none sits in the source.
fn random_phrase() -> String {
    use std::hash::{BuildHasher, Hasher};
    let part = || std::collections::hash_map::RandomState::new().build_hasher().finish();
    format!("{:016x}{:016x}", part(), part())
}

#[test]
fn botctl_user_password_sets_your_own_and_links_anyone_elses() {
    let b = start();
    let owner = As::Owner;
    let (o1, o2, ignored, a1, wrong) = (random_phrase(), random_phrase(), random_phrase(), random_phrase(), random_phrase());

    // The owner has no email yet, so the first password needs one.
    assert!(refused(&b, &owner, &["user", "password", "operator"], &format!("{o1}\n")).contains("--email"));
    let said = ok(&b, &owner, &["user", "password", "operator", "--email", "owner@example.com"], &format!("{o1}\n"));
    assert_eq!(said, "Password set. Sign in with owner@example.com and it. 0 other sessions ended.");
    assert!(!said.contains(&o1), "never echoes the password");
    assert!(signs_in(&b, "owner@example.com", &o1));
    assert_eq!(audited(&b, "user.password_set").len(), 1);

    // Changing it takes the current one first, on its own line.
    assert!(refused(&b, &owner, &["user", "password", "owner@example.com"], &format!("{o2}\n")).contains("two lines"));
    assert!(refused(&b, &owner, &["user", "password", "operator"], &format!("{wrong}\n{o2}\n")).contains("current password is wrong"));
    ok(&b, &owner, &["user", "password", "OWNER@example.com"], &format!("{o1}\n{o2}\n"));
    assert!(signs_in(&b, "owner@example.com", &o2) && !signs_in(&b, "owner@example.com", &o1));
    assert_eq!(audited(&b, "user.password_changed").len(), 1);

    // Someone else's: a one-time reset link, never a password the admin chose.
    let ada = admin(&b, "POST", "/api/users", json!({ "email": "ada@example.com", "role": "member" }))["id"].as_str().unwrap().to_string();
    let link = ok(&b, &owner, &["user", "password", "ada@example.com"], &format!("{ignored}\n"));
    assert!(link.starts_with("Nobody sets another person's password. Send ada@example.com this link; it works once, until "), "{link}");
    assert!(link.contains("sbr_"), "{link}");
    assert!(!signs_in(&b, "ada@example.com", &ignored));
    assert!(refused(&b, &owner, &["user", "password", &ada, "--email", "x@example.com"], "").contains("only for your own account"));
    assert_eq!(audited(&b, "user.password_reset_requested").len(), 1);

    // A member, just signed in, sets their own; they can't make a link for the owner.
    let code = admin(&b, "POST", &format!("/api/users/{ada}/login-codes"), json!({}))["code"].as_str().unwrap().to_string();
    let out = ok(&b, &As::Token(""), &["login", &code], "");
    let token = out.split("export SUPERBOT_TOKEN=").nth(1).and_then(|t| t.split_whitespace().next()).unwrap().to_string();
    let member = As::Token(&token);
    ok(&b, &member, &["user", "password", &ada], &format!("{a1}\n"));
    assert!(signs_in(&b, "ada@example.com", &a1));
    refused(&b, &member, &["user", "password", "operator"], "");
    assert_eq!(audited(&b, "user.password_reset_requested").len(), 1, "the member's try made no link");
}
