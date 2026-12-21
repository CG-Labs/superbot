//! Direct APNs for the native Apple apps (ADR 0370, R11), beside Expo push (ADR 0080).
//! botd signs its own provider token (ES256 over the team's `.p8` key), keeps it for 50
//! minutes as Apple asks, and posts one request per device over HTTP/2 to the production
//! or sandbox endpoint.
//!
//! What it sends is opaque by construction: the alert is a fixed sentence per kind of
//! notice, and the payload carries only a fresh notification ID, this Server's protocol ID
//! and the ID of the thread (the Bot) and action (the approval) it is about. Titles, bodies
//! and any other field the notifier built are never read, so a Bot's name, a command, a
//! prompt or a message can't reach Apple or a lock screen. The app fetches the rest after
//! it unlocks.
//!
//! A token APNs says is gone (`410 Unregistered`) or never valid for this app
//! (`BadDeviceToken`, `DeviceTokenNotForTopic`) comes back as `Ticket::Gone`, and the
//! notifier deletes the device.

use super::push::{Message, Provider, Ticket};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::Duration;

/// The provider's name, on each device it sends to.
pub const NAME: &str = "apns";
/// The team's APNs auth key: the `.p8` file's PEM text. A secret (`.env` or `botctl secret set`).
pub const KEY: &str = "APNS_KEY";
/// The key's 10-character ID, from the Apple Developer account.
pub const KEY_ID: &str = "APNS_KEY_ID";
/// The 10-character Apple Developer Team ID.
pub const TEAM_ID: &str = "APNS_TEAM_ID";
/// The iPhone and iPad app's bundle ID.
pub const TOPIC: &str = "APNS_TOPIC";
/// The Mac app's bundle ID, when it isn't `APNS_TOPIC`.
pub const MACOS_TOPIC: &str = "APNS_MACOS_TOPIC";
/// `production` (the default: App Store and TestFlight builds) or `sandbox` (builds from Xcode).
pub const ENVIRONMENT: &str = "APNS_ENVIRONMENT";
pub const PRODUCTION_URL: &str = "https://api.push.apple.com";
pub const SANDBOX_URL: &str = "https://api.sandbox.push.apple.com";

/// Apple refuses a provider token older than an hour, and one renewed more often than every
/// 20 minutes (`TooManyProviderTokenUpdates`).
pub const TOKEN_REFRESH_SECS: i64 = 50 * 60;
/// Requests in flight at once on the one HTTP/2 connection.
const CONCURRENCY: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(10);
/// How long APNs keeps a notice for a device that is off: a day.
const EXPIRES_SECS: i64 = 24 * 3600;
/// What APNs says about a token that will never work for this app again.
const GONE: [&str; 3] = ["Unregistered", "BadDeviceToken", "DeviceTokenNotForTopic"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Environment {
    Production,
    Sandbox,
}

impl Environment {
    pub fn as_str(self) -> &'static str {
        match self {
            Environment::Production => "production",
            Environment::Sandbox => "sandbox",
        }
    }

    pub fn url(self) -> &'static str {
        match self {
            Environment::Production => PRODUCTION_URL,
            Environment::Sandbox => SANDBOX_URL,
        }
    }
}

/// Everything but the key, which is read at each send so a rotated secret takes effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub key_id: String,
    pub team_id: String,
    pub ios_topic: String,
    pub macos_topic: String,
    pub environment: Environment,
}

impl Config {
    /// From `APNS_KEY_ID`, `APNS_TEAM_ID`, `APNS_TOPIC`, `APNS_MACOS_TOPIC` and `APNS_ENVIRONMENT`.
    pub fn from_env(var: &dyn Fn(&str) -> String) -> Result<Config, String> {
        let id = |name: &str| {
            let v = var(name).trim().to_string();
            if v.len() == 10 && v.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
                Ok(v)
            } else {
                Err(format!("{name} must be the 10-character ID from the Apple Developer account"))
            }
        };
        let (key_id, team_id) = (id(KEY_ID)?, id(TEAM_ID)?);
        let ios_topic = var(TOPIC).trim().to_string();
        if !bundle_id_ok(&ios_topic) {
            return Err(format!("{TOPIC} must be the app's bundle ID, like com.example.superbot"));
        }
        let macos_topic = match var(MACOS_TOPIC).trim() {
            "" => ios_topic.clone(),
            t if bundle_id_ok(t) => t.to_string(),
            _ => return Err(format!("{MACOS_TOPIC} must be the Mac app's bundle ID, or unset")),
        };
        let environment = match var(ENVIRONMENT).trim().to_ascii_lowercase().as_str() {
            "" | "production" => Environment::Production,
            "sandbox" | "development" => Environment::Sandbox,
            other => return Err(format!("{ENVIRONMENT} must be production or sandbox, not \"{other}\"")),
        };
        Ok(Config { key_id, team_id, ios_topic, macos_topic, environment })
    }

    /// The topic for a device's platform: None for anything that isn't an Apple app.
    pub fn topic(&self, platform: &str) -> Option<&str> {
        match platform {
            "ios" => Some(&self.ios_topic),
            "macos" => Some(&self.macos_topic),
            _ => None,
        }
    }
}

fn bundle_id_ok(t: &str) -> bool {
    (3..=155).contains(&t.len()) && t.contains('.') && !t.starts_with('.') && !t.ends_with('.') && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// An APNs device token: the hex the app gets from `registerForRemoteNotifications`, 32
/// bytes today. Apple says the length may change, so up to 100 bytes is taken.
pub fn token_ok(t: &str) -> bool {
    (64..=200).contains(&t.len()) && t.len() % 2 == 0 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

// The provider token (JWT).

/// The DER of a `.p8` key: its PEM, or the base64 between the PEM lines. Errors never
/// quote the key.
pub fn key_der(pem: &str) -> Result<Vec<u8>, String> {
    let body: String = pem.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("-----")).collect();
    let der = STANDARD.decode(body.as_bytes()).map_err(|_| format!("{KEY} isn't a .p8 key (PEM)"))?;
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der).map_err(|_| format!("{KEY} isn't an APNs auth key (a P-256 private key in PKCS #8)"))?;
    Ok(der)
}

/// The provider token: `{"alg":"ES256","kid":key_id}.{"iss":team_id,"iat":iat}`, signed.
pub fn sign(key_id: &str, team_id: &str, pem: &str, iat: i64) -> Result<String, String> {
    let der = key_der(pem)?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der).map_err(|_| format!("{KEY} isn't an APNs auth key"))?;
    let header = B64.encode(json!({ "alg": "ES256", "kid": key_id }).to_string());
    let claims = B64.encode(json!({ "iss": team_id, "iat": iat }).to_string());
    let input = format!("{header}.{claims}");
    let sig = pair.sign(&SystemRandom::new(), input.as_bytes()).map_err(|_| "couldn't sign the APNs provider token".to_string())?;
    Ok(format!("{input}.{}", B64.encode(sig.as_ref())))
}

struct Cached {
    /// Of the key, its ID and the team: a changed one is a new token at once.
    fingerprint: [u8; 32],
    issued_at: i64,
    jwt: String,
}

/// Keeps one provider token for `TOKEN_REFRESH_SECS`.
#[derive(Default)]
pub struct Signer {
    cached: Mutex<Option<Cached>>,
    /// How many tokens it has signed, for tests.
    signed: std::sync::atomic::AtomicUsize,
}

impl Signer {
    /// The token for `cfg` and `pem` at `now` (unix seconds): the cached one while it is
    /// younger than `TOKEN_REFRESH_SECS` and for the same key, else a new one.
    pub fn bearer(&self, cfg: &Config, pem: &str, now: i64) -> Result<String, String> {
        let mut h = Sha256::new();
        for part in [cfg.key_id.as_str(), cfg.team_id.as_str(), pem.trim()] {
            h.update(part.as_bytes());
            h.update([0]);
        }
        let fingerprint: [u8; 32] = h.finalize().into();
        let mut cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = cached.as_ref()
            && c.fingerprint == fingerprint
            && (0..TOKEN_REFRESH_SECS).contains(&(now - c.issued_at))
        {
            return Ok(c.jwt.clone());
        }
        let jwt = sign(&cfg.key_id, &cfg.team_id, pem, now)?;
        self.signed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *cached = Some(Cached { fingerprint, issued_at: now, jwt: jwt.clone() });
        Ok(jwt)
    }

    /// APNs said `jwt` expired: the next `bearer` signs a new one, unless another request
    /// already did.
    pub fn expired(&self, jwt: &str) {
        let mut cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if cached.as_ref().is_some_and(|c| c.jwt == jwt) {
            *cached = None;
        }
    }

    #[cfg(test)]
    pub fn signed(&self) -> usize {
        self.signed.load(std::sync::atomic::Ordering::Relaxed)
    }
}

// The payload.

/// What a notice is about. Only these few words ever reach Apple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Approval,
    Routine,
    Briefing,
    Test,
    RoleRequest,
    RoleDecision,
    Notice,
}

impl Kind {
    fn of(data: &Value) -> Kind {
        match data["type"].as_str() {
            Some("approval") => Kind::Approval,
            Some("routine") => Kind::Routine,
            Some("briefing") => Kind::Briefing,
            Some("test") => Kind::Test,
            Some("role_request") => Kind::RoleRequest,
            Some("role_decision") => Kind::RoleDecision,
            _ => Kind::Notice,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Approval => "approval",
            Kind::Routine => "routine",
            Kind::Briefing => "briefing",
            Kind::Test => "test",
            Kind::RoleRequest => "role_request",
            Kind::RoleDecision => "role_decision",
            Kind::Notice => "notice",
        }
    }

    /// The lock screen's whole text: the same for every notice of this kind.
    pub fn body(self) -> &'static str {
        match self {
            Kind::Approval => "Something is waiting for your approval.",
            Kind::Routine => "A scheduled routine finished.",
            Kind::Briefing => "Your Daily Briefing is ready.",
            Kind::Test => "Notifications from this server reach this device.",
            Kind::RoleRequest => "A role request is waiting for you.",
            Kind::RoleDecision => "Your role request has an answer.",
            Kind::Notice => "Open SuperBot to see what's new.",
        }
    }
}

pub const TITLE: &str = "SuperBot";

/// An ID as botd makes them (random letters, digits, `_` and `-`); anything else is dropped.
fn opaque(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
}

/// A fresh notification ID, in the UUID form `apns-id` takes.
pub fn notification_id() -> String {
    let mut h = crate::random_hex(16).into_bytes();
    h[12] = b'4';
    h[16] = b"89ab"[(h[16] as usize) % 4];
    let s = String::from_utf8(h).expect("hex");
    format!("{}-{}-{}-{}-{}", &s[..8], &s[8..12], &s[12..16], &s[16..20], &s[20..])
}

/// The JSON APNs gets for `m`, under notification ID `id`. Built only from the kind and the
/// IDs in `m.data`; `m.title`, `m.body` and every other field are never read.
pub fn payload(m: &Message, id: &str) -> Value {
    let kind = Kind::of(&m.data);
    let thread = opaque(&m.data["botId"]);
    let mut sb = json!({ "v": 1, "id": id, "kind": kind.as_str() });
    for (key, from) in [("server", "serverId"), ("thread", "botId"), ("action", "approvalId")] {
        if let Some(v) = opaque(&m.data[from]) {
            sb[key] = json!(v);
        }
    }
    json!({
        "aps": {
            "alert": { "title": TITLE, "body": kind.body() },
            "sound": "default",
            "thread-id": thread.unwrap_or(kind.as_str()),
        },
        "sb": sb,
    })
}

// Sending.

type KeySource = Box<dyn Fn() -> Result<Option<String>, String> + Send + Sync>;

/// APNs over HTTP/2: one connection, a request per device.
pub struct Apns {
    http: reqwest::Client,
    base: String,
    pub cfg: Config,
    pub signer: Signer,
    key: KeySource,
    now: fn() -> i64,
}

fn unix_now() -> i64 {
    crate::db::now() / 1000
}

/// What one request came to.
enum Answer {
    Done(Ticket),
    /// The provider token expired: sign a new one and try once more.
    Expired,
}

impl Apns {
    /// To the endpoint of `cfg.environment`, with the key from the `APNS_KEY` secret.
    pub fn new(cfg: Config) -> Apns {
        let base = cfg.environment.url().to_string();
        Apns::with(cfg, base, Box::new(|| super::needed(KEY).map(|k| k.map(|k| k.expose().to_string()))), unix_now)
    }

    /// To `base` (a stand-in in tests), with the key from `key` and the time from `now`.
    pub fn with(cfg: Config, base: String, key: KeySource, now: fn() -> i64) -> Apns {
        // APNs speaks only HTTP/2; over TLS that's ALPN `h2`.
        let http = reqwest::Client::builder().http2_prior_knowledge().timeout(TIMEOUT).redirect(reqwest::redirect::Policy::none()).build().expect("reqwest client");
        Apns { http, base: base.trim_end_matches('/').to_string(), cfg, signer: Signer::default(), key, now }
    }

    async fn post(&self, m: &Message, jwt: &str) -> Answer {
        let Some(topic) = self.cfg.topic(&m.platform) else {
            return Answer::Done(Ticket::Failed(format!("{} isn't an Apple platform", code_only(&m.platform))));
        };
        if !token_ok(&m.to) {
            return Answer::Done(Ticket::Gone("BadDeviceToken"));
        }
        let id = notification_id();
        let body = payload(m, &id);
        let req = self
            .http
            .post(format!("{}/3/device/{}", self.base, m.to))
            .bearer_auth(jwt)
            .header("apns-topic", topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-expiration", ((self.now)() + EXPIRES_SECS).to_string())
            .header("apns-id", &id)
            .header(reqwest::header::USER_AGENT, concat!("SuperBot/", env!("CARGO_PKG_VERSION")))
            .json(&body);
        let res = match req.send().await {
            Ok(r) => r,
            Err(e) if e.is_timeout() => return Answer::Done(Ticket::Failed("APNs didn't answer in time".into())),
            Err(e) => return Answer::Done(Ticket::Failed(format!("couldn't reach APNs: {}", e.without_url()))),
        };
        let status = res.status().as_u16();
        if status == 200 {
            return Answer::Done(Ticket::Ok);
        }
        let reason = res.json::<Value>().await.ok().and_then(|v| v["reason"].as_str().map(code_only)).unwrap_or_default();
        match (status, reason.as_str()) {
            (403, "ExpiredProviderToken") => Answer::Expired,
            (410, _) => Answer::Done(Ticket::Gone("Unregistered")),
            (400, r) if GONE.contains(&r) => Answer::Done(Ticket::Gone(GONE.into_iter().find(|g| *g == r).expect("listed"))),
            (s, "") => Answer::Done(Ticket::Failed(format!("APNs answered HTTP {s}"))),
            (s, r) => Answer::Done(Ticket::Failed(format!("APNs answered HTTP {s} ({r})"))),
        }
    }

    async fn one(&self, m: &Message, pem: &str, jwt: &str) -> Ticket {
        match self.post(m, jwt).await {
            Answer::Done(t) => t,
            Answer::Expired => {
                self.signer.expired(jwt);
                match self.signer.bearer(&self.cfg, pem, (self.now)()) {
                    Ok(fresh) => match self.post(m, &fresh).await {
                        Answer::Done(t) => t,
                        Answer::Expired => Ticket::Failed("APNs answered HTTP 403 (ExpiredProviderToken)".into()),
                    },
                    Err(e) => Ticket::Failed(e),
                }
            }
        }
    }
}

/// A reason code, never a message or a token.
fn code_only(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(64).collect()
}

impl Provider for Apns {
    fn name(&self) -> &'static str {
        NAME
    }

    fn token_ok(&self, token: &str) -> bool {
        token_ok(token)
    }

    fn send<'a>(&'a self, msgs: &'a [Message]) -> BoxFuture<'a, Vec<Ticket>> {
        Box::pin(async move {
            let fail = |e: String| msgs.iter().map(|_| Ticket::Failed(e.clone())).collect::<Vec<_>>();
            let pem = match (self.key)() {
                Ok(Some(k)) if !k.trim().is_empty() => k,
                Ok(_) => return fail(format!("{KEY} isn't set")),
                Err(e) => return fail(e),
            };
            crate::secrets::redact::register(&pem);
            let mut out = Vec::with_capacity(msgs.len());
            for chunk in msgs.chunks(CONCURRENCY) {
                // Per chunk, so a token renewed after `ExpiredProviderToken` serves the rest.
                let jwt = match self.signer.bearer(&self.cfg, &pem, (self.now)()) {
                    Ok(j) => j,
                    Err(e) => {
                        out.extend(chunk.iter().map(|_| Ticket::Failed(e.clone())));
                        continue;
                    }
                };
                out.extend(futures_util::future::join_all(chunk.iter().map(|m| self.one(m, &pem, &jwt))).await);
            }
            out
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
