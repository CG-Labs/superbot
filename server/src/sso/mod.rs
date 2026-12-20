//! Single sign-on with OpenID Connect (ADR 0014): the authorization code flow with
//! PKCE, state, and nonce, ending in the same sessions as every other sign-in.
//!
//! Web app: `/start` sets a short-lived binder cookie and sends the browser to the IdP;
//! `/callback` checks it, then sets the session cookie. Client app: `/start` carries
//! the app's own PKCE challenge; `/callback` sends a one-time code (`sbh_`) to the
//! app's redirect URL, which the app trades for a token at `POST /api/auth/login`
//! `{sso, verifier}`. Nobody is found by email: an identity is linked by an admin, or
//! made just in time when the provider allows it.
//!
//! GitHub is OAuth 2 without an ID token, and Apple posts its answer (ADR 0018); both
//! end in the same callback, checks, and sessions as the rest.
//!
//! SAML IdPs sign in either through an OIDC broker (ADR 0020), or natively (ADR 0127): botd
//! is the service provider, sends an AuthnRequest with the HTTP-Redirect binding, and checks
//! the signed response the IdP posts to `/acs` (`saml_sp`, `xmldsig`). Both end in the same
//! identities, checks, and sessions as the rest. Native SAML also signs AuthnRequests when a
//! provider asks, and does single logout at `/slo` (ADR 0137, `saml_slo`), can require
//! IdP groups and map them to custom roles (ADR 0160, `saml_roles`), rolls its own keys
//! over without an outage (ADR 0181, `saml_keys`), and can take an artifact at `/acs`
//! instead, resolved at the IdP over SOAP (ADR 0268, `saml_artifact`).

pub mod apple;
pub(crate) mod exchange;
mod github;
pub mod jwt;
mod provider;
mod saml;
pub(crate) mod saml_aggregate;
pub(crate) mod saml_artifact;
pub(crate) mod saml_expiry;
pub(crate) mod saml_keys;
pub(crate) mod saml_registration;
pub(crate) mod saml_roles;
pub(crate) mod saml_slo;
pub(crate) mod saml_sp;
pub(crate) mod xmldsig;
pub(crate) mod xmlenc;

use crate::audit::{Actor, ActorKind, Event, Outcome, Source, Who};
use crate::db::{self, Identity, JitError, NewIdentity, User};
use crate::rbac::Role;
use crate::users::{self, hash};
use crate::{ApiError, AppState, Auth, Res, bad, not_found};
use axum::Json;
use axum::extract::{Extension, Form, OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use provider::Claims;
pub use provider::{ClaimMap, ENTRA_AUTHORITY, EveryIdp, GOOGLE_ISSUER, IdpSource, Kind, Provider, domain, guid, secure_url};
use saml_registration::About;
use saml_sp::{AesCbc, Binding, Encryption, IdpInitiated, KeyUse, Refused, RequestBinding, ResponseBinding, Sp, SpKey, SpSigning};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use url::Url;

/// How long someone has at the IdP before the sign-in expires.
const PENDING_TTL_MS: i64 = 10 * 60_000;
/// How long the client app has to redeem its one-time code.
const HANDOFF_TTL_MS: i64 = 2 * 60_000;
const MAX_PENDING: usize = 10_000;
const MAX_PENDING_PER_IP: usize = 20;
pub const HANDOFF_PREFIX: &str = "sbh_";
/// A one-time ticket to link a sign-in method to the account that asked (ADR 0353).
pub const LINK_PREFIX: &str = "sbl_";
/// How long a link ticket lasts, and how recent the sign-in that asks for one must be.
const LINK_TTL_MS: i64 = 10 * 60_000;
/// The tenant id Entra gives personal Microsoft accounts.
pub(crate) const CONSUMERS_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
/// `__Host-` (so Path=/, no Domain): a sibling subdomain can't plant its own binder.
const BINDER: &str = "__Host-superbot_sso";
/// Native SAML's binder. The IdP posts the response cross-site, which carries no `SameSite=Lax`
/// cookie, so this one is `SameSite=None`. It only ties the post to the browser that started.
const SAML_BINDER: &str = "__Host-superbot_saml";
/// Set on a browser sent from an unsolicited response to start a sign-in (ADR 0175), so an
/// IdP that answers that sign-in unsolicited again is refused instead of sent round again.
/// Its value is the provider's id: another provider's tile isn't a loop.
const SAML_RESTART: &str = "__Host-superbot_saml_restart";
const RESTART_TTL_S: i64 = 120;
/// Where an IdP's metadata imported with botctl is kept (the `settings` table), by provider id.
const SAML_METADATA_SETTING: &str = "sso_saml_idp_metadata_";

#[derive(Clone)]
enum Return {
    /// The web app. `binder` is the hash of the cookie that ties the callback to the
    /// browser that started, so nobody can finish a sign-in in someone else's browser.
    Cookie { binder: String },
    /// The client app: a one-time code to `redirect`, bound to its PKCE `challenge`, and
    /// for a Window Client's exchange (ADR 0367) to its `client` type, `redirect` and `state`.
    App { redirect: String, challenge: String, state: String, client: Option<exchange::Client> },
}

impl Return {
    /// Where to send someone when it didn't work. `code` is one of a fixed few, so
    /// nothing from the IdP or the request lands in the page.
    fn fail(&self, code: &str) -> Response {
        match self {
            Return::Cookie { .. } => see(&format!("/login?error={code}")),
            Return::App { redirect, state, .. } => see(&with_query(redirect, &[("error", code), ("state", state)])),
        }
    }
}

struct Pending {
    provider: String,
    nonce: String,
    verifier: String,
    ip: String,
    label: Option<String>,
    expires: i64,
    ret: Return,
    /// The name Apple posted beside the code (first sign-in only).
    name: Option<String>,
    /// When the sign-in was sent to the IdP, and, for native SAML, whether its AuthnRequest
    /// asked for `ForceAuthn` (ADR 0225).
    requested: i64,
    forced: bool,
    /// Native SAML: the IdP the AuthnRequest went to, the only one whose response is taken
    /// (ADR 0282). Empty for the others.
    idp: String,
    /// The account a link ticket asked to add this identity to (ADR 0353), instead of signing
    /// in, and when the ticket was made.
    link: Option<(String, i64)>,
}

struct Handoff {
    user_id: String,
    provider: String,
    claims: Claims,
    /// Native SAML: kept with the session it becomes, for single logout.
    saml: Option<db::SamlLogin>,
    lifetime: Lifetime,
    challenge: String,
    label: Option<String>,
    expires: i64,
    /// A link under way (ADR 0353): when it started. It is made at redeem.
    link: Option<i64>,
    /// Where the code went, the app's state, and the Window Client it was for (ADR 0367).
    /// A code for a Window Client is only redeemed by the exchange, naming all three.
    redirect: String,
    state: String,
    client: Option<exchange::Client>,
}

/// What a native SAML sign-in says about the session it makes (ADR 0225): when the IdP signed
/// the person in, when the IdP's session limit ends the session, and whether the IdP was asked
/// to sign them in again. Nothing, for other providers.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Lifetime {
    authn_instant: Option<i64>,
    ends: Option<i64>,
    forced: bool,
}

impl Lifetime {
    fn details(&self, d: &mut Value) {
        if let Some(t) = self.authn_instant {
            d["authnInstant"] = json!(t);
        }
        if let Some(t) = self.ends {
            d["idpSessionEnds"] = json!(t);
        }
        if self.forced {
            d["forceAuthn"] = json!(true);
        }
    }
}

/// A LogoutRequest we sent the IdP, until it answers.
struct PendingLogout {
    provider: String,
    /// The IdP our LogoutRequest went to: only its answer is taken.
    idp: String,
    session: String,
    expires: i64,
}

/// Our signed LogoutRequest for an IdP that takes logout over HTTP-POST (ADR 0248), until the
/// browser that signed out opens the page that posts it, once.
struct LogoutPage {
    provider: String,
    url: String,
    xml: String,
    expires: i64,
}

pub struct Sso {
    pub providers: Vec<Arc<Provider>>,
    /// Providers set up only partly, which stay off (ADR 0353), for the startup log.
    pub warnings: Vec<String>,
    /// Each built-in provider that stays off, with the settings it lacks apart from its
    /// secret, for the admin's Sign-in screen.
    pub unset: Vec<(String, Vec<String>)>,
    /// SSO_PUBLIC_URL: where the IdP sends people back to.
    public_url: String,
    /// Its `host[:port]`, to compare with Host headers.
    public_host: String,
    /// SSO_APP_REDIRECTS: where the client app may ask its one-time code to be sent.
    app_redirects: Vec<String>,
    pending: Mutex<HashMap<String, Pending>>,
    handoffs: Mutex<HashMap<String, Handoff>>,
    /// Link tickets by hash: the account, the provider, when it expires.
    links: Mutex<HashMap<String, (String, String, i64)>>,
    /// SAML assertions and logout messages already used (hash of issuer and ID), until they expire.
    seen: Mutex<HashMap<String, i64>>,
    /// Native SAML: our LogoutRequests not answered yet, by ID.
    logouts: Mutex<HashMap<String, PendingLogout>>,
    /// Native SAML: logout pages not opened yet, by their one-time handle (ADR 0248).
    logout_pages: Mutex<HashMap<String, LogoutPage>>,
    http: OnceLock<reqwest::Client>,
    /// Least time between JWKS fetches for a key id we don't know.
    pub refresh_gap: Duration,
    /// Held while SAML group-to-role mappings change or a sign-in applies them (ADR 0160),
    /// so a grant can't land on a mapping being removed.
    pub(crate) role_writes: tokio::sync::Mutex<()>,
}

impl Default for Sso {
    fn default() -> Sso {
        Sso {
            providers: Vec::new(),
            warnings: Vec::new(),
            unset: Vec::new(),
            public_url: String::new(),
            public_host: String::new(),
            app_redirects: Vec::new(),
            pending: Mutex::default(),
            handoffs: Mutex::default(),
            links: Mutex::default(),
            seen: Mutex::default(),
            logouts: Mutex::default(),
            logout_pages: Mutex::default(),
            http: OnceLock::new(),
            refresh_gap: Duration::from_secs(60),
            role_writes: tokio::sync::Mutex::new(()),
        }
    }
}

/// Providers on by their own settings when SSO_PROVIDERS is unset (ADR 0353).
pub const BY_CREDENTIALS: [&str; 4] = ["entra", "google", "github", "apple"];
/// Settings that show someone began setting a provider up.
const PARTS: [&str; 8] = ["CLIENT_SECRET", "CLIENT_SECRET_FILE", "TENANT", "TEAM_ID", "KEY_ID", "PRIVATE_KEY", "PRIVATE_KEY_FILE", "ALLOWED_TENANTS"];

impl Sso {
    /// Drops `user_id`'s one-time app codes not yet redeemed, and links they started, when
    /// their sessions are revoked.
    pub fn forget_user(&self, user_id: &str) {
        self.handoffs.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, h| h.user_id != user_id);
        self.links.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, (u, _, _)| u != user_id);
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, p| p.link.as_ref().is_none_or(|(u, _)| u != user_id));
    }
}

fn random() -> String {
    B64.encode(crate::random_bytes(32))
}

fn s256(verifier: &str) -> String {
    B64.encode(Sha256::digest(verifier.as_bytes()))
}

/// RFC 3986 unreserved characters, as PKCE values and our state use.
fn unreserved(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

fn with_query(base: &str, pairs: &[(&str, &str)]) -> String {
    let mut u = Url::parse(base).expect("checked at startup");
    u.query_pairs_mut().extend_pairs(pairs);
    u.into()
}

fn see(location: &str) -> Response {
    match HeaderValue::from_str(location) {
        Ok(l) => (StatusCode::SEE_OTHER, [(header::LOCATION, l)]).into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

fn no_store(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    r
}

fn binder_cookie(value: &str, max_age_s: i64) -> HeaderValue {
    HeaderValue::from_str(&format!("{BINDER}={value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={max_age_s}")).unwrap()
}

fn saml_binder_cookie(value: &str, max_age_s: i64) -> HeaderValue {
    HeaderValue::from_str(&format!("{SAML_BINDER}={value}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age={max_age_s}")).unwrap()
}

fn saml_restart_cookie(value: &str, max_age_s: i64) -> HeaderValue {
    HeaderValue::from_str(&format!("{SAML_RESTART}={value}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age={max_age_s}")).unwrap()
}

fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim())
}

/// A redirect the client app may use: a custom scheme (`superbot://auth`), or an
/// https page (http only to this machine). No query or fragment: we add the query.
fn app_redirect_ok(r: &str) -> bool {
    let Ok(u) = Url::parse(r) else { return false };
    let scheme_ok = match u.scheme() {
        "http" | "https" => secure_url(r),
        "javascript" | "data" | "file" | "vbscript" | "blob" | "about" => false,
        _ => true,
    };
    scheme_ok && u.query().is_none() && u.fragment().is_none() && !r.contains(['?', '#'])
}

impl Sso {
    pub fn from_env() -> Result<Sso, String> {
        Sso::from_vars(&|k| std::env::var(k).ok())
    }

    /// Reads SSO_* settings (see docs/sso/). SSO_PROVIDERS lists the providers, and any
    /// mistake stops botd. Without it, each of Microsoft, Google, GitHub and Apple is on once
    /// its client id is set (ADR 0353), and one set up only partly stays off with a warning,
    /// so a half-done setup never stops a running server.
    pub fn from_vars(get: &dyn Fn(&str) -> Option<String>) -> Result<Sso, String> {
        let mut sso = Sso::read_vars(get)?;
        let var = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let listed: Vec<String> = var("SSO_PROVIDERS").map(|v| v.split(',').map(|s| s.trim().to_ascii_lowercase()).collect()).unwrap_or_default();
        let off: Vec<&str> = BY_CREDENTIALS.into_iter().filter(|id| sso.provider(id).is_none()).collect();
        for id in off {
            let key = |k: &str| format!("SSO_{}_{k}", id.to_ascii_uppercase());
            let mut lacks: Vec<String> = Vec::new();
            if var("SSO_PROVIDERS").is_some() && !listed.iter().any(|l| l == id) {
                lacks.push("SSO_PROVIDERS".into());
            }
            let own: &[&str] = if id == "apple" { &["CLIENT_ID", "TEAM_ID", "KEY_ID"] } else { &["CLIENT_ID"] };
            lacks.extend(own.iter().map(|k| key(k)).filter(|k| var(k).is_none()));
            if var("SSO_PUBLIC_URL").or_else(|| var("PUBLIC_URL")).is_none() {
                lacks.push("SSO_PUBLIC_URL".into());
            }
            sso.unset.push((id.to_string(), lacks));
        }
        Ok(sso)
    }

    fn read_vars(get: &dyn Fn(&str) -> Option<String>) -> Result<Sso, String> {
        let var = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let list = |k: &str| var(k).map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>()).unwrap_or_default();
        let explicit = var("SSO_PROVIDERS").is_some();
        let mut sso = Sso::default();
        let ids: Vec<String> = if explicit {
            list("SSO_PROVIDERS").iter().map(|s| s.to_ascii_lowercase()).collect()
        } else {
            let key = |id: &str, k: &str| format!("SSO_{}_{k}", id.to_ascii_uppercase());
            for id in BY_CREDENTIALS.iter().filter(|id| var(&key(id, "CLIENT_ID")).is_none()) {
                if let Some(k) = PARTS.iter().map(|k| key(id, k)).find(|k| var(k).is_some()) {
                    sso.warnings.push(format!("{id} stays off: {k} is set but {} isn't", key(id, "CLIENT_ID")));
                }
            }
            BY_CREDENTIALS.iter().filter(|id| var(&key(id, "CLIENT_ID")).is_some()).map(|id| id.to_string()).collect()
        };
        if ids.is_empty() {
            return Ok(sso);
        }
        let off = |mut sso: Sso, why: String| {
            sso.warnings.push(format!("{} stay off: {why}", ids.join(", ")));
            Ok(sso)
        };
        let Some(public) = var("SSO_PUBLIC_URL").or_else(|| var("PUBLIC_URL")) else {
            let why = "SSO_PUBLIC_URL is required with SSO_PROVIDERS (or set PUBLIC_URL): the address people open SuperBot at, like https://superbot.example.com";
            return if explicit { Err(why.into()) } else { off(sso, why.replace(" with SSO_PROVIDERS", "")) };
        };
        let public = public.trim_end_matches('/').to_string();
        let u = Url::parse(&public).ok().filter(|u| secure_url(&public) && u.path() == "/" && u.query().is_none() && u.fragment().is_none());
        let Some(u) = u else {
            let why = "SSO_PUBLIC_URL (or PUBLIC_URL) must be an https address with no path, like https://superbot.example.com (http only on loopback)";
            return if explicit { Err(why.into()) } else { off(sso, why.into()) };
        };
        sso.public_host = match u.port() {
            Some(p) => format!("{}:{p}", u.host_str().unwrap_or("")),
            None => u.host_str().unwrap_or("").to_string(),
        };
        // The default also covers the web client the installer and Compose serve at /app/.
        sso.app_redirects = match list("SSO_APP_REDIRECTS") {
            l if l.is_empty() => vec!["superbot://auth".into(), format!("{public}/app/auth")],
            l => l,
        };
        sso.public_url = public;
        if let Some(r) = sso.app_redirects.iter().find(|r| !app_redirect_ok(r)) {
            let why = format!("SSO_APP_REDIRECTS: {r} is not an app redirect (a custom scheme like superbot://auth, or https; no query)");
            return if explicit { Err(why) } else { off(Sso { app_redirects: vec![], public_url: String::new(), public_host: String::new(), ..sso }, why) };
        }
        for id in ids {
            if id.is_empty() || id.len() > 32 || !id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
                return Err(format!("SSO_PROVIDERS: \"{id}\" must be lowercase letters and digits"));
            }
            if sso.provider(&id).is_some() {
                return Err(format!("SSO_PROVIDERS lists {id} twice"));
            }
            match parse_provider(&id, &sso.public_url, &var, &list) {
                Ok(p) => sso.providers.push(Arc::new(p)),
                Err(e) if !explicit => sso.warnings.push(format!("{id} stays off: {e}")),
                Err(e) => return Err(e),
            }
        }
        Ok(sso)
    }

    pub fn provider(&self, id: &str) -> Option<&Arc<Provider>> {
        self.providers.iter().find(|p| p.id == id)
    }

    /// `p`'s discovery document's endpoints, fetched as sign-in fetches it (ADR 0266).
    pub async fn discovered(&self, p: &Provider) -> Option<Result<Vec<(&'static str, String)>, String>> {
        Some(p.discovered(self.http(), self.refresh_gap).await?.map_err(|e| e.0.to_string()))
    }

    fn http(&self) -> &reqwest::Client {
        self.http.get_or_init(|| {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .connect_timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .user_agent(concat!("SuperBot/", env!("CARGO_PKG_VERSION")))
                .build()
                .expect("HTTP client")
        })
    }

    /// The secret a built-in provider `id` signs in with: Apple's key, others' client secret.
    pub fn secret_var(id: &str) -> String {
        let what = if id == "apple" { "PRIVATE_KEY" } else { "CLIENT_SECRET" };
        format!("SSO_{}_{what}", id.to_ascii_uppercase())
    }

    fn redirect_uri(&self, id: &str) -> String {
        format!("{}/api/auth/sso/{id}/callback", self.public_url)
    }

    /// SSO_PUBLIC_URL, when SSO is on.
    pub fn public_url(&self) -> Option<&str> {
        Some(self.public_url.as_str()).filter(|u| !u.is_empty())
    }

    /// The redirect URI to register at the IdP for provider `id` (native SAML: its ACS URL).
    pub fn callback_url(&self, id: &str) -> String {
        match self.provider(id).filter(|p| p.saml_sp()) {
            Some(_) => self.acs_url(id),
            None => self.redirect_uri(id),
        }
    }

    /// Native SAML: where the IdP posts its response (the AssertionConsumerService).
    pub fn acs_url(&self, id: &str) -> String {
        format!("{}/api/auth/sso/{id}/acs", self.public_url)
    }

    /// Native SAML: our SP metadata, which is also our default entity ID.
    pub fn sp_metadata_url(&self, id: &str) -> String {
        sp_metadata_url(&self.public_url, id)
    }

    /// Native SAML: where the IdP sends logout messages (ADR 0137).
    pub fn slo_url(&self, id: &str) -> String {
        format!("{}/api/auth/sso/{id}/slo", self.public_url)
    }

    /// Native SAML: where the IdP sends logout messages over SOAP, server to server (ADR 0208).
    pub fn slo_soap_url(&self, id: &str) -> String {
        format!("{}/api/auth/sso/{id}/slo/soap", self.public_url)
    }

    /// Native SAML with several IdPs: where a discovery service sends the browser back with
    /// the IdP picked (ADR 0314), our metadata's `DiscoveryResponse`.
    pub fn discovery_response_url(&self, id: &str) -> String {
        format!("{}/api/auth/sso/{id}/discovery", self.public_url)
    }

    /// Native SAML: the page that posts our LogoutRequest to an IdP that takes logout only over
    /// HTTP-POST, once (ADR 0248). The client opens it as it would the IdP's redirect URL.
    fn logout_page_url(&self, id: &str, handle: &str) -> String {
        format!("{}/api/auth/sso/{id}/logout?h={handle}", self.public_url)
    }

    /// Loads IdP metadata imported with botctl, at startup.
    pub fn load_saved(&self, db: &db::Db) {
        for p in self.providers.iter().filter(|p| matches!(&p.kind, Kind::SamlSp { source: IdpSource::Saved, .. })) {
            let Kind::SamlSp { entity_ids, sign_requests, request_binding, response_binding, metadata_trust, .. } = &p.kind else {
                continue;
            };
            let Some(xml) = db.setting(&format!("{SAML_METADATA_SETTING}{}", p.id)) else {
                continue;
            };
            match saml_sp::load_idp_metadata(&xml, &entity_ids[0], *sign_requests, *request_binding, *response_binding, metadata_trust.as_ref(), db::now()) {
                Ok(m) => p.set_idp(m),
                Err(e) => {
                    crate::obs::log::log_warn!("SSO {}: the imported IdP metadata no longer reads: {e}. Import it again: botctl sso saml {} import", p.id, p.id);
                    if e.untrusted() {
                        db.record(&metadata_refused(p, &entity_ids[0], &e));
                    }
                }
            }
        }
    }

    /// A SAML assertion's or logout message's first use. Err: it was used before, or too many are held.
    fn first_use(&self, key: &str, until: i64, at: i64) -> Result<(), &'static str> {
        let mut m = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, until| *until > at);
        let k = hash(key);
        if m.contains_key(&k) {
            return Err("replayed");
        }
        if m.len() >= MAX_PENDING {
            return Err("sso_too_many");
        }
        m.insert(k, until);
        Ok(())
    }

    /// Remembers a sign-in in progress. False when there are too many.
    fn hold(&self, state: &str, p: Pending, at: i64) -> bool {
        let mut m = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, p| p.expires > at);
        if m.len() >= MAX_PENDING || m.values().filter(|o| o.ip == p.ip).count() >= MAX_PENDING_PER_IP {
            return false;
        }
        m.insert(hash(state), p);
        true
    }

    /// Each state works once: a replayed callback finds nothing.
    fn take(&self, state: &str, at: i64) -> Option<Pending> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&hash(state)).filter(|p| p.expires > at)
    }

    /// A new link ticket for `user_id` to add an identity at `provider`, dropping their older ones.
    fn new_link(&self, user_id: &str, provider: &str, at: i64) -> String {
        let ticket = users::new_secret(LINK_PREFIX);
        let mut m = self.links.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, (u, _, exp)| *exp > at && u != user_id);
        if m.len() < MAX_PENDING {
            m.insert(hash(&ticket), (user_id.to_string(), provider.to_string(), at + LINK_TTL_MS));
        }
        ticket
    }

    /// Takes a live ticket for `provider`: the account it links to, and when it was made. Gone
    /// after this either way.
    fn take_link(&self, ticket: &str, provider: &str, at: i64) -> Option<(String, i64)> {
        let (user, p, exp) = self.links.lock().unwrap_or_else(|e| e.into_inner()).remove(&hash(ticket))?;
        (p == provider && exp > at).then_some((user, exp - LINK_TTL_MS))
    }

    /// Keeps a posted name with the sign-in it belongs to, for the callback that follows.
    fn note_name(&self, provider: &str, state: &str, name: Option<String>) {
        if let Some(p) = self.pending.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&hash(state)).filter(|p| p.provider == provider) {
            p.name = name.or(p.name.take());
        }
    }
}

fn sp_metadata_url(public_url: &str, id: &str) -> String {
    format!("{public_url}/api/auth/sso/{id}/metadata")
}

type Var<'a> = dyn Fn(&str) -> Option<String> + 'a;
type List<'a> = dyn Fn(&str) -> Vec<String> + 'a;

const TYPES: [&str; 6] = ["entra", "google", "oidc", "apple", "github", "saml"];

/// Settings that only mean something for some types. Set on another, they would look like
/// a restriction that isn't there, so they are refused.
const ONLY_FOR: [(&str, &[&str]); 57] = [
    ("TENANT", &["entra"]),
    ("ALLOWED_TENANTS", &["entra"]),
    ("AUTHORITY", &["entra"]),
    ("HOSTED_DOMAINS", &["google"]),
    ("ALLOWED_DOMAINS", &["oidc", "apple", "saml"]),
    ("SUBJECT_CLAIM", &["oidc", "saml"]),
    ("EMAIL_CLAIM", &["oidc", "saml"]),
    ("NAME_CLAIM", &["oidc", "saml"]),
    ("TEAM_ID", &["apple"]),
    ("KEY_ID", &["apple"]),
    ("ALLOWED_ORGS", &["github"]),
    ("URL", &["github"]),
    ("API_URL", &["github"]),
    ("IDP_ALIAS", &["saml"]),
    ("IDP_ENTITY_ID", &["saml"]),
    ("IDP_ENTITY_IDS", &["saml"]),
    ("IDP_ENTITY_CATEGORIES", &["saml"]),
    ("IDP_METADATA_URL", &["saml"]),
    ("IDP_METADATA_FILE", &["saml"]),
    ("IDP_MDQ_URL", &["saml"]),
    ("IDP_AGGREGATE_URL", &["saml"]),
    ("SP_ENTITY_ID", &["saml"]),
    ("EMAIL_ATTRIBUTE", &["saml"]),
    ("NAME_ATTRIBUTE", &["saml"]),
    ("SIGN_REQUESTS", &["saml"]),
    ("REQUEST_BINDING", &["saml"]),
    ("RESPONSE_BINDING", &["saml"]),
    ("SP_CERT_FILE", &["saml"]),
    ("ENCRYPTED_ASSERTIONS", &["saml"]),
    ("AES_CBC", &["saml"]),
    ("SP_ENCRYPTION_CERT_FILE", &["saml"]),
    ("METADATA_SIGNING_CERT_FILE", &["saml"]),
    ("SIGNED_METADATA", &["saml"]),
    ("GROUPS_ATTRIBUTE", &["saml"]),
    ("REQUIRED_GROUPS", &["saml"]),
    ("IDP_INITIATED", &["saml"]),
    ("AUTHN_CONTEXT", &["saml"]),
    ("AUTHN_METHODS_ATTRIBUTE", &["saml"]),
    ("REQUEST_AUTHN_CONTEXT", &["saml"]),
    ("ASSURANCE", &["saml"]),
    ("ASSURANCE_ATTRIBUTE", &["saml"]),
    ("FORCE_AUTHN", &["saml"]),
    ("MAX_AUTHN_AGE", &["saml"]),
    ("IDP_SESSION_LIMIT", &["saml"]),
    ("DISCOVERY_URL", &["saml"]),
    ("SUBJECT", &["saml"]),
    ("SP_DISPLAY_NAME", &["saml"]),
    ("SP_DESCRIPTION", &["saml"]),
    ("SP_INFORMATION_URL", &["saml"]),
    ("SP_PRIVACY_URL", &["saml"]),
    ("SP_ORGANIZATION", &["saml"]),
    ("SP_ORGANIZATION_URL", &["saml"]),
    ("SP_CONTACT_TECHNICAL", &["saml"]),
    ("SP_CONTACT_SUPPORT", &["saml"]),
    ("SP_CONTACT_ADMINISTRATIVE", &["saml"]),
    ("SP_CONTACT_SECURITY", &["saml"]),
    ("SP_SIRTFI", &["saml"]),
];

/// The SAML bridge's settings (with `ISSUER`), and native SAML's (without), so each refuses the other's.
const SAML_BRIDGE_ONLY: [&str; 6] = ["CLIENT_ID", "IDP_ALIAS", "SCOPES", "SUBJECT_CLAIM", "EMAIL_CLAIM", "NAME_CLAIM"];
const SAML_NATIVE_ONLY: [&str; 42] = [
    "IDP_ENTITY_IDS",
    "IDP_ENTITY_CATEGORIES",
    "IDP_METADATA_URL",
    "IDP_METADATA_FILE",
    "IDP_MDQ_URL",
    "IDP_AGGREGATE_URL",
    "SP_ENTITY_ID",
    "EMAIL_ATTRIBUTE",
    "NAME_ATTRIBUTE",
    "SIGN_REQUESTS",
    "REQUEST_BINDING",
    "RESPONSE_BINDING",
    "SP_CERT_FILE",
    "ENCRYPTED_ASSERTIONS",
    "AES_CBC",
    "SP_ENCRYPTION_CERT_FILE",
    "METADATA_SIGNING_CERT_FILE",
    "SIGNED_METADATA",
    "GROUPS_ATTRIBUTE",
    "REQUIRED_GROUPS",
    "IDP_INITIATED",
    "AUTHN_CONTEXT",
    "AUTHN_METHODS_ATTRIBUTE",
    "REQUEST_AUTHN_CONTEXT",
    "ASSURANCE",
    "ASSURANCE_ATTRIBUTE",
    "FORCE_AUTHN",
    "MAX_AUTHN_AGE",
    "IDP_SESSION_LIMIT",
    "DISCOVERY_URL",
    "SUBJECT",
    "SP_DISPLAY_NAME",
    "SP_DESCRIPTION",
    "SP_INFORMATION_URL",
    "SP_PRIVACY_URL",
    "SP_ORGANIZATION",
    "SP_ORGANIZATION_URL",
    "SP_CONTACT_TECHNICAL",
    "SP_CONTACT_SUPPORT",
    "SP_CONTACT_ADMINISTRATIVE",
    "SP_CONTACT_SECURITY",
    "SP_SIRTFI",
];

/// Native SAML's IdP: `IDP_ENTITY_ID`, or several of a federation's in `IDP_ENTITY_IDS` (ADR
/// 0282). Each is checked as an entity ID, and listed once. `IDP_ENTITY_IDS=all` is every IdP
/// of the federation (ADR 0308): an empty list.
fn entity_ids(key: &dyn Fn(&str) -> String, var: &Var, list: &List) -> Result<Vec<String>, String> {
    let check = |k: &str, e: &str| saml::entity_id(e).ok_or_else(|| format!("{}: {e} is not an entity ID (a URI, like http://www.okta.com/exk1abc)", key(k)));
    let several = list(&key("IDP_ENTITY_IDS"));
    if several.iter().any(|e| e.eq_ignore_ascii_case(EVERY_IDP)) {
        return match (var(&key("IDP_ENTITY_ID")), several.len()) {
            (Some(_), _) => Err(format!("Set {} for one IdP or {} for several, not both", key("IDP_ENTITY_ID"), key("IDP_ENTITY_IDS"))),
            (None, 1) => Ok(Vec::new()),
            (None, _) => Err(format!("{}: {EVERY_IDP} is every IdP of the federation, alone: don't list others with it", key("IDP_ENTITY_IDS"))),
        };
    }
    match (var(&key("IDP_ENTITY_ID")), several.is_empty()) {
        (Some(_), false) => Err(format!("Set {} for one IdP or {} for several, not both", key("IDP_ENTITY_ID"), key("IDP_ENTITY_IDS"))),
        (Some(e), true) => Ok(vec![check("IDP_ENTITY_ID", &e)?]),
        (None, true) => Err(format!("{} is required: the SAML IdP's entity ID, as in its metadata", key("IDP_ENTITY_ID"))),
        (None, false) => {
            let mut out: Vec<String> = Vec::new();
            for e in several {
                let e = check("IDP_ENTITY_IDS", &e)?;
                // Sessions keep `issuer|subject`: an issuer with `|` would make one IdP's
                // person look like another's at logout.
                if e.contains('|') {
                    return Err(format!("{}: {e} has a |, which can't tell one IdP's people from another's: list it alone in {}", key("IDP_ENTITY_IDS"), key("IDP_ENTITY_ID")));
                }
                if !out.contains(&e) {
                    out.push(e);
                }
            }
            match out.len() {
                1 => Err(format!("{} lists one IdP: set {} instead", key("IDP_ENTITY_IDS"), key("IDP_ENTITY_ID"))),
                n if n > saml_sp::MAX_IDPS => Err(format!("{} lists {n} IdPs: at most {}", key("IDP_ENTITY_IDS"), saml_sp::MAX_IDPS)),
                _ => Ok(out),
            }
        }
    }
}

/// `SSO_<ID>_IDP_ENTITY_IDS` for every IdP of a federation's aggregate (ADR 0308).
const EVERY_IDP: &str = "all";
/// The most `SSO_<ID>_IDP_ENTITY_CATEGORIES`.
const MAX_ENTITY_CATEGORIES: usize = 8;

/// With every IdP of a federation (ADR 0308): `IDP_ENTITY_CATEGORIES`, the categories each
/// must have, URIs once each. Refused without it.
fn every_idp(key: &dyn Fn(&str) -> String, list: &List, every: bool) -> Result<Option<EveryIdp>, String> {
    let set = list(&key("IDP_ENTITY_CATEGORIES"));
    if !every {
        return match set.is_empty() {
            true => Ok(None),
            false => Err(format!("{} is only for {}={EVERY_IDP}: it picks which of the federation's IdPs sign in", key("IDP_ENTITY_CATEGORIES"), key("IDP_ENTITY_IDS"))),
        };
    }
    let mut categories: Vec<String> = Vec::new();
    for c in set {
        let c = saml::entity_id(&c)
            .filter(|c| c.len() <= saml_sp::MAX_CATEGORY)
            .ok_or_else(|| format!("{}: {c} is not an entity category (a URI of at most {} characters, like http://refeds.org/category/research-and-scholarship)", key("IDP_ENTITY_CATEGORIES"), saml_sp::MAX_CATEGORY))?;
        if !categories.contains(&c) {
            categories.push(c);
        }
    }
    if categories.len() > MAX_ENTITY_CATEGORIES {
        return Err(format!("{} lists {} categories: at most {MAX_ENTITY_CATEGORIES}", key("IDP_ENTITY_CATEGORIES"), categories.len()));
    }
    Ok(Some(EveryIdp { categories }))
}

/// The query parameters of the discovery protocol that botd sets itself on its request.
const DISCOVERY_PARAMS: [&str; 5] = ["entityID", "return", "returnIDParam", "policy", "isPassive"];

/// With several IdPs: `SSO_<ID>_DISCOVERY_URL`, the federation's discovery service the browser
/// picks its IdP at instead of botd's chooser (ADR 0314). An https URL, with no fragment and none
/// of the protocol's own parameters.
fn discovery_url(key: &dyn Fn(&str) -> String, var: &Var, several: bool) -> Result<Option<String>, String> {
    let Some(u) = var(&key("DISCOVERY_URL")) else { return Ok(None) };
    if !several {
        return Err(format!("{} is only for {}: with one IdP there is nothing to choose", key("DISCOVERY_URL"), key("IDP_ENTITY_IDS")));
    }
    let Some(parsed) = Url::parse(&u).ok().filter(|p| p.fragment().is_none() && secure_url(&u)) else {
        return Err(format!("{} must be the https URL of the federation's discovery service, like https://service.seamlessaccess.org/ds/", key("DISCOVERY_URL")));
    };
    if let Some((k, _)) = parsed.query_pairs().find(|(k, _)| DISCOVERY_PARAMS.contains(&k.as_ref())) {
        return Err(format!("{}: botd sets {k} itself, remove it from the URL", key("DISCOVERY_URL")));
    }
    Ok(Some(u))
}

/// Claims people or their admins can change, so they can't be the subject.
const MUTABLE_CLAIMS: [&str; 9] = ["email", "preferred_username", "upn", "unique_name", "name", "nickname", "given_name", "family_name", "phone_number"];

fn parse_provider(id: &str, public_url: &str, var: &Var, list: &List) -> Result<Provider, String> {
    let key = |k: &str| format!("SSO_{}_{k}", id.to_ascii_uppercase());
    let preset = match id {
        "entra" | "google" | "apple" | "github" => id,
        _ => "",
    };
    let ty = var(&key("TYPE")).map(|t| t.to_ascii_lowercase()).unwrap_or_else(|| preset.into());
    if TYPES.contains(&ty.as_str())
        && let Some((k, only)) = ONLY_FOR.iter().find(|(k, only)| !only.contains(&ty.as_str()) && var(&key(k)).is_some())
    {
        return Err(format!("{} is only for {}={}", key(k), key("TYPE"), only.join(" or ")));
    }
    let domains = |k: &str| -> Result<Vec<String>, String> { list(&key(k)).iter().map(|d| domain(d).ok_or_else(|| format!("{}: {d} is not a domain like example.com", key(k)))).collect() };
    let native_saml = ty == "saml" && var(&key("ISSUER")).is_none();
    let client_id = if native_saml { String::new() } else { var(&key("CLIENT_ID")).ok_or_else(|| format!("{} is required", key("CLIENT_ID")))? };
    let jit_role = match var(&key("JIT_ROLE")).map(|r| r.to_ascii_lowercase()).as_deref() {
        None | Some("off") => None,
        Some(r) => Some(Role::parse(r).ok_or_else(|| format!("{} must be off, readonly, member, or admin", key("JIT_ROLE")))?),
    };
    let set_scopes = var(&key("SCOPES"));
    let has = |scopes: &str, any: &[&str]| scopes.split_whitespace().any(|s| any.contains(&s));
    let scopes = set_scopes.clone().unwrap_or_else(|| "openid profile email".into());
    if matches!(ty.as_str(), "entra" | "google" | "oidc" | "saml") && !has(&scopes, &["openid"]) {
        return Err(format!("{} must include openid", key("SCOPES")));
    }
    let mut scopes = scopes;
    let claim_map = |subject: &str| -> Result<ClaimMap, String> {
        let claim = |k: &str, default: &str| -> Result<String, String> {
            let c = var(&key(k)).unwrap_or_else(|| default.into());
            if c.len() > 128 || !c.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(format!("{} must be a claim name", key(k)));
            }
            Ok(c)
        };
        let map = ClaimMap { subject: claim("SUBJECT_CLAIM", subject)?, email: claim("EMAIL_CLAIM", "email")?, name: claim("NAME_CLAIM", "name")? };
        if MUTABLE_CLAIMS.contains(&map.subject.to_ascii_lowercase().as_str()) {
            return Err(format!("{}={}: people can change that claim, so it can't say who they are. Use sub or another id that never changes", key("SUBJECT_CLAIM"), map.subject));
        }
        Ok(map)
    };
    let (kind, label) = match ty.as_str() {
        "entra" => {
            let authority = var(&key("AUTHORITY")).unwrap_or_else(|| ENTRA_AUTHORITY.into()).trim_end_matches('/').to_string();
            if !secure_url(&authority) {
                return Err(format!("{} must be an https URL", key("AUTHORITY")));
            }
            // Just in time needs a tenant id or ALLOWED_TENANTS. Without it, an identity nobody has
            // only gets in through ACCOUNT_SIGNUP and its own rules (ADR 0353), so any tenant may
            // sign in, and personal Microsoft accounts too.
            let tenant = match var(&key("TENANT")) {
                Some(t) => t,
                None if jit_role.is_none() => "common".into(),
                None => return Err(format!("{} is required with {}: your directory (tenant) id, or organizations with {}", key("TENANT"), key("JIT_ROLE"), key("ALLOWED_TENANTS"))),
            };
            let mut allowed = Vec::new();
            for t in list(&key("ALLOWED_TENANTS")) {
                allowed.push(guid(&t).ok_or_else(|| format!("{}: {t} is not a tenant id (a GUID)", key("ALLOWED_TENANTS")))?);
            }
            let tenant = match (guid(&tenant), tenant.to_ascii_lowercase().as_str()) {
                (Some(_), _) if !allowed.is_empty() => {
                    return Err(format!("{} is only for {}=organizations or common", key("ALLOWED_TENANTS"), key("TENANT")));
                }
                (Some(t), _) => t,
                (None, t @ ("organizations" | "common")) if !allowed.is_empty() || jit_role.is_none() => t.to_string(),
                (None, "organizations" | "common") => {
                    return Err(format!("{}=organizations or common with {} accepts every Microsoft tenant: list the ones you trust in {}", key("TENANT"), key("JIT_ROLE"), key("ALLOWED_TENANTS")));
                }
                (None, "consumers") if !allowed.is_empty() => return Err(format!("{} is only for {}=organizations or common", key("ALLOWED_TENANTS"), key("TENANT"))),
                (None, "consumers") if jit_role.is_none() => "consumers".into(),
                (None, "consumers") => return Err(format!("{} can't give personal Microsoft accounts (consumers) an account: use ACCOUNT_SIGNUP", key("JIT_ROLE"))),
                (None, _) => return Err(format!("{} must be a tenant id (a GUID), organizations, or common", key("TENANT"))),
            };
            (Kind::Entra { authority, tenant, allowed }, "Microsoft")
        }
        "google" => {
            let issuer = var(&key("ISSUER")).unwrap_or_else(|| GOOGLE_ISSUER.into());
            if !secure_url(&issuer) {
                return Err(format!("{} must be an https URL", key("ISSUER")));
            }
            let hosted_domains = domains("HOSTED_DOMAINS")?;
            if jit_role.is_some() && hosted_domains.is_empty() {
                return Err(format!("{} without {} would let any Google account in: list your Workspace domains, or link people instead", key("JIT_ROLE"), key("HOSTED_DOMAINS")));
            }
            if !scopes.split_whitespace().any(|s| s == "email") {
                return Err(format!("{} must include email: Google sign-in needs a verified email", key("SCOPES")));
            }
            (Kind::Google { issuer, hosted_domains }, "Google")
        }
        "oidc" => {
            let issuer = var(&key("ISSUER")).ok_or_else(|| format!("{} is required", key("ISSUER")))?;
            if !secure_url(&issuer) {
                return Err(format!("{} must be an https URL", key("ISSUER")));
            }
            let allowed_domains = domains("ALLOWED_DOMAINS")?;
            if jit_role.is_some() && allowed_domains.is_empty() {
                return Err(format!("{} without {} would let anyone the {id} IdP signs in get an account: list your email domains, or link people instead", key("JIT_ROLE"), key("ALLOWED_DOMAINS")));
            }
            (Kind::Oidc { issuer, map: claim_map("sub")?, allowed_domains }, id)
        }
        "saml" if native_saml => {
            if let Some(k) = SAML_BRIDGE_ONLY.iter().find(|k| var(&key(k)).is_some()) {
                return Err(format!("{} is only for the SAML bridge (with {}). Native SAML reads the IdP's metadata instead", key(k), key("ISSUER")));
            }
            let entity_ids = entity_ids(&key, var, list)?;
            let every_idp = every_idp(&key, list, entity_ids.is_empty())?;
            let several = entity_ids.len() > 1 || every_idp.is_some();
            let idps = if every_idp.is_some() { "any SAML IdP of the federation".to_string() } else { format!("SAML IdP {}", entity_ids.join(", ")) };
            let aggregate = var(&key("IDP_AGGREGATE_URL"));
            if aggregate.is_some() && ["IDP_METADATA_URL", "IDP_METADATA_FILE", "IDP_MDQ_URL"].iter().any(|k| var(&key(k)).is_some()) {
                return Err(format!("{} fetches the IdPs' metadata: remove {}, {} and {}", key("IDP_AGGREGATE_URL"), key("IDP_METADATA_URL"), key("IDP_METADATA_FILE"), key("IDP_MDQ_URL")));
            }
            let source = match (var(&key("IDP_METADATA_URL")), var(&key("IDP_METADATA_FILE")), var(&key("IDP_MDQ_URL"))) {
                _ if let Some(u) = aggregate => {
                    let clean = Url::parse(&u).is_ok_and(|u| u.fragment().is_none());
                    if !secure_url(&u) || !clean {
                        return Err(format!("{} must be the https URL of the federation's signed metadata aggregate, like https://md.incommon.org/InCommon/InCommon-metadata.xml", key("IDP_AGGREGATE_URL")));
                    }
                    IdpSource::Aggregate(u)
                }
                (Some(_), Some(_), _) => return Err(format!("Set {} or {}, not both", key("IDP_METADATA_URL"), key("IDP_METADATA_FILE"))),
                (Some(_), None, Some(_)) | (None, Some(_), Some(_)) => {
                    return Err(format!("{} fetches the IdP's metadata: remove {} and {}", key("IDP_MDQ_URL"), key("IDP_METADATA_URL"), key("IDP_METADATA_FILE")));
                }
                (Some(u), None, None) if secure_url(&u) => IdpSource::Url(u),
                (Some(_), None, None) => return Err(format!("{} must be an https URL", key("IDP_METADATA_URL"))),
                (None, Some(f), None) => IdpSource::File(f),
                (None, None, Some(base)) => {
                    let clean = Url::parse(&base).is_ok_and(|u| u.query().is_none() && u.fragment().is_none());
                    if !secure_url(&base) || !clean {
                        return Err(format!("{} must be the MDQ server's https base URL, like https://mdq.incommon.org (no query)", key("IDP_MDQ_URL")));
                    }
                    IdpSource::Mdq(base.trim_end_matches('/').to_string())
                }
                (None, None, None) => IdpSource::Saved,
            };
            // Only an aggregate says who the federation's IdPs are: MDQ answers for one at a time.
            if every_idp.is_some() && !matches!(source, IdpSource::Aggregate(_)) {
                return Err(format!("{}={EVERY_IDP} needs {}: only the federation's signed aggregate lists every IdP", key("IDP_ENTITY_IDS"), key("IDP_AGGREGATE_URL")));
            }
            if several && !matches!(source, IdpSource::Mdq(_) | IdpSource::Aggregate(_)) {
                return Err(format!("{} needs {} or {}: botd fetches each IdP's metadata from the federation's MDQ server or its aggregate", key("IDP_ENTITY_IDS"), key("IDP_MDQ_URL"), key("IDP_AGGREGATE_URL")));
            }
            let sp_entity_id = match var(&key("SP_ENTITY_ID")) {
                Some(e) => saml::entity_id(&e).ok_or_else(|| format!("{}: {e} is not an entity ID (a URI)", key("SP_ENTITY_ID")))?,
                None => sp_metadata_url(public_url, id),
            };
            let attribute = |k: &str| -> Result<Option<String>, String> {
                match var(&key(k)) {
                    Some(a) if a.len() <= 256 && a.bytes().all(|b| b.is_ascii_graphic()) => Ok(Some(a)),
                    Some(_) => Err(format!("{} must be an attribute name", key(k))),
                    None => Ok(None),
                }
            };
            let subject = match var(&key("SUBJECT")) {
                None => saml_sp::Subject::NameId,
                Some(v) => saml_sp::Subject::parse(&v).ok_or_else(|| format!("{} must be nameid, subject-id, or pairwise-id", key("SUBJECT")))?,
            };
            let (assurance, assurance_attribute) = assurance(&key, list, attribute("ASSURANCE_ATTRIBUTE")?)?;
            let attributes = saml_sp::Attributes { email: attribute("EMAIL_ATTRIBUTE")?, name: attribute("NAME_ATTRIBUTE")?, groups: attribute("GROUPS_ATTRIBUTE")?, authn_methods: attribute("AUTHN_METHODS_ATTRIBUTE")?, assurance: assurance_attribute, subject };
            let mut required_groups: Vec<String> = Vec::new();
            for g in list(&key("REQUIRED_GROUPS")) {
                let g = saml_roles::group_name(&g).map_err(|e| format!("{}: {e}", key("REQUIRED_GROUPS")))?;
                if !required_groups.contains(&g) {
                    required_groups.push(g);
                }
            }
            if !required_groups.is_empty() && attributes.groups.is_none() {
                return Err(format!("{} needs {}: the assertion attribute the IdP sends groups in, like groups", key("REQUIRED_GROUPS"), key("GROUPS_ATTRIBUTE")));
            }
            let allowed_domains = domains("ALLOWED_DOMAINS")?;
            if jit_role.is_some() && allowed_domains.is_empty() {
                return Err(format!("{} without {} would let anyone {idps} signs in get an account: list your email domains, or link people instead", key("JIT_ROLE"), key("ALLOWED_DOMAINS")));
            }
            // Every IdP names its own groups: one's "staff" isn't another's. Only a value scoped
            // to an IdP's own domain says whose it is (ADR 0287).
            if several && let Some(g) = required_groups.iter().find(|g| saml_sp::group_scope(g).is_none()) {
                return Err(format!(
                    "{}: {g} isn't scoped to a domain, like member@uni.example. With {}, a required group must say whose it is, or one IdP's group would let another's people in",
                    key("REQUIRED_GROUPS"),
                    key("IDP_ENTITY_IDS")
                ));
            }
            let sign_requests = match var(&key("SIGN_REQUESTS")).map(|v| v.to_ascii_lowercase()).as_deref() {
                None | Some("false") => false,
                Some("true") => true,
                Some(_) => return Err(format!("{} must be true or false", key("SIGN_REQUESTS"))),
            };
            let request_binding = match var(&key("REQUEST_BINDING")) {
                None => RequestBinding::Auto,
                Some(v) => RequestBinding::parse(&v).ok_or_else(|| format!("{} must be auto, redirect, or post", key("REQUEST_BINDING")))?,
            };
            let response_binding = match var(&key("RESPONSE_BINDING")) {
                None => ResponseBinding::Post,
                Some(v) => ResponseBinding::parse(&v).ok_or_else(|| format!("{} must be post or artifact", key("RESPONSE_BINDING")))?,
            };
            // The key itself is a secret, read when used; its certificate is checked now.
            let cert_file = |k: &str| -> Result<Option<String>, String> {
                let Some(path) = var(&key(k)) else { return Ok(None) };
                let pem = std::fs::read_to_string(&path).map_err(|e| format!("{}: {path}: {e}", key(k)))?;
                let body = saml_sp::pem_body(&pem);
                xmldsig::Cert::from_base64(&body).map_err(|e| format!("{}: {e}", key(k)))?;
                Ok(Some(body))
            };
            let sp_cert = cert_file("SP_CERT_FILE")?;
            let encryption = match var(&key("ENCRYPTED_ASSERTIONS")) {
                None => Encryption::Off,
                Some(v) => Encryption::parse(&v).ok_or_else(|| format!("{} must be off, allow, or require", key("ENCRYPTED_ASSERTIONS")))?,
            };
            let enc_cert = cert_file("SP_ENCRYPTION_CERT_FILE")?;
            if encryption == Encryption::Off && enc_cert.is_some() {
                return Err(format!("{} is only for {}=allow or require", key("SP_ENCRYPTION_CERT_FILE"), key("ENCRYPTED_ASSERTIONS")));
            }
            let aes_cbc = match var(&key("AES_CBC")) {
                None => AesCbc::Off,
                Some(v) => AesCbc::parse(&v).ok_or_else(|| format!("{} must be off or signed-response", key("AES_CBC")))?,
            };
            if encryption == Encryption::Off && aes_cbc != AesCbc::Off {
                return Err(format!("{} is only for {}=allow or require", key("AES_CBC"), key("ENCRYPTED_ASSERTIONS")));
            }
            let same_key = |a: &str, b: &str| matches!((xmldsig::Cert::from_base64(a), xmldsig::Cert::from_base64(b)), (Ok(a), Ok(b)) if a.same_key(&b));
            if let (Some(e), Some(s)) = (&enc_cert, &sp_cert)
                && same_key(e, s)
            {
                return Err(format!("{} must be another key than {}: one key for signing, another for encryption", key("SP_ENCRYPTION_CERT_FILE"), key("SP_CERT_FILE")));
            }
            if let Some(e) = &enc_cert
                && xmldsig::Cert::from_base64(e).is_ok_and(|c| c.kind != xmldsig::KeyKind::Rsa)
            {
                return Err(format!("{} must be an RSA certificate: IdPs encrypt to it with RSA-OAEP", key("SP_ENCRYPTION_CERT_FILE")));
            }
            let mut metadata_trust = metadata_trust(&key, var)?;
            if matches!(source, IdpSource::Mdq(_)) {
                // Anyone can run an MDQ server, and any proxy on the way can answer for it:
                // only the federation's signature says the answer is the IdP's.
                match metadata_trust.as_mut() {
                    None => return Err(format!("{} needs {}: the certificate the federation signs its MDQ answers with", key("IDP_MDQ_URL"), key("METADATA_SIGNING_CERT_FILE"))),
                    Some(t) if !t.require => return Err(format!("{}=allow would take unsigned MDQ answers: remove it, every answer must be signed", key("SIGNED_METADATA"))),
                    Some(t) => t.query = true,
                }
            }
            if matches!(source, IdpSource::Aggregate(_)) {
                // Mirrors and caches hand aggregates on: only the federation's signature says
                // what is in one (ADR 0301).
                match &metadata_trust {
                    None => return Err(format!("{} needs {}: the certificate the federation signs its aggregate with", key("IDP_AGGREGATE_URL"), key("METADATA_SIGNING_CERT_FILE"))),
                    Some(t) if !t.require => return Err(format!("{}=allow would take an unsigned aggregate: remove it, the aggregate must be signed", key("SIGNED_METADATA"))),
                    Some(_) => {}
                }
            }
            let idp_initiated = match var(&key("IDP_INITIATED")) {
                None => IdpInitiated::Off,
                Some(v) => IdpInitiated::parse(&v).ok_or_else(|| format!("{} must be off or restart", key("IDP_INITIATED")))?,
            };
            let authn_context = authn_context(&key, var, list, &attributes)?;
            let freshness = freshness(&key, var)?;
            let discovery = discovery_url(&key, var, several)?;
            let about = about(&key, var, &attributes, !allowed_domains.is_empty(), !required_groups.is_empty())?;
            (
                Kind::SamlSp { entity_ids, every_idp, sp_entity_id, source, attributes, required_groups, allowed_domains, sign_requests, request_binding, response_binding, sp_cert, encryption, aes_cbc, enc_cert, metadata_trust, idp_initiated, authn_context, assurance, freshness, discovery, about },
                saml::LABEL,
            )
        }
        "saml" => {
            if let Some(k) = SAML_NATIVE_ONLY.iter().find(|k| var(&key(k)).is_some()) {
                return Err(format!("{} is only for native SAML (without {})", key(k), key("ISSUER")));
            }
            let issuer = var(&key("ISSUER")).ok_or_else(|| format!("{} is required: the OIDC issuer of the broker that speaks SAML to your IdP, like https://sso.example.com/realms/superbot", key("ISSUER")))?;
            if !secure_url(&issuer) {
                return Err(format!("{} must be an https URL", key("ISSUER")));
            }
            let alias = var(&key("IDP_ALIAS")).ok_or_else(|| format!("{} is required: the SAML IdP's alias in the broker, like adfs", key("IDP_ALIAS")))?;
            let alias = saml::alias(&alias).ok_or_else(|| format!("{}: {alias} is not an alias (letters, digits, . _ -)", key("IDP_ALIAS")))?;
            let entity_id = var(&key("IDP_ENTITY_ID")).ok_or_else(|| format!("{} is required: the SAML IdP's entity ID, as in its metadata", key("IDP_ENTITY_ID")))?;
            let entity_id = saml::entity_id(&entity_id).ok_or_else(|| format!("{}: {entity_id} is not an entity ID (a URI, like http://adfs.example.com/adfs/services/trust)", key("IDP_ENTITY_ID")))?;
            let map = claim_map(saml::SUBJECT_CLAIM)?;
            if map.subject == saml::IDP_CLAIM {
                return Err(format!("{}={}: that claim names the IdP, not the person", key("SUBJECT_CLAIM"), map.subject));
            }
            let allowed_domains = domains("ALLOWED_DOMAINS")?;
            if jit_role.is_some() && allowed_domains.is_empty() {
                return Err(format!("{} without {} would let anyone SAML IdP {entity_id} signs in get an account: list your email domains, or link people instead", key("JIT_ROLE"), key("ALLOWED_DOMAINS")));
            }
            (Kind::Saml { issuer, entity_id, alias, map, allowed_domains }, saml::LABEL)
        }
        "apple" => {
            let issuer = var(&key("ISSUER")).unwrap_or_else(|| apple::ISSUER.into()).trim_end_matches('/').to_string();
            if !secure_url(&issuer) {
                return Err(format!("{} must be an https URL", key("ISSUER")));
            }
            let apple_id = |k: &str, what: &str| var(&key(k)).as_deref().and_then(apple::apple_id).ok_or_else(|| format!("{} is required: your {what} (ten letters and digits)", key(k)));
            let (team_id, key_id) = (apple_id("TEAM_ID", "Apple Developer Team ID")?, apple_id("KEY_ID", "Sign in with Apple key's Key ID")?);
            let allowed_domains = domains("ALLOWED_DOMAINS")?;
            if allowed_domains.iter().any(|d| d == apple::RELAY_DOMAIN) {
                return Err(format!("{}: {} is Apple's Hide My Email domain, which anyone can have", key("ALLOWED_DOMAINS"), apple::RELAY_DOMAIN));
            }
            if jit_role.is_some() && allowed_domains.is_empty() {
                return Err(format!("{} without {} would let any Apple Account in: list your email domains, or link people instead", key("JIT_ROLE"), key("ALLOWED_DOMAINS")));
            }
            scopes = set_scopes.unwrap_or_else(|| "name email".into());
            if scopes.split_whitespace().any(|s| !["openid", "name", "email"].contains(&s)) {
                return Err(format!("{} may only have name and email", key("SCOPES")));
            }
            if !allowed_domains.is_empty() && !has(&scopes, &["email"]) {
                return Err(format!("{} must include email to check {}", key("SCOPES"), key("ALLOWED_DOMAINS")));
            }
            (Kind::Apple { issuer, team_id, key_id, allowed_domains }, "Apple")
        }
        "github" => {
            let url = |k: &str, default: String| -> Result<String, String> {
                let u = var(&key(k)).unwrap_or(default).trim_end_matches('/').to_string();
                let clean = Url::parse(&u).is_ok_and(|p| p.query().is_none() && p.fragment().is_none());
                if secure_url(&u) && clean { Ok(u) } else { Err(format!("{} must be an https URL", key(k))) }
            };
            let web = url("URL", github::URL.into())?;
            let api = url("API_URL", github::api_for(&web))?;
            let mut allowed_orgs = Vec::new();
            for o in list(&key("ALLOWED_ORGS")) {
                allowed_orgs.push(github::org(&o).ok_or_else(|| format!("{}: {o} is not a GitHub organization name", key("ALLOWED_ORGS")))?);
            }
            if jit_role.is_some() && allowed_orgs.is_empty() {
                return Err(format!("{} without {} would let any GitHub account in: list your organizations, or link people instead", key("JIT_ROLE"), key("ALLOWED_ORGS")));
            }
            let orgs = !allowed_orgs.is_empty();
            let default = [Some("read:user"), Some(github::SCOPE_EMAIL), orgs.then_some(github::SCOPE_ORGS)];
            scopes = set_scopes.unwrap_or_else(|| default.into_iter().flatten().collect::<Vec<_>>().join(" "));
            if !has(&scopes, &[github::SCOPE_EMAIL, "user"]) {
                return Err(format!("{} must include {}: GitHub sign-in needs the verified primary email", key("SCOPES"), github::SCOPE_EMAIL));
            }
            if orgs && !has(&scopes, &[github::SCOPE_ORGS, "write:org", "admin:org"]) {
                return Err(format!("{} must include {} to check {}", key("SCOPES"), github::SCOPE_ORGS, key("ALLOWED_ORGS")));
            }
            let label = if web == github::URL { "GitHub" } else { "GitHub Enterprise" };
            (Kind::GitHub { web, api, allowed_orgs }, label)
        }
        "" => return Err(format!("{} is required: {}", key("TYPE"), TYPES.join(", "))),
        t => return Err(format!("{}: unknown type {t} ({})", key("TYPE"), TYPES.join(", "))),
    };
    let label = var(&key("LABEL")).map(|l| crate::audit::clip(&l, 40)).unwrap_or_else(|| label.to_string());
    let p = Provider::new(id, &label, kind, &client_id, &scopes, jit_role);
    if let Kind::SamlSp { source: IdpSource::File(path), entity_ids, sign_requests, request_binding, response_binding, metadata_trust, .. } = &p.kind {
        let xml = std::fs::read_to_string(path).map_err(|e| format!("{}: {path}: {e}", key("IDP_METADATA_FILE")))?;
        p.set_idp(saml_sp::load_idp_metadata(&xml, &entity_ids[0], *sign_requests, *request_binding, *response_binding, metadata_trust.as_ref(), db::now()).map_err(|e| format!("{}: {e}", key("IDP_METADATA_FILE")))?);
    }
    Ok(p)
}

/// Native SAML: `METADATA_SIGNING_CERT_FILE` and `SIGNED_METADATA` (ADR 0151). With the
/// certificates, signed metadata is required unless `SIGNED_METADATA=allow`; `off` (the
/// default without them) checks nothing.
fn metadata_trust(key: &dyn Fn(&str) -> String, var: &Var) -> Result<Option<saml_sp::MetadataTrust>, String> {
    let certs = match var(&key("METADATA_SIGNING_CERT_FILE")) {
        Some(path) => {
            let pem = std::fs::read_to_string(&path).map_err(|e| format!("{}: {path}: {e}", key("METADATA_SIGNING_CERT_FILE")))?;
            Some(xmldsig::certs_from_pem(&pem).map_err(|e| format!("{}: {e}", key("METADATA_SIGNING_CERT_FILE")))?)
        }
        None => None,
    };
    let mode = var(&key("SIGNED_METADATA")).map(|v| v.to_ascii_lowercase());
    match (mode.as_deref(), certs) {
        (None | Some("require"), Some(certs)) => Ok(Some(saml_sp::MetadataTrust { certs, require: true, query: false })),
        (Some("allow"), Some(certs)) => Ok(Some(saml_sp::MetadataTrust { certs, require: false, query: false })),
        (None | Some("off"), None) => Ok(None),
        (Some("off"), Some(_)) => Err(format!("{}=off would ignore {}: remove one of them", key("SIGNED_METADATA"), key("METADATA_SIGNING_CERT_FILE"))),
        (Some("allow" | "require"), None) => Err(format!("{} needs {}: the certificate the IdP signs its metadata with", key("SIGNED_METADATA"), key("METADATA_SIGNING_CERT_FILE"))),
        (Some(_), _) => Err(format!("{} must be off, allow, or require", key("SIGNED_METADATA"))),
    }
}

/// Native SAML: `AUTHN_CONTEXT`, and the two settings that only mean something with it,
/// `AUTHN_METHODS_ATTRIBUTE` and `REQUEST_AUTHN_CONTEXT` (ADR 0190).
fn authn_context(key: &dyn Fn(&str) -> String, var: &Var, list: &List, attributes: &saml_sp::Attributes) -> Result<Option<saml_sp::AuthnContext>, String> {
    let mut accepted: Vec<String> = Vec::new();
    for v in list(&key("AUTHN_CONTEXT")) {
        let v = saml_sp::authn_context_value(&v).map_err(|e| format!("{}: {e}", key("AUTHN_CONTEXT")))?;
        if !accepted.contains(&v) {
            accepted.push(v);
        }
    }
    if accepted.len() > saml_sp::MAX_AUTHN_CONTEXTS {
        return Err(format!("{}: at most {} values", key("AUTHN_CONTEXT"), saml_sp::MAX_AUTHN_CONTEXTS));
    }
    let request = match var(&key("REQUEST_AUTHN_CONTEXT")).map(|v| v.to_ascii_lowercase()).as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err(format!("{} must be true or false", key("REQUEST_AUTHN_CONTEXT"))),
    };
    if accepted.is_empty() {
        // Without a requirement, reading the methods or asking for a class would look like a check that isn't made.
        for (k, set) in [("AUTHN_METHODS_ATTRIBUTE", attributes.authn_methods.is_some()), ("REQUEST_AUTHN_CONTEXT", var(&key("REQUEST_AUTHN_CONTEXT")).is_some())] {
            if set {
                return Err(format!("{} needs {}: the ways of signing in to require, like http://schemas.microsoft.com/claims/multipleauthn", key(k), key("AUTHN_CONTEXT")));
            }
        }
        return Ok(None);
    }
    Ok(Some(saml_sp::AuthnContext { accepted, request }))
}

/// Native SAML: `ASSURANCE`, the identity assurance values the IdP must vouch for, all of them,
/// and the attribute they're read from, `ASSURANCE_ATTRIBUTE` or eduPersonAssurance (ADR 0328).
/// No attribute is read without a requirement.
fn assurance(key: &dyn Fn(&str) -> String, list: &List, attribute: Option<String>) -> Result<(Vec<String>, Option<String>), String> {
    let required = saml_sp::required_assurance(&list(&key("ASSURANCE"))).map_err(|e| format!("{}: {e}", key("ASSURANCE")))?;
    if required.is_empty() {
        return match attribute {
            Some(_) => Err(format!("{} needs {}: the assurance values to require, like {}/IAP/medium", key("ASSURANCE_ATTRIBUTE"), key("ASSURANCE"), saml_sp::RAF)),
            None => Ok((required, None)),
        };
    }
    Ok((required, Some(attribute.unwrap_or_else(|| saml_sp::EDU_PERSON_ASSURANCE.into()))))
}

/// Native SAML: `FORCE_AUTHN`, `MAX_AUTHN_AGE` and `IDP_SESSION_LIMIT` (ADR 0225).
fn freshness(key: &dyn Fn(&str) -> String, var: &Var) -> Result<saml_sp::Freshness, String> {
    let switch = |k: &str, yes: &str, no: &str, default: bool| match var(&key(k)).map(|v| v.to_ascii_lowercase()) {
        None => Ok(default),
        Some(v) if v == yes => Ok(true),
        Some(v) if v == no => Ok(false),
        Some(_) => Err(format!("{} must be {yes} or {no}", key(k))),
    };
    let force_authn = switch("FORCE_AUTHN", "true", "false", false)?;
    let idp_session_limit = switch("IDP_SESSION_LIMIT", "on", "off", true)?;
    let max_authn_age_ms = match var(&key("MAX_AUTHN_AGE")).filter(|v| !v.trim().is_empty()) {
        Some(raw) => Some(users::parse_duration(&key("MAX_AUTHN_AGE"), &raw, 0)?),
        None => None,
    };
    if force_authn && max_authn_age_ms.is_some() {
        return Err(format!("{} already asks for a new sign-in every time, newer than any {}: remove one of them", key("FORCE_AUTHN"), key("MAX_AUTHN_AGE")));
    }
    Ok(saml_sp::Freshness { force_authn, max_authn_age_ms, idp_session_limit })
}

/// Native SAML: how our SP metadata describes SuperBot to a federation (ADR 0323), from the
/// `SP_*` settings. The description and links need a display name, the organization's name and
/// URL go together, and Sirtfi needs a security contact.
fn about(key: &dyn Fn(&str) -> String, var: &Var, attributes: &saml_sp::Attributes, email_required: bool, groups_required: bool) -> Result<About, String> {
    use saml_registration as reg;
    let text = |k: &str, max: usize| var(&key(k)).map(|v| reg::text(&v, max).map_err(|e| format!("{} {e}", key(k)))).transpose();
    let link = |k: &str| var(&key(k)).map(|v| reg::link(&v).map_err(|e| format!("{} {e}", key(k)))).transpose();
    let display_name = text("SP_DISPLAY_NAME", reg::MAX_NAME)?;
    let description = text("SP_DESCRIPTION", reg::MAX_DESCRIPTION)?;
    let (information_url, privacy_url) = (link("SP_INFORMATION_URL")?, link("SP_PRIVACY_URL")?);
    if display_name.is_none()
        && let Some(k) = [("SP_DESCRIPTION", description.is_some()), ("SP_INFORMATION_URL", information_url.is_some()), ("SP_PRIVACY_URL", privacy_url.is_some())].iter().find(|(_, set)| *set).map(|(k, _)| k)
    {
        return Err(format!("{} needs {}: the name federations and IdPs show for SuperBot", key(k), key("SP_DISPLAY_NAME")));
    }
    let organization = match (text("SP_ORGANIZATION", reg::MAX_NAME)?, link("SP_ORGANIZATION_URL")?) {
        (Some(name), Some(url)) => Some(reg::Organization { name, url }),
        (None, None) => None,
        _ => return Err(format!("Set both {} and {}: metadata names an organization with its web site", key("SP_ORGANIZATION"), key("SP_ORGANIZATION_URL"))),
    };
    let mut contacts = Vec::new();
    for kind in reg::ContactType::ALL {
        if let Some(v) = var(&key(kind.setting())) {
            contacts.push(reg::contact(kind, &v).map_err(|e| format!("{} {e}", key(kind.setting())))?);
        }
    }
    let sirtfi = match var(&key("SP_SIRTFI")) {
        None => reg::Sirtfi::Off,
        Some(v) => reg::Sirtfi::parse(&v).ok_or_else(|| format!("{} must be off, v1, or v2", key("SP_SIRTFI")))?,
    };
    if sirtfi != reg::Sirtfi::Off && !contacts.iter().any(|c| c.kind == reg::ContactType::Security) {
        return Err(format!("{} needs {}: Sirtfi is asserted with a security contact, like Security Team <security@example.com>", key("SP_SIRTFI"), key("SP_CONTACT_SECURITY")));
    }
    let requested = reg::requested(attributes, email_required, groups_required);
    Ok(About { display_name, description, information_url, privacy_url, organization, contacts, sirtfi, requested })
}

// Audit

fn claim_details(d: &mut Value, c: &Claims) {
    d["issuer"] = json!(c.issuer);
    d["subject"] = json!(c.subject);
    d["tenant"] = json!(c.tenant);
    if let Some(u) = &c.username {
        d["username"] = json!(u);
    }
    if let Some(a) = &c.authn_context {
        d["authnContext"] = json!(a);
    }
    if let Some(e) = c.encryption {
        d["assertionEncryption"] = json!(e);
    }
    if let Some(b) = c.response_binding {
        d["responseBinding"] = json!(b);
    }
    if let Some(s) = c.subject_from {
        d["subjectFrom"] = json!(s);
    }
    if !c.assurance.is_empty() {
        d["assurance"] = json!(assurance_seen(&c.assurance));
    }
}

/// The assurance values an IdP sent, as the audit log keeps them.
fn assurance_seen(v: &[String]) -> Vec<String> {
    v.iter().take(saml_sp::MAX_ASSURANCE).map(|v| crate::audit::clip(v, 128)).collect()
}

/// The IdP's type (entra, google, oidc, apple, github, saml), beside the configured id.
pub(crate) fn idp_type(a: &Auth, provider: &str) -> Option<&'static str> {
    a.sso.provider(provider).map(|p| p.type_name())
}

/// Failures anyone can cause without the IdP's help, by opening a callback URL.
/// Native SAML's are the ones before the IdP's signature was checked.
const UNVOUCHED: [&str; 28] = [
    "unknown_state",
    "unknown_idp",
    "wrong_provider",
    "binder_mismatch",
    "idp_error",
    "missing_code",
    "missing_response",
    "bad_response",
    "missing_assertion",
    "encrypted_assertion",
    "unencrypted_assertion",
    "bad_encryption",
    "weak_key_transport",
    "cbc_unsigned_response",
    "no_sp_key",
    "unsigned",
    "bad_signature",
    "wrapped",
    "bad_algorithm",
    "weak_algorithm",
    "wrong_binding",
    "bad_artifact",
    "wrong_artifact_source",
    "no_artifact_resolution",
    "artifact_unknown",
    "artifact_unreachable",
    "artifact_http_error",
    "soap_fault",
];

/// A failed SSO sign-in. The ones in UNVOUCHED are throttled like other failed sign-ins.
fn failed(a: &Auth, source: &Source, provider: &str, reason: &str, c: Option<&Claims>, extra: Value) {
    let mut d = json!({ "method": "sso", "provider": provider, "idp": idp_type(a, provider), "reason": reason });
    if let Some(c) = c {
        claim_details(&mut d, c);
    }
    if UNVOUCHED.contains(&reason) {
        let client = format!("{}|sso", source.ip.as_deref().unwrap_or(""));
        let Some(missed) = a.logins.failure(&client, db::now()) else { return };
        d["unloggedSinceLast"] = json!(missed);
    }
    if let (Value::Object(d), Value::Object(e)) = (&mut d, extra) {
        d.extend(e);
    }
    let idp = idp_type(a, provider).map(String::from);
    let idp_provider = idp.is_some().then(|| provider.to_string());
    let actor = Actor { kind: ActorKind::User, subject: c.map(Claims::key), method: Some("sso".into()), idp, idp_provider, ..Default::default() };
    a.record(Who { actor, source: source.clone() }.event("auth.login_failed").outcome(Outcome::Failure).details(d));
}

fn signed_in(a: &Auth, user: &User, s: &db::Session, provider: &str, c: &Claims, lifetime: &Lifetime, source: &Source) {
    let mut d = json!({ "method": "sso", "provider": provider, "idp": idp_type(a, provider), "kind": s.kind, "label": s.label });
    claim_details(&mut d, c);
    lifetime.details(&mut d);
    let who = Who { actor: users::actor(a, user, Some(s), "sso"), source: source.clone() };
    a.record(who.event("auth.login").target("session", &s.id).details(d));
}

// The flow

/// `GET /api/auth/sso`: the providers the sign-in page offers.
pub async fn list(Extension(a): Extension<Arc<Auth>>) -> Json<Value> {
    let ready = a.sso.providers.iter().filter(|p| crate::signin_admin::offered(&a, p));
    Json(json!({ "providers": ready.map(|p| json!({ "id": p.id, "label": p.label, "type": p.type_name() })).collect::<Vec<_>>() }))
}

/// `GET /api/auth/sso/{id}/start?session=cookie` (web), or
/// `?session=token&redirect=&challenge=&state=&label=` (client app): off to the IdP.
pub async fn start(
    Extension(a): Extension<Arc<Auth>>,
    Extension(source): Extension<Source>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let sso = &a.sso;
    let ret = match q.get("session").map(String::as_str) {
        None | Some("cookie") => Return::Cookie { binder: String::new() },
        Some("token") => match exchange::app_return(sso, &q) {
            Ok(r) => r,
            Err(why) => return no_store(bad(why).into_response()),
        },
        Some(_) => return bad("session must be \"cookie\" or \"token\"").into_response(),
    };
    let Some(p) = sso.provider(&id).filter(|p| crate::signin_admin::offered(&a, p)) else { return no_store(ret.fail("sso_unavailable")) };
    // The binder cookie must be set on the host the IdP sends the browser back to.
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    if matches!(ret, Return::Cookie { .. }) && !host.eq_ignore_ascii_case(&sso.public_host) {
        return no_store(see(&format!("{}{}", sso.public_url, uri.path_and_query().map(|p| p.as_str()).unwrap_or(""))));
    }
    let (ip, at) = (source.ip.clone().unwrap_or_default(), db::now());
    if a.limiter.blocked(&ip, at).is_some() {
        return no_store(ret.fail("sso_too_many"));
    }
    // Several IdPs (ADR 0282): the chooser first, or the federation's discovery service (ADR
    // 0314), then only one of them. With every IdP of a federation (ADR 0308), the aggregate
    // says whether it's one, below.
    let idp = match (p.several_idps(), q.get("idp")) {
        (false, _) => p.idps().first().cloned().unwrap_or_default(),
        (true, None) => {
            if let (Some(ds), Kind::SamlSp { sp_entity_id, .. }) = (p.discovery_service(), &p.kind) {
                let back = with_pairs(&sso.discovery_response_url(&id), &carried(&q));
                return no_store(see(&saml_sp::discovery_request(ds, sp_entity_id, &back)));
            }
            p.every_idp_read(sso.refresh_gap).await;
            return no_store(chooser(p, &q, &format!("/api/auth/sso/{id}/start")));
        }
        (true, Some(e)) if p.every_idp().is_some() || p.lists(e) => e.clone(),
        (true, Some(e)) => {
            failed(&a, &source, &id, "unknown_idp", None, json!({ "entityId": crate::audit::clip(e, 256) }));
            return no_store(ret.fail("sso_failed"));
        }
    };
    let endpoint = p.authorization_endpoint(sso.http(), sso.refresh_gap, &idp).await;
    audit_metadata_refusal(&a, p);
    let endpoint = match endpoint {
        Ok(e) => e,
        Err(jwt::Invalid("unknown_idp")) => {
            failed(&a, &source, &id, "unknown_idp", None, json!({ "entityId": crate::audit::clip(&idp, 256) }));
            return no_store(ret.fail("sso_failed"));
        }
        Err(e) => {
            crate::obs::log::log_warn!("SSO {id}: discovery failed: {e}");
            return no_store(ret.fail("sso_failed"));
        }
    };
    let (state, nonce, verifier, binder) = (random(), random(), random(), random());
    // Native SAML: the AuthnRequest's ID, which the response's InResponseTo must name.
    let nonce = if p.saml_sp() { saml_sp::request_id() } else { nonce };
    let ret = match ret {
        Return::Cookie { .. } => Return::Cookie { binder: hash(&binder) },
        r => r,
    };
    let label = users::clean_label(&json!(q.get("label")));
    let link = match q.get("link") {
        None => None,
        Some(t) => match sso.take_link(t, &id, at) {
            // In the browser, only the account that asked may finish: its session cookie,
            // SameSite=Strict, comes only with the app's own navigation, never a link sent
            // from elsewhere. The app's flow links at redeem, which needs its PKCE verifier.
            Some(link) if matches!(ret, Return::Cookie { .. }) && !browser_is(&a, &headers, &link.0, at) => {
                a.limiter.fail(&ip, at);
                failed(&a, &source, &id, "link_other_browser", None, json!({}));
                return no_store(ret.fail("sso_expired"));
            }
            Some(link) => Some(link),
            None => {
                a.limiter.fail(&ip, at);
                failed(&a, &source, &id, "bad_link_ticket", None, json!({}));
                return no_store(ret.fail("sso_expired"));
            }
        },
    };
    let forced = matches!(&p.kind, Kind::SamlSp { freshness, .. } if freshness.force_authn);
    let pending = Pending { provider: id.clone(), nonce: nonce.clone(), verifier: verifier.clone(), ip, label, expires: at + PENDING_TTL_MS, ret: ret.clone(), name: None, requested: at, forced, idp: idp.clone(), link };
    if !sso.hold(&state, pending, at) {
        return no_store(ret.fail("sso_too_many"));
    }
    let mut url = Url::parse(&endpoint).expect("checked by secure_url");
    if p.saml_sp() {
        let binder = matches!(ret, Return::Cookie { .. }).then_some(binder.as_str());
        return send_authn_request(&a, p, &idp, &nonce, &state, &ret, binder, forced, at);
    }
    url.query_pairs_mut().extend_pairs([
        ("client_id", p.client_id.as_str()),
        ("response_type", "code"),
        ("redirect_uri", &sso.redirect_uri(&id)),
        ("scope", &p.scopes),
        ("state", &state),
        ("code_challenge", &s256(&verifier)),
        ("code_challenge_method", "S256"),
    ]);
    if p.oidc() {
        url.query_pairs_mut().extend_pairs([("response_mode", p.response_mode()), ("nonce", &nonce)]);
    }
    for (k, v) in p.auth_params() {
        url.query_pairs_mut().append_pair(k, &v);
    }
    let mut res = see(url.as_str());
    if matches!(ret, Return::Cookie { .. }) {
        res.headers_mut().insert(header::SET_COOKIE, binder_cookie(&binder, PENDING_TTL_MS / 1000));
    }
    no_store(res)
}

/// Native SAML with several IdPs (ADR 0282): the page that asks which to sign in at, each
/// link this same start with `idp` added, by the name the IdP's metadata gives (else its
/// entity ID). IdPs whose metadata isn't loaded yet are listed by entity ID.
///
/// With every IdP of a federation (ADR 0308), thousands, the page is a search box instead: the
/// IdPs matching every word of `q` in their name, entity ID or email domains, at most
/// `CHOOSER_MATCHES` of them, never those the federation hides from discovery. The search goes
/// to `action`: this start, or where a discovery service answered, so it doesn't go back there.
fn chooser(p: &Provider, q: &HashMap<String, String>, action: &str) -> Response {
    let start = format!("/api/auth/sso/{}/start", p.id);
    let carry = carried(q);
    let link = |e: &str| {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.extend_pairs(carry.iter());
        query.append_pair("idp", e);
        format!("{start}?{}", query.finish())
    };
    let every = p.every_idp().is_some();
    let typed: String = q.get("q").map(|s| s.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(100).collect()).unwrap_or_default();
    let words: Vec<String> = typed.split_whitespace().map(str::to_lowercase).collect();
    let mut choices: Vec<(String, String)> = Vec::new();
    for e in p.listed_idps() {
        let m = p.idp_loaded_for(&e);
        if every && !m.as_ref().is_some_and(|m| !m.hidden() && !words.is_empty() && saml_sp::chooser_match(m, &words)) {
            continue;
        }
        let name = m.and_then(|m| m.name.clone()).unwrap_or_else(|| e.clone());
        choices.push((name, link(&e)));
    }
    choices.sort_by_cached_key(|(name, _)| name.to_lowercase());
    let more = if every { choices.len().saturating_sub(CHOOSER_MATCHES) } else { 0 };
    choices.truncate(choices.len() - more);
    let search = every.then(|| saml_sp::ChooserSearch { action, carry: &carry, query: &typed, more });
    let csp = HeaderValue::from_str(&saml_sp::chooser_csp(every)).expect("ASCII");
    ([(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8")), (header::CONTENT_SECURITY_POLICY, csp)], saml_sp::chooser_page(&p.label, &choices, search.as_ref())).into_response()
}

/// The most IdPs the chooser shows for one search, with every IdP of a federation.
const CHOOSER_MATCHES: usize = 50;

/// A sign-in's own start parameters (`session`, `redirect`, `challenge`, `state`, `label`),
/// without the IdP picked, the chooser's search or a discovery service's answer, sorted so a
/// URL made from them is always the same.
fn carried(q: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut carry: Vec<(String, String)> = q.iter().filter(|(k, _)| !["idp", "q", DISCOVERY_ANSWER].contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
    carry.sort();
    carry
}

/// `url` (a path, or a URL with no query) with `pairs` as its query, if any.
fn with_pairs(url: &str, pairs: &[(String, String)]) -> String {
    if pairs.is_empty() {
        return url.to_string();
    }
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.extend_pairs(pairs.iter());
    format!("{url}?{}", query.finish())
}

/// The parameter a discovery service names the picked IdP in: the protocol's default, since
/// botd sends no `returnIDParam` and a service may answer without being asked.
const DISCOVERY_ANSWER: &str = "entityID";

/// `GET /api/auth/sso/{id}/discovery?entityID=`: where a federation's discovery service sends
/// the browser back (ADR 0314), the `DiscoveryResponse` in our metadata. The service only picks:
/// its pick goes to this provider's start as `idp`, checked there like a chooser link's, with the
/// sign-in's own parameters. With no pick (the person gave up there), botd's own chooser, whose
/// search comes back here rather than to the service again. Anything else (not ready, one IdP,
/// too many tries) goes to the start, which refuses or signs in as it would. A provider that
/// isn't configured is not found, so no URL is made from what the path says.
pub async fn discovery(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(p) = a.sso.provider(&id) else { return not_found("SSO provider").into_response() };
    let carry = carried(&q);
    let start = format!("/api/auth/sso/{}/start", p.id);
    let blocked = a.limiter.blocked(source.ip.as_deref().unwrap_or_default(), db::now()).is_some();
    let picked = q.get(DISCOVERY_ANSWER).filter(|e| !e.is_empty());
    match Some(p).filter(|p| p.ready() && p.saml_sp() && p.several_idps()) {
        Some(p) if !blocked && picked.is_none() => {
            p.every_idp_read(a.sso.refresh_gap).await;
            no_store(chooser(p, &q, &format!("/api/auth/sso/{}/discovery", p.id)))
        }
        _ => {
            let mut to = carry;
            if let Some(e) = picked {
                to.push(("idp".into(), e.clone()));
            }
            no_store(see(&with_pairs(&start, &to)))
        }
    }
}

/// Native SAML: the browser off to the IdP with an AuthnRequest whose ID is `request_id` and
/// whose RelayState is `state`, signed when the provider signs them, with `binder` set as a web
/// sign-in's cookie. `force` asks the IdP to sign the person in again (ADR 0225). Over
/// HTTP-Redirect it's a 303 with the request (and its signature) in the query; over HTTP-POST
/// (ADR 0235), a page that posts it, signed inside, to the IdP. The IdP metadata is loaded:
/// the caller just read its endpoint.
#[allow(clippy::too_many_arguments)]
fn send_authn_request(a: &Auth, p: &Provider, idp: &str, request_id: &str, state: &str, ret: &Return, binder: Option<&str>, force: bool, at: i64) -> Response {
    let Kind::SamlSp { sp_entity_id, sign_requests, authn_context, response_binding, .. } = &p.kind else {
        return no_store(ret.fail("sso_failed"));
    };
    // The URL and binding from one copy of the metadata, should a refresh land since.
    let Some(idp) = p.idp_loaded_for(idp) else { return no_store(ret.fail("sso_failed")) };
    let endpoint = idp.sso_url.as_str();
    let key = match (sign_requests, a.app.as_ref()) {
        (false, _) => None,
        (true, Some(app)) => match sp_key(app, p) {
            Ok(k) => Some(k),
            Err(e) => {
                crate::obs::log::log_warn!("SSO {}: can't sign the AuthnRequest: {e}", p.id);
                return no_store(ret.fail("sso_failed"));
            }
        },
        (true, None) => return no_store(ret.fail("sso_failed")),
    };
    let request = saml_sp::authn_request(&Sp { entity_id: sp_entity_id, acs: &a.sso.acs_url(&p.id) }, request_id, endpoint, at, authn_context.as_ref(), force, *response_binding);
    let mut res = match idp.sso_binding {
        Binding::Redirect => see(&saml_sp::with_redirect_query(endpoint, &saml_sp::redirect_query("SAMLRequest", &request, Some(state), key.as_deref()))),
        Binding::Post => {
            let request = match key.as_deref().map(|k| k.sign_enveloped(&request, request_id)) {
                None => request,
                Some(Ok(signed)) => signed,
                Some(Err(e)) => {
                    crate::obs::log::log_warn!("SSO {}: can't sign the AuthnRequest: {e}", p.id);
                    return no_store(ret.fail("sso_failed"));
                }
            };
            post_page(endpoint, "SAMLRequest", &request, Some(state), saml_sp::TO_SIGN_IN)
        }
    };
    if let Some(b) = binder {
        res.headers_mut().insert(header::SET_COOKIE, saml_binder_cookie(b, PENDING_TTL_MS / 1000));
    }
    no_store(res)
}

/// The page after a web sign-in, sending admins to the console and everyone else to the app.
fn signed_in_page(role: Role) -> String {
    let to = crate::landing(crate::rbac::Principal::User(role));
    // Clears the web app's signed-out mark (apps/client/src/auth.ts) so it takes up this new session.
    format!(
        r#"<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><script>try{{localStorage.removeItem("superbot.signedOut")}}catch(e){{}}</script><meta http-equiv="refresh" content="0;url={to}"><title>SuperBot</title><p style="font:16px system-ui;margin:2rem">Signed in. <a href="{to}">Continue to SuperBot</a></p>"#
    )
}

/// `GET /api/auth/sso/{id}/callback?code&state`: the IdP sends the browser back here.
pub async fn callback(
    Extension(a): Extension<Arc<Auth>>,
    Extension(source): Extension<Source>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let mut res = finish(&a, &source, &headers, &id, &q).await;
    res.headers_mut().append(header::SET_COOKIE, binder_cookie("", 0));
    no_store(res)
}

/// `POST /api/auth/sso/{id}/callback`: Apple's `form_post`. A cross-site POST carries no
/// `SameSite=Lax` cookie, so the binder can't be checked here. Instead the answer moves to
/// the GET callback with a 303: a top-level GET, which carries it. The posted name is kept
/// with the pending sign-in; nothing else is trusted or done here.
pub async fn callback_post(Extension(a): Extension<Arc<Auth>>, Path(id): Path<String>, Form(f): Form<HashMap<String, String>>) -> Response {
    if !a.sso.provider(&id).is_some_and(|p| p.form_post()) {
        return no_store(see("/login?error=sso_failed"));
    }
    if let Some(state) = f.get("state") {
        a.sso.note_name(&id, state, f.get("user").and_then(|u| apple::posted_name(u)));
    }
    let pairs = ["code", "state", "error"].into_iter().filter_map(|k| f.get(k).map(|v| (k, v.as_str())));
    let query = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish();
    no_store(see(&format!("/api/auth/sso/{id}/callback?{query}")))
}

async fn finish(a: &Auth, source: &Source, headers: &HeaderMap, id: &str, q: &HashMap<String, String>) -> Response {
    let (sso, (ip, at)) = (&a.sso, (source.ip.clone().unwrap_or_default(), db::now()));
    let Some(app) = a.app.as_ref() else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
    let Some(pending) = q.get("state").and_then(|s| sso.take(s, at)) else {
        a.limiter.fail(&ip, at);
        failed(a, source, id, "unknown_state", None, json!({}));
        return see("/login?error=sso_expired");
    };
    let ret = &pending.ret;
    if pending.provider != id {
        a.limiter.fail(&ip, at);
        failed(a, source, id, "wrong_provider", None, json!({}));
        return ret.fail("sso_failed");
    }
    if crate::signin_admin::hidden(a, id) {
        failed(a, source, id, "provider_hidden", None, json!({}));
        return ret.fail("sso_unavailable");
    }
    if let Return::Cookie { binder } = ret
        && !read_cookie(headers, BINDER).is_some_and(|c| crate::same(hash(c).as_bytes(), binder.as_bytes()))
    {
        a.limiter.fail(&ip, at);
        failed(a, source, id, "binder_mismatch", None, json!({}));
        return ret.fail("sso_expired");
    }
    if let Some(err) = q.get("error") {
        failed(a, source, id, "idp_error", None, json!({ "idpError": crate::audit::clip(err, 64) }));
        // Apple says user_cancelled_authorize.
        return ret.fail(if matches!(err.as_str(), "access_denied" | "user_cancelled_authorize") { "sso_cancelled" } else { "sso_failed" });
    }
    let (Some(code), Some(p)) = (q.get("code").filter(|c| !c.is_empty() && c.len() <= 4096), sso.provider(id)) else {
        failed(a, source, id, "missing_code", None, json!({}));
        return ret.fail("sso_failed");
    };
    if a.limiter.blocked(&ip, at).is_some() {
        return ret.fail("sso_too_many");
    }
    let claims = match p.sign_in(sso.http(), code, &sso.redirect_uri(id), &pending.verifier, &pending.nonce, sso.refresh_gap).await {
        Ok(c) => c,
        Err(e) => {
            a.limiter.fail(&ip, at);
            failed(a, source, id, e.0, None, json!({}));
            // A real account the server doesn't take: say so, so people try another one.
            return ret.fail(if matches!(e.0, "wrong_domain" | "email_unverified" | "wrong_org" | "not_brokered") { "sso_wrong_account" } else { "sso_failed" });
        }
    };
    complete(a, app, source, id, p, &pending, claims, None, None, Lifetime::default(), at).await
}

/// The end of every sign-in, once the IdP vouched for `claims`: the linked (or just-in-time)
/// user, if active, gets a session cookie, or a one-time code for the app that started.
/// `saml` is a native SAML sign-in's NameID and IdP session, kept with the session, and
/// `groups` the groups its assertion listed, which its role mappings follow (ADR 0160), and
/// `lifetime` when its session must end (ADR 0225).
#[allow(clippy::too_many_arguments)]
async fn complete(a: &Auth, app: &AppState, source: &Source, id: &str, p: &Provider, pending: &Pending, mut claims: Claims, saml: Option<db::SamlLogin>, groups: Option<&saml_sp::Groups>, lifetime: Lifetime, at: i64) -> Response {
    let (sso, ret) = (&a.sso, &pending.ret);
    // Checked again here: the provider may have been hidden while its answer was awaited.
    if crate::signin_admin::hidden(a, id) {
        failed(a, source, id, "provider_hidden", Some(&claims), json!({}));
        return ret.fail("sso_unavailable");
    }
    if claims.name.is_none() {
        claims.name = pending.name.clone();
    }
    let resolved = match (&pending.link, ret) {
        // Linked at redeem, by the app holding the verifier, not by whoever followed the link.
        (Some((user_id, _)), Return::App { .. }) => app.db.user(user_id).filter(|u| u.active() && !u.service).ok_or(("user_disabled", "sso_not_allowed")),
        (Some((user_id, started)), Return::Cookie { .. }) => link_own(a, app, source, p, user_id, *started, &claims),
        (None, _) => resolve(a, app, source, p, &claims),
    };
    let user = match resolved {
        Ok(u) => u,
        Err((reason, code)) => {
            failed(a, source, id, reason, Some(&claims), json!({}));
            return ret.fail(code);
        }
    };
    let user = match groups {
        Some(g) => {
            saml_roles::signed_in(app, a, source, p, &claims.issuer, &user, g, true).await;
            app.db.user(&user.id).unwrap_or(user)
        }
        None => user,
    };
    match ret {
        Return::Cookie { .. } => {
            let label = pending.label.as_deref().or(Some("Web"));
            let (s, token) = users::start_session_ending(a, &user, "sso", Some((id, &claims.key())), None, true, label, source, lifetime.ends);
            if let Some(l) = &saml {
                app.db.add_saml_session(&s.id, l);
            }
            signed_in(a, &user, &s, id, &claims, &lifetime, source);
            let max_age = lifetime.ends.map_or(a.sessions.max_ms, |e| (e - at).min(a.sessions.max_ms));
            let mut res = Html(signed_in_page(user.role)).into_response();
            res.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&users::session_cookie(&token, max_age)).unwrap());
            res
        }
        Return::App { redirect, challenge, state, client } => {
            let code = users::new_secret(HANDOFF_PREFIX);
            let link = pending.link.as_ref().map(|(_, started)| *started);
            let h = Handoff {
                user_id: user.id,
                provider: id.into(),
                claims,
                saml,
                lifetime,
                challenge: challenge.clone(),
                label: pending.label.clone(),
                expires: at + HANDOFF_TTL_MS,
                link,
                redirect: redirect.clone(),
                state: state.clone(),
                client: *client,
            };
            let mut m = sso.handoffs.lock().unwrap_or_else(|e| e.into_inner());
            m.retain(|_, h| h.expires > at);
            if m.len() >= MAX_PENDING {
                return ret.fail("sso_too_many");
            }
            m.insert(hash(&code), h);
            see(&with_query(redirect, &[("code", &code), ("state", state)]))
        }
    }
}

/// `POST /api/auth/sso/{id}/acs`: the IdP posts its SAML response here (HTTP-POST binding).
pub async fn acs(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, headers: HeaderMap, Path(id): Path<String>, Form(f): Form<HashMap<String, String>>) -> Response {
    let mut res = finish_saml(&a, &source, &headers, &id, &f).await;
    let sets = |name: &str| res.headers().get_all(header::SET_COOKIE).iter().any(|c| c.as_bytes().starts_with(format!("{name}=").as_bytes()));
    let restarting = sets(SAML_RESTART);
    // Asked to sign in again (ADR 0225): the new binder stays, for the IdP's next answer.
    let reauthenticating = sets(SAML_BINDER);
    if !reauthenticating {
        res.headers_mut().append(header::SET_COOKIE, saml_binder_cookie("", 0));
    }
    if !restarting && !reauthenticating {
        res.headers_mut().append(header::SET_COOKIE, saml_restart_cookie("", 0));
    }
    no_store(res)
}

/// `GET /api/auth/sso/{id}/acs`: the IdP sends the browser here with an artifact (HTTP-Artifact
/// binding, ADR 0268). Only `SAMLart` and `RelayState` are read from the query.
pub async fn acs_get(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let f = q.into_iter().filter(|(k, _)| k == "SAMLart" || k == "RelayState").collect();
    acs(Extension(a), Extension(source), headers, Path(id), Form(f)).await
}

/// What reached the ACS: a posted `SAMLResponse`, or a `SAMLart` to resolve. Both, or
/// neither, is no message.
struct Message<'a> {
    binding: ResponseBinding,
    value: &'a str,
}

fn message(f: &HashMap<String, String>) -> Option<Message<'_>> {
    match (f.get("SAMLResponse"), f.get("SAMLart")) {
        (Some(v), None) => Some(Message { binding: ResponseBinding::Post, value: v }),
        (None, Some(v)) => Some(Message { binding: ResponseBinding::Artifact, value: v }),
        _ => None,
    }
}

/// Checks a response against IdP `entity`'s metadata, with our key when the provider takes
/// encrypted assertions. It must come over the provider's RESPONSE_BINDING; an artifact is
/// resolved first. `request_id` is the AuthnRequest's ID, or None for an unsolicited
/// response. A refusal says whether it counts against the client's address.
#[allow(clippy::too_many_arguments)]
async fn check_saml(a: &Auth, app: &AppState, p: &Provider, entity: &str, msg: &Message<'_>, request_id: Option<&str>, at: i64) -> Result<saml_sp::Checked, (Refused, bool)> {
    let Kind::SamlSp { sp_entity_id, attributes, encryption, aes_cbc, response_binding, .. } = &p.kind else {
        return Err((Refused("wrong_provider", None), true));
    };
    if msg.binding != *response_binding {
        return Err((Refused("wrong_binding", None), true));
    }
    let idp = idp_metadata(a, p, entity).await.map_err(|e| (Refused(e.0, None), false))?;
    let resolved = match msg.binding {
        ResponseBinding::Post => None,
        // The IdP being down, or our key missing, isn't the client's doing.
        ResponseBinding::Artifact => Some(resolve_artifact(a, app, p, &idp, msg.value, at).await.map_err(|r| {
            let counts = !matches!(r.0, "idp_error" | "artifact_unreachable" | "artifact_http_error" | "no_sp_key");
            (r, counts)
        })?),
    };
    let (decrypt, held) = match encryption {
        Encryption::Off => (vec![], None),
        _ => match decrypt_keys(app, p) {
            Ok(k) => k,
            Err(e) => {
                crate::obs::log::log_warn!("SSO {}: can't decrypt assertions: {e}", p.id);
                return Err((Refused("no_sp_key", None), false));
            }
        },
    };
    let keys: Vec<&SpKey> = decrypt.iter().map(|(_, k)| k.as_ref()).collect();
    let acs = a.sso.acs_url(&p.id);
    let expect = saml_sp::Expect {
        sp: Sp { entity_id: sp_entity_id, acs: &acs },
        idp: &idp,
        request_id,
        attributes,
        now_ms: at,
        decrypt: &keys,
        require_encrypted: *encryption == Encryption::Require,
        aes_cbc: *aes_cbc,
    };
    let checked = match &resolved {
        Some(xml) => saml_sp::check_response_xml(xml, &expect),
        None => saml_sp::check_response(msg.value, &expect),
    };
    let mut checked = checked.map_err(|r| {
        let counts = r.0 != "idp_error";
        (r, counts)
    })?;
    if let Some(h) = held {
        for stage in checked.decrypted_with.iter().filter_map(|&i| decrypt.get(i).and_then(|(s, _)| *s)) {
            h.used(stage, at);
        }
    }
    checked.claims.response_binding = Some(msg.binding.as_str());
    // Several IdPs (ADR 0282, 0287): each speaks only for its own domains, as the federation
    // says, for emails and scoped groups alike.
    if p.several_idps() {
        if let Some(email) = checked.claims.email.as_deref()
            && !idp.in_scope(email)
        {
            if p.takes_email(email).is_some() {
                return Err((Refused("email_out_of_scope", None), true));
            }
            checked.claims.email = None;
        }
        checked.groups_out_of_scope = idp.scope_groups(&mut checked.groups);
    }
    Ok(checked)
}

/// Resolves an artifact at the IdP's SOAP ArtifactResolutionService (ADR 0268): our signed
/// ArtifactResolve goes out, and the Response inside its checked ArtifactResponse comes back.
/// It must be the IdP's own artifact, for an endpoint its metadata names, and is sent at
/// most once. The body is read up to `MAX_RESPONSE`, and redirects aren't followed.
async fn resolve_artifact(a: &Auth, app: &AppState, p: &Provider, idp: &saml_sp::IdpMetadata, raw: &str, at: i64) -> Result<String, Refused> {
    let art = saml_artifact::parse(raw, &idp.entity_id)?;
    let Some((_, url)) = idp.artifact_resolution.iter().find(|(i, _)| *i == art.index) else {
        return Err(Refused("no_artifact_resolution", Some(art.index.to_string())));
    };
    a.sso.first_use(&format!("artifact|{}|{}", p.id, art.value), at + PENDING_TTL_MS, at).map_err(|r| Refused(if r == "replayed" { "replayed" } else { "too_many" }, None))?;
    let Kind::SamlSp { sp_entity_id, .. } = &p.kind else {
        return Err(Refused("wrong_provider", None));
    };
    let id = saml_sp::request_id();
    let signed = sp_key(app, p).and_then(|k| k.sign_enveloped(&saml_artifact::resolve_request(sp_entity_id, &id, url, &art, at), &id)).map_err(|e| {
        crate::obs::log::log_warn!("SSO {}: can't resolve artifacts: {e}", p.id);
        Refused("no_sp_key", None)
    })?;
    let sent = a.sso.http().post(url).header(header::CONTENT_TYPE, "text/xml; charset=utf-8").header("SOAPAction", saml_slo::SOAP_ACTION).body(saml_slo::soap_envelope(&signed)).send().await;
    match sent {
        Err(e) => Err(Refused("artifact_unreachable", Some(crate::audit::clip(&e.without_url().to_string(), 128)))),
        // SOAP 1.1 faults come with a 500, so the body is read either way.
        Ok(res) => match capped_body(res, saml_sp::MAX_RESPONSE).await {
            Ok((code, body)) => saml_artifact::receive(&body, idp, &id, db::now()).map_err(|r| if r.0 == "bad_message" && !code.is_success() { Refused("artifact_http_error", Some(code.as_u16().to_string())) } else { r }),
            Err(e) => Err(e.refused("artifact_unreachable")),
        },
    }
}

async fn finish_saml(a: &Auth, source: &Source, headers: &HeaderMap, id: &str, f: &HashMap<String, String>) -> Response {
    let (sso, (ip, at)) = (&a.sso, (source.ip.clone().unwrap_or_default(), db::now()));
    let Some(app) = a.app.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    // Only answers to a sign-in this server started; anything else is IdP-initiated or stale.
    let Some(pending) = f.get("RelayState").and_then(|s| sso.take(s, at)) else {
        if crate::signin_admin::hidden(a, id) {
            failed(a, source, id, "provider_hidden", None, json!({}));
            return see("/login?error=sso_unavailable");
        }
        return unsolicited(a, app, source, headers, id, f, at).await;
    };
    let ret = &pending.ret;
    if crate::signin_admin::hidden(a, id) {
        failed(a, source, id, "provider_hidden", None, json!({}));
        return ret.fail("sso_unavailable");
    }
    let Some(p) = sso.provider(id).filter(|p| p.saml_sp() && pending.provider == id) else {
        a.limiter.fail(&ip, at);
        failed(a, source, id, "wrong_provider", None, json!({}));
        return ret.fail("sso_failed");
    };
    if let Return::Cookie { binder } = ret
        && !read_cookie(headers, SAML_BINDER).is_some_and(|c| crate::same(hash(c).as_bytes(), binder.as_bytes()))
    {
        a.limiter.fail(&ip, at);
        failed(a, source, id, "binder_mismatch", None, json!({}));
        return ret.fail("sso_expired");
    }
    if a.limiter.blocked(&ip, at).is_some() {
        return ret.fail("sso_too_many");
    }
    let Some(msg) = message(f) else {
        failed(a, source, id, "missing_response", None, json!({}));
        return ret.fail("sso_failed");
    };
    let checked = match check_saml(a, app, p, &pending.idp, &msg, Some(&pending.nonce), at).await {
        Ok(c) => c,
        Err((Refused(reason, status), counts)) => {
            if counts {
                a.limiter.fail(&ip, at);
            }
            let cancelled = status.as_deref().is_some_and(|s| s.contains("AuthnFailed") || s.contains("RequestDenied"));
            // The IdP couldn't sign them in the way REQUEST_AUTHN_CONTEXT asked for (ADR 0190).
            let weak = status.as_deref().is_some_and(|s| s.contains("NoAuthnContext"));
            failed(a, source, id, reason, None, status.map_or(json!({}), |s| json!({ "idpStatus": s })));
            return ret.fail(if weak {
                "sso_mfa_required"
            } else if cancelled {
                "sso_cancelled"
            } else if reason == "email_out_of_scope" {
                "sso_wrong_account"
            } else {
                "sso_failed"
            });
        }
    };
    let assertion = format!("{}|{}", checked.claims.issuer, checked.assertion_id);
    if let Err(reason) = sso.first_use(&assertion, checked.until_ms + saml_sp::SKEW_MS, at) {
        a.limiter.fail(&ip, at);
        failed(a, source, id, if reason == "replayed" { "replayed" } else { "too_many" }, Some(&checked.claims), json!({ "assertion": crate::audit::clip(&checked.assertion_id, 128) }));
        return ret.fail(if reason == "replayed" { "sso_failed" } else { reason });
    }
    if let Err(e) = p.check_email(checked.claims.email.as_deref()) {
        a.limiter.fail(&ip, at);
        failed(a, source, id, e.0, Some(&checked.claims), json!({}));
        return ret.fail("sso_wrong_account");
    }
    // Before anyone is made just in time: only people the IdP puts in a required group.
    if let Kind::SamlSp { required_groups, .. } = &p.kind
        && !required_groups.is_empty()
    {
        let refusal = match &checked.groups {
            saml_sp::Groups::Listed(g) if g.iter().any(|g| required_groups.contains(g)) => None,
            saml_sp::Groups::Listed(_) => Some(("not_in_group", json!({}))),
            saml_sp::Groups::Unknown(why) => Some(("groups_unknown", json!({ "groups": why }))),
            saml_sp::Groups::NotRead => Some(("groups_unknown", json!({ "groups": "not_read" }))),
        };
        if let Some((reason, mut extra)) = refusal {
            a.limiter.fail(&ip, at);
            if !checked.groups_out_of_scope.is_empty() {
                extra["groupsOutOfScope"] = json!(checked.groups_out_of_scope.iter().take(20).map(|g| crate::audit::clip(g, 128)).collect::<Vec<_>>());
            }
            failed(a, source, id, reason, Some(&checked.claims), extra);
            // The IdP still vouched for their groups: what a group they left gave goes now.
            if let Some((i, user)) = app.db.identity(&checked.claims.issuer, &checked.claims.subject)
                && i.provider == p.id
            {
                saml_roles::signed_in(app, a, source, p, &checked.claims.issuer, &user, &checked.groups, false).await;
            }
            return ret.fail("sso_not_allowed");
        }
    }
    let mut claims = checked.claims;
    // Also before anyone is made just in time: only people who signed in the way the provider requires.
    if let Kind::SamlSp { authn_context: Some(required), .. } = &p.kind {
        match checked.authn.meets(required) {
            Some(met) => claims.authn_context = Some(met.to_string()),
            None => {
                a.limiter.fail(&ip, at);
                let seen = |v: &[String]| v.iter().map(|c| crate::audit::clip(c, 128)).collect::<Vec<_>>();
                let mut extra = json!({ "authnContexts": seen(&checked.authn.classes) });
                if let Kind::SamlSp { attributes: saml_sp::Attributes { authn_methods: Some(_), .. }, .. } = &p.kind {
                    extra["authnMethods"] = json!(seen(&checked.authn.methods));
                }
                failed(a, source, id, "authn_context", Some(&claims), extra);
                return ret.fail("sso_mfa_required");
            }
        }
    }
    // And only people the IdP vouches for with every identity assurance value required (ADR 0328).
    if let Kind::SamlSp { assurance, .. } = &p.kind {
        let missing = saml_sp::assurance_missing(assurance, &claims.assurance);
        if !missing.is_empty() {
            a.limiter.fail(&ip, at);
            failed(a, source, id, "assurance", Some(&claims), json!({ "assurance": assurance_seen(&claims.assurance), "assuranceMissing": missing }));
            return ret.fail("sso_assurance_required");
        }
    }
    // Last before anyone is made just in time: a sign-in recent enough, in an IdP session that
    // hasn't ended (ADR 0225). Otherwise the IdP is asked once to sign the person in again.
    let freshness = match &p.kind {
        Kind::SamlSp { freshness, .. } => freshness.clone(),
        _ => saml_sp::Freshness::default(),
    };
    let since = freshness.authn_since(pending.requested, pending.forced, at);
    let ends = saml_sp::idp_session_end(checked.idp_session_ends, freshness.idp_session_limit, at);
    let stale = if !saml_sp::authn_fresh(checked.authn_instant, since, at) {
        Some("stale_authn")
    } else if ends.is_err() {
        Some("idp_session_ended")
    } else {
        None
    };
    if let Some(reason) = stale {
        let extra = json!({ "authnInstant": checked.authn_instant, "authnSince": since, "idpSessionEnds": checked.idp_session_ends, "forceAuthn": pending.forced });
        if !pending.forced {
            reauthn_asked(a, source, id, reason, &claims, extra);
            return reauthenticate(a, p, &pending, at).await;
        }
        a.limiter.fail(&ip, at);
        failed(a, source, id, reason, Some(&claims), extra);
        return ret.fail("sso_reauth_required");
    }
    let lifetime = Lifetime { authn_instant: checked.authn_instant, ends: ends.ok().flatten(), forced: pending.forced };
    complete(a, app, source, id, p, &pending, claims, Some(checked.login), Some(&checked.groups), lifetime, at).await
}

/// `auth.saml_reauthn`: a sign-in's answer was too old, or its IdP session had ended, so the
/// IdP is asked to sign the person in again (ADR 0225).
fn reauthn_asked(a: &Auth, source: &Source, id: &str, reason: &str, claims: &Claims, extra: Value) {
    let mut d = json!({ "method": "sso", "provider": id, "idp": "saml", "reason": reason, "outcome": "asked_again" });
    claim_details(&mut d, claims);
    if let (Value::Object(d), Value::Object(e)) = (&mut d, extra) {
        d.extend(e);
    }
    let actor = Actor { kind: ActorKind::User, subject: Some(claims.key()), method: Some("sso".into()), idp: Some("saml".into()), idp_provider: Some(id.into()), ..Default::default() };
    a.record(Who { actor, source: source.clone() }.event("auth.saml_reauthn").target("sso_provider", id).details(d));
}

/// Sends the browser (or the app's) that started `pending` back to the IdP with a new
/// AuthnRequest asking for `ForceAuthn`, under a new state and binder. Its answer is held to
/// that request, and isn't asked again.
async fn reauthenticate(a: &Auth, p: &Provider, pending: &Pending, at: i64) -> Response {
    if let Err(e) = p.authorization_endpoint(a.sso.http(), a.sso.refresh_gap, &pending.idp).await {
        crate::obs::log::log_warn!("SSO {}: discovery failed: {e}", p.id);
        return pending.ret.fail("sso_failed");
    }
    let (state, binder) = (random(), random());
    let ret = match &pending.ret {
        Return::Cookie { .. } => Return::Cookie { binder: hash(&binder) },
        r => r.clone(),
    };
    let request_id = saml_sp::request_id();
    let again = Pending {
        provider: pending.provider.clone(),
        nonce: request_id.clone(),
        verifier: random(),
        ip: pending.ip.clone(),
        label: pending.label.clone(),
        expires: at + PENDING_TTL_MS,
        ret: ret.clone(),
        name: None,
        requested: at,
        forced: true,
        idp: pending.idp.clone(),
        link: pending.link.clone(),
    };
    if !a.sso.hold(&state, again, at) {
        return ret.fail("sso_too_many");
    }
    let binder = matches!(ret, Return::Cookie { .. }).then_some(binder.as_str());
    send_authn_request(a, p, &pending.idp, &request_id, &state, &ret, binder, true, at)
}

/// A post that answers no sign-in this server holds. Refused as `unknown_state`, unless the
/// provider restarts IdP-initiated sign-ins (ADR 0175) and this is an unsolicited response
/// that checks out in full. Then its assertion is spent, unused, and the browser starts an
/// SP-initiated sign-in: whoever the IdP signs in for that one is who gets a session.
async fn unsolicited(a: &Auth, app: &AppState, source: &Source, headers: &HeaderMap, id: &str, f: &HashMap<String, String>, at: i64) -> Response {
    let ip = source.ip.clone().unwrap_or_default();
    let expired = || {
        a.limiter.fail(&ip, at);
        failed(a, source, id, "unknown_state", None, json!({}));
        see("/login?error=sso_expired")
    };
    let Some(p) = a.sso.provider(id).filter(|p| matches!(p.kind, Kind::SamlSp { idp_initiated: IdpInitiated::Restart, .. })) else {
        return expired();
    };
    let Some(msg) = message(f) else { return expired() };
    if a.limiter.blocked(&ip, at).is_some() {
        return see("/login?error=sso_too_many");
    }
    // With every IdP of a federation, who's one may not be known yet since a restart.
    p.every_idp_read(a.sso.refresh_gap).await;
    let idp = match unsolicited_idp(p, &msg) {
        Ok(idp) => idp,
        Err(claimed) => {
            a.limiter.fail(&ip, at);
            let mut extra = json!({ "idpInitiated": true });
            if let Some(e) = claimed {
                extra["entityId"] = json!(crate::audit::clip(&e, 256));
            }
            failed(a, source, id, "unknown_idp", None, extra);
            return see("/login?error=sso_failed");
        }
    };
    let checked = match check_saml(a, app, p, &idp, &msg, None, at).await {
        Ok(c) => c,
        // It answers a request: a sign-in that expired, or another browser's.
        Err((Refused("in_response_to_mismatch", _), _)) => return expired(),
        Err((Refused(reason, status), counts)) => {
            if counts {
                a.limiter.fail(&ip, at);
            }
            let mut extra = json!({ "idpInitiated": true });
            if let Some(s) = status {
                extra["idpStatus"] = json!(s);
            }
            failed(a, source, id, reason, None, extra);
            return see("/login?error=sso_failed");
        }
    };
    let assertion = format!("{}|{}", checked.claims.issuer, checked.assertion_id);
    if let Err(reason) = a.sso.first_use(&assertion, checked.until_ms + saml_sp::SKEW_MS, at) {
        a.limiter.fail(&ip, at);
        failed(a, source, id, if reason == "replayed" { "replayed" } else { "too_many" }, Some(&checked.claims), json!({ "assertion": crate::audit::clip(&checked.assertion_id, 128), "idpInitiated": true }));
        return see(&format!("/login?error={}", if reason == "replayed" { "sso_failed" } else { reason }));
    }
    // The IdP answered the sign-in this browser was just sent to start with another unsolicited
    // response: it ignores our AuthnRequests, and restarting again would go round forever.
    let marker = restart_marker(p, &idp);
    if read_cookie(headers, SAML_RESTART) == Some(marker.as_str()) {
        failed(a, source, id, "idp_initiated_loop", Some(&checked.claims), json!({ "idpInitiated": true }));
        return see("/login?error=sso_failed");
    }
    let mut d = json!({ "method": "sso", "provider": id, "idp": "saml", "outcome": "restarted", "assertion": crate::audit::clip(&checked.assertion_id, 128) });
    claim_details(&mut d, &checked.claims);
    let actor = Actor { kind: ActorKind::User, subject: Some(checked.claims.key()), method: Some("sso".into()), idp: Some("saml".into()), idp_provider: Some(id.into()), ..Default::default() };
    a.record(Who { actor, source: source.clone() }.event("auth.saml_idp_initiated").target("sso_provider", id).details(d));
    // With several IdPs, straight to the one that signed it, not the chooser.
    let mut start = format!("{}/api/auth/sso/{id}/start", a.sso.public_url);
    if p.several_idps() {
        start = with_query(&start, &[("idp", idp.as_str())]);
    }
    let mut res = see(&start);
    res.headers_mut().insert(header::SET_COOKIE, saml_restart_cookie(&marker, RESTART_TTL_S));
    res
}

/// The IdP an unsolicited response is checked against: the provider's one, or with several
/// (ADR 0290) the one its Issuer names (an artifact's SourceID), if that's one of them.
/// `check_saml` then checks it was signed by that IdP, so the claim is never trusted. Err
/// holds the entity ID it named, if one could be read.
fn unsolicited_idp(p: &Provider, msg: &Message) -> Result<String, Option<String>> {
    if !p.several_idps() {
        return p.idps().first().cloned().ok_or(None);
    }
    match msg.binding {
        ResponseBinding::Artifact => saml_artifact::claimed_source(msg.value, &p.listed_idps()).map(String::from).ok_or(None),
        ResponseBinding::Post => {
            let claimed = saml_sp::claimed_issuer(msg.value).ok_or(None)?;
            if p.lists(&claimed) { Ok(claimed) } else { Err(Some(claimed)) }
        }
    }
}

/// What the restart marker holds: the provider, and with several IdPs which one, so a loop is
/// an IdP answering its own restart unsolicited, not another IdP's tile soon after.
fn restart_marker(p: &Provider, idp: &str) -> String {
    match p.several_idps() {
        false => p.id.clone(),
        true => format!("{}.{}", p.id, &hash(idp)[..16]),
    }
}

/// `GET /api/auth/sso/{id}/metadata`: our SAML SP metadata, for the IdP to import. With our
/// key, it has its certificate and the SLO URL; without one (no database), neither.
pub async fn saml_metadata(Extension(a): Extension<Arc<Auth>>, Path(id): Path<String>) -> Response {
    let Some(p) = a.sso.provider(&id).filter(|p| p.saml_sp()) else {
        return not_found("SAML provider").into_response();
    };
    let Kind::SamlSp { sp_entity_id, sign_requests, encryption, aes_cbc, response_binding, attributes, about, .. } = &p.kind else {
        return not_found("SAML provider").into_response();
    };
    let keys = a.app.as_ref().and_then(|app| published_keys(app, p, KeyUse::Signing).map_err(|e| crate::obs::log::log_warn!("SSO {id}: no SP key for the metadata: {e}")).ok());
    let enc = match (encryption, a.app.as_ref()) {
        (Encryption::Off, _) | (_, None) => vec![],
        (_, Some(app)) => published_keys(app, p, KeyUse::Encryption).map_err(|e| crate::obs::log::log_warn!("SSO {id}: no SP encryption key for the metadata: {e}")).unwrap_or_default(),
    };
    let (acs, slo, slo_soap) = (a.sso.acs_url(&id), a.sso.slo_url(&id), a.sso.slo_soap_url(&id));
    let signing_certs: Vec<&str> = keys.iter().flatten().map(|k| k.cert.as_str()).collect();
    let signing = keys.as_ref().map(|_| SpSigning { certs: &signing_certs, slo: &slo, slo_soap: &slo_soap, sign_requests: *sign_requests });
    let enc_certs: Vec<&str> = enc.iter().map(|k| k.cert.as_str()).collect();
    // Even without DISCOVERY_URL: a federation's own discovery service may send people back.
    let discovery = p.several_idps().then(|| a.sso.discovery_response_url(&id));
    let md = saml_sp::sp_metadata(&Sp { entity_id: sp_entity_id, acs: &acs }, signing.as_ref(), &enc_certs, *aes_cbc, *response_binding, discovery.as_deref(), attributes.subject, about);
    ([(header::CONTENT_TYPE, "application/samlmetadata+xml")], md).into_response()
}

// Native SAML: our key and single logout (ADR 0137)

/// A native SAML provider's SP signing key: `SSO_<ID>_PRIVATE_KEY` with `SP_CERT_FILE`, else
/// made once and kept sealed in settings, so the certificate in our metadata stays the same
/// until an admin rolls it over (ADR 0181).
fn sp_key(app: &AppState, p: &Provider) -> Result<Arc<SpKey>, String> {
    sp_key_for(app, p, KeyUse::Signing)
}

/// The same for its encryption key (ADR 0150): `SSO_<ID>_ENCRYPTION_PRIVATE_KEY` with
/// `SP_ENCRYPTION_CERT_FILE`, else made once and kept like the signing key, beside it.
fn sp_encryption_key(app: &AppState, p: &Provider) -> Result<Arc<SpKey>, String> {
    sp_key_for(app, p, KeyUse::Encryption)
}

fn sp_key_for(app: &AppState, p: &Provider, u: KeyUse) -> Result<Arc<SpKey>, String> {
    if !p.saml_sp() {
        return Err("not a native SAML provider".into());
    }
    if p.sp_cert_for(u).is_some() {
        return p.configured_sp_key(u);
    }
    saml_keys::held(app, p, u).map(|h| h.current.clone())
}

/// The keys our metadata publishes for `u`: the one in use, then a rollover's next one.
fn published_keys(app: &AppState, p: &Provider, u: KeyUse) -> Result<Vec<Arc<SpKey>>, String> {
    if !p.saml_sp() || p.sp_cert_for(u).is_some() {
        return sp_key_for(app, p, u).map(|k| vec![k]);
    }
    saml_keys::held(app, p, u).map(|h| h.published())
}

/// The keys an encrypted assertion or NameID may be decrypted with, in the order they're tried,
/// each with its rollover stage when botd made it, and the rollover that holds them.
fn decrypt_keys(app: &AppState, p: &Provider) -> Result<(Vec<(Option<saml_keys::Stage>, Arc<SpKey>)>, Option<Arc<saml_keys::Held>>), String> {
    if !p.saml_sp() || p.sp_cert_for(KeyUse::Encryption).is_some() {
        return sp_encryption_key(app, p).map(|k| (vec![(None, k)], None));
    }
    let h = saml_keys::held(app, p, KeyUse::Encryption)?;
    Ok((h.decrypting().into_iter().map(|(s, k)| (Some(s), k)).collect(), Some(h)))
}

/// How signing out of SuperBot also signs the person out of their native SAML IdP.
pub enum IdpLogout {
    /// The browser follows `url`, a signed LogoutRequest over HTTP-Redirect (ADR 0137).
    Redirect { url: String, id: String },
    /// The browser follows `url`, botd's one-time page that posts the signed LogoutRequest to
    /// the IdP over HTTP-POST (ADR 0248).
    Post { url: String, id: String },
    /// botd sent the LogoutRequest itself, over SOAP (ADR 0208); the answer is audited when it comes.
    BackChannel { id: String },
}

impl IdpLogout {
    pub fn id(&self) -> &str {
        match self {
            IdpLogout::Redirect { id, .. } | IdpLogout::Post { id, .. } | IdpLogout::BackChannel { id } => id,
        }
    }

    pub fn binding(&self) -> &'static str {
        match self {
            IdpLogout::Redirect { .. } => "redirect",
            IdpLogout::Post { .. } => "post",
            IdpLogout::BackChannel { .. } => "soap",
        }
    }

    /// Where the browser goes next, if anywhere.
    pub fn url(self) -> Option<String> {
        match self {
            IdpLogout::Redirect { url, .. } | IdpLogout::Post { url, .. } => Some(url),
            IdpLogout::BackChannel { .. } => None,
        }
    }
}

/// Signing out of a session a native SAML IdP vouched for. The session is revoked already;
/// this ends the person's IdP session too. A browser session goes to the IdP's SLO URL with a
/// signed LogoutRequest, in the query, or posted by a page of botd's when the IdP takes only
/// HTTP-POST (ADR 0248). Without a browser to send (the phone app, `botctl`), or an IdP with
/// only a SOAP SLO URL, botd sends it over SOAP itself, in the background (ADR 0208). None when
/// the IdP has neither, or we can't sign.
pub async fn logout_request(a: &Arc<Auth>, app: &AppState, s: &db::Session) -> Option<IdpLogout> {
    let p = a.sso.provider(s.idp_provider.as_deref()?)?;
    let Kind::SamlSp { sp_entity_id, .. } = &p.kind else { return None };
    let login = app.db.saml_session(&s.id)?;
    let _ = tokio::time::timeout(Duration::from_secs(3), p.every_idp_read(a.sso.refresh_gap)).await;
    let entity = session_idp(p, s)?;
    // Cached metadata, even if stale, and a short fetch otherwise: clients wait 5 s for this answer.
    let idp = match p.idp_loaded_for(&entity) {
        Some(m) => m,
        None => tokio::time::timeout(Duration::from_secs(3), idp_metadata(a, p, &entity)).await.ok()?.ok()?,
    };
    let browser = s.kind == "cookie";
    let slo = match (&idp.slo, &idp.slo_soap) {
        (Some(slo), _) if browser => slo.clone(),
        (_, Some(soap)) => {
            let b = BackChannel::new(app, p, sp_entity_id, idp.clone(), soap, &s.id, &login, db::now()).map_err(|e| crate::obs::log::log_warn!("SSO {}: no back-channel logout: {e}", p.id)).ok()?;
            let id = b.request.clone();
            let (http, app) = (a.sso.http().clone(), app.clone());
            tokio::spawn(async move { back_channel_logout(&http, &app, &b, "logout").await });
            return Some(IdpLogout::BackChannel { id });
        }
        _ => return None,
    };
    let key = sp_key(app, p).map_err(|e| crate::obs::log::log_warn!("SSO {}: no single logout: {e}", p.id)).ok()?;
    let (id, at) = (saml_sp::request_id(), db::now());
    let xml = saml_slo::logout_request(sp_entity_id, &id, &slo.location, &login, at);
    let signed = match slo.binding {
        Binding::Redirect => None,
        Binding::Post => Some(key.sign_enveloped(&xml, &id).map_err(|e| crate::obs::log::log_warn!("SSO {}: no single logout: {e}", p.id)).ok()?),
    };
    {
        let mut m = a.sso.logouts.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, l| l.expires > at);
        if m.len() >= MAX_PENDING {
            return None;
        }
        m.insert(id.clone(), PendingLogout { provider: p.id.clone(), idp: idp.entity_id.clone(), session: s.id.clone(), expires: at + PENDING_TTL_MS });
    }
    let Some(signed) = signed else {
        let url = saml_sp::with_redirect_query(&slo.location, &saml_sp::redirect_query("SAMLRequest", &xml, None, Some(&key)));
        return Some(IdpLogout::Redirect { url, id });
    };
    // The page lives as long as the request inside it (its NotOnOrAfter).
    let handle = crate::random_hex(16);
    {
        let mut m = a.sso.logout_pages.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, l| l.expires > at);
        if m.len() >= MAX_PENDING {
            return None;
        }
        m.insert(handle.clone(), LogoutPage { provider: p.id.clone(), url: slo.location.clone(), xml: signed, expires: at + saml_slo::MAX_AGE_MS });
    }
    Some(IdpLogout::Post { url: a.sso.logout_page_url(&p.id, &handle), id })
}

/// The IdP that signed session `s` in: the provider's one, or with several (ADR 0282) the one
/// its identity is under.
fn session_idp(p: &Provider, s: &db::Session) -> Option<String> {
    if p.several_idps() { p.idp_of(s.idp_subject.as_deref()?) } else { p.idps().first().cloned() }
}

/// `GET /api/auth/sso/{id}/logout?h=`: the page that posts our signed LogoutRequest to an IdP
/// that takes logout only over HTTP-POST (ADR 0248), as the AuthnRequest page does (ADR 0235).
/// Each handle opens it once, within the request's lifetime; otherwise, or for another
/// provider, the browser just goes to the sign-in page: the SuperBot session is gone already.
pub async fn logout_page(Extension(a): Extension<Arc<Auth>>, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let at = db::now();
    let page = q.get("h").and_then(|h| a.sso.logout_pages.lock().unwrap_or_else(|e| e.into_inner()).remove(h));
    let Some(page) = page.filter(|l| l.expires > at && l.provider == id) else { return no_store(see("/login")) };
    no_store(post_page(&page.url, "SAMLRequest", &page.xml, None, saml_sp::TO_SIGN_OUT))
}

/// An HTTP-POST binding page to the IdP's `url`, with its own Content-Security-Policy. The
/// caller adds `no_store`.
fn post_page(url: &str, param: &str, xml: &str, relay: Option<&str>, to: &str) -> Response {
    let page = saml_sp::post_form(url, param, xml, relay, to);
    let csp = HeaderValue::from_str(&saml_sp::post_csp(url)).expect("ASCII");
    ([(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8")), (header::CONTENT_SECURITY_POLICY, csp)], page).into_response()
}

/// A signed LogoutRequest for one session, to the IdP's SOAP SLO URL (ADR 0208).
struct BackChannel {
    provider: String,
    idp: Arc<saml_sp::IdpMetadata>,
    url: String,
    session: String,
    request: String,
    signed: String,
}

impl BackChannel {
    #[allow(clippy::too_many_arguments)]
    fn new(app: &AppState, p: &Provider, sp_entity_id: &str, idp: Arc<saml_sp::IdpMetadata>, url: &str, session: &str, login: &db::SamlLogin, at: i64) -> Result<BackChannel, String> {
        let key = sp_key(app, p)?;
        let request = saml_sp::request_id();
        let xml = saml_slo::logout_request(sp_entity_id, &request, url, login, at);
        let signed = key.sign_enveloped(&xml, &request)?;
        Ok(BackChannel { provider: p.id.clone(), idp, url: url.into(), session: session.into(), request, signed })
    }
}

/// Most back-channel LogoutRequests one admin action sends: one per IdP session, and a person
/// rarely has more than a few.
const MAX_ENDED_LOGOUTS: usize = 20;

/// Sessions ended without their holder signing out: an admin revoked them, disabled or erased
/// the user, or SCIM deprovisioned or deleted them (ADR 0258). There's no browser to send to
/// the IdP, so each one a native SAML IdP vouched for, live until now, gets a signed
/// LogoutRequest to the IdP's SOAP SLO URL from botd, once per IdP session, sent in the
/// background and audited like a sign-out's (ADR 0208). Only cached IdP metadata is used:
/// the admin's action never waits on the IdP. `reason` is the sessions' revoke reason. Returns
/// the request IDs, for the action's own audit event.
pub fn sessions_ended(a: &Auth, app: &AppState, sessions: &[db::Session], reason: &str) -> Vec<String> {
    let at = db::now();
    let mut seen = std::collections::HashSet::new();
    let mut sends = Vec::new();
    for s in sessions.iter().filter(|s| s.method == "sso" && s.unexpired_at(at, a.sessions.idle_ms, a.sessions.max_ms)) {
        let Some(p) = s.idp_provider.as_deref().and_then(|id| a.sso.provider(id)) else { continue };
        let Kind::SamlSp { sp_entity_id, .. } = &p.kind else { continue };
        let Some(idp) = session_idp(p, s).and_then(|e| p.idp_loaded_for(&e)) else { continue };
        let Some(soap) = idp.slo_soap.clone() else { continue };
        // Without a SessionIndex the request would name only the person, ending IdP sessions
        // on devices nobody revoked.
        let Some(login) = app.db.saml_session(&s.id).filter(|l| l.session_index.is_some()) else { continue };
        if !seen.insert((p.id.clone(), idp.entity_id.clone(), login.name_id.clone(), login.session_index.clone())) {
            continue;
        }
        if sends.len() == MAX_ENDED_LOGOUTS {
            crate::obs::log::log_warn!("SSO {}: back-channel logout sent for the first {MAX_ENDED_LOGOUTS} IdP sessions only", p.id);
            break;
        }
        match BackChannel::new(app, p, sp_entity_id, idp, &soap, &s.id, &login, at) {
            Ok(b) => sends.push(b),
            Err(e) => crate::obs::log::log_warn!("SSO {}: no back-channel logout: {e}", p.id),
        }
    }
    let ids = sends.iter().map(|b| b.request.clone()).collect();
    if !sends.is_empty() {
        let (http, app, reason) = (a.sso.http().clone(), app.clone(), reason.to_string());
        tokio::spawn(async move {
            for b in sends {
                back_channel_logout(&http, &app, &b, &reason).await;
            }
        });
    }
    ids
}

/// Posts `b`'s signed LogoutRequest to the IdP's SOAP SLO URL and audits its answer as
/// `auth.slo_response`, against the session that ended (`reason`, its revoke reason). Its body
/// is read up to `MAX_RESPONSE`, and redirects aren't followed: the URL is the one the
/// metadata names.
async fn back_channel_logout(http: &reqwest::Client, app: &AppState, b: &BackChannel, reason: &str) {
    let sent = http
        .post(&b.url)
        .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
        .header("SOAPAction", saml_slo::SOAP_ACTION)
        .body(saml_slo::soap_envelope(&b.signed))
        .send()
        .await;
    let answer = match sent {
        Err(e) => Err(Refused("unreachable", Some(crate::audit::clip(&e.without_url().to_string(), 128)))),
        // SOAP 1.1 faults come with a 500, so the body is read either way.
        Ok(res) => match capped_body(res, saml_sp::MAX_RESPONSE).await {
            Ok((code, body)) => saml_slo::receive_soap_response(&body, &b.idp, &b.request, db::now()).map_err(|r| if r.0 == "bad_message" && !code.is_success() { Refused("http_error", Some(code.as_u16().to_string())) } else { r }),
            Err(e) => Err(e.refused("unreachable")),
        },
    };
    let provider = b.provider.as_str();
    let (outcome, mut details) = match &answer {
        Ok(status) => (if status.is_none() { Outcome::Success } else { Outcome::Failure }, json!({ "status": status.as_deref().unwrap_or("Success") })),
        Err(Refused(why, detail)) => {
            crate::obs::log::log_warn!("SSO {provider}: the IdP's back-channel logout answer: {why}");
            (Outcome::Failure, json!({ "status": "none", "reason": why, "detail": detail }))
        }
    };
    if let Value::Object(d) = &mut details {
        d.extend([
            ("provider".into(), json!(provider)),
            ("idp".into(), json!("saml")),
            ("requestId".into(), json!(b.request)),
            ("binding".into(), json!("soap")),
            ("revokeReason".into(), json!(reason)),
        ]);
    }
    let actor = Actor { idp: Some("saml".into()), idp_provider: Some(provider.into()), ..Actor::system("sso") };
    app.db.record(&Event::new(actor, "auth.slo_response").target("session", &b.session).outcome(outcome).details(details));
}

/// Why a response has no body to read.
enum NoBody {
    /// The connection failed or timed out partway: the other end's trouble, not the message's.
    Cut(String),
    /// Over the size limit, or not UTF-8.
    Bad,
}

impl NoBody {
    /// As a refusal: `cut` (the caller's unreachable reason) with why, or `bad_message`.
    fn refused(self, cut: &'static str) -> Refused {
        match self {
            NoBody::Cut(e) => Refused(cut, Some(crate::audit::clip(&e, 128))),
            NoBody::Bad => Refused("bad_message", None),
        }
    }
}

/// A response's status and body, up to `max` bytes of UTF-8.
async fn capped_body(mut res: reqwest::Response, max: usize) -> Result<(StatusCode, String), NoBody> {
    let code = StatusCode::from_u16(res.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|e| NoBody::Cut(e.without_url().to_string()))? {
        if body.len() + chunk.len() > max {
            return Err(NoBody::Bad);
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map(|b| (code, b)).map_err(|_| NoBody::Bad)
}

/// Refused logout messages anyone can send: the ones before the IdP's signature was checked.
const SLO_UNVOUCHED: [&str; 11] = ["unknown_idp", "not_ready", "no_slo", "no_sp_key", "bad_message", "must_understand", "wrapped", "unsigned", "bad_signature", "bad_algorithm", "weak_algorithm"];

fn slo_failed(a: &Auth, source: &Source, provider: &str, reason: &str, extra: Value) -> Response {
    slo_refused(a, source, provider, reason, extra);
    let body = "SuperBot couldn't use that logout message. Sign out of SuperBot itself to end your session there.";
    no_store((StatusCode::BAD_REQUEST, body).into_response())
}

/// The same over SOAP (ADR 0208): a SOAP 1.1 fault, which comes with a 500.
fn soap_failed(a: &Auth, source: &Source, provider: &str, reason: &str, mut extra: Value) -> Response {
    extra["binding"] = json!("soap");
    slo_refused(a, source, provider, reason, extra);
    no_store((StatusCode::INTERNAL_SERVER_ERROR, [(header::CONTENT_TYPE, "text/xml; charset=utf-8")], saml_slo::soap_fault(reason)).into_response())
}

/// `auth.slo_failed`, throttled per address for messages nobody vouched for.
fn slo_refused(a: &Auth, source: &Source, provider: &str, reason: &str, extra: Value) {
    let mut d = json!({ "provider": provider, "idp": idp_type(a, provider), "reason": reason });
    if let (Value::Object(d), Value::Object(e)) = (&mut d, extra) {
        d.extend(e);
    }
    let logged = !SLO_UNVOUCHED.contains(&reason) || {
        let client = format!("{}|slo", source.ip.as_deref().unwrap_or(""));
        a.logins.failure(&client, db::now()).map(|missed| d["unloggedSinceLast"] = json!(missed)).is_some()
    };
    if logged {
        let actor = Actor { kind: ActorKind::User, method: Some("sso".into()), idp: idp_type(a, provider).map(String::from), idp_provider: Some(provider.into()), ..Default::default() };
        a.record(Who { actor, source: source.clone() }.event("auth.slo_failed").outcome(Outcome::Failure).details(d));
    }
}

/// `GET /api/auth/sso/{id}/slo`: a logout message over the HTTP-Redirect binding.
pub async fn slo_get(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, Path(id): Path<String>, OriginalUri(uri): OriginalUri) -> Response {
    slo(&a, &source, &id, &saml_slo::Incoming::Redirect(uri.query().unwrap_or(""))).await
}

/// `POST /api/auth/sso/{id}/slo`: the same over HTTP-POST.
pub async fn slo_post(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, Path(id): Path<String>, Form(f): Form<HashMap<String, String>>) -> Response {
    slo(&a, &source, &id, &saml_slo::Incoming::Post(&f)).await
}

/// The IdP's LogoutRequest revokes the sessions its NameID and SessionIndexes name and is
/// answered with our signed LogoutResponse; its LogoutResponse to ours is audited.
async fn slo(a: &Auth, source: &Source, id: &str, incoming: &saml_slo::Incoming<'_>) -> Response {
    let Some(app) = a.app.as_ref() else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
    let Some(p) = a.sso.provider(id).filter(|p| p.saml_sp()) else { return not_found("SAML provider").into_response() };
    let Kind::SamlSp { sp_entity_id, encryption, .. } = &p.kind else { return not_found("SAML provider").into_response() };
    p.every_idp_read(a.sso.refresh_gap).await;
    let Some(entity) = logout_idp(p, incoming) else { return slo_failed(a, source, id, "unknown_idp", json!({})) };
    // From a URL, the metadata may not be loaded since a restart: logouts can't wait for a sign-in.
    let Ok(idp) = idp_metadata(a, p, &entity).await else { return slo_failed(a, source, id, "not_ready", json!({})) };
    let Some(idp_slo) = idp.slo.clone() else { return slo_failed(a, source, id, "no_slo", json!({})) };
    let key = match sp_key(app, p) {
        Ok(k) => k,
        Err(e) => {
            crate::obs::log::log_warn!("SSO {id}: can't answer a logout: {e}");
            return slo_failed(a, source, id, "no_sp_key", json!({}));
        }
    };
    let (slo_url, at) = (a.sso.slo_url(id), db::now());
    let decrypt = logout_decrypt_keys(app, p, *encryption);
    let keys: Vec<&SpKey> = decrypt.iter().map(|(_, k)| k.as_ref()).collect();
    let received = match saml_slo::receive(incoming, &saml_slo::Expect { idp: &idp, slo_url: &slo_url, now_ms: at, decrypt: &keys }) {
        Ok(r) => r,
        Err(Refused(reason, detail)) => return slo_failed(a, source, id, reason, json!({ "detail": detail })),
    };
    let binding = if matches!(incoming, saml_slo::Incoming::Redirect(_)) { "redirect" } else { "post" };
    match received {
        saml_slo::Received::Request { id: request_id, name_id, session_indexes, relay, issued_ms, until_ms } => {
            if let Err(reason) = a.sso.first_use(&format!("slo|{}|{request_id}", idp.entity_id), until_ms, at) {
                return slo_failed(a, source, id, reason, json!({ "requestId": request_id }));
            }
            idp_signed_out(a, app, source, id, &idp, &request_id, &name_id, &session_indexes, issued_ms, binding);
            let answer_id = saml_sp::request_id();
            let answer = saml_slo::logout_response(sp_entity_id, &answer_id, Some(&idp_slo.response), &request_id, at);
            // Over the IdP's own binding, whichever this request came by. The browser's own
            // cookie is left alone: its session may not be one the IdP named.
            match idp_slo.binding {
                Binding::Redirect => no_store(see(&saml_sp::with_redirect_query(&idp_slo.response, &saml_sp::redirect_query("SAMLResponse", &answer, relay.as_deref(), Some(&key))))),
                Binding::Post => match key.sign_enveloped(&answer, &answer_id) {
                    Ok(signed) => no_store(post_page(&idp_slo.response, "SAMLResponse", &signed, relay.as_deref(), saml_sp::TO_SIGN_OUT)),
                    Err(e) => {
                        // The sessions are revoked: only the answer is missing.
                        crate::obs::log::log_warn!("SSO {id}: can't answer a logout: {e}");
                        no_store(see("/login"))
                    }
                },
            }
        }
        saml_slo::Received::Response { id: response_id, in_response_to, status, until_ms } => {
            if let Err(reason) = a.sso.first_use(&format!("slo|{}|{response_id}", idp.entity_id), until_ms, at) {
                return slo_failed(a, source, id, reason, json!({ "responseId": response_id }));
            }
            let pending = a.sso.logouts.lock().unwrap_or_else(|e| e.into_inner()).remove(&in_response_to);
            let Some(pending) = pending.filter(|l| l.expires > at && l.provider == id && l.idp == idp.entity_id) else {
                return slo_failed(a, source, id, "unknown_request", json!({ "inResponseTo": in_response_to }));
            };
            let outcome = if status.is_none() { Outcome::Success } else { Outcome::Failure };
            let details = json!({ "provider": id, "idp": "saml", "requestId": in_response_to, "status": status.as_deref().unwrap_or("Success"), "binding": binding });
            a.record(Who { actor: slo_actor(id, None), source: source.clone() }.event("auth.slo_response").target("session", &pending.session).outcome(outcome).details(details));
            no_store(see("/login"))
        }
    }
}

/// `POST /api/auth/sso/{id}/slo/soap`: the IdP's LogoutRequest over SOAP, server to server
/// (ADR 0208), checked as on the front channel except that only an enveloped signature can
/// sign it. The sessions it names are revoked, and the answer is our signed LogoutResponse in
/// the SOAP response. Refusals are SOAP faults. The IdP needs no SLO URL of its own for this.
pub async fn slo_soap(Extension(a): Extension<Arc<Auth>>, Extension(source): Extension<Source>, Path(id): Path<String>, body: axum::body::Bytes) -> Response {
    let (a, id) = (a.as_ref(), id.as_str());
    let Some(app) = a.app.as_ref() else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
    let Some(p) = a.sso.provider(id).filter(|p| p.saml_sp()) else { return not_found("SAML provider").into_response() };
    let Kind::SamlSp { sp_entity_id, encryption, .. } = &p.kind else { return not_found("SAML provider").into_response() };
    let Ok(xml) = std::str::from_utf8(&body) else { return soap_failed(a, &source, id, "bad_message", json!({})) };
    p.every_idp_read(a.sso.refresh_gap).await;
    let Some(entity) = logout_idp(p, &saml_slo::Incoming::Soap(xml)) else { return soap_failed(a, &source, id, "unknown_idp", json!({})) };
    let Ok(idp) = idp_metadata(a, p, &entity).await else { return soap_failed(a, &source, id, "not_ready", json!({})) };
    let key = match sp_key(app, p) {
        Ok(k) => k,
        Err(e) => {
            crate::obs::log::log_warn!("SSO {id}: can't answer a SOAP logout: {e}");
            return soap_failed(a, &source, id, "no_sp_key", json!({}));
        }
    };
    let (slo_url, at) = (a.sso.slo_soap_url(id), db::now());
    let decrypt = logout_decrypt_keys(app, p, *encryption);
    let keys: Vec<&SpKey> = decrypt.iter().map(|(_, k)| k.as_ref()).collect();
    let (request_id, name_id, session_indexes, issued_ms) = match saml_slo::receive(&saml_slo::Incoming::Soap(xml), &saml_slo::Expect { idp: &idp, slo_url: &slo_url, now_ms: at, decrypt: &keys }) {
        Ok(saml_slo::Received::Request { id: request_id, name_id, session_indexes, issued_ms, until_ms, .. }) => {
            if let Err(reason) = a.sso.first_use(&format!("slo|{}|{request_id}", idp.entity_id), until_ms, at) {
                return soap_failed(a, &source, id, reason, json!({ "requestId": request_id }));
            }
            (request_id, name_id, session_indexes, issued_ms)
        }
        Ok(saml_slo::Received::Response { .. }) => return soap_failed(a, &source, id, "bad_message", json!({})),
        Err(Refused(reason, detail)) => return soap_failed(a, &source, id, reason, json!({ "detail": detail })),
    };
    idp_signed_out(a, app, &source, id, &idp, &request_id, &name_id, &session_indexes, issued_ms, "soap");
    let answer_id = saml_sp::request_id();
    let answer = saml_slo::logout_response(sp_entity_id, &answer_id, None, &request_id, at);
    match key.sign_enveloped(&answer, &answer_id) {
        Ok(signed) => no_store(([(header::CONTENT_TYPE, "text/xml; charset=utf-8")], saml_slo::soap_envelope(&signed)).into_response()),
        Err(e) => {
            // The sessions are revoked: only the answer is missing.
            crate::obs::log::log_warn!("SSO {id}: can't answer a SOAP logout: {e}");
            no_store((StatusCode::INTERNAL_SERVER_ERROR, [(header::CONTENT_TYPE, "text/xml; charset=utf-8")], saml_slo::soap_fault("no_sp_key")).into_response())
        }
    }
}

/// The IdP a logout message is checked against: the provider's one, or with several (ADR
/// 0282) the one its Issuer names, if that's one of them. `receive` then checks the message
/// was signed by it.
fn logout_idp(p: &Provider, incoming: &saml_slo::Incoming) -> Option<String> {
    if !p.several_idps() {
        return p.idps().first().cloned();
    }
    let issuer = saml_slo::claimed_issuer(incoming)?;
    p.lists(&issuer).then_some(issuer)
}

fn slo_actor(provider: &str, subject: Option<String>) -> Actor {
    Actor { kind: ActorKind::User, subject, method: Some("sso".into()), idp: Some("saml".into()), idp_provider: Some(provider.into()), ..Default::default() }
}

/// The keys an `EncryptedID` in a logout message is decrypted with: those assertions are
/// encrypted to, when the provider has encryption on.
fn logout_decrypt_keys(app: &AppState, p: &Provider, encryption: Encryption) -> Vec<(Option<saml_keys::Stage>, Arc<SpKey>)> {
    match encryption {
        Encryption::Off => vec![],
        _ => decrypt_keys(app, p).map(|(k, _)| k).unwrap_or_else(|e| {
            crate::obs::log::log_warn!("SSO {}: can't decrypt logout NameIDs: {e}", p.id);
            vec![]
        }),
    }
}

/// The IdP signed `name_id` out, in the IdP sessions `session_indexes` (all, if none): revokes
/// the SuperBot sessions they made and drops their unredeemed app codes, then audits `auth.slo`
/// with the binding it came over (`redirect`, `post` or `soap`).
#[allow(clippy::too_many_arguments)]
fn idp_signed_out(a: &Auth, app: &AppState, source: &Source, id: &str, idp: &saml_sp::IdpMetadata, request_id: &str, name_id: &str, session_indexes: &[String], issued_ms: i64, binding: &str) {
    // A session is the IdP's to end if it was made with this NameID, as the IdP sent it, also
    // when it names the person by a subject identifier attribute (ADR 0319), set now or then.
    // With an attribute set, the NameID names no one, so it finds no session by identity but
    // those from before NameIDs were kept.
    let by_attribute = a.sso.provider(id).is_some_and(|p| p.subject_from().is_some());
    let key = format!("{}|{}", idp.entity_id, saml::subject(name_id));
    let named = |l: Option<&db::SamlLogin>| session_indexes.is_empty() || l.and_then(|l| l.session_index.as_ref()).is_none_or(|i| session_indexes.contains(i));
    let theirs = |h: &Handoff| (h.claims.issuer == idp.entity_id && h.saml.as_ref().is_some_and(|l| l.name_id == name_id)) || (!by_attribute && h.claims.key() == key);
    // Codes first, as when an admin revokes: a redemption holds them until its session exists.
    a.sso.handoffs.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, h| !(h.provider == id && theirs(h) && named(h.saml.as_ref())));
    // Only sessions from before the request was issued: replayed after a restart, which
    // forgets used IDs, it finds nothing left to revoke.
    let revoked = app.db.revoke_saml_sessions(id, &idp.entity_id, name_id, &key, by_attribute, session_indexes, issued_ms + saml_sp::SKEW_MS, "saml_logout");
    let mut users: Vec<&str> = revoked.iter().map(|s| s.user_id.as_str()).collect();
    users.sort_unstable();
    users.dedup();
    let sessions: Vec<&str> = revoked.iter().map(|s| s.id.as_str()).collect();
    let subject = revoked.first().and_then(|s| s.idp_subject.clone()).or_else(|| (!by_attribute).then(|| key.clone()));
    let person = subject.as_deref().and_then(|s| s.strip_prefix(&format!("{}|", idp.entity_id)));
    let mut details = json!({
        "provider": id, "idp": "saml", "issuer": idp.entity_id, "subject": person, "requestId": request_id,
        "sessionIndexes": session_indexes, "sessions": sessions, "users": users, "revoked": sessions.len(), "binding": binding,
    });
    if subject.as_deref() != Some(key.as_str()) {
        details["nameId"] = json!(crate::audit::clip(name_id, 128));
    }
    let mut actor = slo_actor(id, subject);
    actor.id = (users.len() == 1).then(|| users[0].to_string());
    a.record(Who { actor, source: source.clone() }.event("auth.slo").details(details));
}

/// IdP `entity`'s metadata, auditing metadata from the URL refused for its signature or
/// validity, also when the last good copy is used instead.
pub(crate) async fn idp_metadata(a: &Auth, p: &Provider, entity: &str) -> Result<Arc<saml_sp::IdpMetadata>, jwt::Invalid> {
    let m = p.idp_metadata_for(a.sso.http(), a.sso.refresh_gap, entity).await;
    audit_metadata_refusal(a, p);
    m
}

fn audit_metadata_refusal(a: &Auth, p: &Provider) {
    for (entity, e) in p.take_metadata_refusals() {
        a.record(metadata_refused(p, &entity, &e));
    }
}

/// `sso.saml_metadata_refused`: IdP `entity`'s metadata, whose signature or validity didn't
/// hold (ADR 0151). The metadata loaded before, if any, stays in use. A federation aggregate
/// refused as a whole (ADR 0301) is for no one IdP: `entity` is empty, and `kept` says
/// whether any of the provider's IdPs still has a copy.
fn metadata_refused(p: &Provider, entity: &str, e: &saml_sp::MetadataRefused) -> Event {
    let source = match &p.kind {
        Kind::SamlSp { source, .. } => source.name(),
        _ => "",
    };
    let (entity_id, kept) = match entity {
        "" => (Value::Null, p.listed_idps().iter().any(|e| p.idp_loaded_for(e).is_some())),
        _ => (json!(entity), p.idp_loaded_for(entity).is_some()),
    };
    let details = json!({ "provider": p.id, "entityId": entity_id, "source": source, "reason": e.reason, "error": crate::audit::clip(&e.message, 256), "kept": kept });
    Event::new(Actor::system("sso"), "sso.saml_metadata_refused").target("sso_provider", &p.id).outcome(Outcome::Failure).details(details)
}

fn saml_provider<'a>(a: &'a Auth, id: &str) -> Result<&'a Arc<Provider>, ApiError> {
    a.sso.provider(id).filter(|p| p.saml_sp()).ok_or_else(|| {
        let native: Vec<&str> = a.sso.providers.iter().filter(|p| p.saml_sp()).map(|p| p.id.as_str()).collect();
        bad(if native.is_empty() { "No native SAML provider: set SSO_<ID>_TYPE=saml and SSO_<ID>_IDP_ENTITY_ID".to_string() } else { format!("provider must be one of: {}", native.join(", ")) })
    })
}

fn saml_view(a: &Auth, p: &Provider) -> Value {
    let Kind::SamlSp { entity_ids, sp_entity_id, source, attributes, required_groups, sign_requests, request_binding, response_binding, sp_cert, encryption, aes_cbc, enc_cert, metadata_trust, idp_initiated, authn_context, assurance, freshness, about, .. } = &p.kind else {
        return json!({});
    };
    let several = p.several_idps();
    let now = db::now();
    // Each certificate says whether it's ending (ADR 0198).
    let cert = |c: &xmldsig::Cert| {
        json!({ "sha256": c.sha256, "subject": c.subject, "notAfter": c.not_after * 1000, "expiry": saml_expiry::state(c.not_after, now).as_str(), "daysLeft": saml_expiry::days_left(c.not_after, now) })
    };
    let loaded: Vec<Arc<saml_sp::IdpMetadata>> = p.listed_idps().iter().filter_map(|e| p.idp_loaded_for(e)).collect();
    let view = |m: &saml_sp::IdpMetadata| {
        let certs: Vec<Value> = m.certs.iter().map(cert).collect();
        json!({ "entityId": m.entity_id, "name": m.name, "scopes": m.scopes, "subjectScopes": m.subject_scopes, "ssoUrl": m.sso_url, "ssoBinding": m.sso_binding.as_str(), "sloUrl": m.slo.as_ref().map(|s| &s.location), "sloBinding": m.slo.as_ref().map(|s| s.binding.as_str()), "sloSoapUrl": m.slo_soap, "artifactResolutionUrls": m.artifact_resolution.iter().map(|(i, u)| json!({ "index": i, "url": u })).collect::<Vec<_>>(), "certificates": certs, "loadedSecondsAgo": p.idp_age(&m.entity_id).map(|d| d.as_secs()), "validUntil": m.valid_until, "expired": !m.valid_at(now) })
    };
    let idp = if several { None } else { loaded.first().map(|m| view(m)) };
    // Several IdPs (ADR 0282): each, loaded or not, in the order they're configured. Every IdP
    // of a federation (ADR 0308) is too many to show: how many, and what they must be.
    let idps: Vec<Value> = entity_ids.iter().map(|e| loaded.iter().find(|m| m.entity_id == *e).map_or_else(|| json!({ "entityId": e }), |m| view(m))).collect();
    let every_idp = p.every_idp().map(|e| json!({ "categories": e.categories, "idps": loaded.len(), "hidden": loaded.iter().filter(|m| m.hidden()).count() }));
    let key = a.app.as_ref().map(|app| sp_key(app, p));
    // botd's own keys show their rollover too (ADR 0181).
    let rollover = |v: &mut Value, u: KeyUse| {
        use saml_keys::Stage;
        let Some(app) = a.app.as_ref().filter(|_| p.sp_cert_for(u).is_none()) else { return };
        let Ok(h) = saml_keys::held(app, p, u) else { return };
        // From the same keys as the rest, should a promotion land between the two reads.
        v["certificate"] = cert(&h.current.info);
        v["next"] = saml_keys::view(&h, u, Stage::Next, now, cert);
        if u == KeyUse::Encryption {
            v["previous"] = saml_keys::view(&h, u, Stage::Previous, now, cert);
            v["lastUsedSecondsAgo"] = saml_keys::view(&h, u, Stage::Current, now, cert)["lastUsedSecondsAgo"].clone();
        }
    };
    let sp_key = match &key {
        Some(Ok(k)) => {
            let mut v = json!({ "certificate": cert(&k.info), "from": if sp_cert.is_some() { "secret" } else { "generated" } });
            rollover(&mut v, KeyUse::Signing);
            v
        }
        Some(Err(e)) => json!({ "problem": e }),
        None => Value::Null,
    };
    let enc_key = match (encryption, a.app.as_ref()) {
        (Encryption::Off, _) | (_, None) => Value::Null,
        (_, Some(app)) => match sp_encryption_key(app, p) {
            Ok(k) => {
                let mut v = json!({ "certificate": cert(&k.info), "from": if enc_cert.is_some() { "secret" } else { "generated" } });
                rollover(&mut v, KeyUse::Encryption);
                v
            }
            Err(e) => json!({ "problem": e }),
        },
    };
    let slo = loaded.iter().any(|m| m.slo.is_some()) && matches!(key, Some(Ok(_)));
    // Signing out where there's no browser reaches the IdP only over its SOAP URL (ADR 0208).
    let back_channel = loaded.iter().any(|m| m.slo_soap.is_some()) && matches!(key, Some(Ok(_)));
    let from = match source {
        IdpSource::Mdq(base) if several => Some(base.clone()),
        IdpSource::Url(_) | IdpSource::Mdq(_) | IdpSource::Aggregate(_) => source.url_for(entity_ids.first().map_or("", String::as_str)),
        IdpSource::File(f) => Some(f.clone()),
        IdpSource::Saved => None,
    };
    let mut out = json!({
        "provider": p.id, "label": p.label, "ready": p.ready(), "problem": p.not_ready(),
        "spEntityId": sp_entity_id, "acsUrl": a.sso.acs_url(&p.id), "metadataUrl": a.sso.sp_metadata_url(&p.id),
        "sloUrl": a.sso.slo_url(&p.id), "signRequests": sign_requests, "requestBinding": request_binding.as_str(), "responseBinding": response_binding.as_str(), "spKey": sp_key, "singleLogout": slo,
        "sloSoapUrl": a.sso.slo_soap_url(&p.id), "backChannelLogout": back_channel,
        "encryptedAssertions": encryption.as_str(), "aesCbc": aes_cbc.as_str(), "spEncryptionKey": enc_key,
        "signedMetadata": metadata_trust.as_ref().map_or("off", |t| if t.require { "require" } else { "allow" }),
        "metadataSigningCertificates": metadata_trust.as_ref().map(|t| t.certs.iter().map(cert).collect::<Vec<_>>()),
        "idpEntityId": (!several).then(|| &entity_ids[0]), "idpEntityIds": entity_ids, "source": source.name(), "from": from, "idp": idp, "idps": idps, "everyIdp": every_idp,
        "discoveryUrl": p.discovery_service(), "discoveryResponseUrl": several.then(|| a.sso.discovery_response_url(&p.id)),
        "audience": p.audience(), "jitRole": p.jit_role.map(Role::as_str),
        "groupsAttribute": attributes.groups, "requiredGroups": required_groups,
        "roleMappings": a.app.as_ref().map(|app| app.db.saml_role_mappings_of(&p.id).len()),
        "idpInitiated": idp_initiated.as_str(), "subject": attributes.subject.as_str(),
        "authnContext": authn_context.as_ref().map(|c| json!({ "required": c.accepted, "methodsAttribute": attributes.authn_methods, "requested": c.request })),
        "forceAuthn": freshness.force_authn, "maxAuthnAgeSeconds": freshness.max_authn_age_ms.map(|ms| ms / 1000), "idpSessionLimit": freshness.idp_session_limit,
        "certificateWarnings": a.app.as_ref().map_or_else(Vec::new, |app| saml_expiry::warnings(app, p, now)),
    });
    out["assurance"] = json!(attributes.assurance.as_ref().map(|attribute| json!({ "required": assurance, "attribute": attribute })));
    out["about"] = about_view(about, *response_binding);
    out
}

/// How our metadata describes SuperBot to a federation (ADR 0323), and what each entity
/// category a registrar can add still needs.
fn about_view(about: &About, response: ResponseBinding) -> Value {
    let posts = response == ResponseBinding::Post;
    let categories: Vec<Value> = saml_registration::CATEGORIES.iter().map(|(uri, name)| json!({ "category": uri, "name": name, "missing": about.missing(uri, posts) })).collect();
    let contacts: Vec<Value> = about.contacts.iter().map(|c| json!({ "type": c.kind.as_str(), "name": c.name, "email": c.email })).collect();
    let requested: Vec<Value> = match about.display_name {
        Some(_) => about.requested.iter().map(|r| json!({ "name": r.name, "friendlyName": r.friendly, "required": r.required })).collect(),
        None => vec![],
    };
    json!({
        "displayName": about.display_name, "description": about.description, "informationUrl": about.information_url, "privacyUrl": about.privacy_url,
        "organization": about.organization.as_ref().map(|o| json!({ "name": o.name, "url": o.url })),
        "contacts": contacts, "sirtfi": about.sirtfi.as_str(), "requestedAttributes": requested, "categories": categories,
    })
}

/// `GET /api/sso/{id}/saml`: what to enter at the IdP, and the IdP metadata in use.
pub async fn saml_status(Extension(a): Extension<Arc<Auth>>, Path(id): Path<String>) -> Res {
    let p = saml_provider(&a, &id)?;
    p.every_idp_read(a.sso.refresh_gap).await;
    if matches!(&p.kind, Kind::SamlSp { source, .. } if source.fetched()) {
        for entity in p.idps() {
            if let Err(e) = idp_metadata(&a, p, entity).await {
                crate::obs::log::log_warn!("SSO {id}: IdP {entity} metadata: {e}");
            }
        }
    }
    Ok(Json(saml_view(&a, p)))
}

/// `PUT /api/sso/{id}/saml/idp-metadata {xml}`: imports the IdP's metadata (botctl), when
/// it isn't set in `.env`. Checked before it's kept: it must be for `IDP_ENTITY_ID`.
pub async fn saml_import(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(by): Extension<Who>, Path(id): Path<String>, Json(v): Json<Value>) -> Res {
    let p = saml_provider(&a, &id)?;
    let Kind::SamlSp { entity_ids, source, sign_requests, request_binding, response_binding, metadata_trust, .. } = &p.kind else {
        return Err(bad("not a native SAML provider"));
    };
    if let Some(var) = source.setting() {
        return Err(ApiError(StatusCode::CONFLICT, format!("SSO_{}_{var} sets this provider's IdP metadata. Change it there, or remove it to import here.", id.to_ascii_uppercase())));
    }
    let entity_id = &entity_ids[0];
    let xml = v["xml"].as_str().unwrap_or("");
    let m = match saml_sp::load_idp_metadata(xml, entity_id, *sign_requests, *request_binding, *response_binding, metadata_trust.as_ref(), db::now()) {
        Ok(m) => m,
        Err(e) => {
            if e.untrusted() {
                app.db.record(&by.event("sso.saml_metadata_refused").target("sso_provider", &p.id).outcome(Outcome::Failure).details(json!({
                    "provider": p.id, "source": "botctl", "reason": e.reason, "error": crate::audit::clip(&e.message, 256), "kept": p.idp_loaded().is_some(),
                })));
            }
            return Err(bad(format!("That IdP metadata can't be used: {e}.")));
        }
    };
    let certs: Vec<&str> = m.certs.iter().map(|c| c.sha256.as_str()).collect();
    let details = json!({ "provider": p.id, "entityId": m.entity_id, "ssoUrl": m.sso_url, "ssoBinding": m.sso_binding.as_str(), "sloBinding": m.slo.as_ref().map(|s| s.binding.as_str()), "certificates": certs });
    app.db.set_setting(&format!("{SAML_METADATA_SETTING}{id}"), xml);
    p.set_idp(m);
    app.db.record(&by.event("sso.saml_metadata_imported").target("sso_provider", &p.id).details(details));
    Ok(Json(saml_view(&a, p)))
}

/// A step in rolling over one of botd's own SP keys (ADR 0181), then the provider as
/// `GET /api/sso/{id}/saml` shows it. `use` is `signing` or `encryption`.
fn saml_key_change(app: &AppState, a: &Auth, by: &Who, id: &str, u: &str, c: saml_keys::Change) -> Res {
    let p = saml_provider(a, id)?;
    let u = match u {
        "signing" => KeyUse::Signing,
        "encryption" => KeyUse::Encryption,
        _ => return Err(bad("the key must be signing or encryption")),
    };
    saml_keys::change(app, p, u, c, by)?;
    Ok(Json(saml_view(a, p)))
}

/// `POST /api/sso/{id}/saml/keys/{use}/next`: makes a next key, published beside the one in use.
pub async fn saml_key_next(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(by): Extension<Who>, Path((id, u)): Path<(String, String)>) -> Res {
    saml_key_change(&app, &a, &by, &id, &u, saml_keys::Change::Next)
}

/// `POST /api/sso/{id}/saml/keys/{use}/promote`: puts the next key in use.
pub async fn saml_key_promote(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(by): Extension<Who>, Path((id, u)): Path<(String, String)>) -> Res {
    saml_key_change(&app, &a, &by, &id, &u, saml_keys::Change::Promote)
}

/// `DELETE /api/sso/{id}/saml/keys/{use}/next`: drops a next key that wasn't promoted.
pub async fn saml_key_cancel(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(by): Extension<Who>, Path((id, u)): Path<(String, String)>) -> Res {
    saml_key_change(&app, &a, &by, &id, &u, saml_keys::Change::Cancel)
}

/// `DELETE /api/sso/{id}/saml/keys/{use}/previous`: retires the encryption key a promotion replaced.
pub async fn saml_key_retire(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(by): Extension<Who>, Path((id, u)): Path<(String, String)>) -> Res {
    saml_key_change(&app, &a, &by, &id, &u, saml_keys::Change::Retire)
}

/// The user an identity belongs to: linked by an admin or by themselves, made now (just in
/// time), or signed up under ACCOUNT_SIGNUP (ADR 0353). Err is (audit reason, page error code).
fn resolve(a: &Auth, app: &AppState, source: &Source, p: &Provider, c: &Claims) -> Result<User, (&'static str, &'static str)> {
    let found = match app.db.identity(&c.issuer, &c.subject) {
        Some(f) => f,
        None => {
            let Some(role) = p.jit_role else { return sign_up(a, app, source, p, c) };
            let email = c.email.as_deref().map(str::trim).filter(|e| users::valid_email(e));
            let name = c.name.clone().or_else(|| email.map(String::from)).unwrap_or_else(|| format!("{} user", p.label));
            let new = NewIdentity { provider: &p.id, issuer: &c.issuer, subject: &c.subject, tenant: c.tenant.as_deref(), email, created_by: Some("sso") };
            match app.db.create_sso_user(email, &name, role, &new) {
                Ok(u) => {
                    let mut d = json!({ "email": u.email, "name": u.name, "role": role, "provider": p.id, "reason": "just-in-time sign-up" });
                    claim_details(&mut d, c);
                    app.db.record(&Event::new(Actor::system("sso"), "user.created").target("user", &u.id).details(d));
                }
                // Never merged by email: an admin links the identity to the existing user.
                Err(JitError::EmailTaken) => return Err(("email_taken", "sso_email_taken")),
                Err(JitError::IdentityTaken) => {}
                Err(JitError::NoSeat) => {
                    crate::license::refuse_seat(app, &crate::audit::Who::system("sso"), "sso", None, email);
                    return Err(("no_seat", "sso_no_seat"));
                }
                Err(JitError::Database) => return Err(("database", "sso_failed")),
            }
            app.db.identity(&c.issuer, &c.subject).ok_or(("database", "sso_failed"))?
        }
    };
    let (identity, user) = found;
    if !user.active() {
        if app.db.password_account(&user.id).pending {
            return Err(("account_pending", "sso_signup_pending"));
        }
        return Err(("user_disabled", "sso_not_allowed"));
    }
    app.db.touch_identity(&identity.id, c.email.as_deref(), db::now());
    Ok(user)
}

/// An identity nobody has, at a provider without just-in-time sign-up: a new account when
/// ACCOUNT_SIGNUP lets one be made (ADR 0353). The provider's email is a verified one or
/// none (Entra's only with `xms_edov`), and never merges into an account that has it.
fn sign_up(a: &Auth, app: &AppState, source: &Source, p: &Provider, c: &Claims) -> Result<User, (&'static str, &'static str)> {
    use crate::passwords::Signup;
    let acc = &a.accounts;
    if acc.signup == Signup::Off {
        return Err(("not_linked", "sso_not_linked"));
    }
    let email = c.email.as_deref().map(|e| e.trim().to_ascii_lowercase()).filter(|e| users::valid_email(e));
    if acc.signup == Signup::Domains {
        let domain = email.as_deref().and_then(|e| e.rsplit_once('@')).map(|(_, d)| d);
        // A Hide My Email address is Apple's, not the person's organisation's.
        if !domain.is_some_and(|d| d != "privaterelay.appleid.com" && acc.domains.iter().any(|x| x == d)) {
            return Err(("signup_domain", "sso_wrong_account"));
        }
    }
    if email.as_deref().is_some_and(|e| app.db.find_user_any(e).is_some()) {
        return Err(("email_taken", "sso_email_in_use"));
    }
    if acc.per_ip.hit(source.ip.as_deref().unwrap_or(""), db::now()).is_some() {
        return Err(("signup_rate_limited", "sso_too_many"));
    }
    let name = c.name.clone().or_else(|| email.clone()).unwrap_or_else(|| format!("{} user", p.label));
    let new = NewIdentity { provider: &p.id, issuer: &c.issuer, subject: &c.subject, tenant: c.tenant.as_deref(), email: email.as_deref(), created_by: Some("signup") };
    let wait = acc.signup == Signup::Approval;
    let made = match app.db.create_sso_signup(email.as_deref(), &name, acc.role, &new, wait) {
        // No seat free: an admin decides, as with approval.
        Err(JitError::NoSeat) => app.db.create_sso_signup(email.as_deref(), &name, acc.role, &new, true),
        r => r,
    };
    let user = match made {
        Ok(u) => u,
        Err(JitError::EmailTaken) => return Err(("email_taken", "sso_email_in_use")),
        Err(JitError::IdentityTaken) => return app.db.identity(&c.issuer, &c.subject).map(|(_, u)| u).filter(User::active).ok_or(("user_disabled", "sso_not_allowed")),
        Err(_) => return Err(("database", "sso_failed")),
    };
    let pending = app.db.password_account(&user.id).pending;
    let mut d = json!({ "email": user.email, "name": user.name, "role": user.role, "method": "sso", "provider": p.id, "policy": acc.signup.as_str(), "pending": pending });
    claim_details(&mut d, c);
    let who = Who { actor: users::actor(a, &user, None, "sso"), source: source.clone() };
    app.db.record(&who.event("user.signed_up").target("user", &user.id).details(d));
    if pending {
        crate::passwords::tell_admins(a, &user);
        return Err(("signup_pending", "sso_signup_pending"));
    }
    Ok(user)
}

/// Whether this browser's session cookie is a live session of `user_id`.
fn browser_is(a: &Auth, headers: &HeaderMap, user_id: &str, at: i64) -> bool {
    let (Some(app), Some(token)) = (a.app.as_ref(), users::cookie_token(headers)) else { return false };
    app.db.live_session(&users::hash(&token), at, a.sessions.idle_ms, a.sessions.max_ms).is_some_and(|(_, u)| u.id == user_id)
}

/// A link ticket's sign-in: adds the identity to the account that asked for the ticket, then
/// signs in as it. Someone else's identity is refused (`sso_identity_taken`), and so is a
/// ticket made before the account's password last changed.
fn link_own(a: &Auth, app: &AppState, source: &Source, p: &Provider, user_id: &str, started: i64, c: &Claims) -> Result<User, (&'static str, &'static str)> {
    let user = app.db.user(user_id).filter(|u| u.active() && !u.service).ok_or(("user_disabled", "sso_not_allowed"))?;
    if app.db.password_account(&user.id).set_at.is_some_and(|t| t > started) {
        return Err(("link_stale", "sso_expired"));
    }
    match app.db.identity(&c.issuer, &c.subject) {
        Some((_, owner)) if owner.id == user.id => return Ok(user),
        Some(_) => return Err(("identity_taken", "sso_identity_taken")),
        None => {}
    }
    let email = c.email.as_deref().map(str::trim).filter(|e| users::valid_email(e));
    let new = NewIdentity { provider: &p.id, issuer: &c.issuer, subject: &c.subject, tenant: c.tenant.as_deref(), email, created_by: Some(&user.id) };
    let identity = app.db.link_identity(&user.id, &new).map_err(|_| ("identity_taken", "sso_identity_taken"))?;
    let mut d = json!({ "provider": p.id, "self": true, "identity": identity.id });
    claim_details(&mut d, c);
    let who = Who { actor: users::actor(a, &user, None, "sso"), source: source.clone() };
    app.db.record(&who.event("user.identity_linked").target("user", &user.id).details(d));
    if let Some(to) = &user.email {
        let body = format!("{} was added as a way to sign in to your SuperBot account. If it wasn't you, sign in and remove it in Settings → Sign-in methods, and change your password.\n", p.label);
        crate::passwords::mail(a, to, "A sign-in method was added to your SuperBot account", body);
    }
    Ok(user)
}

/// `GET /api/me/identities`: your linked sign-in methods, and the providers you could link.
pub async fn my_identities(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(c): Extension<users::Caller>) -> Res {
    let u = c.user.as_ref().filter(|u| !u.service).ok_or_else(|| ApiError(StatusCode::FORBIDDEN, "Only people have sign-in methods.".into()))?;
    let mine: Vec<Value> = app
        .db
        .identities(&u.id)
        .iter()
        .map(|i| json!({ "id": i.id, "provider": i.provider, "label": a.sso.provider(&i.provider).map(|p| p.label.clone()), "email": i.email, "createdAt": i.created_at, "lastLoginAt": i.last_login_at, "working": a.sso.provider(&i.provider).is_some_and(|p| crate::signin_admin::offered(&a, p)) }))
        .collect();
    let linkable: Vec<Value> = a.sso.providers.iter().filter(|p| crate::signin_admin::offered(&a, p) && !p.saml_sp()).map(|p| json!({ "id": p.id, "label": p.label, "type": p.type_name() })).collect();
    // The owner's AUTH_PASSWORD signs in too, while break-glass is on, so their last identity may go.
    let break_glass = u.id == users::OPERATOR && a.break_glass && !a.password.is_empty();
    Ok(Json(json!({ "identities": mine, "providers": linkable, "password": crate::passwords::summary(&app, &u.id)["set"], "breakGlass": break_glass })))
}

/// `POST /api/me/identities/link {provider}`: a one-time ticket to pass as `link` to
/// `/api/auth/sso/{provider}/start`. Needs a sign-in from the last 10 minutes, so a stolen
/// idle session can't add an attacker's identity.
pub async fn link_ticket(Extension(a): Extension<Arc<Auth>>, Extension(c): Extension<users::Caller>, Extension(by): Extension<Who>, Json(v): Json<Value>) -> Result<Response, ApiError> {
    let u = c.user.as_ref().filter(|u| !u.service && c.service.is_none()).ok_or_else(|| ApiError(StatusCode::FORBIDDEN, "Only people have sign-in methods.".into()))?;
    let at = db::now();
    let fresh = c.method == "password" || c.session.as_ref().is_some_and(|s| at - s.created_at <= LINK_TTL_MS);
    if !fresh {
        let body = json!({ "error": "Sign in again, then link it within 10 minutes.", "code": "reauth_required" });
        return Ok((StatusCode::FORBIDDEN, Json(body)).into_response());
    }
    let id = v["provider"].as_str().unwrap_or("");
    let p = a.sso.provider(id).filter(|p| crate::signin_admin::offered(&a, p) && !p.saml_sp()).ok_or_else(|| not_found("Provider"))?;
    let ticket = a.sso.new_link(&u.id, &p.id, at);
    if let Some(app) = &a.app {
        app.db.record(&by.event("user.identity_link_started").target("user", &u.id).details(json!({ "provider": p.id })));
    }
    Ok(Json(json!({ "ticket": ticket, "provider": p.id, "expiresAt": at + LINK_TTL_MS })).into_response())
}

/// `DELETE /api/me/identities/{id}`: removes one of your sign-in methods, never your last
/// working way in: a password, or an identity at a provider this server offers now.
pub async fn unlink_own(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(c): Extension<users::Caller>, Extension(by): Extension<Who>, Path(id): Path<String>) -> Res {
    let u = c.user.as_ref().filter(|u| !u.service && c.service.is_none()).ok_or_else(|| ApiError(StatusCode::FORBIDDEN, "Only people have sign-in methods.".into()))?;
    let password = app.db.password_account(&u.id).hash.is_some() && a.accounts.email_signin;
    let break_glass = u.id == users::OPERATOR && a.break_glass && !a.password.is_empty();
    let working: Vec<&str> = a.sso.providers.iter().filter(|p| crate::signin_admin::offered(&a, p)).map(|p| p.id.as_str()).collect();
    let gone = app.db.unlink_identity_if(&u.id, &id, |rest| password || break_glass || rest.iter().any(|i| working.contains(&i.provider.as_str()))).map_err(|e| match e {
        db::Unlink::NotFound => not_found("Sign-in method"),
        db::Unlink::Last => ApiError(StatusCode::CONFLICT, "This is your only way to sign in. Add a password or another method first.".into()),
    })?;
    app.db.record(&by.event("user.identity_unlinked").target("user", &u.id).details(json!({ "provider": gone.provider, "identity": gone.id, "self": true })));
    saml_roles::unlinked(&app, &a, &by, &u.id, &gone.provider).await;
    Ok(Json(json!({ "ok": true })))
}

/// `POST /api/auth/login {sso, verifier}`: the client app trades its one-time code
/// and PKCE verifier for a session.
pub fn redeem(a: &Auth, source: Source, code: &str, verifier: &str, cookie: bool, label: Option<&str>) -> Response {
    match redeem_bound(a, source, code, verifier, None, cookie, label) {
        Ok((user, s, token)) => users::session_response(a, &user, &s, &token),
        Err(res) => res,
    }
}

/// Trades a one-time code and its PKCE verifier for a new session, once. `bound` is what a
/// Window Client's exchange names (ADR 0367): its client type, redirect and state, which
/// must be the code's own. Without it, only a code for no Window Client is taken.
fn redeem_bound(a: &Auth, source: Source, code: &str, verifier: &str, bound: Option<&exchange::Bound>, cookie: bool, label: Option<&str>) -> Result<(User, db::Session, String), Response> {
    let Some(app) = a.app.as_ref() else { return Err(StatusCode::SERVICE_UNAVAILABLE.into_response()) };
    let (ip, at) = (source.ip.clone().unwrap_or_default(), db::now());
    if let Some(retry) = a.limiter.blocked(&ip, at) {
        return Err(users::too_many(retry));
    }
    // Held until the session exists: revoking a user's sessions drops their codes first, so
    // it can't fall between taking the code and making its session.
    let mut handoffs = a.sso.handoffs.lock().unwrap_or_else(|e| e.into_inner());
    // Taken out first, so a wrong verifier, client, redirect or state spends the code too.
    let h = handoffs.remove(&hash(code));
    handoffs.retain(|_, h| h.expires > at);
    // A code outliving the IdP's session limit (ADR 0225) makes no session.
    let h = h.filter(|h| {
        h.expires > at && h.lifetime.ends.is_none_or(|e| e > at) && crate::same(s256(verifier).as_bytes(), h.challenge.as_bytes()) && exchange::Bound::matches(bound, h)
    });
    // Looked up again: an admin may have unlinked the identity or disabled the user since.
    let mut link_refused = None;
    let found = h.and_then(|h| {
        if crate::signin_admin::hidden(a, &h.provider) {
            return None;
        }
        if let Some(started) = h.link {
            let p = a.sso.provider(&h.provider)?;
            return match link_own(a, app, &source, p, &h.user_id, started, &h.claims) {
                Ok(user) => Some((user, h)),
                Err((reason, code)) => {
                    failed(a, &source, &h.provider, reason, Some(&h.claims), json!({}));
                    link_refused = Some(code);
                    None
                }
            };
        }
        let (_, user) = app.db.identity(&h.claims.issuer, &h.claims.subject)?;
        (user.id == h.user_id && user.active()).then_some((user, h))
    });
    let Some((user, h)) = found else {
        drop(handoffs);
        // Trying again can't fix these, so they say what's wrong.
        let refused = match link_refused {
            Some(code @ "sso_identity_taken") => Some((StatusCode::CONFLICT, code, "That sign-in already belongs to another SuperBot account. Sign in with it to use that account, or remove it there first.")),
            Some(code @ "sso_not_allowed") => Some((StatusCode::FORBIDDEN, code, "Your SuperBot account is disabled.")),
            _ => None,
        };
        if let Some((status, code, msg)) = refused {
            return Err((status, Json(json!({ "error": msg, "code": code }))).into_response());
        }
        a.limiter.fail(&ip, at);
        a.login_failed(&source, "sso", Some("bad_handoff"));
        return Err(ApiError(StatusCode::UNAUTHORIZED, "That sign-in expired or was already used. Try again.".into()).into_response());
    };
    let label = label.or(h.label.as_deref());
    let (s, token) = users::start_session_ending(a, &user, "sso", Some((&h.provider, &h.claims.key())), None, cookie, label, &source, h.lifetime.ends);
    if let Some(l) = &h.saml {
        app.db.add_saml_session(&s.id, l);
    }
    drop(handoffs);
    signed_in(a, &user, &s, &h.provider, &h.claims, &h.lifetime, &source);
    Ok((user, s, token))
}

// Admin: linking identities

fn identity_view(i: &Identity) -> Value {
    json!(i)
}

/// `GET /api/users/{key}/identities`
pub async fn list_identities(State(app): State<AppState>, Path(key): Path<String>) -> Res {
    let u = users::need_user_key(&app, &key)?;
    Ok(Json(json!(app.db.identities(&u.id).iter().map(identity_view).collect::<Vec<_>>())))
}

/// `POST /api/users/{key}/identities {provider, subject, tenant?}`. For Entra the
/// subject is the user's object id and the tenant defaults to the provider's own; for
/// GitHub the numeric user id; for Google, Apple, and generic OIDC the subject claim
/// (`sub` unless mapped); for SAML the IdP's NameID for the person, stored under its entity ID.
pub async fn link_identity(
    State(app): State<AppState>,
    Extension(a): Extension<Arc<Auth>>,
    Extension(by): Extension<Who>,
    Path(key): Path<String>,
    Json(v): Json<Value>,
) -> Res<(StatusCode, Json<Value>)> {
    let u = users::need_user_key(&app, &key)?;
    let pid = v["provider"].as_str().unwrap_or("");
    let p = a.sso.provider(pid).ok_or_else(|| {
        let known: Vec<&str> = a.sso.providers.iter().map(|p| p.id.as_str()).collect();
        bad(if known.is_empty() { "SSO is off: set SSO_PROVIDERS".to_string() } else { format!("provider must be one of: {}", known.join(", ")) })
    })?;
    let subject = p.subject(v["subject"].as_str().unwrap_or("")).map_err(bad)?;
    p.every_idp_read(a.sso.refresh_gap).await;
    let tenant = v["tenant"].as_str().filter(|t| !t.trim().is_empty());
    let (issuer, tenant) = match v["idp"].as_str().filter(|i| !i.trim().is_empty()) {
        Some(_) if tenant.is_some() => return Err(bad("Give a tenant or an idp, not both")),
        Some(idp) => (p.issuer_at(idp).map_err(bad)?, None),
        None => p.issuer_for(tenant).map_err(bad)?,
    };
    let new = NewIdentity { provider: &p.id, issuer: &issuer, subject: &subject, tenant: tenant.as_deref(), email: None, created_by: by.actor.id.as_deref() };
    let i = app.db.link_identity(&u.id, &new).map_err(|e| ApiError(StatusCode::CONFLICT, e))?;
    app.db.record(&by.event("user.identity_linked").target("user", &u.id).details(json!({ "identity": i.id, "provider": i.provider, "issuer": i.issuer, "subject": i.subject, "tenant": i.tenant })));
    Ok((StatusCode::CREATED, Json(identity_view(&i))))
}

/// `DELETE /api/users/{key}/identities/{id}`. The user's sessions stay; revoke them
/// separately. A role a SAML group gave them through that provider goes (ADR 0160).
pub async fn unlink_identity(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(by): Extension<Who>, Path((key, id)): Path<(String, String)>) -> Res {
    let u = users::need_user_key(&app, &key)?;
    let i = app.db.unlink_identity(&u.id, &id).ok_or_else(|| not_found("Identity"))?;
    app.db.record(&by.event("user.identity_unlinked").target("user", &u.id).details(json!({ "identity": i.id, "provider": i.provider, "issuer": i.issuer, "subject": i.subject })));
    saml_roles::unlinked(&app, &a, &by, &u.id, &i.provider).await;
    Ok(Json(json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T1: &str = "11111111-1111-1111-1111-111111111111";

    fn parse(vars: &[(&str, &str)]) -> Result<Sso, String> {
        let m: HashMap<String, String> = vars.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Sso::from_vars(&|k| m.get(k).cloned())
    }

    fn entra(extra: &[(&'static str, &'static str)]) -> Result<Sso, String> {
        let mut v = vec![("SSO_PROVIDERS", "entra"), ("SSO_PUBLIC_URL", "https://bot.example.com/"), ("SSO_ENTRA_CLIENT_ID", "c1"), ("SSO_ENTRA_TENANT", T1)];
        for (k, val) in extra {
            v.retain(|(old, _)| old != k);
            v.push((k, val));
        }
        parse(&v)
    }

    #[test]
    fn off_without_providers() {
        assert!(parse(&[]).unwrap().providers.is_empty());
        assert!(parse(&[("SSO_PROVIDERS", " ")]).unwrap().providers.is_empty());
    }

    #[test]
    fn providers_turn_on_by_their_own_settings_without_sso_providers() {
        let s = parse(&[
            ("PUBLIC_URL", "https://bot.example.com"),
            ("SSO_GOOGLE_CLIENT_ID", "g1"),
            ("SSO_GITHUB_CLIENT_ID", "gh1"),
            ("SSO_ENTRA_CLIENT_ID", "e1"),
            ("SSO_ENTRA_TENANT", T1),
        ])
        .unwrap();
        let ids: Vec<&str> = s.providers.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["entra", "google", "github"]);
        assert_eq!(s.redirect_uri("google"), "https://bot.example.com/api/auth/sso/google/callback");
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        // SSO_PUBLIC_URL wins over PUBLIC_URL.
        let s = parse(&[("PUBLIC_URL", "https://a.example.com"), ("SSO_PUBLIC_URL", "https://b.example.com"), ("SSO_GOOGLE_CLIENT_ID", "g1")]).unwrap();
        assert_eq!(s.public_url, "https://b.example.com");
    }

    #[test]
    fn a_provider_set_up_partly_stays_off_without_stopping_botd() {
        // Apple without its team, key id and key; a secret without a client id.
        let s = parse(&[("PUBLIC_URL", "https://bot.example.com"), ("SSO_APPLE_CLIENT_ID", "com.example.web"), ("SSO_GOOGLE_CLIENT_SECRET", "x"), ("SSO_GITHUB_CLIENT_ID", "gh1")]).unwrap();
        assert_eq!(s.providers.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), ["github"]);
        assert!(s.warnings.iter().any(|w| w.starts_with("apple stays off: SSO_APPLE_")), "{:?}", s.warnings);
        assert!(s.warnings.iter().any(|w| w == "google stays off: SSO_GOOGLE_CLIENT_SECRET is set but SSO_GOOGLE_CLIENT_ID isn't"), "{:?}", s.warnings);
        // No address to come back to: all off, with why.
        let s = parse(&[("SSO_GOOGLE_CLIENT_ID", "g1")]).unwrap();
        assert!(s.providers.is_empty());
        assert!(s.warnings[0].starts_with("google stay off: SSO_PUBLIC_URL is required (or set PUBLIC_URL)"), "{:?}", s.warnings);
        let s = parse(&[("PUBLIC_URL", "https://bot.example.com/sub"), ("SSO_GOOGLE_CLIENT_ID", "g1")]).unwrap();
        assert!(s.providers.is_empty() && s.warnings.len() == 1);
        // A bad app redirect: all off, not a stopped server.
        let s = parse(&[("PUBLIC_URL", "https://bot.example.com"), ("SSO_GOOGLE_CLIENT_ID", "g1"), ("SSO_APP_REDIRECTS", "http://app.example/auth")]).unwrap();
        assert!(s.providers.is_empty() && s.public_url().is_none(), "{:?}", s.warnings);
        assert!(s.warnings[0].starts_with("google stay off: SSO_APP_REDIRECTS"), "{:?}", s.warnings);
        assert!(parse(&[("SSO_PROVIDERS", "google"), ("PUBLIC_URL", "https://bot.example.com"), ("SSO_GOOGLE_CLIENT_ID", "g1"), ("SSO_APP_REDIRECTS", "http://app.example/auth")]).is_err());
        // Listed in SSO_PROVIDERS, the same mistakes still stop botd.
        assert!(parse(&[("SSO_PROVIDERS", "apple"), ("PUBLIC_URL", "https://bot.example.com"), ("SSO_APPLE_CLIENT_ID", "com.example.web")]).is_err());
        assert!(parse(&[("SSO_PROVIDERS", "google"), ("SSO_GOOGLE_CLIENT_ID", "g1")]).err().is_some_and(|e| e.starts_with("SSO_PUBLIC_URL is required with SSO_PROVIDERS")));
    }

    #[test]
    fn reads_an_entra_provider_with_safe_defaults() {
        let s = entra(&[]).unwrap();
        let p = s.provider("entra").unwrap();
        assert_eq!((p.label.as_str(), p.type_name(), p.jit_role, p.scopes.as_str()), ("Microsoft", "entra", None, "openid profile email"));
        assert_eq!((s.public_url.as_str(), s.public_host.as_str()), ("https://bot.example.com", "bot.example.com"));
        assert_eq!(s.app_redirects, ["superbot://auth", "https://bot.example.com/app/auth"]);
        assert_eq!(s.redirect_uri("entra"), "https://bot.example.com/api/auth/sso/entra/callback");
        assert_eq!(entra(&[("SSO_ENTRA_JIT_ROLE", "member")]).unwrap().providers[0].jit_role, Some(Role::Member));
        let multi = entra(&[("SSO_ENTRA_TENANT", "organizations"), ("SSO_ENTRA_ALLOWED_TENANTS", "22222222-2222-2222-2222-222222222222")]).unwrap();
        assert!(matches!(&multi.providers[0].kind, Kind::Entra { tenant, allowed, .. } if tenant == "organizations" && allowed.len() == 1));
        // Without just in time, any tenant and personal accounts: ACCOUNT_SIGNUP decides (ADR 0353).
        for t in ["common", "organizations", "consumers"] {
            let s = entra(&[("SSO_ENTRA_TENANT", t)]).unwrap();
            assert!(matches!(&s.providers[0].kind, Kind::Entra { tenant, allowed, .. } if tenant == t && allowed.is_empty()), "{t}");
        }
        let v = [("SSO_PROVIDERS", "entra"), ("SSO_PUBLIC_URL", "https://bot.example.com/"), ("SSO_ENTRA_CLIENT_ID", "c1")];
        assert!(matches!(&parse(&v).unwrap().providers[0].kind, Kind::Entra { tenant, .. } if tenant == "common"));
        assert!(parse(&[v[0], v[1], v[2], ("SSO_ENTRA_JIT_ROLE", "member")]).is_err(), "just in time still needs a tenant");
    }

    #[test]
    fn admins_link_identities_from_the_tenants_sign_in_takes() {
        const T2: &str = "22222222-2222-2222-2222-222222222222";
        let issuer = |t: &str| format!("{ENTRA_AUTHORITY}/{t}/v2.0");
        let p = |vars: &[(&'static str, &'static str)]| entra(vars).unwrap().providers[0].clone();
        let one = p(&[("SSO_ENTRA_TENANT", T1)]);
        assert_eq!(one.issuer_for(None).unwrap(), (issuer(T1), Some(T1.into())));
        assert!(one.issuer_for(Some(T2)).is_err());
        let any = p(&[("SSO_ENTRA_TENANT", "common")]);
        assert!(any.issuer_for(None).unwrap_err().contains("--tenant"));
        assert_eq!(any.issuer_for(Some(T2)).unwrap(), (issuer(T2), Some(T2.into())), "common, no allow-list: any tenant");
        assert!(any.issuer_for(Some(CONSUMERS_TENANT)).is_ok(), "personal accounts too");
        let orgs = p(&[("SSO_ENTRA_TENANT", "organizations")]);
        assert!(orgs.issuer_for(Some(T2)).is_ok());
        assert!(orgs.issuer_for(Some(CONSUMERS_TENANT)).is_err(), "organizations: not personal accounts");
        let listed = p(&[("SSO_ENTRA_TENANT", "organizations"), ("SSO_ENTRA_ALLOWED_TENANTS", T2)]);
        assert!(listed.issuer_for(Some(T2)).is_ok() && listed.issuer_for(Some(T1)).is_err());
        let personal = p(&[("SSO_ENTRA_TENANT", "consumers")]);
        assert_eq!(personal.issuer_for(None).unwrap(), (issuer(CONSUMERS_TENANT), Some(CONSUMERS_TENANT.into())));
        assert!(personal.issuer_for(Some(T2)).is_err());
    }

    #[test]
    fn refuses_unsafe_or_unclear_settings() {
        for (vars, why) in [
            (vec![("SSO_ENTRA_TENANT", "common"), ("SSO_ENTRA_JIT_ROLE", "member")], "common without an allow-list, just in time"),
            (vec![("SSO_ENTRA_TENANT", "organizations"), ("SSO_ENTRA_JIT_ROLE", "member")], "organizations without an allow-list, just in time"),
            (vec![("SSO_ENTRA_TENANT", "consumers"), ("SSO_ENTRA_JIT_ROLE", "member")], "personal accounts, just in time"),
            (vec![("SSO_ENTRA_TENANT", "consumers"), ("SSO_ENTRA_ALLOWED_TENANTS", "22222222-2222-2222-2222-222222222222")], "allow-list with personal accounts"),
            (vec![("SSO_ENTRA_TENANT", "contoso.onmicrosoft.com")], "a domain, not the tenant id"),
            (vec![("SSO_ENTRA_ALLOWED_TENANTS", "22222222-2222-2222-2222-222222222222")], "allow-list with a single tenant"),
            (vec![("SSO_ENTRA_TENANT", "common"), ("SSO_ENTRA_ALLOWED_TENANTS", "contoso")], "allow-list of non-ids"),
            (vec![("SSO_ENTRA_CLIENT_ID", "")], "no client id"),
            (vec![("SSO_ENTRA_JIT_ROLE", "root")], "unknown role"),
            (vec![("SSO_ENTRA_SCOPES", "profile")], "no openid scope"),
            (vec![("SSO_ENTRA_AUTHORITY", "http://login.example")], "plain http authority"),
            (vec![("SSO_PUBLIC_URL", "")], "no public URL"),
            (vec![("SSO_PUBLIC_URL", "http://bot.example.com")], "plain http public URL"),
            (vec![("SSO_PUBLIC_URL", "https://bot.example.com/superbot")], "public URL with a path"),
            (vec![("SSO_APP_REDIRECTS", "javascript://x")], "script redirect"),
            (vec![("SSO_APP_REDIRECTS", "superbot://auth?x=1")], "redirect with a query"),
            (vec![("SSO_APP_REDIRECTS", "http://app.example/auth")], "plain http redirect"),
            (vec![("SSO_PROVIDERS", "entra,entra")], "listed twice"),
            (vec![("SSO_PROVIDERS", "my-idp")], "bad id"),
            (vec![("SSO_PROVIDERS", "acme")], "unknown type"),
        ] {
            assert!(entra(&vars).is_err(), "{why}");
        }
    }

    #[test]
    fn reads_a_generic_oidc_provider() {
        let s = parse(&[
            ("SSO_PROVIDERS", "acme"),
            ("SSO_PUBLIC_URL", "http://127.0.0.1:3000"),
            ("SSO_ACME_TYPE", "oidc"),
            ("SSO_ACME_ISSUER", "https://idp.example"),
            ("SSO_ACME_CLIENT_ID", "c1"),
            ("SSO_APP_REDIRECTS", "superbot://auth, http://localhost:8081/auth"),
        ])
        .unwrap();
        assert_eq!((s.providers[0].label.as_str(), s.providers[0].type_name(), s.public_host.as_str()), ("acme", "oidc", "127.0.0.1:3000"));
        assert_eq!(s.app_redirects.len(), 2);
        assert_eq!(s.providers[0].env_var(), "SSO_ACME_CLIENT_SECRET");
    }

    fn google(extra: &[(&'static str, &'static str)]) -> Result<Sso, String> {
        let mut v = vec![("SSO_PROVIDERS", "google"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_GOOGLE_CLIENT_ID", "c1.apps.googleusercontent.com")];
        for (k, val) in extra {
            v.retain(|(old, _)| old != k);
            v.push((k, val));
        }
        parse(&v)
    }

    #[test]
    fn reads_a_google_provider_with_safe_defaults() {
        let s = google(&[]).unwrap();
        let p = s.provider("google").unwrap();
        assert_eq!((p.label.as_str(), p.type_name(), p.jit_role, p.scopes.as_str()), ("Google", "google", None, "openid profile email"));
        assert!(matches!(&p.kind, Kind::Google { issuer, hosted_domains } if issuer == GOOGLE_ISSUER && hosted_domains.is_empty()));
        assert_eq!(p.issuer_for(None).unwrap(), (GOOGLE_ISSUER.to_string(), None));
        assert!(p.issuer_for(Some(T1)).is_err(), "tenant is Entra's");
        let ws = google(&[("SSO_GOOGLE_HOSTED_DOMAINS", "Example.com, example.org"), ("SSO_GOOGLE_JIT_ROLE", "readonly")]).unwrap();
        assert!(matches!(&ws.providers[0].kind, Kind::Google { hosted_domains, .. } if hosted_domains == &["example.com", "example.org"]));
        assert_eq!(ws.providers[0].jit_role, Some(Role::Readonly));
        let named = parse(&[("SSO_PROVIDERS", "work"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_WORK_TYPE", "google"), ("SSO_WORK_CLIENT_ID", "c")]).unwrap();
        assert_eq!(named.providers[0].type_name(), "google");
    }

    #[test]
    fn refuses_google_settings_that_would_let_strangers_in() {
        for (vars, why) in [
            (vec![("SSO_GOOGLE_JIT_ROLE", "member")], "just in time for every Google account"),
            (vec![("SSO_GOOGLE_SCOPES", "openid profile")], "no email scope"),
            (vec![("SSO_GOOGLE_HOSTED_DOMAINS", "*")], "wildcard domain"),
            (vec![("SSO_GOOGLE_HOSTED_DOMAINS", "ada@example.com")], "an email, not a domain"),
            (vec![("SSO_GOOGLE_ALLOWED_DOMAINS", "example.com")], "email domains are not Workspace membership"),
            (vec![("SSO_GOOGLE_TENANT", T1)], "an Entra setting"),
            (vec![("SSO_GOOGLE_ISSUER", "http://accounts.google.com")], "plain http issuer"),
            (vec![("SSO_GOOGLE_CLIENT_ID", "")], "no client id"),
        ] {
            assert!(google(&vars).is_err(), "{why}");
        }
    }

    #[test]
    fn reads_generic_oidc_claim_mapping_and_domains() {
        let base = [("SSO_PROVIDERS", "okta"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_OKTA_TYPE", "oidc"), ("SSO_OKTA_ISSUER", "https://acme.okta.example"), ("SSO_OKTA_CLIENT_ID", "c1")];
        let with = |extra: &[(&'static str, &'static str)]| parse(&[&base[..], extra].concat());
        let p = &with(&[]).unwrap().providers[0];
        assert!(matches!(&p.kind, Kind::Oidc { map, allowed_domains, .. } if *map == ClaimMap::default() && allowed_domains.is_empty()));
        assert!(p.auth_params().is_empty());
        let s = with(&[("SSO_OKTA_SUBJECT_CLAIM", "uid"), ("SSO_OKTA_EMAIL_CLAIM", "mail"), ("SSO_OKTA_NAME_CLAIM", "display_name"), ("SSO_OKTA_ALLOWED_DOMAINS", "example.com"), ("SSO_OKTA_LABEL", "Okta")]).unwrap();
        let p = &s.providers[0];
        assert_eq!(p.label, "Okta");
        assert!(matches!(&p.kind, Kind::Oidc { map, allowed_domains, .. } if map.subject == "uid" && map.email == "mail" && map.name == "display_name" && allowed_domains == &["example.com"]));
        for (vars, why) in [
            (vec![("SSO_OKTA_SUBJECT_CLAIM", "email")], "email as the subject"),
            (vec![("SSO_OKTA_SUBJECT_CLAIM", "preferred_username")], "username as the subject"),
            (vec![("SSO_OKTA_SUBJECT_CLAIM", "has space")], "not a claim name"),
            (vec![("SSO_OKTA_ALLOWED_DOMAINS", "example")], "not a domain"),
            (vec![("SSO_OKTA_HOSTED_DOMAINS", "example.com")], "a Google setting"),
            (vec![("SSO_OKTA_TENANT", T1)], "an Entra setting"),
            (vec![("SSO_OKTA_ISSUER", "http://acme.okta.example")], "plain http issuer"),
        ] {
            assert!(with(&vars).is_err(), "{why}");
        }
    }

    #[test]
    fn several_providers_at_once_keep_their_order() {
        let s = parse(&[
            ("SSO_PROVIDERS", "entra, google,keycloak"),
            ("SSO_PUBLIC_URL", "https://bot.example.com"),
            ("SSO_ENTRA_CLIENT_ID", "c1"),
            ("SSO_ENTRA_TENANT", T1),
            ("SSO_GOOGLE_CLIENT_ID", "c2"),
            ("SSO_KEYCLOAK_TYPE", "oidc"),
            ("SSO_KEYCLOAK_ISSUER", "https://sso.example.com/realms/acme"),
            ("SSO_KEYCLOAK_CLIENT_ID", "c3"),
            ("SSO_KEYCLOAK_LABEL", "Acme SSO"),
        ])
        .unwrap();
        let got: Vec<_> = s.providers.iter().map(|p| (p.id.as_str(), p.label.as_str(), p.type_name(), p.env_var())).collect();
        assert_eq!(
            got,
            [
                ("entra", "Microsoft", "entra", "SSO_ENTRA_CLIENT_SECRET".to_string()),
                ("google", "Google", "google", "SSO_GOOGLE_CLIENT_SECRET".to_string()),
                ("keycloak", "Acme SSO", "oidc", "SSO_KEYCLOAK_CLIENT_SECRET".to_string()),
            ]
        );
        assert!(s.providers.iter().all(|p| s.redirect_uri(&p.id) == format!("https://bot.example.com/api/auth/sso/{}/callback", p.id)));
        let who: Vec<String> = s.providers.iter().map(|p| p.audience()).collect();
        assert_eq!(who, [format!("tenant {T1}"), "any Google account".into(), "anyone the IdP signs in".into()]);
    }

    fn with_base(base: &[(&'static str, &'static str)], extra: &[(&'static str, &'static str)]) -> Result<Sso, String> {
        let mut v = base.to_vec();
        for (k, val) in extra {
            v.retain(|(old, _)| old != k);
            v.push((k, val));
        }
        parse(&v)
    }

    fn github(extra: &[(&'static str, &'static str)]) -> Result<Sso, String> {
        with_base(&[("SSO_PROVIDERS", "github"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_GITHUB_CLIENT_ID", "Iv1.abc")], extra)
    }

    #[test]
    fn reads_a_github_provider_with_safe_defaults() {
        let s = github(&[]).unwrap();
        let p = s.provider("github").unwrap();
        assert_eq!((p.label.as_str(), p.type_name(), p.jit_role, p.scopes.as_str(), p.oidc()), ("GitHub", "github", None, "read:user user:email", false));
        assert!(matches!(&p.kind, Kind::GitHub { web, api, allowed_orgs } if web == "https://github.com" && api == "https://api.github.com" && allowed_orgs.is_empty()));
        assert_eq!((p.env_var(), p.audience()), ("SSO_GITHUB_CLIENT_SECRET".to_string(), "any account on https://github.com".to_string()));
        assert_eq!(p.auth_params(), [("prompt", "select_account".to_string()), ("allow_signup", "false".to_string())]);
        assert_eq!(p.issuer_for(None).unwrap(), ("https://github.com".to_string(), None));
        assert_eq!(p.subject(" 583231 ").unwrap(), "583231");
        assert!(p.subject("octocat").is_err(), "the login is not the subject");

        let orgs = github(&[("SSO_GITHUB_ALLOWED_ORGS", "CG-Labs, acme"), ("SSO_GITHUB_JIT_ROLE", "member")]).unwrap();
        let p = &orgs.providers[0];
        assert!(matches!(&p.kind, Kind::GitHub { allowed_orgs, .. } if allowed_orgs == &["cg-labs", "acme"]));
        assert_eq!((p.scopes.as_str(), p.jit_role), ("read:user user:email read:org", Some(Role::Member)));
        assert_eq!(p.audience(), "members of cg-labs, acme on https://github.com");

        let ghes = github(&[("SSO_GITHUB_URL", "https://github.example.com/")]).unwrap();
        assert!(matches!(&ghes.providers[0].kind, Kind::GitHub { web, api, .. } if web == "https://github.example.com" && api == "https://github.example.com/api/v3"));
        assert_eq!(ghes.providers[0].label, "GitHub Enterprise");
    }

    #[test]
    fn refuses_github_settings_that_would_let_strangers_in() {
        for (vars, why) in [
            (vec![("SSO_GITHUB_JIT_ROLE", "member")], "just in time for every GitHub account"),
            (vec![("SSO_GITHUB_ALLOWED_ORGS", "acme/team")], "not an org"),
            (vec![("SSO_GITHUB_ALLOWED_ORGS", "-acme")], "not an org"),
            (vec![("SSO_GITHUB_SCOPES", "read:user")], "no email scope"),
            (vec![("SSO_GITHUB_ALLOWED_ORGS", "acme"), ("SSO_GITHUB_SCOPES", "read:user user:email")], "orgs without read:org"),
            (vec![("SSO_GITHUB_URL", "http://github.example.com")], "plain http"),
            (vec![("SSO_GITHUB_API_URL", "https://api.github.com?x=1")], "API URL with a query"),
            (vec![("SSO_GITHUB_ALLOWED_DOMAINS", "example.com")], "email domains are not org membership"),
            (vec![("SSO_GITHUB_HOSTED_DOMAINS", "example.com")], "a Google setting"),
            (vec![("SSO_GITHUB_TEAM_ID", "TEAM123456")], "an Apple setting"),
            (vec![("SSO_GITHUB_CLIENT_ID", "")], "no client id"),
        ] {
            assert!(github(&vars).is_err(), "{why}");
        }
        assert!(github(&[("SSO_GITHUB_SCOPES", "user")]).is_ok(), "user covers user:email");
    }

    fn apple(extra: &[(&'static str, &'static str)]) -> Result<Sso, String> {
        let base = [("SSO_PROVIDERS", "apple"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_APPLE_CLIENT_ID", "com.example.superbot.web"), ("SSO_APPLE_TEAM_ID", "TEAM123456"), ("SSO_APPLE_KEY_ID", "key1234567")];
        with_base(&base, extra)
    }

    #[test]
    fn reads_an_apple_provider_with_safe_defaults() {
        let s = apple(&[]).unwrap();
        let p = s.provider("apple").unwrap();
        assert_eq!((p.label.as_str(), p.type_name(), p.jit_role, p.scopes.as_str(), p.response_mode()), ("Apple", "apple", None, "name email", "form_post"));
        assert!(matches!(&p.kind, Kind::Apple { issuer, team_id, key_id, allowed_domains } if issuer == apple::ISSUER && team_id == "TEAM123456" && key_id == "KEY1234567" && allowed_domains.is_empty()));
        assert_eq!((p.env_var(), p.audience()), ("SSO_APPLE_PRIVATE_KEY".to_string(), "any Apple Account".to_string()));
        assert!(p.auth_params().is_empty() && p.oidc());
        assert_eq!(p.issuer_for(None).unwrap(), (apple::ISSUER.to_string(), None));
        let jit = apple(&[("SSO_APPLE_ALLOWED_DOMAINS", "example.com"), ("SSO_APPLE_JIT_ROLE", "readonly")]).unwrap();
        assert_eq!((jit.providers[0].jit_role, jit.providers[0].audience()), (Some(Role::Readonly), "verified emails at example.com".to_string()));
    }

    #[test]
    fn apple_says_why_it_isnt_offered() {
        let s = with_base(&[("SSO_PROVIDERS", "applekey"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_APPLEKEY_TYPE", "apple"), ("SSO_APPLEKEY_CLIENT_ID", "com.example.superbot.web"), ("SSO_APPLEKEY_TEAM_ID", "TEAM123456"), ("SSO_APPLEKEY_KEY_ID", "KEY1234567")], &[]).unwrap();
        let p = s.provider("applekey").unwrap();
        assert!(p.not_ready().unwrap().contains("until SSO_APPLEKEY_PRIVATE_KEY is set"));
        crate::secrets::global().put("SSO_APPLEKEY_PRIVATE_KEY", "-----BEGIN PRIVATE KEY-----\nnope\n-----END PRIVATE KEY-----").unwrap();
        assert!(p.not_ready().unwrap().contains("isn't a Sign in with Apple key"));
        crate::secrets::global().put("SSO_APPLEKEY_PRIVATE_KEY", &apple::test_key::p8().0).unwrap();
        assert!(p.not_ready().is_none() && p.ready());
    }

    #[test]
    fn refuses_apple_settings_that_are_missing_or_would_let_strangers_in() {
        for (vars, why) in [
            (vec![("SSO_APPLE_TEAM_ID", "")], "no team id"),
            (vec![("SSO_APPLE_KEY_ID", "KEY-123")], "not a key id"),
            (vec![("SSO_APPLE_JIT_ROLE", "member")], "just in time for every Apple Account"),
            (vec![("SSO_APPLE_ALLOWED_DOMAINS", "privaterelay.appleid.com"), ("SSO_APPLE_JIT_ROLE", "member")], "Hide My Email is everyone's"),
            (vec![("SSO_APPLE_SCOPES", "openid profile")], "a scope Apple doesn't have"),
            (vec![("SSO_APPLE_ALLOWED_DOMAINS", "example.com"), ("SSO_APPLE_SCOPES", "name")], "domains without the email"),
            (vec![("SSO_APPLE_ISSUER", "http://appleid.apple.com")], "plain http"),
            (vec![("SSO_APPLE_HOSTED_DOMAINS", "example.com")], "a Google setting"),
            (vec![("SSO_APPLE_ALLOWED_ORGS", "acme")], "a GitHub setting"),
        ] {
            assert!(apple(&vars).is_err(), "{why}");
        }
        assert!(parse(&[("SSO_PROVIDERS", "acme"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_ACME_TYPE", "google"), ("SSO_ACME_CLIENT_ID", "c"), ("SSO_ACME_KEY_ID", "KEY1234567")]).is_err(), "an Apple setting on Google");
    }

    const ADFS: &str = "http://adfs.example.com/adfs/services/trust";

    fn saml(extra: &[(&'static str, &'static str)]) -> Result<Sso, String> {
        let base = [
            ("SSO_PROVIDERS", "adfs"),
            ("SSO_PUBLIC_URL", "https://bot.example.com"),
            ("SSO_ADFS_TYPE", "saml"),
            ("SSO_ADFS_ISSUER", "https://sso.example.com/realms/superbot"),
            ("SSO_ADFS_CLIENT_ID", "superbot"),
            ("SSO_ADFS_IDP_ALIAS", "adfs"),
            ("SSO_ADFS_IDP_ENTITY_ID", ADFS),
        ];
        with_base(&base, extra)
    }

    #[test]
    fn reads_a_saml_bridge_provider_with_safe_defaults() {
        let s = saml(&[]).unwrap();
        let p = s.provider("adfs").unwrap();
        assert_eq!((p.label.as_str(), p.type_name(), p.jit_role, p.scopes.as_str(), p.oidc(), p.response_mode()), ("Company SSO", "saml", None, "openid profile email", true, "query"));
        assert!(matches!(&p.kind, Kind::Saml { issuer, entity_id, alias, map, allowed_domains }
            if issuer == "https://sso.example.com/realms/superbot" && entity_id == ADFS && alias == "adfs"
            && map.subject == "identity_provider_identity" && map.email == "email" && allowed_domains.is_empty()));
        assert_eq!(p.auth_params(), [("kc_idp_hint", "adfs".to_string())]);
        assert_eq!((p.env_var(), p.audience()), ("SSO_ADFS_CLIENT_SECRET".to_string(), format!("anyone SAML IdP {ADFS} signs in (broker alias adfs)")));
        assert_eq!(p.issuer_for(None).unwrap(), (ADFS.to_string(), None), "identities live under the SAML IdP, not the broker");
        assert!(p.issuer_for(Some(T1)).is_err());
        assert_eq!(p.subject(" G-A1b2C3 ").unwrap(), "g-a1b2c3");
        assert!(p.subject("").is_err() && p.subject(&"x".repeat(256)).is_err());
        assert_eq!(s.redirect_uri("adfs"), "https://bot.example.com/api/auth/sso/adfs/callback");

        let s = saml(&[("SSO_ADFS_ALLOWED_DOMAINS", "example.com"), ("SSO_ADFS_JIT_ROLE", "member"), ("SSO_ADFS_LABEL", "Contoso"), ("SSO_ADFS_SUBJECT_CLAIM", "saml_nameid")]).unwrap();
        let p = &s.providers[0];
        assert_eq!((p.label.as_str(), p.jit_role), ("Contoso", Some(Role::Member)));
        assert!(matches!(&p.kind, Kind::Saml { map, allowed_domains, .. } if map.subject == "saml_nameid" && allowed_domains == &["example.com"]));
        assert!(p.audience().starts_with("verified emails at example.com from SAML IdP"));
    }

    /// SOC 2 CC6.2-1: no provider makes accounts just in time without a list of who may have one.
    #[test]
    fn every_type_refuses_just_in_time_without_an_allow_list() {
        let okta = [("SSO_PROVIDERS", "okta"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_OKTA_TYPE", "oidc"), ("SSO_OKTA_ISSUER", "https://acme.okta.example"), ("SSO_OKTA_CLIENT_ID", "c1")];
        let oidc = |extra: &[(&'static str, &'static str)]| with_base(&okta, extra);
        type Case = (&'static str, fn(&[(&'static str, &'static str)]) -> Result<Sso, String>, Vec<(&'static str, &'static str)>, &'static str, Vec<(&'static str, &'static str)>);
        let cases: [Case; 5] = [
            ("google", google, vec![("SSO_GOOGLE_JIT_ROLE", "member")], "SSO_GOOGLE_HOSTED_DOMAINS", vec![("SSO_GOOGLE_HOSTED_DOMAINS", "example.com")]),
            ("apple", apple, vec![("SSO_APPLE_JIT_ROLE", "member")], "SSO_APPLE_ALLOWED_DOMAINS", vec![("SSO_APPLE_ALLOWED_DOMAINS", "example.com")]),
            ("github", github, vec![("SSO_GITHUB_JIT_ROLE", "member")], "SSO_GITHUB_ALLOWED_ORGS", vec![("SSO_GITHUB_ALLOWED_ORGS", "acme")]),
            ("saml", saml, vec![("SSO_ADFS_JIT_ROLE", "member")], "SSO_ADFS_ALLOWED_DOMAINS", vec![("SSO_ADFS_ALLOWED_DOMAINS", "example.com")]),
            ("entra organizations", entra, vec![("SSO_ENTRA_JIT_ROLE", "member"), ("SSO_ENTRA_TENANT", "organizations")], "SSO_ENTRA_ALLOWED_TENANTS", vec![("SSO_ENTRA_ALLOWED_TENANTS", "22222222-2222-2222-2222-222222222222")]),
        ];
        for (name, build, jit, key, allow) in cases {
            let err = build(&jit).err().unwrap_or_else(|| panic!("{name}: just in time with no allow-list was accepted"));
            assert!(err.contains(key), "{name}: the error names {key}: {err}");
            let ok = build(&[jit.as_slice(), allow.as_slice()].concat()).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(ok.providers[0].jit_role, Some(Role::Member), "{name}");
        }
        let err = oidc(&[("SSO_OKTA_JIT_ROLE", "member")]).err().expect("oidc: just in time with no allow-list was accepted");
        assert!(err.contains("SSO_OKTA_JIT_ROLE") && err.contains("SSO_OKTA_ALLOWED_DOMAINS") && err.contains("okta"), "{err}");
        let ok = oidc(&[("SSO_OKTA_JIT_ROLE", "admin"), ("SSO_OKTA_ALLOWED_DOMAINS", "example.com")]).unwrap();
        assert_eq!((ok.providers[0].jit_role, ok.providers[0].audience()), (Some(Role::Admin), "verified emails at example.com".to_string()));
        let err = saml(&[("SSO_ADFS_JIT_ROLE", "readonly")]).err().expect("saml: just in time with no allow-list was accepted");
        assert!(err.contains("SSO_ADFS_JIT_ROLE") && err.contains(ADFS), "the error names the SAML IdP: {err}");

        // Entra pinned to one tenant: the tenant is the allow-list.
        let pinned = entra(&[("SSO_ENTRA_JIT_ROLE", "member")]).unwrap();
        assert_eq!((pinned.providers[0].jit_role, pinned.providers[0].audience()), (Some(Role::Member), format!("tenant {T1}")));
        assert!(entra(&[("SSO_ENTRA_JIT_ROLE", "member"), ("SSO_ENTRA_TENANT", "common")]).is_err());

        // Without just in time, an admin links each person, so no list is needed.
        assert!(oidc(&[]).is_ok() && saml(&[]).is_ok() && google(&[]).is_ok() && github(&[]).is_ok() && apple(&[]).is_ok());
        assert!(oidc(&[("SSO_OKTA_JIT_ROLE", "off")]).is_ok() && saml(&[("SSO_ADFS_JIT_ROLE", "off")]).is_ok());
    }

    #[test]
    fn refuses_saml_bridge_settings_that_are_missing_or_unclear() {
        for (vars, why) in [
            (vec![("SSO_ADFS_ISSUER", "")], "no broker"),
            (vec![("SSO_ADFS_ISSUER", "http://sso.example.com/realms/superbot")], "plain http broker"),
            (vec![("SSO_ADFS_IDP_ALIAS", "")], "no alias"),
            (vec![("SSO_ADFS_IDP_ALIAS", "ad fs")], "not an alias"),
            (vec![("SSO_ADFS_IDP_ENTITY_ID", "")], "no entity id"),
            (vec![("SSO_ADFS_IDP_ENTITY_ID", "adfs")], "not a URI"),
            (vec![("SSO_ADFS_SUBJECT_CLAIM", "email")], "email as the subject"),
            (vec![("SSO_ADFS_SUBJECT_CLAIM", "preferred_username")], "broker username as the subject"),
            (vec![("SSO_ADFS_SUBJECT_CLAIM", "identity_provider")], "the IdP's alias as the subject"),
            (vec![("SSO_ADFS_SCOPES", "profile email")], "no openid scope"),
            (vec![("SSO_ADFS_CLIENT_ID", "")], "no client id"),
            (vec![("SSO_ADFS_TENANT", T1)], "an Entra setting"),
            (vec![("SSO_ADFS_HOSTED_DOMAINS", "example.com")], "a Google setting"),
            (vec![("SSO_ADFS_ALLOWED_ORGS", "acme")], "a GitHub setting"),
            (vec![("SSO_ADFS_ALLOWED_DOMAINS", "example")], "not a domain"),
        ] {
            assert!(saml(&vars).is_err(), "{why}");
        }
        let okta = [("SSO_PROVIDERS", "okta"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_OKTA_TYPE", "oidc"), ("SSO_OKTA_ISSUER", "https://acme.okta.example"), ("SSO_OKTA_CLIENT_ID", "c1")];
        assert!(with_base(&okta, &[("SSO_OKTA_IDP_ALIAS", "adfs")]).is_err(), "a SAML setting on oidc would look like a check that isn't made");
        assert!(with_base(&okta, &[("SSO_OKTA_IDP_ENTITY_ID", ADFS)]).is_err());
    }

    fn native(extra: &[(&'static str, &'static str)]) -> Result<Sso, String> {
        let base = [("SSO_PROVIDERS", "corp"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_CORP_TYPE", "saml"), ("SSO_CORP_IDP_ENTITY_ID", ADFS)];
        with_base(&base, extra)
    }

    #[test]
    fn reads_a_native_saml_provider_without_a_broker_or_secret() {
        let s = native(&[]).unwrap();
        let p = s.provider("corp").unwrap();
        assert!(p.saml_sp() && !p.oidc() && !p.needs_secret());
        assert_eq!((p.type_name(), p.jit_role), ("saml", None), "audited as idp=saml, like the bridge");
        assert!(matches!(&p.kind, Kind::SamlSp { entity_ids, every_idp: None, sp_entity_id, source: IdpSource::Saved, attributes, required_groups, allowed_domains, sign_requests: false, request_binding: RequestBinding::Auto, response_binding: ResponseBinding::Post, sp_cert: None, encryption: Encryption::Off, aes_cbc: AesCbc::Off, enc_cert: None, metadata_trust: None, idp_initiated: IdpInitiated::Off, authn_context: None, assurance, freshness, discovery: None, about }
            if *freshness == saml_sp::Freshness::default() && assurance.is_empty() && attributes.assurance.is_none() && about.display_name.is_none() && about.contacts.is_empty() && entity_ids == &[ADFS] && sp_entity_id == "https://bot.example.com/api/auth/sso/corp/metadata" && attributes.email.is_none() && attributes.groups.is_none() && required_groups.is_empty() && allowed_domains.is_empty()));
        assert_eq!((p.env_var(), s.slo_url("corp")), ("SSO_CORP_PRIVATE_KEY".to_string(), "https://bot.example.com/api/auth/sso/corp/slo".to_string()));
        assert_eq!(s.callback_url("corp"), "https://bot.example.com/api/auth/sso/corp/acs");
        assert!(p.not_ready().unwrap().contains("botctl sso saml corp import"), "not offered until its metadata is imported");
        assert_eq!(p.issuer_for(None).unwrap(), (ADFS.to_string(), None));
        assert_eq!(p.subject(" 00u1ADA ").unwrap(), "00u1ada", "the same subjects as the bridge, so links carry over");

        let s = native(&[
            ("SSO_CORP_IDP_METADATA_URL", "https://idp.example/metadata"),
            ("SSO_CORP_SP_ENTITY_ID", "urn:superbot:corp"),
            ("SSO_CORP_EMAIL_ATTRIBUTE", "mail"),
            ("SSO_CORP_ALLOWED_DOMAINS", "example.com"),
            ("SSO_CORP_JIT_ROLE", "member"),
        ])
        .unwrap();
        let p = &s.providers[0];
        assert!(matches!(&p.kind, Kind::SamlSp { sp_entity_id, source: IdpSource::Url(u), attributes, .. }
            if sp_entity_id == "urn:superbot:corp" && u == "https://idp.example/metadata" && attributes.email.as_deref() == Some("mail")));
        assert_eq!(p.jit_role, Some(Role::Member));
        assert_eq!(p.check_email(Some("ada@example.com")), Ok(()));
        assert!(p.check_email(Some("eve@evil.example")).is_err() && p.check_email(None).is_err());
    }

    #[test]
    fn refuses_native_saml_settings_that_are_missing_or_mixed() {
        for (vars, why) in [
            (vec![("SSO_CORP_IDP_ENTITY_ID", "")], "no entity id"),
            (vec![("SSO_CORP_IDP_METADATA_URL", "http://idp.example/metadata")], "metadata over plain http"),
            (vec![("SSO_CORP_IDP_METADATA_URL", "https://idp.example/m"), ("SSO_CORP_IDP_METADATA_FILE", "/x.xml")], "two metadata sources"),
            (vec![("SSO_CORP_IDP_METADATA_FILE", "/nonexistent/idp.xml")], "an unreadable file"),
            (vec![("SSO_CORP_JIT_ROLE", "member")], "just in time with no allow-list"),
            (vec![("SSO_CORP_CLIENT_ID", "superbot")], "a bridge setting"),
            (vec![("SSO_CORP_IDP_ALIAS", "adfs")], "a bridge setting"),
            (vec![("SSO_CORP_EMAIL_CLAIM", "email")], "a bridge setting"),
            (vec![("SSO_CORP_TENANT", T1)], "an Entra setting"),
            (vec![("SSO_CORP_SIGN_REQUESTS", "yes")], "not true or false"),
            (vec![("SSO_CORP_SP_CERT_FILE", "/nonexistent/sp.pem")], "an unreadable certificate"),
        ] {
            assert!(native(&vars).is_err(), "{why}");
        }
        assert!(saml(&[("SSO_ADFS_IDP_METADATA_URL", "https://idp.example/m")]).is_err(), "a native setting on the bridge");
        assert!(saml(&[("SSO_ADFS_SP_ENTITY_ID", "urn:x")]).is_err());
        assert!(saml(&[("SSO_ADFS_SIGN_REQUESTS", "true")]).is_err(), "Keycloak signs the bridge's requests");
    }

    #[test]
    fn reads_the_idp_initiated_policy() {
        let idp_initiated = |s: &Sso| match &s.providers[0].kind {
            Kind::SamlSp { idp_initiated, .. } => *idp_initiated,
            _ => unreachable!(),
        };
        assert_eq!(idp_initiated(&native(&[]).unwrap()), IdpInitiated::Off, "off by default");
        assert_eq!(idp_initiated(&native(&[("SSO_CORP_IDP_INITIATED", "Restart")]).unwrap()), IdpInitiated::Restart);
        assert_eq!(idp_initiated(&native(&[("SSO_CORP_IDP_INITIATED", "off")]).unwrap()), IdpInitiated::Off);
        let e = native(&[("SSO_CORP_IDP_INITIATED", "allow")]).err().unwrap();
        assert!(e.contains("SSO_CORP_IDP_INITIATED must be off or restart"), "{e}");
        assert!(saml(&[("SSO_ADFS_IDP_INITIATED", "restart")]).is_err(), "the broker handles the bridge's");
        let e = with_base(&[("SSO_PROVIDERS", "corp"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_CORP_TYPE", "oidc"), ("SSO_CORP_ISSUER", "https://idp.example"), ("SSO_CORP_CLIENT_ID", "x")], &[("SSO_CORP_IDP_INITIATED", "restart")]).err().unwrap();
        assert!(e.contains("only for SSO_CORP_TYPE=saml"), "{e}");
    }

    #[test]
    fn reads_what_people_are_known_by() {
        let subject = |s: &Sso| match &s.providers[0].kind {
            Kind::SamlSp { attributes, .. } => attributes.subject,
            _ => unreachable!(),
        };
        assert_eq!(subject(&native(&[]).unwrap()), saml_sp::Subject::NameId, "the NameID by default");
        assert_eq!(native(&[]).unwrap().providers[0].subject_from(), None);
        assert_eq!(subject(&native(&[("SSO_CORP_SUBJECT", "nameid")]).unwrap()), saml_sp::Subject::NameId);
        assert_eq!(subject(&native(&[("SSO_CORP_SUBJECT", "Subject-Id")]).unwrap()), saml_sp::Subject::SubjectId);
        let p = native(&[("SSO_CORP_SUBJECT", "pairwise-id")]).unwrap();
        assert_eq!((subject(&p), p.providers[0].subject_from()), (saml_sp::Subject::PairwiseId, Some("pairwise-id")));
        for bad in ["any", "persistent", "eppn"] {
            let e = native(&[("SSO_CORP_SUBJECT", bad)]).err().unwrap_or_default();
            assert!(e.contains("SSO_CORP_SUBJECT must be nameid, subject-id, or pairwise-id"), "{bad}: {e}");
        }
        assert!(saml(&[("SSO_ADFS_SUBJECT", "subject-id")]).is_err(), "the broker picks the bridge's subject");
        let e = with_base(&[("SSO_PROVIDERS", "corp"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_CORP_TYPE", "oidc"), ("SSO_CORP_ISSUER", "https://idp.example"), ("SSO_CORP_CLIENT_ID", "x")], &[("SSO_CORP_SUBJECT", "subject-id")]).err().unwrap();
        assert!(e.contains("only for SSO_CORP_TYPE=saml"), "{e}");

        // Links typed by an admin or sent by SCIM are held to the attribute's syntax.
        let by_attribute = &p.providers[0];
        assert_eq!(by_attribute.subject(" Q7JZ3X=@Uni.Example ").as_deref(), Ok("q7jz3x=@uni.example"));
        let e = by_attribute.subject("00u1ADA-Persistent").unwrap_err();
        assert!(e.contains("pairwise-id") && e.contains("SSO_CORP_SUBJECT=pairwise-id"), "{e}");
        assert_eq!(native(&[]).unwrap().providers[0].subject("00u1ADA-Persistent").as_deref(), Ok("00u1ada-persistent"), "a NameID, as before");
    }

    #[test]
    fn reads_how_the_sp_metadata_describes_superbot() {
        use saml_registration::{ContactType, Organization, Sirtfi};
        let about = |s: &Sso| match &s.providers[0].kind {
            Kind::SamlSp { about, .. } => about.clone(),
            _ => unreachable!(),
        };
        let plain = about(&native(&[]).unwrap());
        assert_eq!((plain.display_name, plain.contacts.len(), plain.sirtfi, plain.organization), (None, 0, Sirtfi::Off, None), "nothing unless set");
        assert_eq!(plain.requested.iter().map(|r| r.required).collect::<Vec<_>>(), [false, false], "email and name, neither needed without a domain list");

        let s = native(&[
            ("SSO_CORP_SP_DISPLAY_NAME", " SuperBot at Example University "),
            ("SSO_CORP_SP_DESCRIPTION", "AI teammates with their own computer"),
            ("SSO_CORP_SP_INFORMATION_URL", "https://superbot.example.edu/"),
            ("SSO_CORP_SP_PRIVACY_URL", "https://superbot.example.edu/privacy"),
            ("SSO_CORP_SP_ORGANIZATION", "Example University"),
            ("SSO_CORP_SP_ORGANIZATION_URL", "https://www.example.edu/"),
            ("SSO_CORP_SP_CONTACT_SECURITY", "CSIRT <csirt@example.edu>"),
            ("SSO_CORP_SP_CONTACT_TECHNICAL", "platform@example.edu"),
            ("SSO_CORP_SP_SIRTFI", "v2"),
            ("SSO_CORP_ALLOWED_DOMAINS", "example.edu"),
            ("SSO_CORP_GROUPS_ATTRIBUTE", "groups"),
            ("SSO_CORP_REQUIRED_GROUPS", "SuperBot Users"),
        ])
        .unwrap();
        let a = about(&s);
        assert_eq!(a.display_name.as_deref(), Some("SuperBot at Example University"));
        assert_eq!(a.organization, Some(Organization { name: "Example University".into(), url: "https://www.example.edu/".into() }));
        assert_eq!(a.contacts.iter().map(|c| c.kind).collect::<Vec<_>>(), [ContactType::Technical, ContactType::Security], "in the schema's usual order, not the settings'");
        assert_eq!(a.sirtfi, Sirtfi::V2);
        assert_eq!(a.requested.iter().map(|r| (r.name.as_str(), r.required)).collect::<Vec<_>>(), [(saml_registration::MAIL, true), (saml_registration::DISPLAY_NAME, false), ("groups", true)], "required when sign-in needs it");

        for (extra, says) in [
            (vec![("SSO_CORP_SP_DESCRIPTION", "AI teammates")], "SSO_CORP_SP_DESCRIPTION needs SSO_CORP_SP_DISPLAY_NAME"),
            (vec![("SSO_CORP_SP_PRIVACY_URL", "https://superbot.example.edu/privacy")], "SSO_CORP_SP_PRIVACY_URL needs SSO_CORP_SP_DISPLAY_NAME"),
            (vec![("SSO_CORP_SP_DISPLAY_NAME", "SuperBot"), ("SSO_CORP_SP_INFORMATION_URL", "http://superbot.example.edu/")], "SSO_CORP_SP_INFORMATION_URL must be an https URL"),
            (vec![("SSO_CORP_SP_DISPLAY_NAME", "two\nlines")], "SSO_CORP_SP_DISPLAY_NAME must be text"),
            (vec![("SSO_CORP_SP_ORGANIZATION", "Example University")], "Set both SSO_CORP_SP_ORGANIZATION and SSO_CORP_SP_ORGANIZATION_URL"),
            (vec![("SSO_CORP_SP_ORGANIZATION_URL", "https://www.example.edu/")], "Set both"),
            (vec![("SSO_CORP_SP_CONTACT_SUPPORT", "help desk")], "SSO_CORP_SP_CONTACT_SUPPORT must be an email"),
            (vec![("SSO_CORP_SP_CONTACT_SECURITY", "csirt@example.edu")], "SSO_CORP_SP_CONTACT_SECURITY needs a name"),
            (vec![("SSO_CORP_SP_SIRTFI", "v1")], "SSO_CORP_SP_SIRTFI needs SSO_CORP_SP_CONTACT_SECURITY"),
            (vec![("SSO_CORP_SP_SIRTFI", "yes")], "SSO_CORP_SP_SIRTFI must be off, v1, or v2"),
        ] {
            let e = native(&extra).err().unwrap_or_default();
            assert!(e.contains(says), "{extra:?}: {e}");
        }
        assert!(native(&[("SSO_CORP_SP_SIRTFI", "off")]).is_ok());
        assert!(saml(&[("SSO_ADFS_SP_DISPLAY_NAME", "SuperBot")]).err().unwrap().contains("only for native SAML"), "the broker publishes its own metadata");
        let e = with_base(&[("SSO_PROVIDERS", "corp"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_CORP_TYPE", "oidc"), ("SSO_CORP_ISSUER", "https://idp.example"), ("SSO_CORP_CLIENT_ID", "x")], &[("SSO_CORP_SP_CONTACT_TECHNICAL", "a@example.com")]).err().unwrap();
        assert!(e.contains("only for SSO_CORP_TYPE=saml"), "{e}");
    }

    #[test]
    fn reads_the_request_binding() {
        let binding = |s: &Sso| match &s.providers[0].kind {
            Kind::SamlSp { request_binding, .. } => *request_binding,
            _ => unreachable!(),
        };
        assert_eq!(binding(&native(&[]).unwrap()), RequestBinding::Auto, "auto by default");
        assert_eq!(binding(&native(&[("SSO_CORP_REQUEST_BINDING", "POST")]).unwrap()), RequestBinding::Post);
        assert_eq!(binding(&native(&[("SSO_CORP_REQUEST_BINDING", "redirect")]).unwrap()), RequestBinding::Redirect);
        let e = native(&[("SSO_CORP_REQUEST_BINDING", "artifact")]).err().unwrap();
        assert!(e.contains("SSO_CORP_REQUEST_BINDING must be auto, redirect, or post"), "{e}");
        assert!(saml(&[("SSO_ADFS_REQUEST_BINDING", "post")]).is_err(), "the broker sends the bridge's");
        let e = with_base(&[("SSO_PROVIDERS", "corp"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_CORP_TYPE", "oidc"), ("SSO_CORP_ISSUER", "https://idp.example"), ("SSO_CORP_CLIENT_ID", "x")], &[("SSO_CORP_REQUEST_BINDING", "post")]).err().unwrap();
        assert!(e.contains("SSO_CORP_REQUEST_BINDING is only for SSO_CORP_TYPE=saml"), "{e}");
    }

    #[test]
    fn reads_the_response_binding() {
        let binding = |s: &Sso| match &s.providers[0].kind {
            Kind::SamlSp { response_binding, .. } => *response_binding,
            _ => unreachable!(),
        };
        assert_eq!(binding(&native(&[]).unwrap()), ResponseBinding::Post, "posted by default");
        assert_eq!(binding(&native(&[("SSO_CORP_RESPONSE_BINDING", "Artifact")]).unwrap()), ResponseBinding::Artifact);
        assert_eq!(binding(&native(&[("SSO_CORP_RESPONSE_BINDING", "post")]).unwrap()), ResponseBinding::Post);
        let e = native(&[("SSO_CORP_RESPONSE_BINDING", "redirect")]).err().unwrap();
        assert!(e.contains("SSO_CORP_RESPONSE_BINDING must be post or artifact"), "{e}");
        assert!(saml(&[("SSO_ADFS_RESPONSE_BINDING", "artifact")]).is_err(), "the bridge takes the broker's answer");
        let e = with_base(&[("SSO_PROVIDERS", "corp"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_CORP_TYPE", "oidc"), ("SSO_CORP_ISSUER", "https://idp.example"), ("SSO_CORP_CLIENT_ID", "x")], &[("SSO_CORP_RESPONSE_BINDING", "artifact")]).err().unwrap();
        assert!(e.contains("SSO_CORP_RESPONSE_BINDING is only for SSO_CORP_TYPE=saml"), "{e}");
    }

    #[test]
    fn takes_one_message_at_the_acs() {
        let f = |kv: &[(&str, &str)]| kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>();
        let posted = f(&[("SAMLResponse", "PHg+"), ("RelayState", "r")]);
        assert!(matches!(message(&posted), Some(Message { binding: ResponseBinding::Post, value: "PHg+" })));
        let art = f(&[("SAMLart", "AAQ"), ("RelayState", "r")]);
        assert!(matches!(message(&art), Some(Message { binding: ResponseBinding::Artifact, value: "AAQ" })));
        assert!(message(&f(&[("SAMLResponse", "PHg+"), ("SAMLart", "AAQ")])).is_none(), "both is no message");
        assert!(message(&f(&[("RelayState", "r")])).is_none());
    }

    #[test]
    fn reads_the_group_settings_and_refuses_unclear_ones() {
        let s = native(&[("SSO_CORP_GROUPS_ATTRIBUTE", "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"), ("SSO_CORP_REQUIRED_GROUPS", "SuperBot Users, Admins ,SuperBot Users")]).unwrap();
        assert!(matches!(&s.providers[0].kind, Kind::SamlSp { attributes, required_groups, .. }
            if attributes.groups.as_deref() == Some("http://schemas.microsoft.com/ws/2008/06/identity/claims/groups") && required_groups == &["SuperBot Users", "Admins"]));
        let s = native(&[("SSO_CORP_GROUPS_ATTRIBUTE", "groups")]).unwrap();
        assert!(matches!(&s.providers[0].kind, Kind::SamlSp { attributes, required_groups, .. } if attributes.groups.as_deref() == Some("groups") && required_groups.is_empty()), "groups read, nobody kept out");
        let long: &'static str = "g".repeat(saml_sp::MAX_GROUP_LEN + 1).leak();
        for (vars, why) in [
            (vec![("SSO_CORP_REQUIRED_GROUPS", "Admins")], "required groups with no attribute to read them from"),
            (vec![("SSO_CORP_GROUPS_ATTRIBUTE", "my groups")], "not an attribute name"),
            (vec![("SSO_CORP_GROUPS_ATTRIBUTE", "groups"), ("SSO_CORP_REQUIRED_GROUPS", long)], "a group longer than is ever read"),
            (vec![("SSO_CORP_GROUPS_ATTRIBUTE", "groups"), ("SSO_CORP_REQUIRED_GROUPS", "Admins\u{7}")], "a control character"),
        ] {
            assert!(native(&vars).is_err(), "{why}");
        }
        assert!(saml(&[("SSO_ADFS_GROUPS_ATTRIBUTE", "groups")]).is_err(), "native only: the bridge doesn't pass groups");
        assert!(entra(&[("SSO_ENTRA_REQUIRED_GROUPS", "Admins")]).is_err(), "SAML only");
    }

    #[test]
    fn reads_the_authn_context_settings_and_refuses_unclear_ones() {
        const MFA: &str = "http://schemas.microsoft.com/claims/multipleauthn";
        let required = |s: &Sso| match &s.providers[0].kind {
            Kind::SamlSp { authn_context, attributes, .. } => (authn_context.clone(), attributes.authn_methods.clone()),
            _ => unreachable!(),
        };
        assert_eq!(required(&native(&[]).unwrap()), (None, None), "nothing required by default");
        let s = native(&[("SSO_CORP_AUTHN_CONTEXT", "http://schemas.microsoft.com/claims/multipleauthn, urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract ,http://schemas.microsoft.com/claims/multipleauthn")]).unwrap();
        let (c, m) = required(&s);
        assert_eq!(c.unwrap(), saml_sp::AuthnContext { accepted: vec![MFA.into(), "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract".into()], request: false }, "in order, each once, not requested by default");
        assert_eq!(m, None);
        let s = native(&[("SSO_CORP_AUTHN_CONTEXT", "mfa"), ("SSO_CORP_AUTHN_METHODS_ATTRIBUTE", "amr"), ("SSO_CORP_REQUEST_AUTHN_CONTEXT", "True")]).unwrap();
        let (c, m) = required(&s);
        assert_eq!((c.unwrap().request, m.as_deref()), (true, Some("amr")));
        assert!(!required(&native(&[("SSO_CORP_AUTHN_CONTEXT", MFA), ("SSO_CORP_REQUEST_AUTHN_CONTEXT", "false")]).unwrap()).0.unwrap().request);
        let many: &'static str = (0..=saml_sp::MAX_AUTHN_CONTEXTS).map(|i| format!("urn:c{i}")).collect::<Vec<_>>().join(",").leak();
        for (vars, why) in [
            (vec![("SSO_CORP_AUTHN_METHODS_ATTRIBUTE", "amr")], "a methods attribute with nothing to require"),
            (vec![("SSO_CORP_REQUEST_AUTHN_CONTEXT", "true")], "asking for nothing"),
            (vec![("SSO_CORP_REQUEST_AUTHN_CONTEXT", "false")], "a setting that looks like a check, without one"),
            (vec![("SSO_CORP_AUTHN_CONTEXT", MFA), ("SSO_CORP_REQUEST_AUTHN_CONTEXT", "yes")], "not true or false"),
            (vec![("SSO_CORP_AUTHN_CONTEXT", "multi factor")], "not a URI or token"),
            (vec![("SSO_CORP_AUTHN_CONTEXT", many)], "too many"),
            (vec![("SSO_CORP_AUTHN_CONTEXT", MFA), ("SSO_CORP_AUTHN_METHODS_ATTRIBUTE", "my methods")], "not an attribute name"),
        ] {
            assert!(native(&vars).is_err(), "{why}");
        }
        let e = native(&[("SSO_CORP_AUTHN_METHODS_ATTRIBUTE", "amr")]).err().unwrap();
        assert!(e.contains("SSO_CORP_AUTHN_METHODS_ATTRIBUTE needs SSO_CORP_AUTHN_CONTEXT"), "{e}");
        assert!(saml(&[("SSO_ADFS_AUTHN_CONTEXT", MFA)]).is_err(), "native only: the broker decides how people sign in");
        assert!(entra(&[("SSO_ENTRA_AUTHN_CONTEXT", MFA)]).is_err(), "SAML only");
    }

    #[test]
    fn reads_the_identity_assurance_required_and_refuses_unclear_settings() {
        const MEDIUM: &str = "https://refeds.org/assurance/IAP/medium";
        let required = |s: &Sso| match &s.providers[0].kind {
            Kind::SamlSp { assurance, attributes, .. } => (assurance.clone(), attributes.assurance.clone()),
            _ => unreachable!(),
        };
        assert_eq!(required(&native(&[]).unwrap()), (vec![], None), "nothing required or read by default");
        let s = native(&[("SSO_CORP_ASSURANCE", "https://refeds.org/assurance/IAP/medium, https://refeds.org/assurance/ID/unique ,https://refeds.org/assurance/IAP/medium")]).unwrap();
        assert_eq!(
            required(&s),
            (vec![saml_sp::RAF.to_string(), MEDIUM.into(), "https://refeds.org/assurance/ID/unique".into()], Some(saml_sp::EDU_PERSON_ASSURANCE.into())),
            "RAF's conformance value first, then the admin's in order, each once, from eduPersonAssurance"
        );
        let s = native(&[("SSO_CORP_ASSURANCE", "urn:example:loa:2,https://refeds.org/assurance"), ("SSO_CORP_ASSURANCE_ATTRIBUTE", "assurance")]).unwrap();
        assert_eq!(required(&s), (vec!["urn:example:loa:2".to_string(), saml_sp::RAF.into()], Some("assurance".into())), "other frameworks as they are, from the attribute named");
        let s = native(&[("SSO_CORP_ASSURANCE", "https://refeds.org/assurance")]).unwrap();
        assert_eq!(required(&s).0, [saml_sp::RAF], "conformance alone");
        let many: &'static str = (0..saml_sp::MAX_ASSURANCE).map(|i| format!("{}/x{i}", saml_sp::RAF)).collect::<Vec<_>>().join(",").leak();
        for (vars, why) in [
            (vec![("SSO_CORP_ASSURANCE_ATTRIBUTE", "assurance")], "an attribute with nothing to require"),
            (vec![("SSO_CORP_ASSURANCE", "IAP medium")], "not a URI"),
            (vec![("SSO_CORP_ASSURANCE", many)], "too many, with RAF's own value added"),
            (vec![("SSO_CORP_ASSURANCE", MEDIUM), ("SSO_CORP_ASSURANCE_ATTRIBUTE", "my assurance")], "not an attribute name"),
        ] {
            assert!(native(&vars).is_err(), "{why}");
        }
        let e = native(&[("SSO_CORP_ASSURANCE_ATTRIBUTE", "assurance")]).err().unwrap();
        assert!(e.contains("SSO_CORP_ASSURANCE_ATTRIBUTE needs SSO_CORP_ASSURANCE"), "{e}");
        assert!(saml(&[("SSO_ADFS_ASSURANCE", MEDIUM)]).is_err(), "native only");
        assert!(entra(&[("SSO_ENTRA_ASSURANCE", MEDIUM)]).is_err(), "SAML only");
    }

    #[test]
    fn reads_how_fresh_a_sign_in_must_be_and_refuses_unclear_settings() {
        let freshness = |s: &Sso| match &s.providers[0].kind {
            Kind::SamlSp { freshness, .. } => freshness.clone(),
            _ => unreachable!(),
        };
        let f = freshness(&native(&[]).unwrap());
        assert_eq!(f, saml_sp::Freshness { force_authn: false, max_authn_age_ms: None, idp_session_limit: true }, "the IdP's session limit holds by default");
        assert!(freshness(&native(&[("SSO_CORP_FORCE_AUTHN", "True")]).unwrap()).force_authn);
        assert_eq!(freshness(&native(&[("SSO_CORP_MAX_AUTHN_AGE", "8h")]).unwrap()).max_authn_age_ms, Some(8 * 3_600_000));
        assert_eq!(freshness(&native(&[("SSO_CORP_MAX_AUTHN_AGE", " ")]).unwrap()).max_authn_age_ms, None, "empty is unset, not zero");
        assert!(!freshness(&native(&[("SSO_CORP_IDP_SESSION_LIMIT", "OFF")]).unwrap()).idp_session_limit);
        for (vars, why) in [
            (vec![("SSO_CORP_FORCE_AUTHN", "yes")], "not true or false"),
            (vec![("SSO_CORP_IDP_SESSION_LIMIT", "false")], "not on or off"),
            (vec![("SSO_CORP_MAX_AUTHN_AGE", "1m")], "shorter than a sign-in takes"),
            (vec![("SSO_CORP_MAX_AUTHN_AGE", "8 hours")], "not a duration"),
            (vec![("SSO_CORP_MAX_AUTHN_AGE", "400d")], "longer than a year"),
        ] {
            assert!(native(&vars).is_err(), "{why}");
        }
        let e = native(&[("SSO_CORP_FORCE_AUTHN", "true"), ("SSO_CORP_MAX_AUTHN_AGE", "1h")]).err().unwrap();
        assert!(e.contains("SSO_CORP_FORCE_AUTHN already asks for a new sign-in every time") && e.contains("remove one of them"), "{e}");
        for k in ["FORCE_AUTHN", "MAX_AUTHN_AGE", "IDP_SESSION_LIMIT"] {
            let v = if k == "MAX_AUTHN_AGE" { "1h" } else if k == "IDP_SESSION_LIMIT" { "off" } else { "true" };
            assert!(saml(&[(format!("SSO_ADFS_{k}").leak(), v)]).is_err(), "{k}: native only, the broker keeps its own session");
            assert!(entra(&[(format!("SSO_ENTRA_{k}").leak(), v)]).is_err(), "{k}: SAML only");
        }
    }

    #[test]
    fn reads_the_sp_signing_settings() {
        let s = native(&[("SSO_CORP_SIGN_REQUESTS", "TRUE")]).unwrap();
        assert!(matches!(&s.providers[0].kind, Kind::SamlSp { sign_requests: true, sp_cert: None, .. }));

        let dir = std::env::temp_dir().join(format!("superbot-sp-cert-{}", random_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let (key, _) = SpKey::generate("test").unwrap();
        let (good, junk) = (dir.join("sp.pem"), dir.join("junk.pem"));
        std::fs::write(&good, format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", key.cert)).unwrap();
        std::fs::write(&junk, "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n").unwrap();
        let leak = |p: &std::path::Path| -> &'static str { Box::leak(p.to_string_lossy().into_owned().into_boxed_str()) };
        let s = native(&[("SSO_CORP_SP_CERT_FILE", leak(&good)), ("SSO_CORP_IDP_METADATA_URL", "https://idp.example/metadata")]).unwrap();
        let p = &s.providers[0];
        assert!(matches!(&p.kind, Kind::SamlSp { sp_cert: Some(c), .. } if *c == key.cert));
        assert!(p.not_ready().is_some_and(|n| n.contains("SSO_CORP_PRIVATE_KEY")), "the key is the provider's secret: {:?}", p.not_ready());
        assert!(native(&[("SSO_CORP_SP_CERT_FILE", leak(&junk))]).is_err(), "not a certificate");

        // A key that isn't the certificate's keeps it off offer; the right one makes it ready.
        let id = format!("spk{}", random_hex());
        let up = id.to_ascii_uppercase();
        let var = |k: &str| -> &'static str { Box::leak(format!("SSO_{up}_{k}").into_boxed_str()) };
        let vars = [
            ("SSO_PROVIDERS", leak(std::path::Path::new(&id))),
            ("SSO_PUBLIC_URL", "https://bot.example.com"),
            (var("TYPE"), "saml"),
            (var("IDP_ENTITY_ID"), ADFS),
            (var("IDP_METADATA_URL"), "https://idp.example/metadata"),
            (var("SP_CERT_FILE"), leak(&good)),
        ];
        let s = parse(&vars).unwrap();
        let p = &s.providers[0];
        let pem = |der: &[u8]| rcgen::KeyPair::try_from(der).unwrap().serialize_pem();
        let (_, other) = SpKey::generate("other").unwrap();
        crate::secrets::global().put(var("PRIVATE_KEY"), &pem(&other)).unwrap();
        assert!(p.not_ready().is_some_and(|n| n.contains("isn't for the SP key")), "{:?}", p.not_ready());
        let (mine, der) = SpKey::generate("mine").unwrap();
        std::fs::write(&good, format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", mine.cert)).unwrap();
        let s = parse(&vars).unwrap();
        let p = &s.providers[0];
        crate::secrets::global().put(var("PRIVATE_KEY"), &pem(&der)).unwrap();
        assert_eq!(p.not_ready(), None);
        assert_eq!(p.configured_sp_key(KeyUse::Signing).unwrap().info.sha256, mine.info.sha256);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reads_the_encrypted_assertion_settings() {
        assert!(matches!(&native(&[]).unwrap().providers[0].kind, Kind::SamlSp { encryption: Encryption::Off, enc_cert: None, .. }), "off unless asked");
        for (v, want) in [("allow", Encryption::Allow), ("REQUIRE", Encryption::Require), ("off", Encryption::Off)] {
            let s = native(&[("SSO_CORP_ENCRYPTED_ASSERTIONS", v)]).unwrap();
            assert!(matches!(&s.providers[0].kind, Kind::SamlSp { encryption, enc_cert: None, .. } if *encryption == want), "{v}");
        }
        assert!(native(&[("SSO_CORP_ENCRYPTED_ASSERTIONS", "true")]).err().unwrap().contains("off, allow, or require"));
        assert!(saml(&[("SSO_ADFS_ENCRYPTED_ASSERTIONS", "allow")]).is_err(), "the bridge decrypts in Keycloak");

        // AES-CBC in signed responses (ADR 0218): off unless asked, and only with encryption on.
        let aes_cbc = |s: &Sso| match &s.providers[0].kind {
            Kind::SamlSp { aes_cbc, .. } => *aes_cbc,
            _ => unreachable!(),
        };
        assert_eq!(aes_cbc(&native(&[("SSO_CORP_ENCRYPTED_ASSERTIONS", "require")]).unwrap()), AesCbc::Off);
        for v in ["signed-response", "Signed-Response"] {
            assert_eq!(aes_cbc(&native(&[("SSO_CORP_ENCRYPTED_ASSERTIONS", "allow"), ("SSO_CORP_AES_CBC", v)]).unwrap()), AesCbc::SignedResponse, "{v}");
        }
        assert_eq!(aes_cbc(&native(&[("SSO_CORP_AES_CBC", "off")]).unwrap()), AesCbc::Off, "off needs nothing else");
        let err = native(&[("SSO_CORP_ENCRYPTED_ASSERTIONS", "allow"), ("SSO_CORP_AES_CBC", "true")]).err().unwrap();
        assert!(err.contains("SSO_CORP_AES_CBC must be off or signed-response"), "{err}");
        let err = native(&[("SSO_CORP_AES_CBC", "signed-response")]).err().unwrap();
        assert!(err.contains("SSO_CORP_AES_CBC is only for SSO_CORP_ENCRYPTED_ASSERTIONS=allow or require"), "{err}");
        assert!(saml(&[("SSO_ADFS_AES_CBC", "signed-response")]).is_err(), "native SAML only");

        let dir = std::env::temp_dir().join(format!("superbot-sp-enc-{}", random_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let (sign, _) = SpKey::generate("sign").unwrap();
        let (enc, enc_der) = SpKey::generate("enc").unwrap();
        let (sign_pem, enc_pem) = (dir.join("sign.pem"), dir.join("enc.pem"));
        let write = |p: &std::path::Path, k: &SpKey| std::fs::write(p, format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", k.cert)).unwrap();
        write(&sign_pem, &sign);
        write(&enc_pem, &enc);
        let leak = |p: &std::path::Path| -> &'static str { Box::leak(p.to_string_lossy().into_owned().into_boxed_str()) };
        let err = native(&[("SSO_CORP_SP_ENCRYPTION_CERT_FILE", leak(&enc_pem))]).err().unwrap();
        assert!(err.contains("only for SSO_CORP_ENCRYPTED_ASSERTIONS=allow or require"), "{err}");
        let err = native(&[("SSO_CORP_ENCRYPTED_ASSERTIONS", "allow"), ("SSO_CORP_SP_CERT_FILE", leak(&sign_pem)), ("SSO_CORP_SP_ENCRYPTION_CERT_FILE", leak(&sign_pem))]).err().unwrap();
        assert!(err.contains("one key for signing, another for encryption"), "{err}");
        // Another certificate, but for the signing certificate's key: still one key.
        let (_, sign_der) = SpKey::generate("sign").unwrap();
        let reissue = |cn: &str| {
            let kp = rcgen::KeyPair::try_from(sign_der.as_slice()).unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.distinguished_name.push(rcgen::DnType::CommonName, cn);
            format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", base64::engine::general_purpose::STANDARD.encode(params.self_signed(&kp).unwrap().der()))
        };
        let (first, second) = (dir.join("first.pem"), dir.join("second.pem"));
        std::fs::write(&first, reissue("signing")).unwrap();
        std::fs::write(&second, reissue("encryption")).unwrap();
        assert_ne!(std::fs::read(&first).unwrap(), std::fs::read(&second).unwrap());
        let err = native(&[("SSO_CORP_ENCRYPTED_ASSERTIONS", "allow"), ("SSO_CORP_SP_CERT_FILE", leak(&first)), ("SSO_CORP_SP_ENCRYPTION_CERT_FILE", leak(&second))]).err().unwrap();
        assert!(err.contains("one key for signing, another for encryption"), "{err}");
        assert!(native(&[("SSO_CORP_ENCRYPTED_ASSERTIONS", "allow"), ("SSO_CORP_SP_CERT_FILE", leak(&sign_pem)), ("SSO_CORP_SP_ENCRYPTION_CERT_FILE", leak(&enc_pem))]).is_ok(), "two keys");
        assert!(native(&[("SSO_CORP_ENCRYPTED_ASSERTIONS", "allow"), ("SSO_CORP_SP_ENCRYPTION_CERT_FILE", "/nonexistent/enc.pem")]).is_err());

        // Its own key, as its own secret: not offered until that is set and matches.
        let id = format!("enc{}", random_hex());
        let up = id.to_ascii_uppercase();
        let var = |k: &str| -> &'static str { Box::leak(format!("SSO_{up}_{k}").into_boxed_str()) };
        let vars = [
            ("SSO_PROVIDERS", leak(std::path::Path::new(&id))),
            ("SSO_PUBLIC_URL", "https://bot.example.com"),
            (var("TYPE"), "saml"),
            (var("IDP_ENTITY_ID"), ADFS),
            (var("IDP_METADATA_URL"), "https://idp.example/metadata"),
            (var("ENCRYPTED_ASSERTIONS"), "require"),
            (var("SP_ENCRYPTION_CERT_FILE"), leak(&enc_pem)),
        ];
        let s = parse(&vars).unwrap();
        let p = &s.providers[0];
        assert_eq!(p.sp_key_var(KeyUse::Encryption), format!("SSO_{up}_ENCRYPTION_PRIVATE_KEY"));
        assert!(p.not_ready().is_some_and(|n| n.contains("ENCRYPTION_PRIVATE_KEY") && n.contains("SP_ENCRYPTION_CERT_FILE")), "{:?}", p.not_ready());
        assert!(crate::secrets::server_secret(var("ENCRYPTION_PRIVATE_KEY")), "kept as a server secret, never in a bot's environment");
        let pem = |der: &[u8]| rcgen::KeyPair::try_from(der).unwrap().serialize_pem();
        let (_, other) = SpKey::generate("other").unwrap();
        crate::secrets::global().put(var("ENCRYPTION_PRIVATE_KEY"), &pem(&other)).unwrap();
        assert!(p.not_ready().is_some_and(|n| n.contains("isn't for the SP key")), "{:?}", p.not_ready());
        let s = parse(&vars).unwrap();
        let p = &s.providers[0];
        crate::secrets::global().put(var("ENCRYPTION_PRIVATE_KEY"), &pem(&enc_der)).unwrap();
        assert_eq!(p.not_ready(), None);
        assert_eq!(p.configured_sp_key(KeyUse::Encryption).unwrap().info.sha256, enc.info.sha256);
        assert!(p.configured_sp_key(KeyUse::Signing).is_err(), "the signing key is botd's own here");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sp_keys_may_be_ecdsa_for_signing_but_not_for_encryption() {
        let dir = std::env::temp_dir().join(format!("superbot-sp-ec-{}", random_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let leak = |p: &std::path::Path| -> &'static str { Box::leak(p.to_string_lossy().into_owned().into_boxed_str()) };
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, "SuperBot SAML SP");
        let cert = dir.join("ec.pem");
        std::fs::write(&cert, params.self_signed(&key).unwrap().pem()).unwrap();
        let err = native(&[("SSO_CORP_ENCRYPTED_ASSERTIONS", "allow"), ("SSO_CORP_SP_ENCRYPTION_CERT_FILE", leak(&cert))]).err().unwrap();
        assert!(err.contains("must be an RSA certificate"), "{err}");

        let id = format!("ec{}", random_hex());
        let up = id.to_ascii_uppercase();
        let var = |k: &str| -> &'static str { Box::leak(format!("SSO_{up}_{k}").into_boxed_str()) };
        let vars = [
            ("SSO_PROVIDERS", leak(std::path::Path::new(&id))),
            ("SSO_PUBLIC_URL", "https://bot.example.com"),
            (var("TYPE"), "saml"),
            (var("IDP_ENTITY_ID"), ADFS),
            (var("IDP_METADATA_URL"), "https://idp.example/metadata"),
            (var("SP_CERT_FILE"), leak(&cert)),
        ];
        let s = parse(&vars).unwrap();
        let p = &s.providers[0];
        crate::secrets::global().put(var("PRIVATE_KEY"), &key.serialize_pem()).unwrap();
        assert_eq!(p.not_ready(), None);
        assert_eq!(p.configured_sp_key(KeyUse::Signing).unwrap().sig_alg(), xmldsig::ECDSA_SHA384, "signs with ecdsa-sha384");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reads_the_signed_metadata_settings() {
        use saml_sp::test_idp::{IDP, metadata, signed_metadata};
        use xmldsig::test_signer::signers;
        let dir = std::env::temp_dir().join(format!("superbot-md-trust-{}", random_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let leak = |p: &std::path::Path| -> &'static str { Box::leak(p.to_string_lossy().into_owned().into_boxed_str()) };
        let pem = |c: &str| format!("-----BEGIN CERTIFICATE-----\n{c}\n-----END CERTIFICATE-----\n");
        let (anchor, rollover, junk) = (dir.join("anchor.pem"), dir.join("both.pem"), dir.join("junk.pem"));
        std::fs::write(&anchor, pem(&signers()[1].cert)).unwrap();
        std::fs::write(&rollover, format!("{}{}", pem(&signers()[1].cert), pem(&signers()[0].cert))).unwrap();
        std::fs::write(&junk, pem("bm90IGEgY2VydA==")).unwrap();

        let trust = |s: &Sso| match &s.providers[0].kind {
            Kind::SamlSp { metadata_trust, .. } => metadata_trust.as_ref().map(|t| (t.certs.len(), t.require)),
            _ => unreachable!(),
        };
        assert_eq!(trust(&native(&[]).unwrap()), None, "off unless a certificate is set");
        assert_eq!(trust(&native(&[("SSO_CORP_METADATA_SIGNING_CERT_FILE", leak(&anchor))]).unwrap()), Some((1, true)), "required with a certificate");
        assert_eq!(trust(&native(&[("SSO_CORP_METADATA_SIGNING_CERT_FILE", leak(&rollover)), ("SSO_CORP_SIGNED_METADATA", "allow")]).unwrap()), Some((2, false)), "every certificate in the file");
        assert_eq!(trust(&native(&[("SSO_CORP_SIGNED_METADATA", "off")]).unwrap()), None);
        let err = |extra: &[(&'static str, &'static str)]| native(extra).err().unwrap();
        assert!(err(&[("SSO_CORP_SIGNED_METADATA", "require")]).contains("needs SSO_CORP_METADATA_SIGNING_CERT_FILE"));
        assert!(err(&[("SSO_CORP_SIGNED_METADATA", "allow")]).contains("needs SSO_CORP_METADATA_SIGNING_CERT_FILE"));
        assert!(err(&[("SSO_CORP_METADATA_SIGNING_CERT_FILE", leak(&anchor)), ("SSO_CORP_SIGNED_METADATA", "off")]).contains("would ignore"));
        assert!(err(&[("SSO_CORP_METADATA_SIGNING_CERT_FILE", leak(&anchor)), ("SSO_CORP_SIGNED_METADATA", "yes")]).contains("off, allow, or require"));
        assert!(err(&[("SSO_CORP_METADATA_SIGNING_CERT_FILE", leak(&junk))]).starts_with("SSO_CORP_METADATA_SIGNING_CERT_FILE: "));
        assert!(err(&[("SSO_CORP_METADATA_SIGNING_CERT_FILE", "/nonexistent/anchor.pem")]).contains("/nonexistent/anchor.pem"));
        assert!(saml(&[("SSO_ADFS_METADATA_SIGNING_CERT_FILE", leak(&anchor))]).is_err(), "the bridge reads metadata in Keycloak");
        assert!(with_base(&[("SSO_PROVIDERS", "okta"), ("SSO_OKTA_TYPE", "oidc"), ("SSO_OKTA_ISSUER", "https://okta.example"), ("SSO_OKTA_CLIENT_ID", "x")], &[("SSO_OKTA_SIGNED_METADATA", "allow")]).is_err());

        // A metadata file is checked at startup: unsigned or badly signed, botd won't start.
        let (unsigned, signed, forged) = (dir.join("unsigned.xml"), dir.join("signed.xml"), dir.join("forged.xml"));
        std::fs::write(&unsigned, metadata()).unwrap();
        std::fs::write(&signed, signed_metadata(&metadata(), &signers()[1])).unwrap();
        std::fs::write(&forged, signed_metadata(&metadata(), &signers()[0])).unwrap();
        let file = |f: &std::path::Path, mode: &'static str| {
            let base = [("SSO_PROVIDERS", "corp"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_CORP_TYPE", "saml"), ("SSO_CORP_IDP_ENTITY_ID", IDP)];
            with_base(&base, &[("SSO_CORP_IDP_METADATA_FILE", leak(f)), ("SSO_CORP_METADATA_SIGNING_CERT_FILE", leak(&anchor)), ("SSO_CORP_SIGNED_METADATA", mode)])
        };
        assert!(file(&signed, "require").unwrap().providers[0].idp_loaded().is_some());
        let e = file(&unsigned, "require").err().unwrap();
        assert!(e.contains("SSO_CORP_IDP_METADATA_FILE") && e.contains("isn't signed"), "{e}");
        assert!(file(&unsigned, "allow").is_ok());
        assert!(file(&forged, "allow").err().unwrap().contains("bad_signature"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reads_an_mdq_source_only_with_a_signer_it_requires() {
        use xmldsig::test_signer::signers;
        let dir = std::env::temp_dir().join(format!("superbot-mdq-{}", random_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let anchor = dir.join("federation.pem");
        std::fs::write(&anchor, format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", signers()[1].cert)).unwrap();
        let anchor: &'static str = Box::leak(anchor.to_string_lossy().into_owned().into_boxed_str());

        let s = native(&[("SSO_CORP_IDP_MDQ_URL", "https://mdq.example.org/"), ("SSO_CORP_METADATA_SIGNING_CERT_FILE", anchor)]).unwrap();
        let p = &s.providers[0];
        let Kind::SamlSp { source, metadata_trust: Some(t), .. } = &p.kind else { panic!("trusted") };
        assert_eq!(*source, IdpSource::Mdq("https://mdq.example.org".into()));
        assert_eq!((source.name(), source.setting(), t.require, t.query), ("mdq", Some("IDP_MDQ_URL"), true, true));
        let url = source.url_for(ADFS).unwrap();
        assert!(url.starts_with("https://mdq.example.org/entities/http%3A%2F%2F"));
        assert_eq!(p.reaches()[0], ("SSO_CORP_IDP_MDQ_URL".into(), url, "MDQ metadata"));
        assert!(p.not_ready().is_none(), "offered: fetched when needed, as a metadata URL");
        let plain = native(&[("SSO_CORP_IDP_METADATA_URL", "https://idp.example/m"), ("SSO_CORP_METADATA_SIGNING_CERT_FILE", anchor)]).unwrap();
        assert!(matches!(&plain.providers[0].kind, Kind::SamlSp { metadata_trust: Some(t), .. } if !t.query), "only MDQ answers are held to MDQ's rules");

        let err = |extra: &[(&'static str, &'static str)]| native(extra).err().unwrap();
        let mdq = ("SSO_CORP_IDP_MDQ_URL", "https://mdq.example.org");
        let signer = ("SSO_CORP_METADATA_SIGNING_CERT_FILE", anchor);
        assert!(err(&[mdq]).contains("needs SSO_CORP_METADATA_SIGNING_CERT_FILE"), "never unsigned");
        assert!(err(&[mdq, signer, ("SSO_CORP_SIGNED_METADATA", "allow")]).contains("unsigned MDQ answers"));
        assert!(native(&[mdq, signer, ("SSO_CORP_SIGNED_METADATA", "require")]).is_ok());
        assert!(err(&[mdq, signer, ("SSO_CORP_IDP_METADATA_URL", "https://idp.example/m")]).contains("remove SSO_CORP_IDP_METADATA_URL"));
        assert!(err(&[mdq, signer, ("SSO_CORP_IDP_METADATA_FILE", "/x.xml")]).contains("remove"));
        for bad in ["http://mdq.example.org", "https://mdq.example.org/?entity=x", "https://mdq.example.org/#x", "mdq.example.org"] {
            assert!(err(&[("SSO_CORP_IDP_MDQ_URL", bad), signer]).contains("https base URL"), "{bad}");
        }
        assert!(saml(&[("SSO_ADFS_IDP_MDQ_URL", "https://mdq.example.org")]).is_err(), "a native setting on the bridge");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reads_several_idps_of_a_federation_only_from_its_mdq_server() {
        use xmldsig::test_signer::signers;
        let dir = std::env::temp_dir().join(format!("superbot-idps-{}", random_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let anchor = dir.join("federation.pem");
        std::fs::write(&anchor, format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", signers()[1].cert)).unwrap();
        let anchor: &'static str = Box::leak(anchor.to_string_lossy().into_owned().into_boxed_str());
        const A: &str = "https://idp.uni-a.example/idp/shibboleth";
        const B: &str = "https://login.uni-b.example/saml?v=2";
        let fed = [("SSO_CORP_IDP_ENTITY_ID", ""), ("SSO_CORP_IDP_MDQ_URL", "https://mdq.example.org"), ("SSO_CORP_METADATA_SIGNING_CERT_FILE", anchor)];
        let several = |extra: &[(&'static str, &'static str)]| native(&[&fed[..], extra].concat());

        let s = several(&[("SSO_CORP_IDP_ENTITY_IDS", "https://idp.uni-a.example/idp/shibboleth, https://login.uni-b.example/saml?v=2,https://idp.uni-a.example/idp/shibboleth")]).unwrap();
        let p = &s.providers[0];
        assert_eq!(p.idps(), [A, B], "listed once each, in order");
        assert!(p.several_idps() && p.not_ready().is_none());
        let urls: Vec<String> = p.reaches().into_iter().map(|(k, u, _)| format!("{k} {u}")).collect();
        assert_eq!(urls, [format!("SSO_CORP_IDP_MDQ_URL {}", saml_sp::mdq_url("https://mdq.example.org", A)), format!("SSO_CORP_IDP_MDQ_URL {}", saml_sp::mdq_url("https://mdq.example.org", B))]);
        assert!(p.audience().contains("2 SAML IdPs") && p.audience().contains(B), "{}", p.audience());
        // Identities live under the IdP that signed the person in, so linking says which.
        assert!(p.issuer_for(None).unwrap_err().contains("--idp"));
        assert_eq!(p.issuer_at(B).unwrap(), B);
        assert!(p.issuer_at("https://idp.other.example").is_err());
        assert_eq!(p.idp_of(&format!("{B}|alice")).as_deref(), Some(B));
        assert_eq!(p.idp_of(&format!("{A}|staff|alice")).as_deref(), Some(A), "the NameID may hold |");
        assert_eq!(p.idp_of("https://idp.other.example|bob"), None);
        let one = native(&[]).unwrap();
        assert_eq!((one.providers[0].idps(), one.providers[0].several_idps()), (&[ADFS.to_string()][..], false));

        let err = |extra: &[(&'static str, &'static str)]| several(extra).err().unwrap();
        let two = ("SSO_CORP_IDP_ENTITY_IDS", "https://a.example/idp,https://b.example/idp");
        assert!(err(&[two, ("SSO_CORP_IDP_ENTITY_ID", ADFS)]).contains("not both"));
        assert!(err(&[("SSO_CORP_IDP_ENTITY_IDS", "https://a.example/idp")]).contains("set SSO_CORP_IDP_ENTITY_ID instead"));
        assert!(err(&[("SSO_CORP_IDP_ENTITY_IDS", "https://a.example/idp,not an entity id")]).contains("not an entity ID"));
        assert!(err(&[("SSO_CORP_IDP_ENTITY_IDS", "urn:example:idp,urn:example:idp|staff")]).contains("has a |"), "A's staff|alice would be B's alice");
        let many: &'static str = Box::leak((0..=saml_sp::MAX_IDPS).map(|i| format!("https://idp{i}.example")).collect::<Vec<_>>().join(",").into_boxed_str());
        assert!(err(&[("SSO_CORP_IDP_ENTITY_IDS", many)]).contains("at most"));
        assert!(err(&[two, ("SSO_CORP_IDP_MDQ_URL", ""), ("SSO_CORP_IDP_METADATA_URL", "https://idp.example/m")]).contains("needs SSO_CORP_IDP_MDQ_URL"));
        assert!(err(&[two, ("SSO_CORP_IDP_MDQ_URL", "")]).contains("needs SSO_CORP_IDP_MDQ_URL"), "nor imported");
        // Groups are each IdP's (ADR 0287): a required group must be scoped to say whose.
        assert!(several(&[two, ("SSO_CORP_GROUPS_ATTRIBUTE", "groups")]).is_ok());
        assert!(err(&[two, ("SSO_CORP_GROUPS_ATTRIBUTE", "groups"), ("SSO_CORP_REQUIRED_GROUPS", "member@a.example,staff")]).contains("staff isn't scoped to a domain"));
        assert!(err(&[two, ("SSO_CORP_GROUPS_ATTRIBUTE", "groups"), ("SSO_CORP_REQUIRED_GROUPS", "member@localhost")]).contains("isn't scoped"));
        let s = several(&[two, ("SSO_CORP_GROUPS_ATTRIBUTE", "groups"), ("SSO_CORP_REQUIRED_GROUPS", "member@a.example, faculty@b.example")]).unwrap();
        assert!(matches!(&s.providers[0].kind, Kind::SamlSp { required_groups, .. } if required_groups == &["member@a.example", "faculty@b.example"]));
        let s = several(&[two, ("SSO_CORP_IDP_INITIATED", "restart")]).unwrap();
        assert!(matches!(&s.providers[0].kind, Kind::SamlSp { idp_initiated: IdpInitiated::Restart, .. }), "each IdP's tile restarts at that IdP (ADR 0290)");
        assert!(native(&[("SSO_CORP_IDP_ENTITY_ID", ""), two]).err().unwrap().contains("needs SSO_CORP_IDP_MDQ_URL"));
        assert!(saml(&[("SSO_ADFS_IDP_ENTITY_IDS", "https://a.example/idp,https://b.example/idp")]).is_err(), "a native setting on the bridge");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reads_one_or_several_idps_from_a_signed_federation_aggregate() {
        use xmldsig::test_signer::signers;
        let dir = std::env::temp_dir().join(format!("superbot-aggregate-{}", random_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let anchor = dir.join("federation.pem");
        std::fs::write(&anchor, format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", signers()[1].cert)).unwrap();
        let anchor: &'static str = Box::leak(anchor.to_string_lossy().into_owned().into_boxed_str());
        let url = "https://md.example.org/federation-metadata.xml";
        let agg = ("SSO_CORP_IDP_AGGREGATE_URL", url);
        let signer = ("SSO_CORP_METADATA_SIGNING_CERT_FILE", anchor);

        let s = native(&[agg, signer]).unwrap();
        let p = &s.providers[0];
        let Kind::SamlSp { source, metadata_trust: Some(t), .. } = &p.kind else { panic!("trusted") };
        assert_eq!(*source, IdpSource::Aggregate(url.into()));
        assert_eq!((source.name(), source.setting(), source.fetched(), t.require, t.query), ("aggregate", Some("IDP_AGGREGATE_URL"), true, true, false), "not held to MDQ's rules");
        assert_eq!(source.url_for(ADFS).as_deref(), Some(url));
        assert_eq!(p.reaches(), [("SSO_CORP_IDP_AGGREGATE_URL".into(), url.into(), "metadata aggregate")]);
        assert!(p.not_ready().is_none(), "offered: fetched when needed");
        let two = ("SSO_CORP_IDP_ENTITY_IDS", "https://a.example/idp,https://b.example/idp");
        let s = native(&[("SSO_CORP_IDP_ENTITY_ID", ""), two, agg, signer]).unwrap();
        assert_eq!((s.providers[0].idps().len(), s.providers[0].reaches().len()), (2, 1), "one download for every IdP");

        let err = |extra: &[(&'static str, &'static str)]| native(extra).err().unwrap();
        assert!(err(&[agg]).contains("needs SSO_CORP_METADATA_SIGNING_CERT_FILE"), "never unsigned");
        assert!(err(&[agg, signer, ("SSO_CORP_SIGNED_METADATA", "allow")]).contains("unsigned aggregate"));
        assert!(native(&[agg, signer, ("SSO_CORP_SIGNED_METADATA", "require")]).is_ok());
        for other in [("SSO_CORP_IDP_METADATA_URL", "https://idp.example/m"), ("SSO_CORP_IDP_METADATA_FILE", "/x.xml"), ("SSO_CORP_IDP_MDQ_URL", "https://mdq.example.org")] {
            assert!(err(&[agg, signer, other]).contains("remove SSO_CORP_IDP_METADATA_URL, SSO_CORP_IDP_METADATA_FILE and SSO_CORP_IDP_MDQ_URL"), "{other:?}");
        }
        for bad in ["http://md.example.org/m.xml", "https://md.example.org/m.xml#x", "md.example.org"] {
            assert!(err(&[("SSO_CORP_IDP_AGGREGATE_URL", bad), signer]).contains("https URL of the federation's signed metadata aggregate"), "{bad}");
        }
        assert!(err(&[("SSO_CORP_IDP_ENTITY_ID", ""), two]).contains("needs SSO_CORP_IDP_MDQ_URL or SSO_CORP_IDP_AGGREGATE_URL"));
        assert!(saml(&[("SSO_ADFS_IDP_AGGREGATE_URL", url)]).is_err(), "a native setting on the bridge");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn takes_every_idp_of_a_federation_from_its_aggregate_only() {
        use xmldsig::test_signer::signers;
        let dir = std::env::temp_dir().join(format!("superbot-every-idp-{}", random_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let anchor = dir.join("federation.pem");
        std::fs::write(&anchor, format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", signers()[1].cert)).unwrap();
        let anchor: &'static str = Box::leak(anchor.to_string_lossy().into_owned().into_boxed_str());
        let url = "https://md.example.org/federation-metadata.xml";
        let agg = ("SSO_CORP_IDP_AGGREGATE_URL", url);
        let signer = ("SSO_CORP_METADATA_SIGNING_CERT_FILE", anchor);
        let one = ("SSO_CORP_IDP_ENTITY_ID", "");
        let rs = "http://refeds.org/category/research-and-scholarship";
        let sirtfi = "https://refeds.org/sirtfi";

        let s = native(&[one, ("SSO_CORP_IDP_ENTITY_IDS", " ALL "), agg, signer]).unwrap();
        let p = &s.providers[0];
        assert_eq!((p.every_idp(), p.idps().len(), p.several_idps()), (Some(&EveryIdp::default()), 0, true));
        assert_eq!(p.reaches(), [("SSO_CORP_IDP_AGGREGATE_URL".into(), url.into(), "metadata aggregate")], "one download");
        assert!(p.not_ready().is_none() && p.listed_idps().is_empty() && !p.lists(ADFS), "none until it's read");
        assert!(p.issuer_for(None).unwrap_err().contains("--idp"));
        assert!(p.issuer_at(ADFS).unwrap_err().contains("aggregate"));
        assert_eq!(p.issuer_linked(ADFS).as_deref(), Ok(ADFS), "a SCIM tenant's IdP outlasts a read");
        assert!(p.issuer_linked("https://x.example/a|b").is_err());
        assert!(p.audience().contains("every SAML IdP"), "{}", p.audience());

        let cats = ("SSO_CORP_IDP_ENTITY_CATEGORIES", "http://refeds.org/category/research-and-scholarship, https://refeds.org/sirtfi,https://refeds.org/sirtfi");
        let s = native(&[one, ("SSO_CORP_IDP_ENTITY_IDS", "all"), cats, agg, signer]).unwrap();
        assert_eq!(s.providers[0].every_idp().unwrap().categories, [rs, sirtfi], "once each");

        let err = |extra: &[(&'static str, &'static str)]| native(extra).err().unwrap();
        assert!(err(&[one, ("SSO_CORP_IDP_ENTITY_IDS", "all"), ("SSO_CORP_IDP_MDQ_URL", "https://mdq.example.org")]).contains("needs SSO_CORP_IDP_AGGREGATE_URL"), "MDQ can't list them");
        assert!(err(&[("SSO_CORP_IDP_ENTITY_IDS", "all"), agg, signer]).contains("SSO_CORP_IDP_ENTITY_ID"), "not both");
        assert!(err(&[one, ("SSO_CORP_IDP_ENTITY_IDS", "all,https://a.example/idp"), agg, signer]).contains("alone"));
        assert!(err(&[one, ("SSO_CORP_IDP_ENTITY_IDS", "https://a.example/idp,https://b.example/idp"), cats, agg, signer]).contains("only for SSO_CORP_IDP_ENTITY_IDS=all"));
        assert!(err(&[one, ("SSO_CORP_IDP_ENTITY_IDS", "all"), ("SSO_CORP_IDP_ENTITY_CATEGORIES", "research"), agg, signer]).contains("not an entity category"));
        let long: &'static str = Box::leak(format!("urn:{}", "c".repeat(saml_sp::MAX_CATEGORY)).into_boxed_str());
        assert!(err(&[one, ("SSO_CORP_IDP_ENTITY_IDS", "all"), ("SSO_CORP_IDP_ENTITY_CATEGORIES", long), agg, signer]).contains("at most 256 characters"), "longer than metadata's are read");
        let nine: &'static str = Box::leak((0..9).map(|i| format!("urn:example:c{i}")).collect::<Vec<_>>().join(",").into_boxed_str());
        assert!(err(&[one, ("SSO_CORP_IDP_ENTITY_IDS", "all"), ("SSO_CORP_IDP_ENTITY_CATEGORIES", nine), agg, signer]).contains("at most 8"));
        assert!(err(&[one, ("SSO_CORP_IDP_ENTITY_IDS", "all"), ("SSO_CORP_JIT_ROLE", "member"), agg, signer]).contains("anyone any SAML IdP of the federation signs in"));
        assert!(saml(&[("SSO_ADFS_IDP_ENTITY_CATEGORIES", rs)]).is_err(), "a native setting on the bridge");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_discovery_service_is_only_for_several_idps() {
        use xmldsig::test_signer::signers;
        let dir = std::env::temp_dir().join(format!("superbot-discovery-{}", random_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let anchor = dir.join("federation.pem");
        std::fs::write(&anchor, format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", signers()[1].cert)).unwrap();
        let anchor: &'static str = Box::leak(anchor.to_string_lossy().into_owned().into_boxed_str());
        let agg = ("SSO_CORP_IDP_AGGREGATE_URL", "https://md.example.org/federation-metadata.xml");
        let signer = ("SSO_CORP_METADATA_SIGNING_CERT_FILE", anchor);
        let one = ("SSO_CORP_IDP_ENTITY_ID", "");
        let two = ("SSO_CORP_IDP_ENTITY_IDS", "https://a.example/idp,https://b.example/idp");
        let ds = |u: &'static str| ("SSO_CORP_DISCOVERY_URL", u);

        let s = native(&[one, two, agg, signer, ds("https://service.seamlessaccess.org/ds/")]).unwrap();
        assert_eq!(s.providers[0].discovery_service(), Some("https://service.seamlessaccess.org/ds/"));
        assert_eq!(s.discovery_response_url("corp"), "https://bot.example.com/api/auth/sso/corp/discovery");
        let s = native(&[one, ("SSO_CORP_IDP_ENTITY_IDS", "all"), agg, signer, ds("https://wayf.example.org/DS?lang=en")]).unwrap();
        assert_eq!(s.providers[0].discovery_service(), Some("https://wayf.example.org/DS?lang=en"), "a query of its own is kept");
        assert_eq!(native(&[one, two, agg, signer]).unwrap().providers[0].discovery_service(), None, "botd's chooser by default");

        let err = |extra: &[(&'static str, &'static str)]| native(extra).err().unwrap();
        assert!(err(&[ds("https://service.seamlessaccess.org/ds/")]).contains("only for SSO_CORP_IDP_ENTITY_IDS"), "one IdP: nothing to choose");
        for bad in ["http://ds.example.org/ds", "service.seamlessaccess.org/ds", "https://ds.example.org/ds#x"] {
            assert!(err(&[one, two, agg, signer, ds(bad)]).contains("must be the https URL"), "{bad}");
        }
        for ours in ["return", "entityID", "returnIDParam", "isPassive", "policy"] {
            let u: &'static str = Box::leak(format!("https://ds.example.org/ds?{ours}=x").into_boxed_str());
            assert!(err(&[one, two, agg, signer, ds(u)]).contains(&format!("botd sets {ours} itself")), "{ours}");
        }
        assert!(saml(&[("SSO_ADFS_DISCOVERY_URL", "https://ds.example.org/ds")]).is_err(), "a native setting on the bridge");
        assert!(with_base(&[("SSO_PROVIDERS", "corp"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_CORP_TYPE", "oidc"), ("SSO_CORP_ISSUER", "https://idp.example.com"), ("SSO_CORP_CLIENT_ID", "x"), ("SSO_CORP_DISCOVERY_URL", "https://ds.example.org/ds")], &[]).err().unwrap().contains("only for SSO_CORP_TYPE=saml"));

        // With every IdP, the chooser after the service searches where the service answered,
        // so a search never goes back to the service; and carries the sign-in's own parameters.
        let s = native(&[one, ("SSO_CORP_IDP_ENTITY_IDS", "all"), agg, signer, ds("https://service.seamlessaccess.org/ds/")]).unwrap();
        let q: HashMap<String, String> = [("session", "cookie"), ("q", "uni"), ("entityID", ""), ("idp", "x"), ("label", "Web")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        assert_eq!(carried(&q), [("label".to_string(), "Web".to_string()), ("session".into(), "cookie".into())], "sorted, without the pick or the search");
        assert_eq!(with_pairs("/api/auth/sso/corp/start", &carried(&q)), "/api/auth/sso/corp/start?label=Web&session=cookie");
        assert_eq!(with_pairs("/api/auth/sso/corp/start", &[]), "/api/auth/sso/corp/start");
        let res = chooser(&s.providers[0], &q, "/api/auth/sso/corp/discovery");
        let page = String::from_utf8(axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(page.contains(r#"<form method="get" action="/api/auth/sso/corp/discovery">"#) && page.contains(r#"name="label" value="Web""#) && !page.contains(r#"name="entityID""#), "{page}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_expired_copy_of_signed_metadata_is_never_used() {
        use saml_sp::test_idp::{IDP, metadata};
        let s = with_base(&[("SSO_PROVIDERS", "corp"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_CORP_TYPE", "saml"), ("SSO_CORP_IDP_ENTITY_ID", IDP)], &[]).unwrap();
        let p = &s.providers[0];
        let http = reqwest::Client::new();
        let copy = |until: Option<i64>| saml_sp::IdpMetadata { valid_until: until, ..saml_sp::parse_idp_metadata(&metadata(), IDP, false).unwrap() };
        p.set_idp(copy(Some(db::now() + 60_000)));
        assert!(p.idp_metadata(&http, Duration::ZERO).await.is_ok());
        p.set_idp(copy(None));
        assert!(p.idp_metadata(&http, Duration::ZERO).await.is_ok(), "no validUntil: no end");
        p.set_idp(copy(Some(db::now() - 1)));
        assert_eq!(p.idp_metadata(&http, Duration::ZERO).await.unwrap_err(), jwt::Invalid("idp_metadata_expired"), "not even as the last good copy");

        // A refresh that fails after the copy's validUntil passed while it waited.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let slow = axum::Router::new().fallback(|| async {
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        });
        tokio::spawn(async move { axum::serve(listener, slow).await.unwrap() });
        let url: &'static str = Box::leak(format!("http://127.0.0.1:{port}/md").into_boxed_str());
        let s = with_base(&[("SSO_PROVIDERS", "corp"), ("SSO_PUBLIC_URL", "https://bot.example.com"), ("SSO_CORP_TYPE", "saml"), ("SSO_CORP_IDP_ENTITY_ID", IDP)], &[("SSO_CORP_IDP_METADATA_URL", url)]).unwrap();
        let p = &s.providers[0];
        p.set_idp(copy(Some(db::now() + 500)));
        p.age_idp(Duration::from_secs(25 * 3600));
        assert_eq!(p.idp_metadata(&http, Duration::ZERO).await.unwrap_err(), jwt::Invalid("idp_metadata_expired"), "checked again after the wait");
        p.set_idp(copy(Some(db::now() + 60_000)));
        p.age_idp(Duration::from_secs(25 * 3600));
        assert!(p.idp_metadata(&http, Duration::ZERO).await.is_ok(), "still valid after the failed refresh: kept");
    }

    #[tokio::test]
    async fn a_slow_idp_of_a_federation_doesnt_hold_up_another() {
        const A: &str = "https://idp.uni-a.example/idp";
        const B: &str = "https://login.uni-b.example/saml";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mdq = axum::Router::new().fallback(|uri: axum::http::Uri| async move {
            if uri.path() == saml_sp::mdq_url("/mdq", A) {
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        });
        tokio::spawn(async move { axum::serve(listener, mdq).await.unwrap() });
        let dir = std::env::temp_dir().join(format!("superbot-slow-idp-{}", random_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let anchor = dir.join("federation.pem");
        std::fs::write(&anchor, format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", xmldsig::test_signer::signers()[1].cert)).unwrap();
        let anchor: &'static str = Box::leak(anchor.to_string_lossy().into_owned().into_boxed_str());
        let url: &'static str = Box::leak(format!("http://127.0.0.1:{port}/mdq").into_boxed_str());
        let s = native(&[("SSO_CORP_IDP_ENTITY_ID", ""), ("SSO_CORP_IDP_ENTITY_IDS", "https://idp.uni-a.example/idp,https://login.uni-b.example/saml"), ("SSO_CORP_IDP_MDQ_URL", url), ("SSO_CORP_METADATA_SIGNING_CERT_FILE", anchor)]).unwrap();
        let p = s.providers[0].clone();
        let http = reqwest::Client::new();
        let slow = tokio::spawn({
            let (p, http) = (p.clone(), http.clone());
            async move { p.idp_metadata_for(&http, Duration::ZERO, A).await.err() }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = std::time::Instant::now();
        assert_eq!(p.idp_metadata_for(&http, Duration::ZERO, B).await.err(), Some(jwt::Invalid("idp_bad_response")));
        assert!(started.elapsed() < Duration::from_millis(1_500), "B's answer waited {:?} for A's", started.elapsed());
        assert_eq!(slow.await.unwrap(), Some(jwt::Invalid("idp_bad_response")));
        std::fs::remove_dir_all(dir).ok();
    }

    fn random_hex() -> String {
        crate::random_bytes(8).iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn all_six_types_side_by_side() {
        let s = parse(&[
            ("SSO_PROVIDERS", "entra,google,okta,github,apple,adfs"),
            ("SSO_PUBLIC_URL", "https://bot.example.com"),
            ("SSO_ENTRA_CLIENT_ID", "c1"),
            ("SSO_ENTRA_TENANT", T1),
            ("SSO_GOOGLE_CLIENT_ID", "c2"),
            ("SSO_OKTA_TYPE", "oidc"),
            ("SSO_OKTA_ISSUER", "https://acme.okta.example"),
            ("SSO_OKTA_CLIENT_ID", "c3"),
            ("SSO_GITHUB_CLIENT_ID", "c4"),
            ("SSO_APPLE_CLIENT_ID", "c5"),
            ("SSO_APPLE_TEAM_ID", "TEAM123456"),
            ("SSO_APPLE_KEY_ID", "KEY1234567"),
            ("SSO_ADFS_TYPE", "saml"),
            ("SSO_ADFS_ISSUER", "https://sso.example.com/realms/superbot"),
            ("SSO_ADFS_CLIENT_ID", "c6"),
            ("SSO_ADFS_IDP_ALIAS", "adfs"),
            ("SSO_ADFS_IDP_ENTITY_ID", ADFS),
        ])
        .unwrap();
        let types: Vec<&str> = s.providers.iter().map(|p| p.type_name()).collect();
        assert_eq!(types, ["entra", "google", "oidc", "github", "apple", "saml"]);
        assert_eq!(s.redirect_uri("apple"), "https://bot.example.com/api/auth/sso/apple/callback");
    }

    /// The installer and Compose copy these files; with nothing filled in, SSO is off.
    #[test]
    fn the_example_env_files_leave_sso_off() {
        for (name, text) in [(".env.example", include_str!("../../../.env.example")), ("deploy/docker/.env.example", include_str!("../../../deploy/docker/.env.example"))] {
            let vars: HashMap<String, String> = text.lines().filter(|l| !l.trim_start().starts_with('#')).filter_map(|l| l.split_once('=')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
            let s = Sso::from_vars(&|k| vars.get(k).cloned()).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(s.providers.is_empty(), "{name}");
        }
    }

    #[test]
    fn pending_sign_ins_are_single_use_expire_and_are_capped_per_ip() {
        let s = Sso::default();
        let p = |ip: &str, expires| Pending { provider: "entra".into(), nonce: "n".into(), verifier: "v".into(), ip: ip.into(), label: None, expires, ret: Return::Cookie { binder: String::new() }, name: None, requested: 0, forced: false, idp: String::new(), link: None };
        assert!(s.hold("s1", p("1.1.1.1", 100), 0));
        assert!(s.take("s1", 50).is_some());
        assert!(s.take("s1", 50).is_none(), "replayed");
        assert!(s.hold("s2", p("1.1.1.1", 100), 0));
        assert!(s.take("s2", 100).is_none(), "expired");
        for i in 0..MAX_PENDING_PER_IP {
            assert!(s.hold(&format!("x{i}"), p("2.2.2.2", 100), 0));
        }
        assert!(!s.hold("y", p("2.2.2.2", 100), 0));
        assert!(s.hold("y", p("3.3.3.3", 100), 0), "others still can");
    }

    #[test]
    fn revoking_a_user_drops_links_they_started() {
        let s = Sso::default();
        let p = |link: Option<&str>| Pending { provider: "entra".into(), nonce: "n".into(), verifier: "v".into(), ip: "1.1.1.1".into(), label: None, expires: 100, ret: Return::Cookie { binder: String::new() }, name: None, requested: 0, forced: false, idp: String::new(), link: link.map(|u| (u.to_string(), 0)) };
        assert!(s.hold("mine", p(Some("u1")), 0) && s.hold("theirs", p(Some("u2")), 0) && s.hold("sign-in", p(None), 0));
        let ticket = s.new_link("u1", "entra", 0);
        s.forget_user("u1");
        assert!(s.take("mine", 50).is_none() && s.take_link(&ticket, "entra", 50).is_none());
        assert!(s.take("theirs", 50).is_some() && s.take("sign-in", 50).is_some());
    }

    #[test]
    fn pkce_matches_rfc_7636() {
        assert_eq!(s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }
}
