//! The Window Client protocol's version gate (ADR 0362, Q21): public discovery at
//! `GET /api/protocol`, and an exact Protocol Version match on every `/api/v1/` request.
//! The contract is `protocol/v1/openapi.yaml` (ADR 0360). Pilot workflow flags per cohort
//! (ADR 0366, Q20) are in [`cohort`]. Sign-in for Window Clients
//! (`/api/auth/session*`, ADR 0367) is mounted here too, outside the gate, and v1 writes on
//! the session cookie need its CSRF token. Snapshots and the event stream (ADR 0369) are in
//! [`replay`]; commands and their lookup in [`commands`], with chat (ADR 0376) in [`chat`],
//! Drafts (ADR 0381) in `protocol_chat::drafts`, Read Markers (ADR 0377) in [`read`] and
//! cards with Q8's first-decision-wins arbitration (ADR 0378) in [`decisions`].

pub mod apns;
pub mod chat;
pub mod cohort;
pub mod commands;
pub mod csrf;
pub mod decisions;
pub mod gate;
pub mod read;
pub mod replay;

use crate::AppState;
use crate::db::Db;
use crate::sso;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router, middleware};
use serde::{Serialize, Serializer};
use serde_json::json;
use std::fmt;
use std::sync::OnceLock;
use tokio::sync::watch;

/// The Protocol Version this build of botd speaks: `info.version` of `protocol/v1/openapi.yaml`.
pub const VERSION: Version = Version { major: 1, minor: 0 };

/// The header a Window Client names its Protocol Version in.
pub const VERSION_HEADER: &str = "superbot-protocol-version";
/// The client's platform and build. Informational only.
pub const BUILD_HEADER: &str = "superbot-client-build";

/// The settings key of this Server's protocol ID.
const SERVER_ID_KEY: &str = "protocol_server_id";

/// A Protocol Version: `major.minor`, each 0 to 9999 with no leading zeros, so each
/// version has exactly one spelling and string equality is version equality.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    major: u16,
    minor: u16,
}

impl Version {
    /// Only the one spelling `ProtocolVersion`'s pattern allows: `^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$`.
    pub fn parse(s: &str) -> Option<Version> {
        let (major, minor) = s.split_once('.')?;
        Some(Version { major: part(major)?, minor: part(minor)? })
    }
}

fn part(s: &str) -> Option<u16> {
    let ok = !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    ok.then(|| s.parse().ok()).flatten()
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl Serialize for Version {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// What a request says about its Protocol Version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// No header.
    Missing,
    /// Not exactly one header, or not one spelling of a version. Treated as missing.
    Malformed,
    Sent(Version),
}

impl Claim {
    pub fn of(headers: &HeaderMap) -> Claim {
        let mut values = headers.get_all(VERSION_HEADER).iter();
        match (values.next(), values.next()) {
            (None, _) => Claim::Missing,
            (Some(v), None) => v.to_str().ok().and_then(Version::parse).map_or(Claim::Malformed, Claim::Sent),
            (Some(_), Some(_)) => Claim::Malformed,
        }
    }

    pub fn version(self) -> Option<Version> {
        match self {
            Claim::Sent(v) => Some(v),
            Claim::Missing | Claim::Malformed => None,
        }
    }
}

/// How a client's version compares with the Server's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Match {
    Exact,
    ClientOlder,
    ClientNewer,
}

impl Match {
    pub fn of(server: Version, client: Version) -> Match {
        match client.cmp(&server) {
            std::cmp::Ordering::Equal => Match::Exact,
            std::cmp::Ordering::Less => Match::ClientOlder,
            std::cmp::Ordering::Greater => Match::ClientNewer,
        }
    }

    /// Who must act. The Server never sends an installer link: the client updates
    /// through its own trusted channel, or the Server's administrator upgrades it.
    pub fn action(self) -> Option<Action> {
        match self {
            Match::Exact => None,
            Match::ClientOlder => Some(Action::UpdateClient),
            Match::ClientNewer => Some(Action::ContactServerAdmin),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    UpdateClient,
    ContactServerAdmin,
}

/// The version this Server speaks now, its stable protocol ID, and its cohort tables.
pub struct Gate {
    version: watch::Sender<Version>,
    server_id: OnceLock<String>,
    cohorts: cohort::Tables,
}

impl Default for Gate {
    fn default() -> Gate {
        Gate { version: watch::Sender::new(VERSION), server_id: OnceLock::new(), cohorts: cohort::Tables::default() }
    }
}

impl Gate {
    pub fn version(&self) -> Version {
        *self.version.borrow()
    }

    pub fn subscribe(&self) -> watch::Receiver<Version> {
        self.version.subscribe()
    }

    /// Speak `to` from now on. Every open `/api/v1/` stream of another version ends with
    /// `update_required`, and every later request of another version gets 426. A build
    /// speaks one version, so today only tests switch; an upgrade restarts botd instead.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn switch(&self, to: Version) {
        self.version.send_replace(to);
    }

    /// This Server's ID in the protocol: made once, kept in the database, never reused.
    pub fn server_id(&self, db: &Db) -> &str {
        self.server_id.get_or_init(|| {
            db.setting(SERVER_ID_KEY).unwrap_or_else(|| {
                let id = format!("srv_{}", crate::random_hex(16));
                db.set_setting(SERVER_ID_KEY, &id);
                id
            })
        })
    }
}

/// `GET /api/protocol`, everything under `/api/v1/`, and the cohort admin routes, to nest under `/api`.
pub fn routes(app: AppState) -> Router<AppState> {
    // Each `off` one answers 501 behind the gate until its slice lands (product plan, section 4).
    // Full paths, not `nest`, so `/v1/` and unknown paths are routes the gate covers too.
    let v1 = Router::new()
        .route("/v1/capabilities", get(cohort::get_capabilities))
        .route("/v1/snapshot", get(replay::snapshot))
        .route("/v1/history", get(off))
        .route("/v1/events", get(replay::events))
        .route("/v1/replies/{reply_id}", get(chat::reply))
        .route("/v1/commands", post(commands::submit))
        .route("/v1/commands/{command_id}", get(commands::lookup))
        .route("/v1/cards/{card_id}/challenges", post(decisions::challenge))
        .route("/v1/push/apns", get(apns::get).put(apns::put).delete(apns::delete))
        .route("/v1", any(not_found))
        .route("/v1/", any(not_found))
        .route("/v1/{*rest}", any(not_found))
        // A write on the session cookie needs its CSRF token (ADR 0367), checked after the gate.
        .layer(middleware::from_fn(csrf::check))
        // `layer`, not `route_layer`: wrong methods are gated too.
        .layer(middleware::from_fn_with_state(app, gate::check));
    Router::new()
        .route("/protocol", get(discovery))
        // Admin only (`rbac::classify`), and not behind the version gate: the admin screens
        // speak the existing API (ADR 0366).
        .route("/admin/cohorts", get(cohort::list))
        .route("/admin/cohorts/{cohort}/workflows/{workflow}", put(cohort::set_flag))
        .route("/admin/cohorts/{cohort}/members/{user}", put(cohort::add_member).delete(cohort::remove_member))
        // Session exchange (ADR 0367): version-independent like discovery, since the start is a
        // browser navigation that can't send the version header.
        .route("/auth/session/start", get(sso::exchange::start))
        .route("/auth/session/exchange", post(sso::exchange::exchange))
        .route("/auth/session", get(sso::exchange::current).delete(sso::exchange::end))
        .merge(v1)
}

/// Public, stable and version-independent: every client build ever shipped decodes it,
/// so it only ever gains optional fields. A version the client sends, if it is one,
/// gets `compatibility` back; anything else gets plain discovery.
async fn discovery(State(app): State<AppState>, headers: HeaderMap) -> Response {
    let server = app.protocol.version();
    let mut body = json!({
        "protocolVersion": server,
        "server": { "id": app.protocol.server_id(&app.db), "build": concat!("botd ", env!("CARGO_PKG_VERSION")) },
        "readOnlyFormats": [],
    });
    if let Claim::Sent(client) = Claim::of(&headers) {
        let m = Match::of(server, client);
        let mut compatibility = json!({ "clientVersion": client, "match": m });
        if let Some(action) = m.action() {
            compatibility["action"] = json!(action);
        }
        body["compatibility"] = compatibility;
    }
    let mut res = Json(body).into_response();
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::VARY, HeaderValue::from_static(VERSION_HEADER));
    res
}

pub(crate) async fn off() -> Response {
    (StatusCode::NOT_IMPLEMENTED, Json(json!({ "error": "This Server doesn't serve this yet." }))).into_response()
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "code": "not_found", "error": "Not found." }))).into_response()
}

#[cfg(test)]
mod apns_http_tests;
#[cfg(test)]
mod chat_http_tests;
#[cfg(test)]
mod drafts_http_tests;
#[cfg(test)]
mod cohort_http_tests;
#[cfg(test)]
mod decisions_http_tests;
#[cfg(test)]
mod http_tests;
#[cfg(test)]
mod read_http_tests;
#[cfg(test)]
mod replay_http_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_build_speaks_the_contracts_version() {
        let spec = include_str!("../../../protocol/v1/openapi.yaml");
        let info = spec.split_once("\ninfo:\n").unwrap().1;
        let version = info.lines().find_map(|l| l.trim().strip_prefix("version:")).unwrap().trim().trim_matches('"');
        assert_eq!(Version::parse(version), Some(VERSION), "openapi.yaml's info.version");
        assert_eq!(VERSION.to_string(), version);
    }

    #[test]
    fn versions_have_one_spelling() {
        for (s, v) in [("1.0", (1, 0)), ("0.9", (0, 9)), ("0.0", (0, 0)), ("1.10", (1, 10)), ("9999.9999", (9999, 9999)), ("10.0", (10, 0))] {
            let parsed = Version::parse(s).unwrap_or_else(|| panic!("{s}"));
            assert_eq!((parsed.major, parsed.minor), v, "{s}");
            assert_eq!(parsed.to_string(), s, "round trip");
        }
        for s in [
            "", "1", "1.", ".0", "01.0", "1.00", "1.01", "00.0", "001.0", "1.0.0", "v1.0", "1.0 ", " 1.0", "+1.0", "-1.0", "1,0", "1.0\n", "10000.0", "1.10000", "１.0", "1.0a", "1..0",
            "0x1.0", "1e0.0",
        ] {
            assert_eq!(Version::parse(s), None, "{s:?}");
        }
    }

    #[test]
    fn versions_compare_as_numbers() {
        let v = |s| Version::parse(s).unwrap();
        assert!(v("1.10") > v("1.9"));
        assert!(v("2.0") > v("1.9999"));
        assert!(v("0.9") < v("1.0"));
        assert_eq!(Match::of(v("1.0"), v("1.0")), Match::Exact);
        assert_eq!(Match::of(v("1.0"), v("0.9")), Match::ClientOlder);
        assert_eq!(Match::of(v("1.0"), v("1.1")), Match::ClientNewer);
        assert_eq!(Match::of(v("1.10"), v("1.9")), Match::ClientOlder, "not string order");
        assert_eq!(Match::Exact.action(), None);
        assert_eq!(Match::ClientOlder.action(), Some(Action::UpdateClient));
        assert_eq!(Match::ClientNewer.action(), Some(Action::ContactServerAdmin));
        assert_eq!(serde_json::to_value((Match::ClientNewer, Action::ContactServerAdmin, v("1.0"))).unwrap(), json!(["client_newer", "contact_server_admin", "1.0"]));
    }

    #[test]
    fn a_claim_is_one_header_with_one_spelling() {
        let claim = |values: &[&[u8]]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append(VERSION_HEADER, HeaderValue::from_bytes(v).unwrap());
            }
            Claim::of(&h)
        };
        assert_eq!(claim(&[]), Claim::Missing);
        assert_eq!(claim(&[b"1.0"]), Claim::Sent(VERSION));
        assert_eq!(claim(&[b"01.0"]), Claim::Malformed);
        assert_eq!(claim(&[b""]), Claim::Malformed);
        assert_eq!(claim(&[b"1.0", b"1.0"]), Claim::Malformed, "two headers, even equal ones");
        assert_eq!(claim(&[b"1.0\xff"]), Claim::Malformed, "not text");
        let mut h = HeaderMap::new();
        h.insert("SuperBot-Protocol-Version", HeaderValue::from_static("0.9"));
        assert_eq!(Claim::of(&h).version(), Version::parse("0.9"), "header names are case-insensitive");
        assert_eq!(Claim::Malformed.version(), None);
    }

    #[test]
    fn switching_reaches_subscribers() {
        let gate = Gate::default();
        let rx = gate.subscribe();
        assert_eq!(gate.version(), VERSION);
        gate.switch(Version::parse("1.1").unwrap());
        assert_eq!((gate.version(), *rx.borrow()), (Version::parse("1.1").unwrap(), Version::parse("1.1").unwrap()));
    }
}
