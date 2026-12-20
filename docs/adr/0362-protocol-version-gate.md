# 0362: The protocol version gate in botd

## Status

Accepted (20 Dec 2026). Slice R2 of the [product plan](../product-plan.md#4-phase-1-slices). Serves the Q21 part of [ADR 0354](0354-shared-client-protocol-one-brain-window-clients.md) (an exact protocol match before any interactive work) as [ADR 0360](0360-protocol-v1-contract.md) and `protocol/v1/openapi.yaml` specify it. Terms are the [glossary](../GLOSSARY.md)'s. Existing `/api/*` routes are unchanged.

## Context

ADR 0360 fixed the wire: `GET /api/protocol` for discovery, a `SuperBot-Protocol-Version` header on every `/api/v1/` request, `426 update_required` with both versions, a direction and who must act, and an `update_required` record that ends a live stream. The Q21 trace (`protocol/v1/fixtures/q21-version-mismatch.json`) shows it end to end. botd served none of it.

The other `/api/v1/` routes (snapshot, history, events, replies, commands, challenges, capabilities) come in later slices (R3 to R10). Clients built against R1's fixtures (A2, W1) need the gate and discovery now, and the routes that aren't ready must stay off.

## Decision

1. **One module.** `server/src/protocol/` holds the Protocol Version, the gate, discovery and the `/api/v1/` routes. `main.rs` only merges its routes under `/api`; the App holds one `protocol::Gate`.
2. **The version is botd's.** `protocol::VERSION` is `1.0`, the contract's `info.version`, and a unit test reads `openapi.yaml` to keep them equal. Versions parse only in the contract's one spelling (`^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$`) and compare as numbers, so `1.10` is newer than `1.9`.
3. **Discovery is public.** `GET /api/protocol` needs no credentials (the Host check still applies) and answers `{protocolVersion, server: {id, build}, readOnlyFormats: []}`. With a valid `SuperBot-Protocol-Version` it adds `compatibility`: `{clientVersion, match}`, and `action` unless the match is `exact`. A missing, misspelt or repeated header gets plain discovery, never an error, because every client build ever shipped must decode it. It is `Cache-Control: no-store` and `Vary: SuperBot-Protocol-Version`. `server.id` is `srv_` and 32 hex digits, made once and kept in the settings table (`protocol_server_id`), for later slices' `Scope.serverId` too. `server.build` is `botd <crate version>`.
4. **The gate is exact.** Every request under `/api/v1` (known routes, unknown paths and wrong methods alike) must carry exactly one `SuperBot-Protocol-Version` header equal to the Server's version. Anything else gets `426` with the `UpdateRequired` body and `Cache-Control: no-store`, and is never partly served:
   - an older client: `client_older`, `update_client`;
   - a newer client: `client_newer`, `contact_server_admin`;
   - no header, an empty one, two headers, or a value that isn't one spelling of a version (leading zeros, extra parts, prefixes): `missing`, `update_client`, with no `clientVersion`, since the body can only echo a valid version. Missing negotiation fails closed.

   The "update route" is that `action`, never a URL: the client updates through its own trusted channel (App Store or TestFlight, the signed Mac or Windows updater, a web reload), and an older Server is its administrator's to upgrade. The header is the only carrier; the contract defines no query parameter.
5. **Credentials first.** The gate runs after botd's existing sign-in and role checks, so `401` and `403` keep their meaning and a mismatch never tells an unauthenticated caller more than discovery does. `rbac::classify` gives the v1 reads `Read`, commands `Write` and card challenges `Approve`; each handler will recheck its own rights.
6. **Streams end with `update_required`.** `protocol::gate::until_switched` wraps a stream's records: while the Server speaks the client's version they pass through; when the Gate switches version, the stream sends one `event: update_required` record with the same body as the `426` and ends. A build speaks one version, so in a running botd only tests switch it today; an upgrade restarts botd, its streams drop, and reconnecting gets `426`. `GET /api/v1/events` (R6) wraps its records in this.
7. **Unready routes are off.** Behind the gate, every v1 route answers `501` with `{"error"}` until its slice replaces it, and unknown v1 paths `404 not_found`. `501` rather than `404` because a `404` from command lookup tells a client the command ID is safe to send again.
8. **CORS** allows the two protocol headers, so the web app in development can send them.

## Alternatives considered

- **Gate before sign-in.** An old client would hear "update" even with an expired session, but the gate would answer for any Host and skip the role checks the rest of the API has. Discovery already tells any client the version.
- **Compatible minor versions.** Q21 requires equality even when a payload looks compatible: a stale review could omit a changed term.
- **A version query parameter for `EventSource`.** The contract defines only the header; Window Clients open streams from native code or Electron's main process, which can set it.
- **An `Upgrade` header on `426`.** HTTP's `Upgrade` names transport protocols and pulls in `Connection: upgrade`, which proxies treat specially; the version is in the body.
- **A `server.id` from the hostname.** Hostnames change and can be shared by Servers; a random ID kept in the database stays put across restarts and moves.

## Consequences

- A2 and W1 can build their update banners against a real botd.
- Later slices replace a `501` route in `server/src/protocol/` and keep the gate; R6 wraps the event stream in `until_switched`.
- A version bump changes `protocol/v1/openapi.yaml`, its fixtures and `protocol::VERSION` in one pull request; the server workflow now runs on `protocol/**` to catch drift.
- `GET /api/v1/*` before R6 never returns mirror data, so no client can act on a partial contract.
