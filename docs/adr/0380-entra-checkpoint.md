# 0380: The Entra checkpoint

## Status

Accepted (21 Dec 2026). Slice C3 of the [product plan](../product-plan.md#4-phase-1-slices): "Two users, two servers, one shared Bot on four clients". Builds on [ADR 0361](0361-apple-silicon-mac-ci-runner.md) (C1, the opt-in Mac runner), [ADR 0362](0362-protocol-version-gate.md) (R2, the exact version gate), [ADR 0367](0367-window-client-session-exchange.md) (R4, the session exchange), [ADR 0371](0371-apple-sign-in-keychain-and-app-lock.md) (A3), [ADR 0372](0372-windows-main-process-sign-in.md) and [ADR 0375](0375-windows-main-process-transport.md) (W3, W4) and [ADR 0373](0373-web-browser-session.md) (W5). Terms are the [glossary](../GLOSSARY.md)'s.

## Context

Each Window Client's sign-in slice was tested against its own fake botd. Nothing yet showed that the four of them, against real botds and one Entra tenant, keep two people and two Servers apart while both people share a Bot. C4's candidate gate needs that as evidence a machine can read, per build, without a live Microsoft tenant or a person at a keyboard.

## Decision

1. **One manifest.** `protocol/checkpoints/entra.json` names the topology (people `a` and `b`, `server-1` and `server-2`, `bot_shared`, the four clients), twelve invariants in one sentence each, and per surface (`server`, `ios`, `macos`, `windows`, `web`) its suite and the invariants it must prove. A surface proves only what it owns: CSRF is the web app's and botd's, App lock and purge are the native apps'.
2. **A fake Entra tenant, real botds.** `server/src/checkpoint_http_tests.rs` serves an OIDC tenant on `127.0.0.1`: discovery, keys, authorize and token. Authorize refuses a request without PKCE `S256`, a nonce, state and `openid`, and picks the person from a fake tenant cookie, as a real tenant's session would. A code is spent on first use and redeemed only by its own app registration with its verifier and redirect. Two real botd routers, one per Server, each with their own database and app registration, sign people up just in time and list every Window Client's redirect. No request leaves the machine.
3. **The Server suite** proves botd's half on the wire for every client kind: each person signs in to each Server as each client and gets their own Account; codes are bound to PKCE, state, nonce, client, redirect and Server; neither person reads or moves the other's threads, Read Markers, receipts or stream records; no token, cookie, CSRF token, code or cursor from one Server works on the other; a cookie write needs its own session's CSRF token; signing out ends that session and its streams only; and every `/api/v1/` request needs the exact Protocol Version.
4. **One harness for the clients.** The ignored `harness` test keeps the same topology up and writes a descriptor (Server URLs, provider, people, redirects, the shared Bot's and each person's private thread per client) to `SUPERBOT_CHECKPOINT_HARNESS`, until `<descriptor>.stop` appears. Each client suite skips without it, so the ordinary test runs are unchanged, and each runs its own code against it:
   - **Windows**: `apps/client/electron/checkpoint.test.mjs` runs the real `startDesktop` main process per person, with a browser that follows the tenant's redirects to the loopback listener. Electron's own APIs are the existing fakes, so the credential store is `safeStorage`'s stand-in, not DPAPI.
   - **Web**: `apps/client/src/__tests__/entraCheckpoint.test.ts` runs the real `BrowserSession` and `TabSync` over a cookie jar per origin, as a browser profile would hold them.
   - **iPhone, iPad and Mac**: `EntraCheckpointTests` in BotAuth runs the real `SessionManager`, `SignInCoordinator` and `KeychainSessionVault`, once as `ios` and once as `macos`, over the in-memory Keychain store BotAuth's tests use, so a run on the Mac needs no keychain access.
5. **Evidence, then one report.** After its assertions pass, a test writes `<SUPERBOT_CHECKPOINT_DIR>/<surface>/<invariant>.json` (`surface`, `invariant`, `outcome: "proved"`, `suite`, `test`, `runner`). The ignored `every_surface_proved_every_invariant` test reads them all and writes `report.json` (result, commit, run, Protocol Version, and per surface each invariant's test and runner, or what's missing) and a table to the job summary. It fails on a missing invariant, one a surface wasn't asked for, or a surface the manifest doesn't list.
6. **One script.** `protocol/checkpoints/entra.sh` builds botd's test binary once, starts and stops the harness around each client suite, and writes everything under `--out` (default `target/entra-checkpoint`). `entra.sh all` runs the whole checkpoint locally.
7. **CI.** The `entra-checkpoint` workflow runs on every pull request that touches botd, the clients, the Apple packages or `protocol/`: one job builds the binary and runs the Server suite, the Windows and web suites share a Node 20 job, the Apple suite runs in the pinned Swift container, and `report` merges the evidence and keeps `report.json` with it as `entra-checkpoint-evidence` for 90 days. The binary is passed between jobs, so the clients prove against the very botd the Server suite tested.
8. **The real Mac, when it's on.** The apple workflow's `mac` job (C1) runs a new `checkpoint` step in `ci-mac.sh`: if the runner has `cargo`, it runs the Apple suite on the Mac against botds built there and keeps the evidence as `entra-checkpoint-evidence-mac-*`, with `runner: "macos"`. Without Rust it logs and skips, so the Linux evidence stands alone. The `mac` job's rules (ADR 0361) are unchanged: still only checkout and upload-artifact, no secrets.

## Alternatives considered

- **A live Entra tenant.** It would need secrets and a person to manage it, fail on Microsoft's outages and can't run on forks' pull requests. botd's OIDC client is already tested against Entra's real shapes; what C3 checks is what the clients and botd do with them.
- **Real browsers and an Electron binary.** Driving Safari, `ASWebAuthenticationSession` or a packaged Electron app needs a desktop session and is slow and flaky in CI. The suites run each client's own sign-in, storage and transport code and fake only the browser hop, which is the part the platform owns.
- **One test per client in its own repo-local style, with no manifest.** Nothing would notice a client silently dropping an invariant. The manifest and the report make a missing proof a failure.
- **A separate provider per Server.** botd reads a provider's secret by its ID, and the Apple apps sign in with one provider ID; one tenant with one app registration per Server matches how an organisation would run two Servers, and still refuses a code at the wrong Server.

## Consequences

- C4 reads `report.json` from `entra-checkpoint-evidence` for each candidate build, and the Mac's evidence when the runner is on.
- A new Window Client, or a new invariant, is a manifest change plus the suite that proves it; the report fails until both are there.
- `URLSession` on Linux stalls on botd's `401` with `WWW-Authenticate: Basic`, so the Apple suite checks refused requests over a plain socket; sign-in, the exchange and revocation use the real client.
- The Windows suite proves the main process's behaviour, not DPAPI itself; packaging and Windows-only checks stay with W9 and C4.
