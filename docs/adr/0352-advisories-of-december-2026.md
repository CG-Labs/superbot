# 0352: The advisories of December 2026, and accepting an npm advisory

## Status

Accepted (8 Dec 2026). Amends the npm gate of [ADR 0092](0092-dependency-vulnerability-scanning.md) and [ADR 0115](0115-client-markdown-renderer-and-npm-audit-at-high.md), and lifts the RustSec acceptance ADR 0092 made.

## Context

Advisories published on 7-8 Dec 2026 turned `cargo-audit`, `npm-audit` and `image-scan` red on every pull request, from `main`'s dependencies:

- **Rust.** `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620, fixed in 5.1), through `age` 0.12 and `x25519-dalek` 2; `serde_json` 1.0.154 (RUSTSEC-2026-0649, -0650, -0659, fixed in 1.0.157). `pin-project-lite` 0.2.17 was yanked.
- **npm, the client's lockfile.** `cross-spawn` 7.0.6 (GHSA-ghv9-86vm-4v8m Critical, GHSA-m6qr-m48x-3xhh and GHSA-w3gc-668g-rf8f High; all fixed by 7.1.1), and 22 High `tar` advisories that cover every 7.x and are fixed only in 8.1.
- **The image.** The Node image's own npm 10.9 bundles `cross-spawn` 7.0.6, the one fixable Critical.

`tar` 8 is a new API: no Node streams, no callbacks. The current stable `electron-builder` (through `app-builder-lib`) and `node-gyp` need `tar ^7.5.7`, and `node-gyp` pipes `tar.extract()` as a stream, so an override would break native rebuilds of the desktop app. Only `electron-builder` 27, still an alpha, is on `tar` 8. `npm audit` has no way to accept one advisory: the gate was `--audit-level=high`, all or nothing.

## Decision

- **Upgrade where a fix exists.** `age` 0.13, with its `legacy` feature, brings `curve25519-dalek` 5 and `x25519-dalek` 3. `serde_json` goes to 1.0.157, `pin-project-lite` to 0.2.19, and `cross-spawn` in the client's lockfile to 7.1.2, which every parent's range allows. The image installs npm 11.21.3 (`NPM_VERSION` in the `Dockerfile`), which no longer bundles `cross-spawn`. botd still installs harness CLIs with it at runtime.
- **Keep X25519 backup keys.** age 0.13 deprecates X25519 recipients for post-quantum ones. The keys operators already hold, and Debian's `age` that `superbot-restore` uses, are X25519, and the file format is unchanged. So botd keeps them, behind one allowed alias, `machines::backup::Recipient`. Moving to post-quantum recipients is a separate change.
- **Lift RUSTSEC-2026-0387.** `age` 0.13 moves `p256` onto `crypto-bigint` 0.7, so `crypto-bigint` 0.5 is gone and `.cargo/audit.toml` ignores nothing.
- **An npm acceptance list.** [`apps/client/npm-audit-allow.json`](../../apps/client/npm-audit-allow.json) lists accepted advisories by package and GHSA id, each with a reason, an owner and an expiry date. The gate reads `npm audit --json` and fails on any High or Critical advisory not listed, or listed past its expiry. An advisory published later, even for the same package, still fails. As with `.cargo/audit.toml` and `.grype.yaml`, each entry is in the SOC 2 readiness checklist, CC7.1-2, and the monthly vulnerability bundle reads the file into `accepted-findings.json` (ADR 0086).
- **Accept the `tar` advisories until 8 Mar 2027.** `tar` is only a dev dependency of the desktop build. It unpacks Electron, build tools and Node headers that `electron-builder` and `node-gyp` download over HTTPS, never user-supplied archives, and it isn't in the app or the image's client. The acceptance is lifted when stable `electron-builder` and `node-gyp` move to `tar` 8. If they haven't by its expiry, the gate fails and the engineering lead looks again.

## Consequences

- All three security jobs pass again, with one accepted npm package and no accepted RustSec or image finding beyond the existing `age` binary entries.
- Unmaintained-crate warnings for `basic-toml` and `chrono` are still printed, not fatal (ADR 0092).
- Moderate npm advisories (`glob` and `minimatch` through Jest, `@electron/asar`, `@electron/universal` and `dmg-builder`) are below the gate and are only reported, as before.
- The image's npm moves a major version. It runs `npm i -g` for harness installs the same way.
