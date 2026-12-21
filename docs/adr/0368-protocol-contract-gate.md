# 0368: One contract gate for Rust, Swift and TypeScript

## Status

Accepted (20 Dec 2026). Slice C2 of the [product plan](../product-plan.md#4-phase-1-slices). Builds on [ADR 0360](0360-protocol-v1-contract.md) (the contract and its fixtures), [ADR 0364](0364-apple-transport.md) (the Apple client, A2) and [ADR 0365](0365-windows-web-protocol-v1-client.md) (the Windows and web client, W1).

## Context

R1 put the contract, its traces and pinned codegen in `protocol/v1/`. A2 and W1 then replayed the traces through each client, but each suite listed the fixture folder itself and decided on its own which negative traces to try: TypeScript tried six of the 26, Swift none. Nothing would notice a runtime that stopped replaying a fixture, or a new fixture that only Rust covered. The two clients also disagreed: TypeScript refused a discovery answer whose `action` didn't fit its `match` (`wrong-update-action`) and a snapshot of another Protocol Version (`mismatch-served`); Swift took both. The TypeScript bindings had a drift check; the Swift bindings are generated at build time, so their drift is in their inputs: the contract the package reads and the generator versions each package resolves.

## Decision

1. **One manifest.** `protocol/v1/conformance.json` lists every canonical fixture with its scenario, and every negative one with, for each runtime, a verdict: `{"refuses": text}`, where the runtime's failure must contain `text`, or `"unseen"`, where one window can't see that rule broken and the trace must replay clean. Rust replays every rule, so it refuses each trace with the check the trace names. Swift and TypeScript see the same window, so they must get the same kind of verdict. A runtime that starts catching an `"unseen"` trace fails until the manifest says so, which keeps the manifest true.
2. **Every suite follows it.** `server/tests/protocol_v1.rs`, `BotAPI`'s `FixtureReplayTests` and `apps/client`'s `protocolFixtures.test.ts` each check the manifest against the fixture folders before replaying, so a fixture added to the folder but not the manifest, or the other way round, fails all three. Swift now replays every negative trace too, through `withKnownIssue` for refusals, and a record the generated `SseRecord` refuses must also be refused by `BotAPI`'s own stream, not only by the test's oracle.
3. **Parity across runtimes.** With `SUPERBOT_CONFORMANCE_DIR` set, each suite writes one file per fixture it covered (`<runtime>/<canonical|invalid>/<file>`, holding `replayed`, `refused` or `unseen`). `server/tests/protocol_contracts.rs`'s ignored test reads all three and fails on any fixture a runtime never covered or covered with another outcome. A suite that skips a fixture can't pass the gate.
4. **Drift.** `npm run check` compares the committed TypeScript with what `openapi.yaml` generates and, on drift, prints `cd protocol/v1/codegen/typescript && npm ci && npm run generate`. `protocol_contracts.rs` checks the rest without a toolchain: the Swift package's `openapi.yaml` is a symlink to the contract; Swift OpenAPI Generator and its runtime are pinned `exact:` and resolved at those versions; every Apple package's `Package.resolved` pins the bindings package's dependencies at the same versions and revisions; the TypeScript generator is pinned exactly in `package.json` and its lockfile; `check` runs exactly what `generate` writes; and botd, the Rust test, the Swift package and the TypeScript client all name `info.version`. Each failure names the command that fixes it.
5. **Swift matches TypeScript.** `BotClient.discover()` refuses a verdict whose `action` isn't the one its `match` calls for (`update_client` for an older client, `contact_server_admin` for a newer one, none when exact), and `snapshot()` treats a body of another Protocol Version as `update_required`, so a mismatched client is never partly served (Q21). A verdict whose `match` contradicts the versions still fails closed on the local comparison, as in ADR 0364.
6. **One gate.** The `protocol` workflow is the C2 gate. It runs on changes under `protocol/`, `server/`, `apps/apple/`, `apps/client/`, the Cargo files and itself, with every action pinned by commit (ADR 0100): `contract` (Rust), `typescript` (drift), `client` (TypeScript replay), `swift` (both Swift packages in the pinned `swift:6.2.4` image) and `parity`, which needs all four and checks their reports. `protocol/v1/check.sh` runs the same locally.

## Alternatives considered

- **Commit the generated Swift.** Would allow a byte-for-byte drift check like TypeScript's, but ADR 0360 generates at build time so the app can never build stale bindings; checking the generator's inputs and pins gives the same guarantee without a second copy.
- **A count of fixtures per runtime.** Simpler, but a suite that dropped one trace and duplicated another would still pass; per-file reports name what was missed.
- **Let each client keep its own list of window-visible traces.** That is how the clients drifted apart; one manifest makes the difference visible and reviewable.
- **A separate `contracts` workflow.** It would duplicate the `protocol` workflow's jobs; extending it keeps one place and its existing check names.

## Consequences

- Adding a fixture now means a verdict for each runtime in `conformance.json` in the same pull request, and all three suites must cover it.
- Changes to `server/`, `apps/apple/` and `apps/client/` also run the `protocol` workflow, so a client change that breaks the contract fails before review.
- The `swift` job builds the bindings on Linux; the Mac job in the `apple` workflow still builds the apps.
- C4's candidate gate can take the same reports as evidence per build.
