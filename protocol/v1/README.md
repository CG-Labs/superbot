# SuperBot protocol v1

The contract between botd and its Window Clients (iPhone, Mac, Windows and the web app at `/app/`). botd owns all committed state for each Server and Account; clients keep a mirror of it and send intent as commands. [ADR 0354](../../docs/adr/0354-shared-client-protocol-one-brain-window-clients.md) is the decision; [ADR 0360](../../docs/adr/0360-protocol-v1-contract.md) records this contract's mechanics. Terms are the [glossary](../../docs/GLOSSARY.md)'s.

This is Phase 1 slice R1 of the [product plan](../../docs/product-plan.md). botd serves discovery and the version gate (R2, [ADR 0362](../../docs/adr/0362-protocol-version-gate.md)), capabilities per cohort (R3, [ADR 0366](../../docs/adr/0366-cohort-workflow-flags.md)), snapshots and the event stream (R6, [ADR 0369](../../docs/adr/0369-protocol-v1-replay-and-sse-resume.md)), and chat: `message.send`, command lookups, replies and streaming deltas (R7, [ADR 0376](../../docs/adr/0376-protocol-v1-chat-events.md)), `read.advance` (R9, [ADR 0377](../../docs/adr/0377-protocol-v1-read-markers.md)), and card challenges with `card.decide` (R10, [ADR 0378](../../docs/adr/0378-protocol-v1-decisions-first-wins.md)); every other `/api/v1/` route answers `501` behind the gate until its slice lands. Nothing here changes the existing `/api/*` routes.

## Files

| Path | What |
| --- | --- |
| `openapi.yaml` | The OpenAPI 3.1 contract. Its schemas (JSON Schema 2020-12) define every body, change and SSE record. One file, local references only. |
| `fixtures/*.json` | Canonical traces of the mirror scenarios: what each window sends and receives, in order, and the mirror each must end with. |
| `fixtures/invalid/*.json` | Traces that break one rule each. `violates` names the check that must catch it. |
| `fixtures/fixture.schema.json` | The shape of a trace. |
| `codegen/typescript/` | Pinned TypeScript codegen. Output is committed in `generated/typescript/`. |
| `codegen/swift/` | A SwiftPM package, `SuperBotProtocol`, that generates Swift types and a client at build time. |
| `conformance.json` | Every fixture, and what each runtime (Rust, Swift, TypeScript) must do with each negative trace. |
| `check.sh` | The whole contract gate in one command: drift, every fixture in all three runtimes, and parity. |

## The rules in brief

- **Discovery.** `GET /api/protocol` is public and stable. It names the Server's exact Protocol Version and, when the client sends `SuperBot-Protocol-Version`, how they compare.
- **Exact versions (Q21).** Every `/api/v1/` request sends `SuperBot-Protocol-Version`. Anything but an exact match gets `426 update_required` with both versions, a direction (`client_older`, `client_newer` or `missing`) and who must act. The Server never sends an installer link.
- **One ordered log.** Each (Server, Account, epoch) has one contiguous sequence. Counters are decimal strings. A snapshot names its head and cursor; the stream resumes after a cursor (`Last-Event-ID` or `?cursor=`) and sends `commit` records with `prev`. A gap, a new epoch or a foreign cursor means resnapshot (`410 resnapshot_required`).
- **Provisional replies.** `delta` records carry no SSE id and address UTF-8 byte offsets. The committed message, with `reply.closed`, replaces the preview; `GET /api/v1/replies/{id}` refetches the prefix after a gap.
- **Idempotent commands.** `POST /api/v1/commands` with a client command ID. The same ID and body get the same answer; the same ID with another body gets `409 command_id_reused`. Receipts name the sequence that holds the change. A `202` pending command settles through lookup or a retry. Only `200`, `202` and `409` answers are stored; a `422` leaves no record.
- **Drafts** are server-side with revisions. A save names its base; a stale one gets `409 revision_conflict` with the current Draft and is never resent automatically. A send consumes the revision it names: one commit holds the message and a newer empty Draft whose `sent` tombstone names both.
- **Read Markers** only move forward. An older read is a no-op receipt.
- **History.** Pages come from the snapshot cut that issued their token and merge by ID and revision, so a later edit or deletion wins.
- **Cards (Q8).** A decision names the revision, digest and a fresh challenge. Decisions and challenges wait for `caught_up` on an open stream and an unlocked device; locking discards the challenge. The first valid decision wins; later ones get `already_resolved`, older revisions `stale_review`. The digest is SHA-256 over the RFC 8785 canonical JSON of `{card, kind, options, rev, terms, title}`.
- **Pilot flags (Q20).** Workflow flags come per cohort, off by default, and change through the log.

## Scenarios

| Fixture | Scenario |
| --- | --- |
| `m1-stream-mid-join.json` | M1 Stream: a window joins mid-reply; duplicates, gaps, reordering, a late delta and an old epoch. |
| `m1-history-merge.json` | M1 History: older pages merge by ID and revision after an edit and a deletion. |
| `m2-draft-sync-conflict.json` | M2 Draft: sync across devices, a pending send consumes, a stale offline save conflicts. |
| `m3-read-markers-forward-only.json` | M3 Read: markers only move forward; targets must match. |
| `m4-first-decision-wins.json` | M4 Cards: decisions after replay, a lock discards the challenge, the first valid decision closes the card everywhere. |
| `m5-isolation.json` | M5 Isolation: partitions per Server and Account, foreign cursors, access loss, sign-out. |
| `q20-cohort-flag.json` | Q20: per-cohort workflow flags. |
| `q21-version-mismatch.json` | Q21: older, newer and missing versions, and an upgrade mid-stream. |

## Checks

One command runs the contract gate the way CI's `protocol` workflow does (Phase 1 slice C2, [ADR 0368](../../docs/adr/0368-protocol-contract-gate.md)). It needs cargo, Node 20 or later and Swift 6.2 or later:

```sh
protocol/v1/check.sh                # or --skip-swift, which skips the parity check too
```

1. **Drift.** `npm run check` fails if the committed TypeScript types differ from what `openapi.yaml` generates, and prints the command that regenerates them. `server/tests/protocol_contracts.rs` checks the Swift package's inputs: its `openapi.yaml` is a symlink to this one, the generator and runtime are pinned `exact:`, every Apple package resolves them (and their dependencies) at the same versions and revisions, and every runtime names `info.version`.
2. **Fixtures.** Every canonical and negative trace replays through Rust (`server/tests/protocol_v1.rs`), Swift (`SuperBotProtocol`'s decoding test and `apps/apple`'s `BotAPI` replay, in six wire styles) and TypeScript (`apps/client`'s protocol client, in five wire forms).
3. **Parity.** `conformance.json` lists every fixture. Rust refuses each negative trace with the check it names. Swift and TypeScript, which see one window, either refuse it with the text the manifest gives, or, when it says `"unseen"`, must replay it clean; both clients get the same verdict. Each suite checks the manifest against this folder and writes what it covered to `$SUPERBOT_CONFORMANCE_DIR`, and `cargo test --test protocol_contracts -- --ignored` fails if any runtime missed a fixture or reached another outcome.

So a new fixture fails every runtime's suite until `conformance.json` lists it with a verdict for each.

Rust alone:

```sh
cargo test --test protocol_v1
```

`server/tests/protocol_v1.rs` parses `openapi.yaml`, checks it's a consistent OpenAPI 3.1 document, and replays every trace: each request, response and SSE record is validated against the contract, the One Brain rules are checked, and a reference mirror must end where the trace says. Every trace in `fixtures/invalid/` must fail the check it names.

When you change a card in a fixture, the test prints the digest it expects.

botd's own tests replay `q21-version-mismatch.json`, `q20-cohort-flag.json` and `m5-isolation.json` through its real router and check that `info.version` is the version botd speaks, so a version bump changes `server/src/protocol/mod.rs` in the same pull request:

```sh
cd server && cargo test --bin botd protocol
```

## Bindings

TypeScript (Node 20 or later):

```sh
cd protocol/v1/codegen/typescript
npm ci
npm run generate   # rewrites generated/typescript/schema.d.ts and type-checks it
npm run check      # fails if the committed types drift from openapi.yaml
```

Swift (Swift 6.2 or later, macOS or Linux):

```sh
cd protocol/v1/codegen/swift
swift test         # generates the types and client, and decodes every fixture with them
```

Apps depend on the `SuperBotProtocol` package; it generates from the same `openapi.yaml` (through a symlink in `Sources/SuperBotProtocol`) and pins Swift OpenAPI Generator and its runtime exactly. Pick a transport in the app, such as `swift-openapi-urlsession`.

## Changing the contract

Clients must match the Protocol Version exactly (Q21), so every change to the contract bumps `info.version`. Additive changes stay in this folder as 1.x; breaking ones start `protocol/v2/`. Only `GET /api/protocol`'s response must stay readable by every client ever shipped: it only gains optional fields. Update the fixtures and `conformance.json`, regenerate the TypeScript types and run `protocol/v1/check.sh` in the same PR.
