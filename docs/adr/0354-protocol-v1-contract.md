# 0354: Protocol v1, the contract between botd and its Window Clients

## Status

Accepted (20 Dec 2026). Phase 1 slice R1 of "One Brain, Window Clients": the contract, its fixtures and bindings. botd starts serving it in later slices; nothing in this slice changes botd's existing routes.

## Context

SuperBot is getting native Window Clients: SwiftUI apps for iPhone and Mac, a Windows app, and the web app at `/app/`. Each must show the same Bots, threads, Drafts, unread counts and approval cards, live, across devices. Today's client API (`/api/state`, `/api/events`, `/api/bots/{id}/messages` and friends) was built for one Expo app: its SSE events carry no sequence, so a client that drops a connection can't tell what it missed, retries can double-send, and nothing says which of two devices' decisions on a card counts.

The rule is **One Brain**: botd owns every committed fact for each (Server, Account); clients are windows onto it. Clients in four languages have to agree on that rule exactly, so it needs one written contract that tests can hold botd and every client to, before any of them is built.

## Decision

1. **A versioned contract in `protocol/v1/`.** One OpenAPI 3.1 file, `openapi.yaml`, with every body, change and SSE record as a JSON Schema (2020-12) component. One file with local references, because Swift OpenAPI Generator can't follow external ones. New endpoints live under `/api/v1/`, plus a public `GET /api/protocol`; existing routes are untouched.
2. **One ordered log per (Server, Account, epoch).** A snapshot names its head sequence and an opaque cursor. `GET /api/v1/events` resumes after a cursor (`Last-Event-ID`, or `?cursor=` where a client can't set headers) and sends `commit` records whose envelope names `prev`. A client that sees `prev` differ from what it applied, a new epoch, or `410 resnapshot_required` takes a new snapshot. Counters are decimal strings, so no client loses precision.
3. **Provisional replies apart from committed ones.** `delta` records have no SSE id, so they never move the cursor; they address UTF-8 byte offsets, so a client can drop duplicates and spot gaps. The final message commits together with `reply.closed`, which ends the preview.
4. **Commands are idempotent.** `POST /api/v1/commands` carries a client-made command ID. The same ID and body get the original answer; the same ID with another body is `409 command_id_reused`. A receipt names the sequence that holds the change, and `GET /api/v1/commands/{id}` looks one up after a lost response.
5. **Drafts are server-side with revisions.** A save names its base revision; a stale one gets `409 revision_conflict` with the current Draft, and the client keeps its text for the person to merge, replace or discard, never resending it on its own. A send consumes the revision it names, leaving a tombstone a stale save can't undo.
6. **Read Markers only move forward.** A read names a message by thread, ID and sequence; an older one is a no-op receipt.
7. **The first valid decision wins (Q8).** A card decision names the revision, a SHA-256 digest of what the person saw (RFC 8785 canonical JSON of `{card, kind, options, rev, terms, title}`) and a short-lived challenge. botd commits the first valid one; later ones get `already_resolved` with the winning outcome, and a decision on an older revision gets `stale_review`.
8. **Pilot workflows are server-side flags per cohort (Q20)**, off by default, sent in the snapshot and changed through the log.
9. **Versions must match exactly (Q21).** Every `/api/v1/` request sends `SuperBot-Protocol-Version`. Any other version, or none, gets `426 update_required` naming both versions, the direction and who must act: update the app through its own trusted channel, or ask the Server's admin to upgrade. botd never sends an installer link. Discovery stays readable by every client ever shipped, so it can explain the mismatch.
10. **Fixtures are the spec's examples, and tests.** Canonical traces for the mirror scenarios (M1 stream, M2 Draft, M3 read, M4 cards, M5 isolation, plus Q20 and Q21) record what each window sends and receives and the mirror it must end with. `server/tests/protocol_v1.rs` validates every message against the contract, checks the rules above, and replays each window through a reference mirror. Traces in `fixtures/invalid/` must each fail the check they name, so the checker can't quietly pass everything.
11. **Bindings are generated and pinned.** TypeScript types come from `openapi-typescript` 7.13.0 and are committed, with a CI drift check. Swift comes from a SwiftPM package that runs Swift OpenAPI Generator 1.14.4 at build time and decodes every fixture in its tests.

## Alternatives considered

- **Extend today's `/api/events`.** It works for one app, but adding sequences, epochs and idempotency to it would change what the existing client sees. A new prefix lets both run side by side until the old one retires.
- **WebSockets instead of SSE.** Two-way, but commands already need idempotent HTTP with receipts, and SSE gives resumption (`Last-Event-ID`), proxies and browsers for free.
- **A CRDT or sync engine on the clients.** Clients would then own state and merge it, against One Brain. Drafts, the one place people edit on several devices, get revisions and explicit conflicts instead.
- **Protobuf or gRPC.** Compact and typed, but browsers need gRPC-Web and a proxy, and JSON keeps fixtures readable and diffable.
- **Semantic-version compatibility ranges.** Fewer forced updates, but every client would carry decoding for several versions, and a pilot with four clients is better served by failing loudly.
- **Hand-written client types.** Four languages would drift from each other and from botd.

## Consequences

- botd implements `/api/v1/` in later slices against these fixtures; a change to the contract changes the fixtures and the generated types in the same PR, and bumps the version.
- Each Window Client takes its types from `protocol/v1/` (TypeScript from `generated/typescript/`, Swift from the `SuperBotProtocol` package).
- The `protocol` workflow runs the contract test, the TypeScript drift check and the Swift fixture decoding on any change under `protocol/`.
- `server/` gains two dev-dependencies for the test only: `jsonschema` and `yaml-rust2`, with network and file resolving off.
