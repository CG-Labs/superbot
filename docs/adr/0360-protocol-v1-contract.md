# 0360: Protocol v1, the contract's mechanics

## Status

Accepted (20 Dec 2026). Slice R1 of the [product plan](../product-plan.md#4-phase-1-slices). Puts [ADR 0354](0354-shared-client-protocol-one-brain-window-clients.md) (One Brain, Window Clients, on one versioned client protocol) into `protocol/v1/`: the endpoints, records, errors and fixtures it calls for, and how they are checked. Terms are the [glossary](../GLOSSARY.md)'s. botd serves the contract from slices R2 and R5 on; this slice changes none of botd's existing routes.

## Context

ADR 0354 decides what the protocol must guarantee: one ordered stream per Account, idempotent commands, revisioned Drafts, forward-only Read Markers, the first valid decision wins (Q8), cohort flags (Q20) and an exact version match (Q21). Four clients in two languages, and botd, have to implement those guarantees identically, so the contract has to pin down the wire details ADR 0354 leaves open, and give tests that can tell a correct trace from a wrong one.

## Decision

1. **One file.** `protocol/v1/openapi.yaml` is OpenAPI 3.1, with every body, change and SSE record as a JSON Schema (2020-12) component and only local references, because Swift OpenAPI Generator can't follow external ones. Endpoints: public `GET /api/protocol`, and under `/api/v1/` snapshot, history, capabilities, events, replies, commands, command lookup and card challenges. It keeps today's conventions: camelCase JSON, `{code, error}` errors, Unix-millisecond times, the session cookie or a bearer session.
2. **Counters are decimal strings** (`seq`, `prev`, `rev`), so no client loses precision past 2^53. Every committed object has its own `rev`; a client keeps the higher one.
3. **The stream.** `commit` records carry the cursor as their SSE `id` and an envelope of `{epoch, seq, prev, at, commandId?, changes[]}`; a client applies one only when `prev` equals what it applied, else it resnapshots. `delta` records have no `id`, so they never move a cursor, and address UTF-8 byte offsets, so duplicates and gaps are detectable; `GET /api/v1/replies/{id}` refetches the prefix. The final message commits in the same envelope as `reply.closed`, which fences later deltas. `caught_up`, `reset` and `update_required` complete the record set. Resume is `Last-Event-ID`, or `?cursor=` for clients that can't set it; `410 resnapshot_required` names why (`cursor_expired`, `cursor_invalid`, `foreign_cursor`, `epoch_changed`, `access_changed`, `lagged`).
4. **Commands.** One endpoint, `POST /api/v1/commands`, with a `kind` (`draft.save`, `message.send`, `read.advance`, `card.decide`, `bots.arrange`) and a client command ID. `200` is a committed receipt naming the epoch and sequence (with `noop` when nothing changed), `202` a pending one; `GET /api/v1/commands/{id}` returns the stored receipt or rejection. Only `200`, `202` and `409` answers are stored: a refusal before the mutation boundary (`400`, `403`, `422`) leaves no record, and lookup answers `404`. Rejections are `409` with a stable code: `revision_conflict` (with the current Draft or arrangement), `already_resolved` (with the winning resolution), `stale_review` (with the current revision and digest), `challenge_invalid` and `command_id_reused`.
5. **Card decisions (Q8)** name the card's revision, its digest and a challenge from `POST /api/v1/cards/{id}/challenges`. The digest is `sha256:` and the hex SHA-256 of the RFC 8785 canonical JSON of `{card, kind, options, rev, terms, title}`, so Swift, TypeScript and Rust compute the same bytes. A challenge is bound to one session and review; clients ask for it and decide only after `caught_up`, unlocked, and drop it on lock. The resolution's `decisionId` keys at most one continuation.
6. **Versions (Q21).** Every `/api/v1/` request sends `SuperBot-Protocol-Version`. `426 update_required` carries both versions, `direction` (`client_older`, `client_newer`, `missing`) and `action` (`update_client` or `contact_server_admin`), never a URL. `GET /api/protocol` answers every client and only ever gains optional fields; given a version, it says how they compare. Each contract change bumps `info.version`.
7. **Fixtures are traces.** Each file in `protocol/v1/fixtures/` follows windows on one or more Servers and Accounts through one scenario (M1 stream, M2 Draft, M3 Read, M4 Cards, M5 Isolation, Q20, Q21): every request with its response, every SSE record (optionally duplicated, reordered or late), local events such as going offline or signing out, and the mirror each window must end with.
8. **One checker.** `server/tests/protocol_v1.rs` validates every message in every trace against `openapi.yaml`, checks the rules of ADR 0354 across the trace (one contiguous log with one cursor per position, idempotent commands whose receipts match their commits, sends that consume their Draft, Draft revisions, forward-only markers, history inside its cut, decisions only when live with a held challenge, first decision wins, digests, reply byte consistency, isolation, the version gate) and replays each window through a reference mirror. Each trace in `fixtures/invalid/` breaks one rule and must fail exactly that check, so the checker can't silently accept everything.
9. **Bindings are generated and pinned.** TypeScript types from `openapi-typescript` 7.13.0 are committed, with a drift check. Swift comes from the `SuperBotProtocol` package, which runs Swift OpenAPI Generator 1.14.4 at build time and decodes every fixture in its tests. Both pin exact versions with lockfiles.

## Alternatives considered

- **Several YAML files.** Easier to read, but the Swift generator needs one document.
- **Numbers for counters.** Simpler JSON, but JavaScript loses precision past 2^53 and a log that lives for years could get there.
- **One endpoint per command.** More RESTful, but one endpoint gives every command the same idempotency, receipt and lookup, and one place to enforce the version gate.
- **Digest over the whole card.** Would change with fields the person never saw, such as `expiresAt`, and make every unrelated edit a stale review.
- **Fixtures as request/response pairs only.** Can't express ordering, reconnects or the end state, which is what M1 to M5 are about.

## Consequences

- R2 and R5 implement `/api/v1/` in botd against these traces; C2 runs the same fixtures through Swift and TypeScript.
- A change to the contract changes the fixtures and regenerated types in the same PR, and bumps the version.
- The `protocol` workflow runs the checker, the TypeScript drift check and the Swift tests on any change under `protocol/`. The dependency audit covers the codegen's npm lockfile.
- `server/` gains two dev-dependencies used only by the checker, `jsonschema` and `yaml-rust2`, with network and file resolving off.
- Session status beyond Runs (hosted target, control holder) and Live Mode ([ADR 0357](0357-live-mode-and-local-companion-sessions.md)) are added in their own slices, as minor versions.
