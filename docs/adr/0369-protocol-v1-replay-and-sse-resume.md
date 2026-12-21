# 0369: Protocol v1 replay: snapshots with a cursor and SSE resume

## Status

Accepted (20 Dec 2026). Slice R6 of the [product plan](../product-plan.md#4-phase-1-slices). Serves `GET /api/v1/snapshot` and `GET /api/v1/events` as [ADR 0360](0360-protocol-v1-contract.md) and `protocol/v1/openapi.yaml` specify them, on the ordered log of [ADR 0363](0363-protocol-v1-ordered-log.md), behind the version gate of [ADR 0362](0362-protocol-version-gate.md). Terms are the [glossary](../GLOSSARY.md)'s. Existing `/api/*` routes are unchanged.

## Context

[ADR 0354](0354-shared-client-protocol-one-brain-window-clients.md) promises one ordered stream per Server and Account: a window loads a consistent snapshot with its cursor, then resumes Server-Sent Events with `Last-Event-ID`, and a gap, an expired cursor or changed access makes it take a fresh snapshot. R5 built the log (commits, cursors, the reasons a cursor can't resume) but served nothing. The M5 trace (`protocol/v1/fixtures/m5-isolation.json`) shows the stream across two Accounts and two Servers, a foreign cursor, an access change and sign-out; the Q21 trace ends an open stream with `update_required`.

The hard part is the hand-off from replay to live. A stream that replays from the database and then switches to an in-memory broadcast can miss a commit that lands between the two, or send it twice.

## Decision

1. **The snapshot is one read transaction.** `GET /api/v1/snapshot` calls the log's `snapshot`, which reads the partition's head and every mirrored section in one SQLite read transaction, and answers `Snapshot` with `epoch`, `head` and `cursor` from that same cut. Sections are filled by the slices that commit their changes to the log (R7 chat, R8 Drafts, R9 Read Markers, R10 cards), each reading inside the same closure; until then nothing reaches the log and every section is empty, which is consistent with the cursor. `capabilities` is the person's cohort flags, the same value `GET /api/v1/capabilities` answers ([ADR 0366](0366-cohort-workflow-flags.md)); it carries its own revision, so it is read beside the cut rather than inside it. A partition with no log yet starts its first epoch at sequence 0. `Cache-Control: no-store`.
2. **The stream keeps no buffer of its own.** Each read is "the commits strictly after the last cursor sent", from the durable log, in pages of 256. Replay reads page after page until the last commit it sent is the head that same read saw, then sends one `caught_up` with that epoch and sequence, then waits. Because the next read always starts from the last cursor actually sent, the switch from replay to live can neither skip nor repeat a commit, however writes interleave.
3. **Waking.** Every log write that changes something (`submit`, `settle` and `append` when they commit, `new_epoch`, `compact`, `purge`) bumps one process-wide `watch` counter after its transaction commits. A live stream marks the counter seen before each read, so a commit can't slip between a read and the wait. It also re-reads on the legacy stream's recheck interval (5 seconds), which covers a writer outside this process.
4. **Cursors.** `Last-Event-ID` wins over `?cursor=`. An empty `Last-Event-ID` counts as none sent, as an `EventSource` sends after its last record cleared its ID. No cursor, two of either, or one that isn't text cannot be resumed. A cursor the log can't resume gets `410` with the contract's `ResnapshotRequired` before the stream opens: `foreign_cursor` for another Account's or Server's, `epoch_changed` or `access_changed` for an ended epoch, `cursor_expired` below the compaction floor, and `cursor_invalid` otherwise. Once the stream is open, the same reasons arrive as one `reset` record and the stream ends.
5. **Versions.** The stream's records go through R2's `until_switched`, so a Server switching version sends one `update_required` and closes every open stream (Q21).
6. **Who.** Credentials come first (`401` `{code: "unauthorized", error: "Sign in again."}` on `/api/v1/`, the contract's `BasicError`), then the version gate, then the person: only a signed-in person, read-only included, has a mirror, in the partition (this Server's protocol ID, their user ID). A Bot or a service account gets `403 forbidden`. An open stream closes within the recheck interval once its session or API key would be refused or its person is disabled, as the legacy stream does.
7. **Wiring stays small.** The handlers live in `server/src/protocol/replay.rs`; botd's database installs the log's tables when it opens; the gate's router points the two routes at them. Commands, history, replies and challenges still answer `501`.

## Alternatives considered

- **Replay from the database, then a broadcast channel.** The usual shape, but a commit between the last read and the subscription is lost, and one after the subscription but inside the last page is sent twice. Deduplicating by sequence fixes the second and not the first.
- **A per-stream in-memory queue fed by writers.** Needs a bound, and a slow client then needs `lagged` and a resnapshot. Reading from the log needs no bound and costs one indexed query per wake.
- **Open the stream with no cursor from the head.** The client then has no snapshot that matches what it receives; the contract has a window always start from a snapshot's cursor.
- **Send `410` as a `reset` record on a `200` stream.** Clients can then tell "this cursor never worked" from "the stream ended" only by reading the body. Status first, `reset` only once open.

## Consequences

- R7 to R10 fill the snapshot's sections inside `replay::mirror` and commit their changes through the log; the stream needs no change for them. R7 adds `delta` records beside `commit`.
- Hooking `new_epoch` into access changes and `purge` into Account erasure, and picking a compaction schedule, are still open (ADR 0363); until then cursors only end by those calls.
- One database per Server: the wake counter is per process, so a second botd process writing the same database is seen only on the recheck interval.
- The M5 and Q21 traces replay through the real router (`server/src/protocol/replay_http_tests.rs`), with commands committed straight to the log until their route lands.
