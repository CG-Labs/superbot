# 0377: Protocol v1 Read Markers and unread counts

## Status

Accepted (21 Dec 2026). Slice R9 of the [product plan](../product-plan.md#4-phase-1-slices). Serves `read.advance` through `POST /api/v1/commands` and command lookup through `GET /api/v1/commands/{commandId}`, as [ADR 0360](0360-protocol-v1-contract.md) and `protocol/v1/openapi.yaml` specify them, on the ordered log of [ADR 0363](0363-protocol-v1-ordered-log.md), and fills the snapshot's `readMarkers` and `unread` ([ADR 0369](0369-protocol-v1-replay-and-sse-resume.md)). Terms are the [glossary](../GLOSSARY.md)'s.

## Context

[ADR 0354](0354-shared-client-protocol-one-brain-window-clients.md) moves read state onto the Server: the Read Marker is the furthest visible committed message an Account has viewed in a thread, shared by every window, and it only moves forward. The M3 trace (`protocol/v1/fixtures/m3-read-markers-forward-only.json`) shows a read on the web clearing unread on the phone, a late read of an older message from the phone answering a no-op that names the sequence already covering it, and a read naming a message at the wrong sequence refused with `422` and no record. Q16 allows no cross-account leak.

Two things make this hard. Devices race and go offline, so reads arrive late and out of order, and none may move a marker back. And unread counts must be exact in every window, so they come from the Server in the same ordered stream, not from each client's guess.

R7 (chat) has not landed, so no message reaches the log yet; R9 can't wait for it.

## Decision

1. **A marker is a row that only moves forward.** `protocol_read_markers` keeps, per (Server, Account, thread), the marker's message and sequence and the epoch and sequence of the commit that set it. A SQLite trigger refuses an update that doesn't move the marker strictly forward, changes its key, or points it at a message the Account's index doesn't hold at that exact thread and sequence; an insert must name such a message too. No code path can regress a marker.
2. **`read.advance` runs inside `protocol_log::submit`.** In the log's one write transaction it checks the target, then takes the maximum with the current marker. A read the marker already covers (older or equal) is `200` with `noop: true`, naming the commit that set the marker, possibly in an ended epoch, and commits nothing. A read further on moves the marker and commits `read.advanced`, plus `unread.updated` with the Account's whole `UnreadCounts` when they changed, at the Account's next sequence, with its receipt. Retries with the same ID and body get the stored receipt (even after the marker moved on); another body gets `409 command_id_reused`. A target that isn't the Account's message, or not at exactly that thread and sequence, gets `422 invalid_target` and leaves no record.
3. **Counts are derived, never stored.** `protocol_read_messages` indexes each committed message per Account: its thread, Bot, sequence in that Account's stream, and whether it counts (final, and a Bot's or another Account's). `UnreadCounts` is one query: counting messages past each thread's marker, by thread and by Bot, leaving out zeros. The snapshot reads markers and counts inside its cut; the stream carries the same values in `unread.updated`, so a snapshot plus the commits after its cursor equals any later snapshot.
4. **R7 feeds the index.** `read::index` upserts a message in the same transaction that commits it to an Account and returns the `unread.updated` change to commit beside `message.created` when the counts moved; `read::forget` drops a deleted one. Until R7 lands, tests commit messages this way.
5. **Commands on the real route.** `POST /api/v1/commands` takes the Account from the session (a signed-in person, as for the snapshot; a Bot or service account gets `403`, read-only people get `403` from RBAC, as for the legacy `POST /api/bots/{id}/read`). A body that isn't exactly a `ReadAdvanceCommand` for this Protocol Version gets `400 invalid_request` before the log. Other kinds answer `501` until their slices land. `GET /api/v1/commands/{commandId}` answers the Account's own receipt or `404 not_found`, never another Account's. Both answer `Cache-Control: no-store`.
6. **Own schema version.** The tables install beside the log's, versioned under their own key in `protocol_log_meta`, so they take no place in botd's migration list or the log's, and parallel slices don't collide.

## Alternatives considered

- **Store unread counts and update them on every message and read.** Faster reads, but every writer must keep them right forever; a derived query can't drift, and the index is small.
- **Let the client compute unread from its mirror.** Windows with different history pages would disagree, and the contract makes the Server the one source of counts.
- **Refuse a stale read with `409`.** Offline devices would then show errors for a harmless race. A no-op receipt is honest and idempotent.
- **Send `unread.updated` on every read.** Reading your own message moves the marker without changing counts; sending only real changes keeps the stream lean.
- **Wait for R7's message store.** It hasn't landed; a small per-Account index lets R9 ship and gives R7 one call to make.

## Consequences

- R7 must call `read::index` (and `read::forget`) inside the transaction that commits each message to each Account it reaches, and commit the change it returns. Until then no real message is indexed, so real Accounts' markers and counts stay empty.
- Sequences restart in a new epoch (ADR 0363), while indexed messages and markers keep their old-epoch sequences. Whoever hooks `new_epoch` into access changes must re-index messages and markers for the new epoch in the same transaction, or counts will miss new messages.
- Account erasure must call `read::purge` beside `protocol_log::purge`; neither is hooked to erasure yet (ADR 0369).
- Counts are one grouped query per read and per message commit. That suits one botd per Server; a very busy Account may need the index partitioned by thread later.
- The M3 trace replays through the real router (`server/src/protocol/read_http_tests.rs`); the M5 trace's command lookup now does too.
