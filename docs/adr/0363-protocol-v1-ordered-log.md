# 0363: Protocol v1's ordered log

## Status

Accepted (20 Dec 2026). Slice R5 of the [product plan](../product-plan.md#4-phase-1-slices). Builds the storage under the stream and commands that [ADR 0354](0354-shared-client-protocol-one-brain-window-clients.md) requires and [ADR 0360](0360-protocol-v1-contract.md) specifies: one ordered log per (Server, Account), idempotent command receipts, and cursors. It lives in `server/src/protocol_log/` and serves no route yet; slice R6 wires `/api/v1/snapshot`, `/api/v1/events`, `/api/v1/commands` and lookup onto it.

## Context

The contract promises a client that every change it sees arrives once, in order, at a sequence one above the last (`prev`), and that a command retried with the same ID is applied at most once and answered the same way. These hold only if the domain change, its sequence, its commit and its receipt can never be split: a crash between any two would leave a client with a gap, a replayed command or a receipt for a change that never happened. Fan-out (M5) makes it harder, since one shared message lands in several Accounts' logs at their own sequences. And R2 is adding HTTP routes in parallel, so this slice must not touch botd's routes or its migration list.

## Decision

1. **One transaction per commit.** `submit`, `settle` and `append` each open one `BEGIN IMMEDIATE` SQLite transaction holding the domain mutation, the next `(epoch, seq)` and its `prev` in every partition it reaches, the durable commit rows and the command's receipt. The domain code runs as a closure inside a savepoint; it returns a decision (commit, no-op naming the satisfying epoch and sequence, pending, stored rejection) or aborts. A no-op names its epoch because the satisfying commit may be in an ended one, so domain state that remembers a sequence remembers its epoch too. Nothing is visible until the whole transaction commits, so a crash at any point keeps all of it or none of it.
2. **Receipts.** Keyed by (Server, Account, command ID), with the command kind and the SHA-256 of the body's RFC 8785 canonical JSON. Only `200`, `202` and `409` are stored. A retry with the same digest gets the stored answer without running the closure; another body gets `409 command_id_reused` and changes nothing. A refusal before the mutation boundary (`400`, `403`, `422`) or a transient failure keeps nothing, so a retry is judged afresh. A `202` settles once, to `200` or `409`, in one transaction with its commit.
3. **The database enforces the log.** Triggers refuse a commit that isn't the live epoch's head plus one, any rewrite of a commit, a head that moves other than one committed step at a time, a committed receipt without its commit, a new commit for a command already decided, and any change to a receipt other than settling a pending one. A deferred foreign key refuses a commit naming a command unless, by the end of the transaction, that command has a committed receipt at the same epoch and sequence. A bug in the domain code therefore fails its transaction instead of corrupting the log.
4. **Cursors** are `1.<scope tag>.<epoch>.<seq>`, where the tag is the first 8 bytes of a SHA-256 over the Server and Account IDs. Reading after a cursor answers the commits strictly after it, or the contract's resnapshot reason: `foreign_cursor` when the tag or the epoch's owner is another scope, `epoch_changed` or `access_changed` when its epoch has ended, `cursor_expired` below the compaction floor, and `cursor_invalid` when malformed, unknown or ahead of the head. A snapshot reads in one consistent cut and returns the head cursor to resume from. `lagged` belongs to R6's stream.
5. **Epochs.** A partition starts at sequence 0 in a random epoch. A new epoch (after an access change or reset) drops the old epoch's commits, so old cursors get a fresh snapshot; receipts outlive it, so a retry still gets its original answer.
6. **Its own schema.** The tables are prefixed `protocol_` and versioned in their own `protocol_log_meta` row, not botd's `user_version`, so they install beside botd's schema in the same database without touching its migration list.
7. **Tests prove the invariants.** Fault injection fails or panics at every step of a commit; crash tests run the commit in a child process that aborts mid-transaction and after commit, then reopen the file. Eight threads on their own connections race distinct, identical and conflicting commands and fan-out. Every test ends with `verify`, which checks contiguity, `prev` links and that receipts and commits match. Records are validated against `protocol/v1/openapi.yaml`, and the module's change, command and rejection kinds must equal the contract's.

## Alternatives considered

- **Assign sequences in memory.** Faster, but a crash loses or reuses sequences, and two botd processes would disagree.
- **Write the event after the mutation commits** (an outbox). Two transactions leave a window where state changed but no client hears of it.
- **Cache every answer, including `5xx`.** A transient failure would become permanent for that command ID; the contract stores only answers that reflect a decision.
- **Opaque random cursors in a table.** No faster to check, and the scope tag lets a foreign cursor be refused before any lookup.
- **Add the tables to botd's migration list.** Simpler, but collides with parallel slices editing the same list.

## Consequences

- R6 must call `install` when botd opens its database, map `Answer` and `Resnapshot` to HTTP, and hook `purge` into Account erasure and `new_epoch` into access changes. It also picks the receipt retention period and compaction schedule; R5 keeps receipts until purge.
- Every partition one commit reaches must be in the same SQLite database, since a transaction across attached WAL databases isn't atomic. Region stores that split Accounts across databases need another design.
- Writes are serialised per database by `BEGIN IMMEDIATE`. That suits one botd per Server; a busy Server may need batching later.
- The domain code for each command (R2 onward) runs inside the closure and must do all its writes through the connection it is given.
