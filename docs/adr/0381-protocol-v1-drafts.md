# 0381: Protocol v1 Drafts with revisions

## Status

Accepted (21 Dec 2026). Slice R8 of the [product plan](../product-plan.md#4-phase-1-slices). Serves `draft.save` through `POST /api/v1/commands`, as [ADR 0360](0360-protocol-v1-contract.md) and `protocol/v1/openapi.yaml` specify it, on the ordered log of [ADR 0363](0363-protocol-v1-ordered-log.md), beside the `message.send` of [ADR 0376](0376-protocol-v1-chat-events.md) that consumes a revision. The snapshot's `drafts` and the `draft.updated` change are R7's. Terms are the [glossary](../GLOSSARY.md)'s.

## Context

[ADR 0354](0354-shared-client-protocol-one-brain-window-clients.md) moves the Draft onto the Server: one unsent text per Account and thread, shared by every window of that Account and seen by no one else. The M2 trace (`protocol/v1/fixtures/m2-draft-sync-conflict.json`) shows the iPhone and the PC editing one Draft; the PC sends it; the iPhone, offline, saves over a revision that no longer exists and gets `409 revision_conflict` with the consumed Draft; it catches up from its old cursor and keeps its text with a new save. A lookup and a lost-response retry get the stored receipts.

R7 already stores Drafts (`protocol_chat_drafts`), puts them in snapshots and streams, and makes `message.send` consume a revision. What was missing is the save itself, and three things make it hard. Windows race and go offline, so two saves over one revision must never both win, and a late one must never overwrite or resurrect text. A retry after a lost response must get the same answer, conflict included. And a save must not reach another member of a shared thread.

## Decision

1. **`draft.save` runs inside `protocol_log::submit`.** In the log's one write transaction it checks the thread, then compares `baseRev` with the Account's current revision (`0` for none). Equal: a new text commits revision `baseRev + 1` with no `sent`, as `draft.updated` to the saver's partition only, with its receipt `{commandId, kind, state: committed, epoch, seq, entity: {kind: draft, id: threadId, rev}}`. Every window of the Account gets the commit; no other Account ever does, even in a shared thread.
2. **A stale save is a stored conflict, never a merge.** Any other `baseRev`, behind or ahead, is `409 {code: revision_conflict, error, commandId, entity, draft}` with the Draft as it is, `sent` included when a send consumed it; with no Draft it shows an empty revision `0`. The log stores it, so a retry with the same command ID and body gets the same `409` even after the Draft moves on, and the lookup answers `{state: rejected, rejection}`. The client decides what to keep and saves again over the revision it was shown, as M2's iPhone does. `message.send` returns the same body for a stale `draftRev`; both now build it in one place.
3. **An unchanged save is a no-op.** The same text over the current revision commits nothing and answers `200` with `noop: true`, naming the commit that set the revision, as R9 does for a read the marker covers. To name it, each Draft keeps the epoch and sequence of the commit that last set it (new columns `epoch`, `at_seq`), written by saves and by the send that consumes a revision. Only a commit in the live epoch is named; after a new epoch (or for a Draft from before R8, which has no position) the same text commits a new revision instead, so a receipt never names a sequence the log no longer holds.
4. **A send consumes a revision once.** `message.send` over the current revision writes revision `draftRev + 1` with `text: ""` and `sent: {rev, messageId}` in the same transaction as the message, so a revision is either saved over or sent, never both. A save over the sent revision then fails, and so does a second send; neither can bring the text back.
5. **SQLite holds the rules too.** Two triggers refuse a Draft row for an Account that isn't a member of its thread, and an update that doesn't move the revision strictly forward or that changes the row's Account or thread. The existing checks keep `sent` older than the revision and the text within 100000 characters. A bug in a later slice can't regress or leak a Draft.
6. **Commands on the real route.** As for `read.advance` (ADR 0377): people only, not read-only (`403`); a Bot or service account gets `403`. A body that isn't exactly a `DraftSaveCommand` for this Protocol Version gets `400 invalid_request` before the log; a thread the caller isn't in, or that doesn't exist, gets `422 invalid_target`. Neither is kept. Text may be empty: an empty Draft is still a revision.
7. **Erasure deletes Drafts.** `Db::erase_user` deletes the person's Drafts in the same transaction that purges their log partition: a Draft is their own unsent text.
8. **Schema version 2 of the chat tables.** The new columns and triggers are a migration under the `chat` key in `protocol_log_meta` (ADR 0376), so they take no place in botd's migration list. Rows from version 1 keep working.

The M2 trace replays on the real router, both windows, every step. Two differences from the trace are botd's, not the contract's: botd commits a send at once, so where the trace's PC gets `202 pending` and later looks the commit up, botd answers that committed receipt at once (the contract allows either); and a send in a thread with no other member also queues the Bot's Run in the same commit (ADR 0376), a `run.updated` the trace leaves out.

## Alternatives considered

- **Last write wins.** Simple, but an offline window would silently overwrite or resurrect text the user already sent; M2 exists to rule that out.
- **Merge stale saves on the Server.** Text merges guess at intent; the contract hands the conflict to the client with the current Draft, and the client already has both texts.
- **Don't store conflicts.** A retry after a lost `409` would then run again over whatever the Draft is by then, possibly committing; storing it keeps one answer per command ID, as R5 requires.
- **Commit every save, even unchanged text.** Simpler, but a retry with a new command ID (after the client lost its ID) would add a revision and push other windows into conflicts for no change.
- **Find the commit that set a revision by scanning the log.** No schema change, but a scan per save; two columns are cheaper and exact.

## Consequences

- Every window of an Account sees each revision in the same order, and at most one save over any revision wins, even across racing connections; the tests race eight.
- A client must keep the revision it last saw per thread and send it as `baseRev`, and on `409` offer to keep its text by saving over the revision it was shown.
- Drafts aren't moved into a new epoch: the next save over the current revision commits as usual, and only the no-op is lost across an epoch.
- `bots.arrange` is the one command kind still answering `501`.
