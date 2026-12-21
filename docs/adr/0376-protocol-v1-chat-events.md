# 0376: Protocol v1 chat events: messages, tool state and streaming replies

## Status

Accepted (21 Dec 2026). Slice R7 of the [product plan](../product-plan.md#4-phase-1-slices). Serves the chat part of `protocol/v1/openapi.yaml` ([ADR 0360](0360-protocol-v1-contract.md)) on the ordered log of [ADR 0363](0363-protocol-v1-ordered-log.md), through the snapshots and stream of [ADR 0369](0369-protocol-v1-replay-and-sse-resume.md). Terms are the [glossary](../GLOSSARY.md)'s. The contract is unchanged, and existing `/api/*` routes are unchanged.

## Context

M1 (`protocol/v1/fixtures/m1-stream-mid-join.json`) is the One Brain promise for chat: one Account's iPhone, Mac, Windows and web windows show the same thread. One window sends; a Bot's Run reads a tool and streams a reply; another window joins mid-reply from a snapshot; one drops off and resumes. All of them end on the same final message, with no chunk missing or shown twice. M5 adds a thread shared by two Accounts, each on its own sequence, with only the sender seeing its Draft and command ID (Q16).

R6 serves snapshots and commits but no chat state. The hard part is streaming. Deltas are not commits (they have no cursor, so a stream can't resume between them), yet a window that joins mid-stream must get exactly the bytes it lacks.

## Decision

1. **Chat state lives beside the log, in `server/src/protocol_chat/`.** Tables for threads and their member Accounts, messages, each member's sequence of each message, Drafts per Account, Runs, Steps, replies and their chunks. Every change commits through the log in the same transaction (`log::submit` for commands, `log::append` for a Bot's work), so state, commits and receipts can't disagree. Triggers hold what the domain must never break: a chunk starts exactly at the reply's end and never changes, a closed reply stays closed, and a message keeps its identity. The schema is versioned under its own key in the log's meta table.
2. **Membership decides who sees what.** Each commit to a thread reaches every member Account as its own envelope at its own sequence. A message's `seq` is the sequence of the commit that created it, in that member's partition, so it is stored per Account. Every read (snapshot sections, `GET /api/v1/replies/{id}`, deltas) joins on membership. Another Account's thread or reply looks exactly like one that doesn't exist.
3. **`message.send` is a command with a receipt.** It runs inside `log::submit`, so a retry with the same command ID and body gets the stored answer and changes nothing, and another body gets `409 command_id_reused`. It needs the current Draft revision: it creates the user message with exactly the command's text, and consumes the Draft with a newer, empty revision whose `sent` names both. A stale `draftRev` is a stored `409 revision_conflict` carrying the current Draft. In a thread only the sender is in, it also queues the thread's Bot's Run, as M1 shows; a shared thread only posts, as M5 shows. Only the sender's envelope has the Draft and the command ID. A thread the sender isn't in is `422 invalid_target`. It is served with `read.advance` (R9, ADR 0377) and `card.decide` (R10, ADR 0378) by the shared command route. Saving a Draft (`draft.save`) is R8's; it and `bots.arrange` still answer `501`, unless their command ID already has a receipt.
4. **botd assigns delta offsets.** A chunk's `offset` is the reply's UTF-8 byte length before it, set when botd stores the chunk, so offsets are contiguous and the same for every window. Chunks are durable until the reply closes.
5. **Each stream sends every chunk of a streaming reply from where it is.** A stream reads deltas in the same read transaction as its page of commits, and only once that page reaches the head. So a reply appears in the deltas only after the stream has sent the `reply.opened` commit, and a closed reply's chunks are gone in the same cut as `reply.closed`. On its first catch-up the stream sends each streaming reply's chunks from offset 0, then only new ones. A window that holds a prefix from a snapshot, a refetch or an earlier connection sees those chunks as exact repeats, which the contract tells clients to ignore, and the rest starting exactly at its end. Deltas go before `caught_up`, so a caught-up window has the whole prefix. They have no SSE `id`, so resuming uses the last commit's cursor, as the contract says.
6. **A reply closes with its final text in one commit.** `reply.closed` and the message it became are in the same envelope, the message's text must start with every byte streamed, and a closed reply takes no more deltas. A cancelled or failed reply with no text closes without a message.
7. **Tool Steps carry a safe summary only**: `tool`, `title`, `state` and an optional `detail`, never raw tool output. A Step keeps its Run, tool and parent. An ended Step, or a Run that ended, doesn't move again.
8. **The snapshot carries all of it.** `threads`, every message of them at the reader's sequence, the reader's `drafts`, the threads' `runs` and `steps`, and each streaming reply's `ReplyState` with its prefix and `nextOffset`, all in R6's one read transaction. Every message is in `messages`, so `history` is `[]` and `/api/v1/history` stays `501`. Every message chat commits to a member is indexed for that member's unread counts (ADR 0377) in the same transaction, and `unread.updated` follows the commit's last message when the counts moved. `bots`, `arrangement` and `cards` are left to their slices.
9. **The Bot's side is an API without a caller yet.** `open_thread`, `commit` (Run and Step changes, opening and closing replies, posts) and `append_delta` are what the runner will call. Until it does, the tests drive them.

## Alternatives considered

- **Deltas as commits.** Every chunk would get a cursor and be replayed for ever, and the log would grow by a commit per token. The contract keeps deltas out of the log for this reason.
- **An in-memory chunk buffer per reply.** Lost on restart, so a window joining after a restart would have a hole until the reply closes. Chunks are small, and dropped when the reply closes.
- **Resuming deltas from the client's offset.** A stream doesn't know what the window holds (a snapshot, a refetch, nothing); starting at 0 once per connection and relying on the contract's exact-repeat rule is correct for all of these, and costs one prefix per connection.
- **A per-thread sequence for messages.** The contract's `Message.seq` is the Account's stream sequence, so a window can order messages against everything else it mirrors.

## Consequences

- R8 adds `draft.save` on the same Draft table; R9 adds unread counts and Read Markers on message sequences; R10 adds cards. None needs a change to the stream.
- The runner wires its Runs to `commit` and `append_delta`. Until then, no production code calls the Bot's side, so the module allows dead code.
- `new_epoch` and `purge` don't reset chat state yet: after a new epoch, messages keep the sequences they had. Hooking chat into access changes and erasure comes with those calls (ADR 0363).
- A stream joining mid-reply resends that reply's prefix once. That is a few KB at most for a chat reply.
- The M1 trace replays on the real router on four windows (`server/src/protocol/chat_http_tests.rs`), and M5 now sends through `message.send` itself. Neither trace's made-up delivery faults (duplicate, reordered and late records) happen, because botd doesn't make them; the reference client in the tests applies the contract's rules to whatever arrives.
