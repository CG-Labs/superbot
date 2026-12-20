# 0354: One Brain, Window Clients, on one versioned client protocol

## Status

Accepted (20 Dec 2026). Part of the [iPhone and desktop-first product plan](../product-plan.md), locked by the product owner, David Kennedy, on 20 Dec 2026. Builds on Q5 and Q5b of [Round 1](../product-decisions.md#round-1). David settled One Brain, Q8, Q20 and Q21 in [Round 2](../product-decisions.md#round-2); the mechanics below are engineering's, accepted with the plan. Terms are defined in the [glossary](../GLOSSARY.md). The client platforms are [ADR 0355](0355-apple-native-swiftui-and-windows-web-clients.md); sign-in and separate sessions per server stay as in [ADR 0353](0353-account-first-sign-in-and-several-servers.md).

## Context

The existing client describes its requests, types and event handling by hand in [`apps/client/src/api.ts`](../../apps/client/src/api.ts), [`apps/client/src/types.ts`](../../apps/client/src/types.ts) and [`apps/client/src/sse.ts`](../../apps/client/src/sse.ts). There is no checked-in OpenAPI spec. Today's `draft` event is a streaming Bot reply, composer text stays on the client, unread state is stored on the Bot, and SSE has no durable cursor to replay from.

With a native Apple client beside the Windows and web client, two independent Swift and TypeScript releases must agree on exactly what a person reviewed, even across reconnects and servers upgraded at different times. A missing field could hide a changed recipient. The owner also asked that the iPhone and desktop apps be a mirror image of each other on chat sessions: "We do not have a split brain. We have one brain, but the interface is just a window."

## Decision

1. **One Brain, Window Clients.** On each Server, botd and its stores own every committed session. iPhone, macOS, Windows and web mirror threads, streamed replies, Runs and their steps, Approval, Handoff and choice cards, composer Drafts, Read Markers and unread counts, Bot order and pins, and session status (active Run, paused reason, hosted target, control holder). Every cache, cursor, stream, queue and push registration is partitioned by Server and Account. Only presentation stays local: selected tab, scroll, focus, window layout and microphone permission.
2. **One contract.** `protocol/v1/` publishes the HTTPS commands, snapshots, events, errors and capabilities as OpenAPI 3.1 and JSON Schemas, with fixtures, and Swift and TypeScript types are generated from it. Each Account has one durable, contiguous ordered stream across all its Bots and threads. A window applies a consistent snapshot with its cursor, resumes SSE with `Last-Event-ID`, and takes a fresh snapshot on a gap, an expired cursor or changed access. Token deltas are provisional events with byte offsets; the durable final message replaces the preview and fences late deltas. Push only wakes a window. Media and urgent control stay outside replay.
3. **Commands, Drafts and offline.** Client command IDs are unique per Account; botd records each with the sequence it produced, so a retry returns the original receipt and a changed body under the same ID is a conflict. botd's commit order settles competing devices and checks revisions. Each Account has one private Draft per thread with revisions, and a send consumes that revision atomically; a conflicting offline Draft edit keeps both versions for explicit recovery. Read Markers advance per thread, only forward, to the furthest committed message actually viewed. Windows cache confirmed data for offline reading and queue only safe intents (Draft saves, read advances, preference edits). An offline send stays editable pending text that needs a fresh Send after sync. Approvals, Handoffs, rule changes, credentials and input are never queued or replayed.
4. **Q8: first valid decision wins.** The first valid decision from any unlocked, signed-in device on that Server and Account wins. botd atomically checks authority, the exact proposal and its pending state, settles once and publishes the closure to every authorised window. Losing requests receive the outcome. A disconnected window disables decision controls until it has caught up.
5. **Q20: workflows turn on together.** Each core workflow has one server-side flag per cohort, off by default. It is enabled for all four clients together only after iPhone, Mac, Windows and web pass the same journey, and disabled together on regression. Builds can ship separately. Flag changes are audited.
6. **Q21: exact protocol match.** `GET /api/protocol` reports the Server's exact Protocol Version. Any write, decision, live session or control requires equality, enforced server-side. A mismatched window keeps only safely decoded, authorised history and status, sign-out and safe exit; its queued work is frozen. It offers an inline update: App Store or TestFlight on iPhone, the Mac or Windows updater, or a web reload. An older Server is flagged for its Administrator. Both gates are rechecked before work is enabled. Stop stays available.

## Alternatives considered

- **Mirror the current endpoints by hand in each client.** Faster at first, but two clients can interpret the same review differently.
- **Let adjacent versions act.** A stale review could omit a changed term. Q21 requires equality even when a payload looks compatible.
- **Device-owned chat state synced peer to peer.** Contradicts One Brain: two devices could each believe they hold the truth.

## Consequences

- Shared recovery and release scenarios (M1 stream, M2 Draft, M3 Read, M4 Cards with the Q8 race, M5 isolation across users and servers) run through botd, Swift and TypeScript from the same fixtures, and a CI check fails when generated types drift from `protocol/v1/`.
- botd needs durable replay and per-Account projections: state, sequence, event and command receipt commit in one transaction.
- A delayed store release can leave an installed client read-only, so matching builds are staged before a Server switches versions. An independent safety Stop stays available throughout.
- The slices are R1 to R10 and C2 in the [product plan](../product-plan.md#4-phase-1-slices).
