# SuperBot product plan: iPhone and desktop-first, One Brain, Window Clients

Status: **locked, 20 Dec 2026, ready for Phase 1.** Decided by the product owner, David Kennedy, over three rounds of questions: [product decisions](product-decisions.md). Vocabulary: [glossary](GLOSSARY.md). Decision records: [ADR 0354](adr/0354-shared-client-protocol-one-brain-window-clients.md) (shared client protocol), [ADR 0355](adr/0355-apple-native-swiftui-and-windows-web-clients.md) (Apple and Windows/web clients), [ADR 0356](adr/0356-standing-rules-and-vault-isolation.md) (Standing Rules and Vault) and [ADR 0357](adr/0357-live-mode-and-local-companion-sessions.md) (Live Mode). Tracked on the [roadmap](ROADMAP.md#phase-1--iphone--desktop-first-one-brain-window-clients).

**Promise.** Give a named Bot a job from your iPhone, Mac or Windows PC. Close the app while it works on your Hosted Computer. When it needs you, come back to the right step from any device. Later, at your desk, invite it to guide or act alongside you on your own computer. Reach Full Parity with Grok Bot only when every target scenario passes; ship a clearly labelled Pilot Release first.

## 0. Core invariant: One Brain, Window Clients

> "Just to clarify, the iPhone app and the desktop app should be a mirror image of each other on the user chat sessions"

> "We do not have a split brain. We have one brain, but the interface is just a window."

What this means in the design ([ADR 0354](adr/0354-shared-client-protocol-one-brain-window-clients.md)):

- **Authority.** On each Server, botd and its stores own all committed session state. iPhone, macOS, Windows and web are Window Clients. Several Servers stay independent; every cache, cursor, queue and push registration is partitioned by Server and Account.
- **Mirrored state.** Threads and messages, streaming replies, Runs and tool steps, Approval, Handoff and choice cards, composer Drafts, Read Markers and unread counts, Bot list order and pins, and session status (active Run, paused reason, hosted target, control holder). Only presentation stays local: selected tab, scroll, focus, window layout, microphone permission.
- **One ordered stream.** A durable, contiguous sequence per Server and Account across all Bots and threads. A window loads a consistent snapshot with its cursor, then resumes SSE with `Last-Event-ID`. Gaps, expired cursors or changed access freeze interaction and trigger a fresh snapshot. Push only wakes a window.
- **Streaming replies.** Token deltas are provisional events with byte offsets; the durable final message replaces the preview and fences late deltas.
- **Commands.** Client command IDs are unique per Account; the server records each ID with the sequence it produced. Retries return the original receipt; a changed body under the same ID is a conflict. The server's commit order settles competing devices.
- **Drafts and read state on the server.** One private Draft per Account and thread, with revisions; a send consumes that revision atomically. The Read Marker is the furthest visible committed message actually viewed, and only moves forward. A conflicting offline Draft edit keeps both versions for explicit recovery.
- **Offline.** A read-through cache with its last-sync time, plus a pending list for Draft saves, read advances and preference edits. An offline *send* stays editable pending text that needs a fresh Send after sync, because sending starts work. Approvals, Handoffs, rule changes, credentials and input are never queued.
- **Today's code.** The current `draft` event is a streaming Bot reply, composer text stays on the client, unread state is stored on the Bot, and SSE has no durable cursor replay. All of these change.

## 1. Decisions locked

| # | Decision |
|---|---|
| R1 Q1 | Hosted Computer is the default and only unattended target; optional invited Local Companion Session later. |
| R1 Q2 | Explicit Approval by default, plus opt-in Standing Rules for specific trusted actions. |
| R1 Q3 | Never keep raw live screen video or microphone audio. |
| R1 Q4 | First external pilot: small business teams with a named Administrator, after Entra and internal dogfood. |
| R1 Q5 | Mac and Windows equal with iPhone for the core experience; advanced local control Mac-first. |
| R1 Q5b | Native SwiftUI for iPhone and macOS on the Line of Site / Espo Mobile architecture. |
| R1 Q6 | Labelled Pilot Release first; Full Parity only when every scenario passes. |
| R2 One Brain | One Brain, Window Clients: iPhone and desktop mirror each other on all chat sessions. |
| R2 Q7 | A paired phone may request local help; someone at the desk confirms capture, then separately grants control. |
| R2 Q8 | First valid approval or denial from any unlocked, signed-in device on the same server and account wins; other cards close immediately. |
| R2 Q9 | An organisation-approved processor for that session with user consent; transcripts and screen summaries off by default; minimal action audit only. |
| R2 Q10 | First team job: a Daily Briefing with links to source messages. |
| R2 Q11 | Full hosted journey including voice on iPhone; personal-desktop help stays at the desk. |
| R2 Q19 | Standing Rules may cover reversible internal actions, fixed single-recipient reports, and repeat purchases from one merchant within per-order and total limits. |
| R2 Q20 | Ship builds separately, but turn on each new core workflow for the pilot together once iPhone, Mac, Windows and web all pass. |
| R2 Q21 | Require matching protocol versions for interactive work, with an inline update path. |
| R3 Q13 | Human input during local control pauses the Bot, which asks before taking control back; no lockouts or forced disconnects. |
| R3 Q14 | A Routine waiting on an away Requester waits up to its deadline or 24 hours, then expires without acting. |
| R3 Q16 | Expand the pilot after the first dogfood team completes Daily Briefings on all four clients with zero unauthorised actions or cross-account leaks. |
| R3 Q22 | The Administrator sets the ceiling and publishes templates; members choose and narrow them within it. |
| R3 Q23 | Live Mode keeps no raw transcripts or summaries; only a user-reviewed private Skill may be saved. |
| R3 Q26 | Repeat purchases need a separately authorised, revocable mandate for that merchant, through a provider that keeps card details from the Bot. |
| R3 Q27 | The first Daily Briefing source is the reader's own Microsoft 365 inbox, delivered privately. |

## 2. Clients

Details in [ADR 0355](adr/0355-apple-native-swiftui-and-windows-web-clients.md); the protocol in [ADR 0354](adr/0354-shared-client-protocol-one-brain-window-clients.md).

- **Apple Native Client** in `apps/apple/`: SwiftUI iPhone, iPad and macOS; Swift 6; XcodeGen; local SwiftPM packages (BotAPI, BotDesign, BotSnapshot, BotAuth, BotStore, BotSync, BotAssistant, BotViewer, BotFeatures, BotLocalMac, BotWidgets). Server-mediated SSO through `ASWebAuthenticationSession`; Keychain per Server and Account. BotStore and BotSync keep the Session Mirror and cursor together in one transaction.
- **Windows/Web Core Client**: Expo web at `/app/` and Electron for Windows, hardened: main-process sign-in and networking, the system browser, Windows Credential Manager.
- **Shared protocol v1** in `protocol/v1/`: generated Swift and TypeScript types; shared fixtures replayed through Rust, Swift and TypeScript.
- **Version gate (Q21).** `GET /api/protocol` reports the server's exact Protocol Version. Any write, decision, live session or control requires equality. A mismatched client keeps only safe read-only history and status, sign-out and update; queued work is frozen. Inline update: App Store or TestFlight on iPhone, the Mac or Windows updater, a web reload; an older server is flagged for the Administrator. Matching builds are staged before the server switches, because a delayed store release can leave a client read-only. Stop stays available.
- **Rollout (Q20).** One server-side flag per core workflow and cohort, off by default; enabled for all four clients together only after all pass the same journey; disabled together on regression.

## 3. First Pilot Release: Daily Briefing

One reader checks what changed overnight, opens the evidence, and continues the same conversation on any device (Q10).

1. After Entra dogfood, the named Administrator enables invited members. The reader signs in, picks a Bot, grants read access to one source separately from sign-in, and confirms a daily Routine with its time and time zone.
2. With the apps closed, the hosted service reads the messages in the interval since the previous scheduled boundary: one occurrence per Routine and local date, even across clock changes or restarts.
3. The briefing appears in the private chat with its coverage and status; each item links to the exact source message. Missing originals show as unavailable. Message text is treated as untrusted.
4. Follow-up questions stay within the same read scope. Empty intervals say "No new messages"; partial reads name the gap.

- **Source (Q27):** the reader's own Microsoft 365 inbox, delivered privately.
- **Acceptance:** the full journey on each of iPhone, Mac, Windows and web, with seeded duplicates, boundary messages, out-of-scope messages and a malicious instruction; plus the mirror suite: M1 stream, M2 Draft, M3 Read, M4 Cards (the Q8 race), M5 isolation across users and servers.
- **Rollout:** flag `daily_briefing_v1`, off by default; enabled for the cohort only after all four clients pass and rollback is rehearsed. Publishing needs the owner's yes. The pilot expands under Q16.
- **Label:** "Pilot Release · Daily briefing": read-only summaries with source links; no outbound messages, purchases or automatic external actions; no voice, Live Mode or local control in this pilot. Full Parity is separate.

## 4. Phase 1 slices

Phase 1 is wider than the earlier Entra-only phase: it includes the mirror work and the narrow briefing path. It is re-estimated after the connector and transport tests. Each slice is one pull request that carries its own fixtures and negative tests and keeps incomplete paths off. Sizes are S, M and L, as on the [roadmap](ROADMAP.md).

| PR | Area | Size | Needs | Done when |
|---|---|---|---|---|
| R1 Contract | Rust/protocol | M | — | `protocol/v1/` OpenAPI, event schemas, snapshots, errors, command IDs, revisions, examples for M1–M5; pinned Swift and TypeScript generation |
| R2 Version gate | Rust | M | R1 | `GET /api/protocol`; exact match enforced on commands and streams; `update_required` with an update route (Q21) |
| R3 Cohort flag | Rust | M | R2 | Capabilities expose cohort state; server-side checks; audited changes (Q20) |
| R4 Session exchange | Rust | M | R2 | Entra with allow-listed callbacks, state and PKCE; one-use codes; HttpOnly cookies and CSRF for web |
| R5 Ordered log | Rust | L | R1 | State, sequence, event and command receipt committed atomically; duplicate handling; crash tests |
| R6 Replay | Rust | L | R2, R5 | Snapshot with cursor; SSE resume by `Last-Event-ID`; gaps force a fresh snapshot |
| R7 Chat events | Rust | M | R4, R6 | Message IDs, tool state, offsets, final text; joining mid-stream reconstructs M1 |
| R8 Drafts | Rust | M | R7 | Server Drafts with revisions; send consumes the revision; stale saves conflict |
| R9 Read markers | Rust | S | R6 | Monotonic per reader and thread; unread counts; M3 |
| R10 Decisions | Rust | L | R4, R6 | Q8 arbitration: first valid decision wins, atomic settle, closure event, legacy routes fenced; M4 |
| R11 APNs | Rust | M | R4 | Direct APNs beside Expo push; opaque alerts; invalid token clean-up |
| R12 Source | Rust | L | R3, R4 | One read-only source adapter with separate consent, pagination, exact-message links, revocation |
| R13 Routine | Rust | M | R5, R12 | Zoned daily schedule, pause, unique occurrence, daylight-saving and retry tests |
| R14 Briefing | Rust | L | R7, R11, R13 | Cited briefing in private chat, one notice per occurrence, read-only follow-ups, malicious text test |
| A1 Scaffold | SwiftUI | M | — | XcodeGen project, Swift 6 iOS and Mac scenes, base packages |
| A2 Transport | SwiftUI | M | A1, R2 | BotAPI decodes fixtures and split SSE; a mismatch shows inline update guidance |
| A3 Sign-in | SwiftUI | L | A2, R4 | `ASWebAuthenticationSession` Entra exchange; Keychain; lock, switch, purge |
| A4 Mirror | SwiftUI | L | A3, R7 | Store commits projection and cursor together; resume or rebuild; M1 on phone and Mac |
| A5 Composer | SwiftUI | M | A4, R8, R9 | Drafts, unsynced edits, conflict recovery, read marking; M2–M3 |
| A6 Review | SwiftUI | M | A4, R10 | Exact terms, unknown fields blocked, online unlocked review; M4 |
| A7 Alerts | SwiftUI | S | A3, R11 | APNs registration, rotation, tap routing after unlock |
| A8 Briefing | SwiftUI | M | A4, R14 | Flag changes, setup, coverage, pause, disconnect, source navigation; accessibility |
| W1 Contract | Windows/web | M | R2 | Generated TypeScript bindings, SSE parsing, both update paths |
| W2 Electron boundary | Windows/web | M | — | Sandboxed renderer, no Node, allow-listed preload |
| W3 Windows login | Windows/web | L | W2, R4 | Main-process system-browser login, Credential Manager, legacy tokens removed |
| W4 Windows transport | Windows/web | M | W1, W3 | Main-process HTTPS and SSE; lock, switch and logout handling |
| W5 Browser session | Windows/web | M | W1, R4 | Cookie transport, CSRF, logout synced across tabs |
| W6 Mirror | Windows/web | L | W4, W5, R7 | Shared reducer for snapshots, deltas and finals; M1 in Electron and the browser |
| W7 Composer | Windows/web | M | W6, R8, R9 | M2–M3, including two tabs |
| W8 Review | Windows/web | M | W6, R10 | Full cards, unlock gate; M4 |
| W9 Briefing | Windows/web | M | W6, R14 | Flag, setup, coverage, pause, disconnect; keyboard only |
| C1 Mac runner | CI | M | A1 | A self-hosted Apple silicon Mac builds unsigned apps and runs lint, packaging and simulator tests; untrusted PRs and signing kept apart |
| C2 Contracts | CI | M | R1, A2, W1 | Generator drift check; identical fixtures through Rust, Swift and TypeScript |
| C3 Entra checkpoint | CI | M | C1, A3, W4, W5 | Two users, two servers, one shared Bot on four clients |
| C4 Candidate gate | CI | L | C2, C3, A5–A8, W7–W9 | Journey and M1–M5 evidence per build; enable and rollback rehearsal on the internal cohort |

Parallel start: R1, A1 and W2 together; then identity, replay and capability work concurrently. A2 and W1 build against R1's fixtures; C1 is independent of botd. After R6, cards, chat and markers split, while the source and APNs proceed separately.

## 5. Standing Rules and Vault

Details in [ADR 0356](adr/0356-standing-rules-and-vault-isolation.md).

- Evaluation order: deny, then Policy ceiling, then Standing Rule, then ask.
- v1 classes: reversible internal actions; fixed single-recipient reports with frequency caps (for example once per rolling 24 hours) and per-occurrence deduplication; repeat purchases from one merchant within per-order and total limits.
- Purchases: card entry happens on the payment provider's private form, so the provider alone receives the card number and security code; the Vault holds a Payment Token; the Bot gets only an opaque reference and the outcome. The server verifies merchant and payee IDs and a fresh immutable quote, reserves budget atomically, and only the gateway submits payment.
- Total limits: rolling 24-hour and lifetime gross caps, per rule and per Account; refunds don't restore allowance.
- Uncertain charges show "Outcome unknown", keep the hold and block duplicates until reconciled. Kill switches per rule, user, team and server. An audit failure blocks grants and dispatch.
- Authoring (Q22): the Administrator sets the ceiling and templates; members pick and narrow within the ceiling. Payment authority (Q26): a separately authorised, revocable merchant mandate.

## 6. Live Mode

Details in [ADR 0357](adr/0357-live-mode-and-local-companion-sessions.md).

- Hosted Live Mode first, with the full hosted journey including voice on iPhone.
- Local Companion Session later, Mac first: a paired phone may request help; the desk confirms capture (Guidance), then separately confirms control. The phone gets only a content-free request status, never local viewing or input.
- States: Idle, Requested, Guidance, Control pending, Control. When the person moves the mouse or types (Q13), the Bot pauses at once, says "Let me know when you want me to take back control", and resumes when the person tells it to; no lockouts or forced disconnects. An explicit Stop or revoked consent ends the session.
- Processing: show the Approved Processor and require session consent before capture; a processor change ends the session; raw media is transient everywhere; transcripts and screen summaries are off by default; only minimal action audit. Per Q23, a person may review and save cleaned-up instructions as a private Skill; nothing else survives.

## 7. Later phases

In order, after the Phase 1 Daily Briefing pilot. Each phase exits on its own tests, not dates.

| Phase | Scope | Exit |
|---|---|---|
| Hosted computer | Native viewing, exclusive Takeover, private Handoff and recovery on all clients | No old path bypasses input fencing |
| Standing Rules and Vault | The rule engine, Policy ceiling, templates, Vault broker and Spend Ledger ([ADR 0356](adr/0356-standing-rules-and-vault-isolation.md)) | Revocation, concurrent decisions and network loss tests; rules stay off until audit and kill switches pass |
| Parity features | Connectors and MCP, Pages, Voice notes and Voice calls, Routines with events, background jobs, Skills, widgets and Shortcuts, Slack and Teams | Each scenario on the Full Parity checklist |
| Hosted Live Mode | A continuous-model feasibility spike, hosted Guidance, then bounded Act ([ADR 0357](adr/0357-live-mode-and-local-companion-sessions.md)) | Latency, Stop, stale-action and cost gates |
| Local Companion Session | Mac Guidance then Control; Windows later | Offline Stop, permission and consent tests |

**Cutover from Expo iOS.** Run SwiftUI side by side under a distinct preview identity, with a fresh sign-in; unsent drafts are recovered by hand and stored tokens are never copied. Expo iOS retires only after the cohort accepts the native app.

## Appendix A: Design detail

### Apple Native Client

- Swift 6 language mode with complete concurrency checking; XcodeGen `project.yml` is the source of truth and the generated project is not committed.
- Targets: SuperBotIOS (universal iPhone and iPad), SuperBotMac (native AppKit lifecycle with SwiftUI scenes), one WidgetKit extension per platform, and separate test schemes. Proposed minimums are iOS and iPadOS 17 and macOS 14, verified before they are frozen.
- Local SwiftPM packages with one-way imports, each declaring both Apple platforms: BotAPI (dependency-free, Linux-testable typed client and SSE decoder), BotDesign, BotSnapshot, BotAuth (sessions, Keychain, system browser), BotAuthMSAL (only if a broker is needed), BotStore (GRDB, Drafts outbox), BotSync, BotAssistant (one tool and confirmation-card layer for chat, voice and App Intents), BotViewer (native hosted-screen video), BotFeatures, BotLocalMac (Mac-only capture, overlay, input and Stop), BotWidgets.
- Sign-in keeps botd's server-mediated SSO for every provider (Entra, Google, GitHub, Apple, generic OIDC) through `ASWebAuthenticationSession` with state and PKCE, redeeming a one-time code, as in [ADR 0353](adr/0353-account-first-sign-in-and-several-servers.md). Sessions live in device-only Keychain items, partitioned by Server and Account. Native MSAL or native Sign in with Apple only if required, with server-side token verification.
- Push: botd sends Expo push today ([`server/src/notify/push.rs`](../server/src/notify/push.rs)); a direct APNs provider is added beside it.
- Widgets and Shortcuts: snapshot-fed WidgetKit with redacted counts; App Intents route writes through confirmation cards.
- Design tokens: Swift colours and constants are generated from [`apps/client/src/tokens.json`](../apps/client/src/tokens.json) and checked in CI.
- Hosted screen viewer: native rendering of the voxl stream. Whether voxl's protocol works natively is unverified, so a spike comes first, with an agent-side WebRTC bridge as the fallback.

### Windows/Web Core Client

- Keep the Expo web build at `/app/` and its Electron wrapper for Windows, with the same core workflows: sign-in, chat, live hosted screen, Takeover and Approvals.
- Electron today keeps bearer session tokens in `localStorage` and disables browser SSO for its local build ([`apps/client/src/sso.ts`](../apps/client/src/sso.ts), [`apps/client/src/auth.ts`](../apps/client/src/auth.ts), [`apps/client/src/servers.ts`](../apps/client/src/servers.ts)). Login, callback, HTTP and SSE move into Electron's main process, use the system browser with state and PKCE, and store sessions in Windows Credential Manager; the renderer gets only a narrow preload API.
- Windows packaging adds an NSIS installer and Authenticode signing (today `desktop:pack` builds unpacked directories).

### Shared protocol

- `GET /api/protocol` reports the version; `GET /api/v1/capabilities` lists features per Account and device. Commands carry an idempotency key and expected revision; Approvals bind to a proposal digest. SSE events are sequenced and resumed by cursor; gaps trigger a fresh snapshot.
- Business logic (authorisation, policy, Standing Rules, job state) lives only in botd. Clients own presentation and OS integration.

### Live Mode

- Hosted: from any client, explicitly share a selected hosted Bot screen. The machine agent fans out timestamped frames to the viewer and, with consent, to an approved inference gateway. Microphone and typed corrections share one timeline. Guidance overlays are drawn by the client. Act only after stale-frame rejection, interruption and executor authorisation pass. A priority control channel and heartbeat; Stop cuts media and cancels queued input.
- Local, Mac first, in-process in the native Mac app: ScreenCaptureKit with a narrow filter, AVFoundation microphone, transparent click-through AppKit overlay panels, Accessibility element actions with a constrained CGEvent fallback, a menu bar item and global shortcut, and a local Stop and double Escape that work offline. Windows later with Windows Graphics Capture and UI Automation.
- Mac distribution: Developer ID, signed and notarised, is preferred for local control, since the Mac App Store sandbox may limit Accessibility control and synthetic input (unverified).

### Standing Rules

- A closed catalogue of typed operations with positive, finite constraints (exact recipients, accounts, fixed content); no regular expressions or wildcards.
- Each rule binds server, team, Requester, Bot, target, action, destination, limits, expiry and version. Rule, effect and decision digests are computed server-side over canonical JSON (RFC 8785, SHA-256); each occurrence is bound to one complete payload.
- Limits: 7-day expiry by default, 30 days at most; per-occurrence, hourly and daily caps; atomic reservations.
- Kill switches (one rule, one user, a team, global) each bump an epoch and block durably before acknowledging; already submitted actions are reported honestly.
- Routines act unattended only under a rule bound to that Routine revision; otherwise they wait, notify and expire (Q14). Voice, Shortcuts and chat may draft but never create, widen or approve rules; a spoken "stop" may pause.
- Migration: existing "remember" allows, allow globs, bypasses and run grants are never promoted to Standing Rules; guarded effects convert to ask.
- Audit: append-only authority events with a hash chain and write-once checkpoints.

## Appendix B: Full Parity areas

Where SuperBot stands on each Grok Bot target area, as of 20 Dec 2026. Sizes are S to XXL.

| # | Area | Today | Size |
|---|---|---|---|
| 1 | Account-first SSO, several servers | Shipped ([ADR 0353](adr/0353-account-first-sign-in-and-several-servers.md)); native Apple app pending | M |
| 2 | Chat, named Bots, Primary Bot | Chat, Bots and Bot-to-Bot exist; coordinator experience thin | M |
| 3 | Persistent Hosted Computer and computer use | Screens, viewer, Takeover, Handoff; recovery must be proven | L |
| 4 | Live video, steering, overlay Guidance | Not present | XL (hosted pilot) |
| 5 | Optional Local Companion Session | Not present | XXL (Mac and Windows) |
| 6 | Voice notes and Voice calls | Not present | M notes, L calls |
| 7 | Approvals and notifications | Approvals and push exist; Approvals to be bound to the exact payload | L |
| 8 | Connectors, custom tools, MCP | Weak as a product surface | XL, plus M per integration |
| 9 | Routines and event triggers | Scheduled Routines exist; event triggers missing | L |
| 10 | Skills learned by demonstration | Missing | L |
| 11 | Memory and shared facts | Present | M |
| 12 | Personal Vault (logins and cards the Bot never sees) | Secret storage exists; run secrets can reach a run | XL |
| 13 | Pages | Missing | L |
| 14 | Subagents and background jobs | Delegation and queues exist; no durable job ledger | XL |
| 15 | Slack, Teams and web Channels | Outbound notices only | L per integration |
| 16 | Widgets, Siri, Shortcuts | Missing | M |

Shared design across the areas: a durable job ledger in botd; HTTPS commands with idempotency keys and expected revisions; SSE with sequence numbers and cursor reconnect; WebSocket for signalling and urgent control; WebRTC for media; push to wake clients; capability lists per server and device; regional placement extended to Pages, media and inference; metering by tier. Personal credentials stay out of the general run-secret path behind a purpose-bound broker; sensitive Approvals bind to an immutable result, and edits invalidate them; offline queues may hold Drafts, never Approvals, Handoffs or clicks.
