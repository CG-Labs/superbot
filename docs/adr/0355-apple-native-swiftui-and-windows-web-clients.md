# 0355: Native SwiftUI apps for Apple, and a Windows and web core client

## Status

Accepted (20 Dec 2026). Part of the [iPhone and desktop-first product plan](../product-plan.md), locked by the product owner, David Kennedy, on 20 Dec 2026. Amends decision 1 of [ADR 0027](0027-expo-primary-hermes-default.md) for end-user clients only; its other decisions stand. Q5 and Q5b of [Round 1](../product-decisions.md#round-1) settle the platforms; [Round 2](../product-decisions.md#round-2) settles One Brain, Q11 and Q20. The protocol every client speaks is [ADR 0354](0354-shared-client-protocol-one-brain-window-clients.md). Terms are defined in the [glossary](../GLOSSARY.md).

## Context

ADR 0027 consolidated duplicate interfaces into the Expo client. The owner now wants native Apple experiences while keeping equal core coverage on Windows. Electron already loads the exported web build from disk ([`apps/client/electron/main.mjs`](../../apps/client/electron/main.mjs)). The owner's sibling apps, Line of Site and Espo Mobile, both went native SwiftUI: XcodeGen projects with local SwiftPM packages whose API packages declare both Apple platforms. That supports sharing logic between iPhone and Mac; desktop interaction still needs its own design and tests.

## Decision

1. **Apple Native Client.** Native SwiftUI iPhone, iPad and macOS targets in `apps/apple/`, with XcodeGen and Swift 6 with complete concurrency checking. Typed API, authentication, state, sync and design live in local SwiftPM packages (BotAPI, BotDesign, BotSnapshot, BotAuth, BotStore, BotSync, BotAssistant, BotViewer, BotFeatures, BotLocalMac, BotWidgets). Platform windows, menus, audio and input stay in adapters. BotStore and BotSync commit the Session Mirror and its cursor in one transaction. Local computer permissions are separate from installing the Mac app.
2. **Windows/Web Core Client.** Keep Expo web at `/app/` and its Electron wrapper for Windows. Harden Electron: sign-in, callbacks, HTTP and SSE move into the main process; login uses the system browser with state and PKCE; sessions are kept in Windows Credential Manager; the renderer is sandboxed, without Node, behind a narrow allow-listed preload. The server console stays an admin fallback, with the existing recovery routes, the Hermes managed default and the Enterprise SLA under ADR 0027.
3. **One Brain, Window Clients.** SwiftUI and Expo/Electron implement the [same protocol](0354-shared-client-protocol-one-brain-window-clients.md). botd and its stores own every session. All four clients mirror the same threads, streamed replies, tool steps, decisions, Drafts, read state, counts, Bot order and pins per Server and Account. Offline caches and queued intents confer no authority. Layout, focus and hardware integration stay local.
4. **Q11: the full hosted journey on iPhone.** Sign-in, chat, Voice notes and Voice calls, live voice and screen Guidance, Takeover, Handoff, Approval, Stop and return to results all work on iPhone, and are tested on Mac, Windows and web too. Personal desktop viewing, capture and control stay at the desk. A paired phone may request help under Q7, with separate Desk Confirmations for capture and control ([ADR 0357](0357-live-mode-and-local-companion-sessions.md)). Mac may lead advanced local control.
5. **Q20: separate builds, one switch.** Builds ship independently behind one server flag per core workflow and cohort, starting with the Daily Briefing with source links (Q10). Passing evidence on iPhone, Mac, Windows and web is required before the flag is enabled for all of them together; a regression disables it for all of them. Exact protocol matching still applies per Server (Q21).
6. **Sign-in stays server-mediated** with separate sessions per server, as in [ADR 0353](0353-account-first-sign-in-and-several-servers.md). Apple clients sign in through `ASWebAuthenticationSession` with state and PKCE and keep device-only Keychain items per Server and Account; desktop tokens go to protected OS storage; browsers keep origin-bound HttpOnly sessions with CSRF protection. Replacing an app means a fresh sign-in, never copied tokens.

## Alternatives considered

- **Keep Expo everywhere.** Lower implementation cost, but conflicts with the native Apple decision (Q5b).
- **A third native codebase for Windows.** Adds another implementation before the common journeys are proven.

## Consequences

- Two UI implementations to budget for, held together by shared compatibility fixtures.
- Electron session persistence is traced before pilot use: [`apps/client/src/auth.ts`](../../apps/client/src/auth.ts) uses `localStorage` on web and Electron, and [`apps/client/src/sso.ts`](../../apps/client/src/sso.ts) and [`apps/client/src/servers.ts`](../../apps/client/src/servers.ts) disable browser SSO for the local build. Server switching, lock, sign-out and rollback are tested on real devices.
- botd adds a direct APNs provider beside today's Expo push ([`server/src/notify/push.rs`](../../server/src/notify/push.rs)). Swift colours and constants are generated from [`apps/client/src/tokens.json`](../../apps/client/src/tokens.json) and checked in CI.
- The Expo iOS app runs side by side with SwiftUI under a distinct preview identity until the cohort accepts it; legacy Apple retirement and distribution are decided separately. Other platforms are unchanged by this amendment.
- The slices are A1 to A8, W1 to W9 and C1 to C4 in the [product plan](../product-plan.md#4-phase-1-slices).
