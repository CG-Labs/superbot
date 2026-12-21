# 0391: The Daily Briefing on iPhone, iPad and Mac

## Status

Accepted (21 Dec 2026). Slice A8 of the [product plan](../product-plan.md#4-phase-1-slices), for the Daily Briefing pilot ([Q10](../product-decisions.md), [Q27](../product-decisions.md)). Builds on the Apple Session Mirror ([ADR 0382](0382-apple-mirror-store-and-sync.md)), sign-in, the app lock and purges ([ADR 0371](0371-apple-sign-in-keychain-and-app-lock.md)), the Apple transport ([ADR 0364](0364-apple-transport.md)), workflow flags ([ADR 0366](0366-cohort-workflow-flags.md)), the Microsoft 365 inbox source ([ADR 0374](0374-microsoft-365-inbox-source.md)), the Routine ([ADR 0384](0384-daily-briefing-routine.md)) and the briefing itself ([ADR 0385](0385-daily-briefing.md)).

## Context

botd now connects a reader's own inbox, keeps their daily Routine and posts a cited briefing to their private thread. The native apps need the reader's side: turn it on, connect the inbox, pick a time, see what the last briefing covered and whether it was partial, pause, resume, disconnect, and open a cited message. All of it sits behind `daily_briefing_v1`, which can change while the app is open. The inbox is written by strangers, so nothing from it may act as a link or Markdown, and opening an original must go through botd's checked link and still respect the app lock. The source and Routine routes live outside `/api/v1/` and aren't behind the version gate.

## Decision

1. **One model per partition, shared by its windows.** `BriefingBoard` (in `BotFeatures`) makes a `BriefingModel` per Server and Account, feeds it that partition's mirror and sync phase, and follows the app lock. A purge hook on `SessionManager` drops every model the purge covers, so signing out of an Account, a Server or everywhere leaves no briefing state behind. Each model's state is one `BriefingState` value, so tests compare it whole.
2. **The flag comes from the mirror, and only moves forward.** The model reads `daily_briefing_v1` from the mirror's capabilities (snapshot or `capabilities.changed`), keeps the highest revision seen and ignores older ones; a cohort that doesn't list the workflow has it off. A `403 workflow_disabled` from a route turns it off at that revision too. Any flag change drops what's in flight and loads again.
3. **Off means stop, not vanish.** While the flag is off the briefing hides, unless an inbox is still connected or a Routine still exists; then it shows only pause, disconnect and refresh, as botd allows those without the flag. Connecting, setting the time, resuming and opening sources need the flag, matching botd.
4. **botd's routes, spoken by hand.** `BriefingClient` (in `BotAPI`) calls `/api/sources` and `/api/briefing/routine` with the session as a bearer token and the client build, no Protocol Version header, a 1 MiB answer limit, and typed errors, including `source_*` codes and `Retry-After`. It refuses before sending a time that isn't `HH:MM`, a zone that isn't shaped like an IANA name, or a source reference that isn't an opaque token, and checks the answer names the reference it asked for. A `426` still becomes Update required.
5. **The app keeps its own Q21 rule.** When the partition's sync is frozen for Update required, the briefing turns read-only: pausing and disconnecting still work, and refresh still reads their state; nothing else does, opening sources included.
6. **Every request carries a generation.** A flag change, the app locking, a purge or a sign-out bumps it, so an answer that arrives afterwards changes nothing. Actions that send twice (refresh, and disconnect then removing the Routine) check the lock and generation again before the second request, so nothing goes out after a lock. Locking also drops an open consent link and any notice.
7. **Setup in three steps.** Connect asks botd for a consent link and opens it only if it's `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize` with a query, no credentials, port or fragment. The consent stays in memory until it expires or the app locks; the next load sees the connected account. Then the reader picks a time and zone, defaulting to 07:30 and the device's zone.
8. **Coverage from botd's own lines.** The status shows the inbox, the schedule and next run in the Routine's own zone, and the last run with botd's reason codes in words; free-text failure reasons are never shown. The latest briefing comes from the mirror's private `daily-briefing` thread (`brf_…`, not shared): only botd's fixed lines are read (date, coverage, partial read, not shown, no new messages), never quoted mail.
9. **Sources open only botd's exact link.** A citation's label is shown verbatim, never as Markdown or a link. Opening resolves its reference through botd, then accepts only `https` links to Outlook on the web (`outlook.office.com`, `outlook.office365.com`, `outlook.live.com`, `outlook.cloud.microsoft`) with no credentials or port and at most 2048 visible ASCII characters, checks the lock and generation again, and hands the link to the system. Anything else shows as unavailable.
10. **Disconnect asks, then forgets.** A confirmation dialog first; then botd disconnects the inbox and removes the Routine, and the model forgets both before loading again. A Routine that won't go still leaves the inbox disconnected.
11. **Accessibility is data.** `BriefingState.focusOrder` lists exactly the controls on screen, in reading and focus order, and `accessibility(_:)` gives each its identifier, label, hint, value, traits and whether it works now; a disabled control's hint says why. The SwiftUI view applies both, uses semantic fonts for Dynamic Type, moves VoiceOver focus to the next step, and posts an announcement for each change. Tests check all of it on Linux.
12. **Where it shows.** On iPhone and iPad it's a Briefing tab, present only while visible; on the Mac a toolbar toggle shows it in the detail column. A window showing it when it hides moves back to chats.

## Alternatives considered

- **Read the flag from `GET /api/v1/capabilities` on a timer.** The mirror already carries capabilities in order with everything else; a second source could disagree.
- **Hide everything when the flag turns off.** A reader could no longer pause or disconnect an inbox they connected; botd allows both for exactly that reason.
- **Parse the whole briefing text.** Quoted mail could pose as coverage lines or links. Reading only botd's fixed lines, and citations from the message's own field, keeps the inbox inert.
- **Open links from the message text, or let the system open whatever botd returns.** The client checks botd's link again, so a mistake or a compromise on the Server can't send the reader elsewhere.
- **Keep the consent link until it expires, even when locked.** A locked phone shouldn't hold a live sign-in link.

## Consequences

- The scenes don't have sessions yet, so the apps pass a preview `BriefingBoard` that never loads; wiring it to `SessionManager` and `MirrorHub` is two calls (`attach(to:)`, `follow(_:store:sync:)`) when the scenes connect.
- The SwiftUI view compiles only on Apple platforms; its behaviour lives in the model and state, which the Linux tests cover, and the Mac job builds the view.
- Source and Routine errors that botd may add later show as a generic notice until the client learns them.
- A8 adds no server change. C4 can use these tests as the briefing's evidence on the Apple apps.
