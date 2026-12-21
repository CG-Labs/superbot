# 0379: Alerts on the native Apple apps

## Status

Accepted (21 Dec 2026). Slice A7 of the [product plan](../product-plan.md#4-phase-1-slices). Builds on direct APNs ([ADR 0370](0370-direct-apns.md)), the apps' sign-in, Keychain sessions and app lock ([ADR 0371](0371-apple-sign-in-keychain-and-app-lock.md)) and partitioning by Server and Account ([ADR 0354](0354-shared-client-protocol-one-brain-window-clients.md), [ADR 0359](0359-native-apple-apps-scaffold.md)). Terms are the [glossary](../GLOSSARY.md)'s.

## Context

R11 lets botd send to the iPhone, iPad and Mac apps through APNs, on `/api/v1/push/apns`, with one device per session and an opaque payload: a fixed sentence and a few IDs (`server`, the protocol's Server ID; `thread`, a Bot; `action`, an approval), never an Account. The apps have to register their token with the right session, follow Apple's token rotation, stop alerts when a person switches away or signs out, and turn a tap into a destination without ever sending one Account's notice into another (Q16: no cross-account leaks), and without acting before the app is unlocked (Q8: decisions come from an unlocked, signed-in device).

Two botd rules shape the client. A device token can live on only one session per Server (the last one to register it), so one Server's alerts reach one Account on a device at a time. And a payload names a Server but not an Account, so the client must know which Account it gave the token to.

## Decision

1. **The client in `BotAPI`.** `APNsClient` speaks `GET`, `PUT` and `DELETE /api/v1/push/apns` by hand, as the route isn't in the contract yet (ADR 0370 §8), with exactly the headers `BotClient` sends: this build's Protocol Version, the client build and the session as a bearer token. `426` is `updateRequired`, `409` (APNs off) and `400` are `invalidRequest`. `APNsDeviceToken` is lowercase hex of 64 to 200 characters and never prints. `ProtocolDiscovery.serverID` exposes the Server ID notifications name.
2. **One `AlertCenter` actor in `BotFeatures`.** Registration, rotation, removal and taps share one actor, so a sign-out can't race a tap or a registration in flight. It reads sessions through `SessionManager.token(for:)`, so nothing is sent while the app is locked; work that waited runs at the unlock.
3. **Registration follows the open Account of each Server.** `activate` (a window opens an Account) puts the current token on that Account's session, always, so a session that replaced an earlier one gets it too. Opening another Account on the same Server, `switchAccount` or `deactivate` first removes the device from the old session (`DELETE`), then registers the new one. Only one Account per Server is open for alerts, as botd allows. A removal botd doesn't get is kept and retried at the next unlock or change; one whose session has ended needs none.
4. **Rotation.** A new token from the system (`didRegisterForRemoteNotificationsWithDeviceToken`, at every launch) is sent to every open Account; botd treats it as a rotation and drops the old one. The same token again sends nothing. Tokens are kept only in memory.
5. **Sign-out removes, then purges.** `SessionManager` gains sign-out hooks that run before botd is asked to end each session, while it still works, even when the app is locked. `AlertCenter`'s hook removes the device with that session, waiting at most 5 seconds, then forgets it locally. botd drops the device when the session ends anyway; this covers a revocation that fails. Its purge hook then forgets every registration, removal and held tap the scope (Account, Server or everything) covers. Notices already in Notification Center for a Server that no longer has an Account here are removed.
6. **What the device remembers.** `alerts.json` in Application Support lists which Account each Server's alerts go to (`partition`, `serverID`) and removals still owed. It holds no session or device token; on iOS it is readable after the first unlock, like the sessions. A file that can't be read is empty, so taps are discarded rather than guessed.
7. **Taps, opaque and after the unlock.** `AlertPayload` reads only `sb`: version 1, a known kind (anything else is a plain notice) and IDs of 1 to 64 letters, digits, `_` or `-`; anything else is dropped, and `aps` text is never read. At the tap, the Server ID must match exactly one registered Account, which the tap is bound to; otherwise it is discarded. Only the latest tap is kept. While locked it is held (up to 30 minutes); after the unlock it routes only if that same Account is still the registered, open, signed-in one for the Server. A switch or sign-out on that Server before the unlock drops it: it never moves to the Account switched to. The route is a destination inside that partition: an approval (with its Bot when known), a briefing (a Routine's output), a thread, or the Account's Bot list. The screens fetch what to show over the protocol.
8. **The platform edge stays thin.** `AlertNotificationDelegate` (only where `UserNotifications` exists) decodes the payload and hands it to `AlertInbox`, which also takes the device token from each app's delegate and holds both until A4 attaches an `AlertCenter` to the app's `SessionManager`. Permission to show alerts is asked after sign-in, not at launch.

## Alternatives considered

- **Alerts for every signed-in Account.** botd moves a token to the last session that registers it, so several Accounts on one Server would fight over it, and a tap couldn't say which Account it was for. Following the open Account keeps one owner per Server.
- **Routing a held tap to whichever Account owns the Server at the unlock.** Simpler, but a switch before the unlock would show Bob a notice meant for Ada. Binding at the tap and checking again at the unlock costs nothing.
- **Trusting `aps` or adding the Account to the payload.** Lock screens and relays would learn more, and a payload could steer the app. The IDs pick a place; the app fetches the rest.
- **Removing the device only through session revocation.** Enough when botd answers, but an explicit `DELETE` first is cheap and covers a revocation that fails.

## Consequences

- A4 creates the `AlertCenter` with the app's `SessionManager`, attaches it (`attach(to:)` and `AlertInbox.shared.attach`), calls `activate` or `switchAccount` as windows change Accounts, asks for permission after sign-in, and navigates on `routes()`. A6 handles the approval destination behind `requireUnlocked()`.
- Signed builds need the Push Notifications capability (`aps-environment`), added with the development team in `Config/Local.xcconfig`; unsigned CI builds leave it out, so registration fails quietly there.
- Testing on Linux: a fake botd keeps R11's rules (one device per session, rotation, moves, sessions ending), and the real `SessionManager` checks that sign-out removes the device before the session ends.
