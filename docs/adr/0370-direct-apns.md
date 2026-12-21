# 0370: Direct APNs for the native Apple apps

## Status

Accepted (20 Dec 2026). Slice R11 of the [product plan](../product-plan.md#4-phase-1-slices). Builds on [ADR 0080](0080-client-push-notifications.md) (push through Expo, one device per session), [ADR 0359](0359-native-apple-apps-scaffold.md) (the native apps), [ADR 0362](0362-protocol-version-gate.md) (the version gate) and [ADR 0367](0367-window-client-session-exchange.md) (their sessions). Terms are the [glossary](../GLOSSARY.md)'s. Expo push and `/api/me/push` are unchanged.

## Context

The SwiftUI apps for iPhone, iPad and Mac don't use Expo, so Expo's push service can't reach them. Apple's own service (APNs) can, if botd talks to it directly: an HTTP/2 request per device, authorised by a short-lived ES256 token (JWT) signed with the team's `.p8` key. Three things matter more than the transport:

- A lock screen, Apple and every relay in between must learn nothing about what a Bot is doing. Expo pushes name the Bot (ADR 0080); the native apps can fetch everything after they unlock, so they don't need even that.
- A device that is gone (the app removed, the token replaced) or whose token never worked for this app must stop being tried.
- Registering is per session and per Account, like the Expo phone, and on the protocol's own surface behind the gate and sign-in, so an old app can't register in a way this Server no longer understands.

## Decision

1. **A second provider beside Expo.** `PUSH_PROVIDER` takes `expo`, `apns` or both (`expo,apns`); `off` or unset is still off and any other value still stops botd at start. The notifier sends each device through the provider it registered with, all providers at once; nothing changes for Expo devices. `server/src/notify/apns.rs` is the provider; nothing outside it knows APNs's wire format.
2. **Settings.** `APNS_KEY` (the `.p8` file's PEM text) is a server-only secret (`SERVER_SECRETS`: no Bot or run gets it), read at each send so a rotated key takes effect without a restart, and redacted from logs. `APNS_KEY_ID` and `APNS_TEAM_ID` (10 characters each), `APNS_TOPIC` (the iPhone app's bundle ID), `APNS_MACOS_TOPIC` (the Mac app's, defaulting to `APNS_TOPIC`) and `APNS_ENVIRONMENT` (`production`, the default, for App Store and TestFlight builds, or `sandbox` for Xcode builds) are checked at start. One environment per Server: a Server serves either store builds or development builds.
3. **The provider token.** `{"alg":"ES256","kid":APNS_KEY_ID}.{"iss":APNS_TEAM_ID,"iat":now}`, signed with `aws-lc-rs` (fixed-length `r || s`, base64url). It is reused for 50 minutes: Apple refuses one older than an hour and throttles renewals more often than every 20 minutes. A different key, key ID or team signs a new one at once. When APNs answers `403 ExpiredProviderToken`, botd signs a new one and retries that device once.
4. **The request.** `POST /3/device/{token}` over HTTP/2 to `api.push.apple.com` or `api.sandbox.push.apple.com`, with `apns-topic` from the device's platform, `apns-push-type: alert`, `apns-priority: 10`, a 24-hour `apns-expiration` and a fresh `apns-id`. Up to 16 requests share the one connection at a time. Errors never include the token or the key.
5. **Opaque by construction.** The payload is built only from the kind of notice and IDs, never from the title, body or any other field the notifier made:

   ```json
   {"aps": {"alert": {"title": "SuperBot", "body": "Something is waiting for your approval."},
            "sound": "default", "thread-id": "<botId>"},
    "sb": {"v": 1, "id": "<notification id>", "kind": "approval",
           "server": "<protocol server id>", "thread": "<botId>", "action": "<approvalId>"}}
   ```

   The body is a fixed sentence per kind (`approval`, `routine`, `test`, `role_request`, `role_decision`, or `notice` for anything else). An ID that isn't 1 to 64 letters, digits, `_` or `-` is dropped, so text can't ride in one. The notification ID is the `apns-id` too. The app uses `server` to pick the Server, then fetches the rest over the protocol.
6. **Gone tokens are forgotten.** `410 Unregistered`, `400 BadDeviceToken` and `400 DeviceTokenNotForTopic` delete the device, with a `push.unregistered` audit event naming the provider and the reason code, as Expo's `DeviceNotRegistered` does. A token that isn't hex is treated as `BadDeviceToken` without being sent. Other errors (`429`, `5xx`, a payload APNs refuses) count as failed and keep the device.
7. **Registration on `/api/v1/push/apns`**, behind the version gate and sign-in like every v1 route:
   - `GET` → `{available, environment, device}`: whether this Server sends through APNs and this session's Apple device, if any.
   - `PUT {token, platform: ios | macos, approvals?, routines?}` → the same. The token is 64 to 200 hex characters, kept lowercase and sealed like Expo's (ADR 0080), and never returned. A new token on the same session is a rotation (`push.rotated`) and keeps the device's ID and switches; the same token from another session moves there; an unchanged one records nothing. `409 invalid_request` while APNs is off, `400 invalid_request` for a bad body.
   - `DELETE` removes this session's Apple device (an Expo device on the session is left alone).
   - Bots, callers without a session and the web app's cookie get `403 forbidden`: APNs reaches only native apps, on their Bearer session. Registering needs Write, as `PUT /api/me/push`; reading and removing need only an account, so a read-only person can always remove theirs.
   - Devices stay one per session, whichever provider, in the same `push_devices` table, now with `platform` `macos` too: registering an Apple device replaces an Expo one on the same session and the reverse, while a person's sessions may mix both. Signing out, revoking the session or erasing the person removes the device, as before.
8. **Not in the contract yet.** `protocol/v1/openapi.yaml` doesn't list the route, so `info.version` stays `1.0` and slices in flight aren't disturbed. A later contract revision adds it, unchanged.
9. **Air-gapped check.** `botd offline check` names Apple's push host when `PUSH_PROVIDER` includes `apns`.

## Consequences

- The native apps get notifications without Expo, and what reaches Apple or a lock screen is the same few words whatever a Bot did. The cost: the lock screen can't say which Bot, until the app fetches it.
- Operators need an Apple Developer key; self-hosted servers without one keep Expo or nothing.
- Testing: a stand-in APNs speaking HTTP/2 (h2c) checks the headers, the signed token, the opaque payload, rotation and retry, gone tokens and coexistence with Expo through the real router.
