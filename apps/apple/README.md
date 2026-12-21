# SuperBot for iPhone, iPad and Mac

Native SwiftUI apps, in Swift 6 with complete concurrency checking ([ADR 0359](../../docs/adr/0359-native-apple-apps-scaffold.md); the decision to go native is [ADR 0355](../../docs/adr/0355-apple-native-swiftui-and-windows-web-clients.md)). Both apps launch and show their scenes. `BotAPI` speaks protocol v1 ([ADR 0364](../../docs/adr/0364-apple-transport.md)) and `BotAuth` signs in ([ADR 0371](../../docs/adr/0371-apple-sign-in-keychain-and-app-lock.md)), and `BotStore` with `BotSync` keep each Account's Session Mirror in step with botd ([ADR 0382](../../docs/adr/0382-apple-mirror-store-and-sync.md)), and `BotFeatures` reviews and decides approval cards over it ([ADR 0389](../../docs/adr/0389-apple-review-cards.md)). `ComposerSync` and BotFeatures's `ChatWorkspace` add Drafts, idempotent sends and read markers, with views for threads and the composer ([ADR 0388](../../docs/adr/0388-apple-composer-drafts-and-read-markers.md)), but the scenes don't connect to a Server yet.

## Layout

```
apps/apple/
  project.yml              XcodeGen spec: SuperBot-iOS (iOS 17+) and SuperBot-macOS (macOS 14+)
  Config/                  Shared xcconfig, macOS entitlements, your Local.xcconfig (gitignored)
  App/iOS, App/macOS       App entry points
  App/Shared               Code both apps compile
  Packages/                Local Swift packages (below)
  scripts/                 Package tests, and the Mac CI run (below)
```

| Package | Holds | Builds on Linux |
|---|---|---|
| `BotAPI` | Identifiers, Server origins, the partition key (one Account on one Server), the protocol v1 client (exact version matching, typed requests over the generated [`SuperBotProtocol`](../../protocol/v1/codegen/swift) package, the event stream parser and resume cursor), botd's session routes (start URL, one-use code exchange, sign-out), APNs registration (`/api/v1/push/apns`) and the Daily Briefing's source and Routine routes (`/api/sources`, `/api/briefing/routine`) | Yes |
| `BotAuth` | Sign-in (`ASWebAuthenticationSession`, PKCE `S256`, state and callback checks), the Keychain session vault per partition, the app lock, per-window session binding, and sign-out that revokes on botd and purges everything local; credentials never print | Yes, with an in-memory Keychain and scripted sheet; the Apple adapters compile out |
| `BotStore` | The Session Mirror per partition: protocol v1's projection rules, and one atomic record of projection and cursor per Server and Account on disk (hashed file names, no backups, purged on sign-out); each thread's composer and the outbox of unsynced Drafts, sends and reads, stored the same way; botd stays the authority | Yes |
| `BotSync` | The gate (actions only once caught up on a gap-free stream), the sync engine (resume from the stored cursor, rebuild from a snapshot on a gap or reset, refetch a streaming reply after a hole, back off and retry) and one shared stream per partition across windows; `ComposerSync` for debounced Draft saves, conflict recovery, idempotent sends with lookups, and forward-only reads | Yes |
| `BotDesign` | Design tokens matching `apps/client/src/tokens.json`, shared SwiftUI pieces such as the inline update banner | Tokens only |
| `BotFeatures` | Account list, per-window state, update guidance, alerts (APNs registration, rotation, removal and tap routing), approval cards (exact terms, digest check, blocked unknowns, decisions only unlocked and live), the Daily Briefing (flag, setup, coverage, pause, disconnect, safe source links, accessibility metadata), the chat workspace (shared composers, unread badges, read marking), iPhone and Mac scenes with thread and composer views | Model only; the notification delegate and views compile out |

Dependencies point one way: `SuperBotProtocol` ← `BotAPI` ← `BotAuth`, `BotStore` ← `BotSync` ← `BotFeatures`; `BotDesign` stands alone. `BotAuth`, `BotStore` and `BotFeatures` also use [`swift-crypto`](https://github.com/apple/swift-crypto) for SHA-256 (CryptoKit on Apple platforms). The apps depend only on `BotFeatures`. Keep server and harness logic out of the client: it presents what botd says.

When a Server speaks another Protocol Version, its screens show an inline "Update required" banner naming both versions and who must act. The update link comes from the app, never the Server: set it with `.environment(\.updateChannel, .appStore(url))` once the app has a store listing. Until then the banner offers no link.

Each window keeps its own presentation (which Account, which tab). Debug builds start with demo Servers that reuse an account ID, so you can see that nothing crosses Accounts; release builds start empty.

## Sign-in

`SessionManager` signs in through botd's session exchange for Window Clients ([ADR 0367](../../docs/adr/0367-window-client-session-exchange.md)) as `ios` or `macos`. The redirect URI you configure in `SignInConfiguration` must be listed exactly in the Server's `SSO_APP_REDIRECTS`: a custom scheme such as `superbot://auth`, or an `https` universal link (iOS 17.4 and macOS 14.4 or later). The sheet is a private browser session unless you turn `ephemeral` off. Sessions go in the Keychain, one item per Server and Account, `AfterFirstUnlockThisDeviceOnly` and never synced; on the Mac that's the data protection Keychain, so a run that signs in needs a development team in `Config/Local.xcconfig`. The app starts locked and unlocks with Face ID, Touch ID or the passcode. Every cache registers a purge hook, so signing out of an Account, a Server or everywhere leaves nothing behind.

## Alerts

`AlertCenter` ([ADR 0379](../../docs/adr/0379-apple-alerts.md)) registers the APNs token on the session of each Server's open Account, sends it again when Apple rotates it, and removes it when a window switches Account or Server or the person signs out. Nothing is sent while the app is locked. A tapped notice is read only from its opaque IDs (never its text), held while locked, and opened after the unlock only in the Account it was registered for. The app delegates hand tokens and taps to `AlertInbox`, which holds them until a `SessionManager` exists. To receive notifications, add the Push Notifications capability with your development team; the Server needs `PUSH_PROVIDER=apns` and its APNs settings ([ADR 0370](../../docs/adr/0370-direct-apns.md)), with `APNS_ENVIRONMENT=sandbox` for Xcode builds.

## Review

`ReviewDesk` ([ADR 0389](../../docs/adr/0389-apple-review-cards.md)) decides approval cards for one Account, shared by every window on it. A card shows its title and every term exactly as botd signed them, checked against its digest; anything the app can't show safely (an unknown kind or effect, or characters that could hide text) is still shown, with hidden characters drawn as code points, but blocks the decision with an update prompt. Cards with fields the contract doesn't define fail to decode and never reach review. Approve and Deny work only while unlocked on a live, caught-up stream, are never queued, and use a fresh challenge that any lock discards. `ReviewModel` redraws a window whenever the mirror, the desk, the stream or the lock changes, so a win on another device or in another window turns its buttons off at once.

## Daily Briefing

`BriefingBoard` ([ADR 0391](../../docs/adr/0391-apple-daily-briefing.md)) keeps one `BriefingModel` per Account, fed by that Account's mirror, sync phase and the app lock, and forgets it on sign-out. The briefing shows only while `daily_briefing_v1` is on in the mirror's capabilities (newest revision wins), or while an inbox or schedule is left to stop; then only pause and disconnect work, as on botd. The screen walks through connecting the Microsoft 365 inbox, choosing a time and zone, and shows the schedule, next and last run in the Routine's zone, and the latest briefing's coverage and partial-read notices. Citation labels show verbatim; opening one asks botd for the exact message link and opens it only if it's `https` Outlook on the web, never while locked. Each control's VoiceOver label, hint, traits and focus order come from `BriefingState`, so the Linux tests check them. Until the scenes have sessions, the apps pass a `BriefingBoard()` that never loads; connect it with `attach(to:)` and `follow(_:store:sync:)`.

## Build on a Mac

Needs Xcode 26 or later, because the protocol bindings' generator needs Swift 6.2, and [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`). The first build asks you to trust the `OpenAPIGenerator` plugin, which generates the protocol v1 types from `protocol/v1/openapi.yaml`.

```sh
cd apps/apple
xcodegen generate        # writes SuperBot.xcodeproj; rerun after changing project.yml or adding files
open SuperBot.xcodeproj
```

To run on a device or sign the Mac app, put your team in `Config/Local.xcconfig`:

```
DEVELOPMENT_TEAM = ABCDE12345
SUPERBOT_BUNDLE_ID_PREFIX = com.example.superbot
```

From the command line, unsigned:

```sh
# Package tests (also on Linux)
scripts/test-packages.sh

# macOS app, and its scheme's tests (the package tests)
xcodebuild -project SuperBot.xcodeproj -scheme SuperBot-macOS -destination 'platform=macOS' \
  -skipPackagePluginValidation CODE_SIGNING_ALLOWED=NO build test

# iOS app on a simulator; pick an available one with `xcrun simctl list -j devices available`
xcodebuild -project SuperBot.xcodeproj -scheme SuperBot-iOS \
  -destination 'platform=iOS Simulator,name=iPhone 16' -skipPackagePluginValidation CODE_SIGNING_ALLOWED=NO build test
```

## CI on a Mac

A self-hosted Apple silicon Mac runs the whole thing unsigned in the `apple` workflow's `mac (unsigned)` job, never for forks' pull requests and never with signing credentials ([ADR 0361](../../docs/adr/0361-apple-silicon-mac-ci-runner.md)). It's off until the repository variable `APPLE_MAC_RUNNER_ENABLED` is `true`; setting up the Mac is in the [runbook](../../docs/ops/apple-mac-runner.md). The same scripts run on your Mac:

```sh
scripts/ci-mac.sh            # preflight, generate, lint, build, test, package, into build/ci
scripts/ci-mac.sh --dry-run  # print the commands; works on Linux
```

| Script | Does |
|---|---|
| `preflight.sh` | Xcode 16+, XcodeGen, an iOS Simulator; with `--runner`, no signing identity and not an admin |
| `generate-project.sh` | `xcodegen generate`, checking it changes no tracked file and gives the same project twice |
| `lint.sh` | Text checks (`--text-only` runs anywhere), packages built with warnings as errors, SwiftLint when configured |
| `build.sh` | The Mac app and the iOS Simulator app, unsigned, warnings as errors |
| `test.sh` | Package tests, then `xcodebuild test` on this Mac and on a throwaway iOS Simulator |
| `package.sh` | One tarball per unsigned app, with `SHA256SUMS` and `BUILD-INFO.txt` |
| `test-scripts.sh` | Tests these scripts and the runner hooks without a Mac |
| `runner-hooks/` | The runner's pre-job guard and post-job cleanup, installed on the Mac outside the checkout |

## Test on Linux

The portable packages build and test with the [Swift 6.2 toolchain](https://www.swift.org/install/linux/); SwiftUI code compiles out. Each package's manifest makes its own warnings errors, but not those in generated or third-party code. CI runs this in the `apple` workflow:

```sh
apps/apple/scripts/test-packages.sh
```

`BotAPI`'s tests replay every fixture in [`protocol/v1/fixtures`](../../protocol/v1/fixtures) through the client, with the event stream cut into chunks as small as one byte. `BotStore`'s replay every fixture through the mirror and check each window's projection against the fixture's `expect`; `BotSync`'s drive the M1 mid-stream join end to end on iPhone, Mac and web against a scripted botd, and M2 and M3 (autosave, offline edits, conflicts, lost sends, forward-only reads) on several devices and windows against a stateful fake botd. `BotFeatures`' replay M4 (first decision wins) on iPhone, Mac and web against a fake botd that arbitrates cards like the real one, over real mirror streams.

## Next

Putting the mirror, sign-in, alerts, approval cards and the Daily Briefing's live data on screen, and drafts (A5), follow as separate pull requests. Until then the scenes say they aren't connected and keep actions off.
