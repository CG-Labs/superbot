# SuperBot client

Cross-platform app for a self-hosted [SuperBot](https://github.com/CG-Labs/superbot) server (`botd`).

## Stack (why Expo)

- **One codebase** for iOS, Android, web, and a thin **Electron** shell for Windows/Linux desktop.
- **EAS Build** compiles iOS on Expo’s macOS workers — no Mac required for the developer machine.
- **HTTP Basic auth + SSE** match the existing `botd` API; native apps use `react-native-sse` with `Authorization` headers; web/Electron use a fetch-based SSE reader (browser `EventSource` cannot send auth headers).
- **Rust stays on the server**; the client is a thin TypeScript UI, consistent with the repo’s “thin web client” approach.

## Prerequisites

- Node.js 20+
- A running `botd` with `AUTH_PASSWORD` set when the server is reachable beyond localhost.
- For mobile: [Expo EAS CLI](https://docs.expo.dev/build/setup/) (`npm i -g eas-cli`) and a free Expo account.

### Server setup for remote clients

```bash
# from repo root
export AUTH_PASSWORD='your-secret'
export HOST=0.0.0.0
export PORT=3000
# Optional: allow your web/Electron origin (defaults include Expo dev ports)
# export CORS_ORIGINS='https://your-site.example'
cargo run -p botd
```

The client **always** asks for a password (it never connects without credentials).

## Development

```bash
cd apps/client
npm install
npm run web          # http://localhost:8081 (add CORS origin if needed)
```

On the first run, enter `127.0.0.1:3000` (or your server) under **Where is your SuperBot?**; the web build a server serves skips this step. Then sign in with your email and password, or open **Link a device with a code** for a one-time `sbc_` code or, under Owner recovery, `AUTH_PASSWORD` ([ADR 0353](../../docs/adr/0353-account-first-sign-in-and-several-servers.md)). **Create an account** shows when the server's `ACCOUNT_SIGNUP` allows it. Reset and verify links open `/app/reset#token=…` and `/app/verify#token=…` on the web, or `superbot://reset?token=…` and `superbot://verify?token=…` in the app. Servers without account sign-in show the code or password field, as before.

**Single sign-on:** when the server offers it (e.g. Microsoft Entra ID, [setup](../../docs/sso/entra.md)), the sign-in screen shows **Continue with Microsoft** (Apple keeps **Sign in with Apple**). It opens the system browser (a popup on web) and comes back on `superbot://auth` (web: `<origin><base path>/auth`, e.g. `/app/auth` for the server-hosted build), which must be in the server's `SSO_APP_REDIRECTS` (`superbot://auth` and the server-hosted `/app/auth` are by default). Expo Go uses an `exp://…/--/auth` address instead; add that while developing. The desktop app loads from `file://`, so it keeps sign-in codes and the password for now.

## Features

- **Chat** over SSE, choice cards, per-Bot model and effort.
- **Light and dark:** the chat screen and the sidebar follow the device's setting, on the design tokens in `src/tokens.json` (`useTheme` and `themedStyles` in `src/theme.ts`); other screens are dark until they move over ([ADR 0335](../../docs/adr/0335-design-system-for-the-app-and-the-console.md)). Sign-in, two-factor and the app lock follow it too, on the shared parts in `components/SignInParts.tsx` ([ADR 0336](../../docs/adr/0336-sign-in-on-the-design-system.md)).
- **Empty, loading and error states:** `EmptyState`, `ErrorState`/`InlineError`, the skeletons in `Skeleton.tsx`, toasts (`useToast`) and the `ConnectionBanner`; errors go through `friendlyError`/`errorText` (`src/errors.ts`) for plain words. Animations follow `useReducedMotion` (`src/motion.ts`), and the web build adds a keyboard focus ring (`src/webA11y.ts`) ([ADR 0339](../../docs/adr/0339-empty-loading-and-error-states.md)).
- **Several servers:** tap the server name at the top of the sidebar to switch servers, add one, or manage them. Each server keeps its own sign-in; the app opens on the default one. **Settings → Servers & keys** renames, signs out of, or removes servers and links to the current server's provider keys. On web, another server opens on its own `/app/` page and you sign in to it there, so a page never holds another server's session ([ADR 0353](../../docs/adr/0353-account-first-sign-in-and-several-servers.md)).
- **Routines:** open a Bot's details (tap its name) to create, edit, pause, or delete routines. Presets cover common schedules; any 5-field cron works (server time zone). The server validates cron and shows its error inline.
- **Screen:** the **Screen** button in the chat header opens the Bot's live screen (voxl). It's a side panel on wide windows and full screen on phones. It is view-only until you press **Take over**; **Give back** returns it. Web and Electron use an iframe, native apps use a WebView. The password never goes in the link (see [ADR 0008](../../docs/adr/0008-client-screen-auth.md)).
- **Handoffs:** when a Bot runs `botctl handoff`, its sidebar row says "Needs you", a banner sits on top of its chat, and **Open screen** opens the screen with control. **Done** (in the card or the screen panel) hands it back to the Bot.
- **Settings:** one list in sections ([ADR 0353](../../docs/adr/0353-account-first-sign-in-and-several-servers.md)). **Account**: name, email (verified or not), role, Sign out. **Sign-in methods**: add or change your password (changing needs the current one; adding the first needs a sign-in from the last 10 minutes, else the app asks you to sign in again), linked providers with Remove (never your last way in), and **Link** buttons for the rest, through the same SSO flow as sign-in. **Devices**: your sessions on this server, this device first, with last use and IP, Sign out each and Sign out everywhere else. **Security**: two-factor authentication and App lock. **Notifications**, **Data and privacy** (residency), and **Appearance** (follows the device).
- **App lock:** **Settings** in the sidebar turns on an optional lock (off by default): Face ID, Touch ID or a fingerprint, with the device passcode as the fallback, on cold start and after **Immediately**, **1 minute** or **5 minutes** away. Content is hidden in the app switcher. The lock always offers **Sign out**, and signing out turns it off. Not available on web or desktop. Face ID needs a development build, not Expo Go ([ADR 0078](../../docs/adr/0078-client-biometric-app-lock.md)).
- **Push notifications:** **Settings** also turns on pushes for this phone (off by default) when the server has them on (`PUSH_PROVIDER=expo`): a waiting approval and a finished routine, each switchable. A push names only the Bot; tapping it opens the approval or the Bot's chat. Signing out removes the phone. Not on web or desktop. Needs a development or store build with the real EAS project id in `app.json`, not Expo Go ([ADR 0080](../../docs/adr/0080-client-push-notifications.md)).
- **Admins only** (the server refuses the rest to anyone else): **Users** (the admin portal, [ADR 0021](../../docs/adr/0021-admin-portal.md)); **Audit log**, filtered by action (with presets such as approval decisions), who, person, Bot, session, on behalf of, sign-in method, outcome, and date range; tap an event for all of it and to follow its person, Bot, or session; **Export CSV** (a download on web and desktop, the share sheet on phones) ([ADR 0060](../../docs/adr/0060-client-audit-detail-and-filters.md)); and **Admin console ↗**, the server's `/console/` in a new tab, or in the system browser on phones, where you sign in once ([ADR 0028](../../docs/adr/0028-client-admin-console-link-and-audit.md)). The console is admin-only: it adds per-user machines, server secrets, and SCIM tokens, and has no chat or Bots ([ADR 0032](../../docs/adr/0032-console-admin-only.md)).

The screen needs the server's proxy to route `/screen/<port>/` to voxl ([docs/computer.md](../../docs/computer.md)) and HTTPS (or localhost), since voxl decodes with WebCodecs.

## Web static export

```bash
npm run build:web    # output in dist/
npx serve dist
```

Servers serve the client at `/app/` ([deploy/README.md](../../deploy/README.md#web-client)). That build sets the base path from `SUPERBOT_WEB_BASE_URL` (read in `app.config.js`, so other builds are unchanged):

```bash
npm run build:web:server   # SUPERBOT_WEB_BASE_URL=/app, output in dist-app/
```

Served from the server's own origin, the login fills in that origin as the Server URL.

## Desktop (Windows / Linux / macOS)

Electron loads the static web export (no Mac-only tooling):

```bash
npm run build:web
npm run desktop      # opens Electron window
```

Pack installers (on the OS you run the command):

```bash
npm run desktop:pack # electron-builder → release/
```

The window is sandboxed with no Node access and serves the export from `app://superbot`, so add that origin to the server's `CORS_ORIGINS`. It stays on the app: other `http(s)` links open in your browser and nothing else opens at all. The page reaches the main process only through `window.superbotDesktop` from `electron/preload.cjs` ([ADR 0354](../../docs/adr/0354-electron-security-boundary.md)). `npm run desktop:test` checks that boundary.

## Android (no Mac)

1. `eas login`
2. Edit `app.json` → run `eas init` once to get a real `extra.eas.projectId` (replace the placeholder).
3. Build:

```bash
eas build -p android --profile preview
```

Install the APK from the Expo dashboard (internal distribution). For Play Store builds, use `--profile production`.

Local debug (device/emulator + Expo Go or dev client):

```bash
npm run android
```

## iOS (no Mac — cloud only)

Apple requires signing assets; Expo stores them for you:

```bash
eas login
eas init                    # link project, set projectId in app.json
eas credentials -p ios      # let EAS create/list certificates (first time)
eas build -p ios --profile production
```

When the build finishes, install via:

- **TestFlight** — `eas submit -p ios`, or
- **Ad hoc / internal** — download the `.ipa` from the Expo build page and install with Apple Configurator / MDM / registered device UDIDs.

You cannot produce a signed `.ipa` on Linux/Windows locally; use **EAS Build** (documented above).

## Store listings

The App Store and Google Play listing text, screenshots, privacy answers and the `eas submit` production profile are in [`docs/store/`](../../docs/store/README.md) ([ADR 0349](../../docs/adr/0349-store-listings-and-privacy-answers.md)). `submit.production` in `eas.json` holds placeholders for the owner's Apple team id and App Store Connect app id, and reads the Play service account key's path from `GOOGLE_SERVICE_ACCOUNT_KEY_PATH`.

## Scripts

| Command | Purpose |
|---------|---------|
| `npm run typecheck` | TypeScript |
| `npm run lint` | ESLint |
| `npm test` | Jest (`jest-expo`) unit and component tests |
| `npm run tokens` | Write the design tokens (`src/tokens.json`) into `web/styles.css`; `tokens:check` verifies them (CI) |
| `npm run store:check` | Store listing text, the submit profile and screenshot sizes (CI); `store:ready` also refuses owner placeholders |
| `npm run store:screenshots` | Draft store screenshots from the web build, with made-up data |
| `npm run build:web` | Static web bundle (CI) |
| `npm run build:web:server` | Web bundle for the server's `/app/` path |
| `npm run desktop` | Electron dev |
| `npm run desktop:test` | The desktop app's security boundary (CI) |
| `eas build -p android` | Cloud APK/AAB |
| `eas build -p ios` | Cloud IPA |

## Not finished yet

- **Push notifications** for new chat messages (approvals and routines are built) and Web Push
- Biometric lock for stored password
- Custom app icon/branding pass beyond template assets
- macOS native binary (Electron build on macOS is optional; Linux/Windows documented above)