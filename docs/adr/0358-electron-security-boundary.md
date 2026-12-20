# 0358: The desktop app's security boundary

## Status

Accepted (20 Dec 2026). Phase 1 slice W2 of the Windows/web core client. Later slices move sign-in (W3) and HTTPS/SSE (W4) into the main process behind this boundary.

## Context

The Electron shell (`apps/client/electron/`) opened one window with only `contextIsolation` set. The renderer wasn't sandboxed, nothing stopped it navigating to another site or opening windows, and nothing was ready for the main process to own sign-in and networking, which needs a narrow, checked way between the two.

It also loaded the web export from `file://`. The export links its scripts from the root (`/_expo/static/...`), so under `file://` they resolved to the filesystem root and the window stayed blank. A `file://` page also has the opaque origin `null`, which no allowlist can name.

## Decision

- **Every window** gets `sandbox`, `contextIsolation`, `webSecurity` and `safeDialogs` on, and `nodeIntegration` (also in workers and subframes), `allowRunningInsecureContent`, `webviewTag`, `experimentalFeatures` and `navigateOnDragDrop` off. `app.enableSandbox()` forces the sandbox on every renderer as well.
- **One origin.** The app is served from the privileged scheme `app://superbot` (standard, secure, fetch-enabled) by a handler that answers only GET and HEAD, serves only files inside `dist/` after resolving links, and returns `index.html` for app routes. Encoded traversal, links out of `dist/` and other hosts get 404.
- **Navigation.** A window may navigate only within `app://superbot`. Any other navigation or redirect is stopped. `window.open` is always denied. In both cases an `http:` or `https:` URL with a host and no credentials is handed to the system browser with `shell.openExternal`; every other scheme (`file:`, `javascript:`, `data:`, custom schemes) goes nowhere. `<webview>` is refused.
- **Preload.** A sandboxed CommonJS preload exposes one frozen object, `window.superbotDesktop`, with typed calls (`appInfo()`, `openExternal(url)`). The page never gets `ipcRenderer` or a channel name. Only `invoke` is used, never fire-and-forget or synchronous IPC.
- **Main process checks every call.** Only allowlisted channels have handlers. Each refuses a sender that isn't the top frame of one of the app's own open windows showing `app://superbot`, so a Bot's screen in an iframe, a closed window or a page that got elsewhere can't call in. Each parses its arguments and refuses anything else before running.
- **Tests.** `npm run desktop:test` (in the client workflow) checks the webPreferences each window gets, the preload's allowlist, sender and payload checks, the navigation and window-open guards and the file handler. The policy lives in `electron/security.mjs` without importing Electron, and `electron/desktop.mjs` takes Electron as an argument, so the tests drive the real wiring with fakes.

## Consequences

- The desktop app loads again. Until W4 moves networking into the main process, the page calls servers from the origin `app://superbot`, so a server needs it in `CORS_ORIGINS`. As a secure origin it can't fetch plain-`http` servers other than loopback, which `allowRunningInsecureContent: false` intends.
- Adding a desktop capability means a channel in both `security.mjs` and `preload.cjs` (a sandboxed preload can't import local files; a test checks they match), a parser for its arguments and tests.
- Not covered yet: a Content Security Policy for the app's responses and a permission request handler. Both need the main-process networking of W3 and W4 to settle which origins the page still talks to.
