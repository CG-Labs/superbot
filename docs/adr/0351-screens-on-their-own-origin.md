# 0351: Bots' screens on their own origin

## Status

Accepted (28 Nov 2026). Amends the proxy route of the live view ([ADR 0008](0008-bot-screen-live-view.md)) and per-user screens ([ADR 0342](0342-per-user-screens-on-one-server.md)).

## Context

The proxy served `/screen/<port>/` on the app's origin and passed it to whatever listened on that loopback port, 6900-6999. With per-user accounts (`ISOLATION=users`) that page isn't botd's: an account's screen runs its own voxl, and any account may listen on a port in the range that no screen holds. Its scripts ran same-origin with the app, so they could read `/api/...` and send writes as whoever opened the screen, with that viewer's session cookie. Dropping the `Cookie` header on the way in didn't help: the browser still sent it on the page's own calls to `/api/...`.

voxl's viewer must keep working. Its page starts `new Worker('worker.js' + location.search)`, which opens the WebSocket, and voxl refuses a WebSocket whose `Origin` isn't its `Host`. The web app shows it in an iframe and the native app in a WebView.

## Options

- **CSP `sandbox` on the screen's responses.** The page gets an opaque origin, but an opaque origin can't start a same-URL worker, and the WebSocket would send `Origin: null`, which voxl refuses. It breaks the viewer.
- **botd rejecting requests from the screen.** Same-origin scripts can do anything the app can, including reading responses, so no request check tells them apart.
- **A subdomain.** A real separate site, but it needs a second DNS name and certificate, and doesn't work for installs on a bare IP.
- **The app's host on another port.** A separate origin with the same name, DNS record and certificate. Chosen.

## Decision

The proxy serves the screens only on the app's host at another port, 7443 by default (`deploy/install.sh --screen-port`, Compose's `SUPERBOT_SCREEN_PORT`), and no longer on the app's origin. botd gets that port as `SCREEN_PUBLIC_PORT` and links screens as `<scheme>://<host>:<port>/screen/<n>/?token=...`, taking the scheme and host from the request it answers (`Host` is already checked against `ALLOWED_HOSTS`). Without the setting it links on the app's origin as before, and warns at startup when per-user accounts are on.

The screens' site only routes `/screen/69xx/` to loopback and answers 404 to anything else, so botd's API isn't on that origin. On the screens' responses it:

- drops `Cookie` going in, and `Set-Cookie` and `Clear-Site-Data` coming out: browsers share cookies across a host's ports, so a screen could otherwise plant or clear the app's cookies;
- sets `Referrer-Policy: no-referrer`, so links out of a screen don't carry its token;
- sets `Cross-Origin-Opener-Policy: same-origin`, so a screen opened in a tab can't reach the app's window;
- sets `X-Content-Type-Options: nosniff`.

The client accepts a screen link that is relative (an older server) or absolute on the server's own scheme and host, at any port, and keeps the frame's navigation on that link's origin.

## Residual risk

Scripts on the screens' origin can still write cookies for the host with `document.cookie`, which ignores ports, and since that origin is as secure as the app's, `__Host-` ones too. They can't read the viewer's session cookie, `__Host-superbot_session`, or overwrite it, since it is `HttpOnly`. At worst a script could flood the browser's cookie jar to push it out and plant a session of the script owner's account: the viewer would be signed out and into that account, not the other way round. They can't use the viewer's session: reads stay blocked by CORS, which never allows credentials, and writes by botd's `Origin` check (`users::same_origin`). `SameSite=Strict` treats the two origins as the same site, which is why those checks, not SameSite, are the boundary. A subdomain would close the cookie gap too; it is the next step if that matters.

## Consequences

- Operators open one more port, 7443, as they do 443. The installer opens it in UFW and says so.
- Older native app builds refuse absolute screen links on another port and need an update to show screens. The web app is served with the server, so it updates with it.
- Your own Caddy needs the screens' site instead of the old route (docs/computer.md).
- Tests: `deploy/test-install.sh` checks the two sites and `--screen-port`; `server/src/screen.rs` checks the links; the client tests check which links it accepts; `deploy/docker/smoke-test.sh` checks the app's origin doesn't serve voxl and the screens' origin doesn't serve the API.
