# 0367: Session exchange for Window Clients

## Status

Accepted (20 Dec 2026). Slice R4 of the [product plan](../product-plan.md#4-phase-1-slices). Builds on [ADR 0014](0014-oidc-sso-entra.md) (botd's own OIDC client for Entra), [ADR 0353](0353-account-first-sign-in-and-several-servers.md) (account-first sign-in and the app's one-time code), [ADR 0360](0360-protocol-v1-contract.md) (the contract, whose `session` and `sessionCookie` schemes this issues) and [ADR 0362](0362-protocol-version-gate.md) (the gate). Terms are the [glossary](../GLOSSARY.md)'s. Existing `/api/*` routes are unchanged.

## Context

The contract says how a Window Client proves who it is on `/api/v1/` (a Bearer session token, or the web app's `__Host-superbot_session` cookie) but not how it gets one. botd already has an app sign-in: `/api/auth/sso/{id}/start?session=token&redirect&challenge&state` goes to the IdP, botd's callback sends a one-time `sbh_` code to a redirect listed in `SSO_APP_REDIRECTS`, and `POST /api/auth/login {sso, verifier}` trades it for a session. That flow suits the Expo app, but for four Window Clients it leaves gaps:

- the code is bound only to the PKCE verifier, not to the redirect it was sent to, the client's state or the kind of client;
- any listed redirect may be used by any client, so a web page's address could take a native app's code and the reverse;
- PKCE's method is implied, the state can be one character, and the challenge is only checked for shape;
- Windows (Electron) can't receive a code at all: a loopback listener picks its port at run time, and RFC 8252 says the Server should accept any;
- the web app's cookie is guarded against cross-site writes only by the Origin check; R4 asks for an explicit CSRF token too.

## Decision

1. **Its own routes, in the protocol module.** `server/src/sso/exchange.rs` holds the flow and `server/src/protocol/csrf.rs` the CSRF token. `protocol::routes` registers them, beside discovery and outside the version gate; `main.rs` only lists the two public ones as open.
   - `GET /api/auth/session/start?provider&client&redirect_uri&code_challenge&code_challenge_method=S256&state[&label][&idp]` checks the request, then runs the existing start with the app flow's names, so a chooser or discovery service that sends the browser back to `/api/auth/sso/{id}/start` carries the same checks.
   - botd's callback sends `code` (one-use `sbh_`) and `state` to the redirect URI, as before, or `error` and `state`.
   - `POST /api/auth/session/exchange {code, codeVerifier, redirectUri, state, client, label?}` → `{user, session, client}` and `token` for the native apps, or the cookie and `csrfToken` for the web app. `429` after too many failures from one IP, as for `POST /api/auth/login`.
   - `GET /api/auth/session` → `{user, session, transport: bearer | cookie, csrfToken?}`, 404 without a session. `DELETE /api/auth/session` signs out (CSRF-checked) and clears the cookie. `POST /api/auth/logout` still works.
2. **Version-independent, like discovery.** These are not under `/api/v1/` and don't need `SuperBot-Protocol-Version`: the start is a browser navigation, which can't carry the header, and signing in or out isn't the interactive work Q21 guards. The contract is unchanged, so `info.version` stays `1.0`; a client that is too old signs in, then gets `426` on its first v1 request, with its credentials. Auth still runs before the gate on every v1 route.
3. **Client types and redirects.** `client` is `ios`, `macos`, `windows` or `web`. The redirect URI must be listed exactly in `SSO_APP_REDIRECTS` (no query, fragment or user info) and be of a kind that client uses:
   - `ios`, `macos` (`ASWebAuthenticationSession`): a custom scheme or `https` (a universal link);
   - `windows` (the system browser from Electron's main process): a custom scheme, or `http://127.0.0.1` or `http://[::1]` (never `localhost`, which a hosts file can point anywhere). A loopback URL listed without a port takes any port with the same host and path (RFC 8252, 7.3);
   - `web`: a page on `SSO_PUBLIC_URL`'s origin, so the cookie lands where it's used. The default `{SSO_PUBLIC_URL}/app/auth` qualifies.
4. **Stricter PKCE and state.** `code_challenge_method` must be `S256`, the challenge must decode to 32 bytes, and the state must be 22 to 128 URL-safe characters (128 bits at least). The exchange checks the verifier is RFC 7636's 43 to 128 unreserved characters before anything else. A malformed request is `400 invalid_request` and doesn't spend the code.
5. **One-use codes bound to everything.** A code lives 2 minutes. The exchange removes it first, then checks it hasn't expired, that the verifier hashes to the challenge, and that the client, redirect URI and state are the ones it was issued for, compared in constant time. Any mismatch is `401 unauthorized`, counts toward the per-IP sign-in limit, and the code is gone, so a replay or a second try never works. Each exchange also purges expired codes. A Window Client's code never goes to `POST /api/auth/login`, and an older app code never to the exchange.
6. **Web sessions.** The web app gets the existing cookie: `__Host-superbot_session`, `Path=/; HttpOnly; Secure; SameSite=Strict`, its lifetime the session's. `Secure` is always set: `__Host-` requires it, and browsers treat `http://localhost` and `http://127.0.0.1` as secure, so development still works. The web exchange must be JSON from our own origin (the Origin check), so another site can't sign a browser into the attacker's account (login CSRF).
7. **CSRF tokens.** The token is base64url(SHA-256("superbot csrf v1\0" + session token)): it needs no storage, lives exactly as long as its session, differs from the hash the sessions table keeps, and can't be worked out without the cookie, which page scripts never see. The page learns it from the exchange or `GET /api/auth/session`, which no other origin can read. Every `/api/v1/` write carrying the session cookie (after the gate) and `DELETE /api/auth/session` need exactly one `SuperBot-CSRF-Token` header equal to it, or get `403 forbidden`. Bearer requests need none; the break-glass password has no session to bind a token to, so it keeps the Origin check every ambient write already has. CORS allows the header.

## Alternatives considered

- **Add the exchange to `openapi.yaml`.** It would bump `info.version` (every contract change does), rewrite every fixture's version, and make clients that only need sign-in update in lockstep with the parallel R3 and R5 changes. The sign-in endpoints are botd's, version-independent by design; a later contract version can document them without changing them.
- **Put them under `/api/v1/`.** A browser navigation can't send the version header, so the start would always get `426`.
- **A stored CSRF token per session, or double-submit cookies.** A stored token needs a column and a migration; a second, readable cookie is something page scripts could leak. Deriving it from the HttpOnly session token needs neither.
- **`SameSite=Lax`.** Strict already works for a same-site web app, and the start and callback use their own short-lived state, not the session cookie.
- **A configurable `Secure` flag.** It would only ever be turned off by mistake; localhost is a secure context.
- **`localhost` for Windows.** RFC 8252 recommends the IP literal: the name can resolve elsewhere, and a firewall prompt is the same either way.

## Consequences

- A3 (Apple) and W2 (Windows and web) can sign in against a real botd and call `/api/v1/` with the contract's credentials.
- Operators add each Window Client's redirect to `SSO_APP_REDIRECTS` (for Windows, `http://127.0.0.1/<path>` with no port, or the app's custom scheme); the web app at `/app/` needs nothing new.
- Later v1 write routes are CSRF-checked without doing anything; read-only routes stay unchecked.
- The older app flow and `POST /api/auth/login {sso, verifier}` keep working unchanged for the Expo app.
