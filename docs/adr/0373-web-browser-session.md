# 0373: The web app's browser session

## Status

Accepted (20 Dec 2026). Slice W5 of the [product plan](../product-plan.md#4-phase-1-slices). Builds on [ADR 0365](0365-windows-web-protocol-v1-client.md) (the web client's protocol v1 transport) and [ADR 0367](0367-window-client-session-exchange.md) (R4's session exchange, cookie and CSRF token). Terms are the [glossary](../GLOSSARY.md)'s. Like W1, it isn't wired into the app's screens yet; W6 does that.

## Context

R4 gives the web app at `/app/` an HttpOnly `__Host-superbot_session` cookie (`SameSite=Strict`) and a CSRF token that every cookie-borne write to `/api/v1/` and `DELETE /api/auth/session` must send in exactly one `SuperBot-CSRF-Token` header, or get `403 forbidden`. W1's `ProtocolClient` sends the exact Protocol Version but knows nothing of cookies or CSRF. The web app also runs in several tabs at once: if one tab signs out, the session expires, or another account signs in, every other tab must stop showing and streaming the old account's data at once, not on its next request.

## Decision

1. **`BrowserSession` wraps `ProtocolClient`.** `apps/client/src/protocol/browserSession.ts` builds the client with its own `fetch`, so every request the client makes, the event stream included, goes through one place. `ProtocolClient` is unchanged: it still sets the version header last and still turns `426` into `update_required`. The session neither retries nor signs out on `426`.
2. **Cookies only, nothing stored.** Every request uses `credentials: "include"`, `mode: "same-origin"` and `cache: "no-store"`, and never sends `Authorization`. The page never sees a session token. The CSRF token is kept in memory only, never in `localStorage`, `sessionStorage` or a readable cookie; a reload reads it again from `GET /api/auth/session`.
3. **Same origin only.** The Server's origin must be the page's (`location.origin`), or the session refuses to start, and any request to another origin is refused before it's sent. The browser's `same-origin` mode enforces the same rule a second time.
4. **CSRF on every write.** `POST`, `PUT`, `PATCH` and `DELETE` get exactly one `SuperBot-CSRF-Token` header; any copy a caller passes is dropped. Safe methods never send it. When the page has no token yet, the first write reads the session for it.
5. **One retry when the token changed.** R4 derives the token from the session, so it changes only when the cookie does (a new sign-in in another tab). On `403` with code `forbidden` to a write, the session reads `GET /api/auth/session` again; only if that gives a different token, for the same account, is the request sent once more with it. botd refuses a bad token before the handler runs, so nothing was applied. Any other `403` is returned as it is.
6. **Expiry.** A `401` on `/api/v1/` or `/api/auth/session`, or a `404` from `GET /api/auth/session` while signed in, ends the session. So does botd's answer once the session's `endsAt` passes: a timer asks then, and asks again with backoff (15 seconds up to 5 minutes) while botd can't answer. A generation counter, advanced when a session ends or another session replaces it (even of the same account), stops an answer to an older request from ending or overwriting the current one. A write still waiting for its first CSRF token isn't sent if the session ends while it waits. Only a tab that held the session tells the others.
7. **Ending a session.** It forgets the CSRF token, aborts every in-flight request, closes every event stream it opened, sets the state to signed out with the reason (`signed_out`, `expired` or `switched`) and calls `onEnd`, where W6 clears the mirror and calls each `StreamCursor`'s `signOut()`. `signOut()` sends `DELETE /api/auth/session` with the token and ends the session locally even if botd can't be reached; its result says whether botd confirmed.
8. **Every tab at once.** `apps/client/src/protocol/tabSync.ts` posts the reason on a `BroadcastChannel` named `superbot-session-v1` and also writes and at once removes a `localStorage` key so the other tabs get a `storage` event. Every tab listens on both, so a tab whose channel failed to open, or a browser without one, still reaches the others and hears them; blocked storage just leaves the channel. A message holds only a version, the reason, the sending tab's ID and a nonce: no token, user or session ID. Malformed messages and a tab's own are ignored, and a message delivered twice is acted on once. A tab that hears `signed_out` or `expired` ends its session without calling botd. On `switched`, which a tab sends when another account signs in there, the others end theirs and then read the session again. A tab that reads the session and finds another account treats it as a switch too; the same account with a new session keeps its streams and takes the new token.
9. **One Server per origin.** A `BroadcastChannel` and `localStorage` belong to one origin, as does the cookie. The web app only talks to the Server that serves it, so a different Server is a different origin with its own tabs and cookie; switching Server in the browser is a navigation, and a switch within an origin is an account switch.

## Alternatives considered

- **A bearer token in `localStorage` or `sessionStorage`.** Any script injected into the page could read it, and R4 issues the web app a cookie for this reason.
- **`credentials: "same-origin"`.** It sends the cookie to the same origin too, but `include` says plainly that every request carries the session; `mode: "same-origin"` is what keeps requests on this origin.
- **Retry every CSRF `403`.** A token that didn't change would fail again, and a `403` for another reason might come from a handler that ran. Retrying only when the token changed keeps writes at most once.
- **One path only.** `BroadcastChannel` alone misses a tab whose channel couldn't open; the `storage` event alone misses a tab whose storage is blocked. Using both costs a duplicate delivery, which the nonce drops.
- **A `SharedWorker` holding one session for all tabs.** It would also share one event stream, but it is harder to debug, isn't on every browser the app supports, and each tab already needs its own cursor (ADR 0365).

## Consequences

- W6 builds its web transport on `BrowserSession`: `session.client` for requests, `session.events()` for streams it wants closed on sign-out, and `onEnd` to clear the mirror. The sign-in page calls `exchange()` with R4's code and verifier.
- C3's browser runs can sign in and out in several tabs and expect each to clear at once.
- Nothing changes for the Windows app (W3 and W4 keep their token in the main process), the Expo app or botd.
