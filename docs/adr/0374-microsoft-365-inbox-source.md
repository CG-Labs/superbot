# 0374: A read-only Microsoft 365 inbox source for the Daily Briefing

## Status

Accepted (21 Dec 2026). Slice R12 of the [product plan](../product-plan.md#4-phase-1-slices), for the Daily Briefing pilot ([Q10](../product-decisions.md), [Q27](../product-decisions.md)). Builds on [ADR 0366](0366-cohort-workflow-flags.md) (cohort workflow flags), [ADR 0367](0367-window-client-session-exchange.md) (Entra sign-in for Window Clients) and [ADR 0014](0014-oidc-sso-entra.md) (botd's Entra identities). Terms are the [glossary](../GLOSSARY.md)'s. The protocol contract is unchanged.

## Context

The Daily Briefing reads one source in Phase 1: the reader's own Microsoft 365 inbox (Q27). Signing in with Entra proves who someone is but gives botd no mail access, and shouldn't: a sign-in that also asked for mail would ask everyone, not just the pilot, and couldn't be withdrawn without signing out. R12 needs a separate consent, strictly read-only, gated by the `daily_briefing_v1` flag, with tokens kept safely, refreshed, and deleted cleanly. Every read must use only the caller's tokens (Q16), each message must have an exact link back to it, and tests must run offline.

## Decision

1. **A source module of its own.** `server/src/source/` holds the store, routes and rules; `source/m365.rs` speaks to Microsoft (the consent URL, the code and refresh grants, Graph reads) only through a `Transport` trait. botd uses `reqwest` (https only, no redirects followed, 20 s and 4 MiB limits); tests answer as Microsoft would, in memory. Its tables (`source_accounts`, `source_consents`) are made on first use, like the cohort tables.
2. **Routes, version-independent.** Like R4's, they sit outside `/api/v1/`, so the contract, its fixtures and `info.version` are unchanged:
   - `GET /api/sources`: whether this Server has a Microsoft 365 source and the caller's connection (tenant, username, scopes, times; never tokens).
   - `POST /api/sources/m365/connect` → `{authorizeUrl, expiresAt}`: a one-use consent link, 10 minutes, newest wins.
   - `GET /api/sources/m365/callback`: where Microsoft returns the browser. The only open route: its state names the person.
   - `DELETE /api/sources/m365` → `{disconnected}`.
   - `GET /api/sources/m365/messages?from&to[&limit][&cursor]`: inbox messages received in `[from, to)` (unix ms, at most 31 days), oldest first, 1 to 50 a page (25 by default), with `nextCursor`.
   - `GET /api/sources/m365/messages/{ref}`: the message a `ref` names, fetched again, or `{state: unavailable, link: null}` if it is gone.
3. **Who may use it.** Only a signed-in person, never a Bot, service account or API key (`403 forbidden`). Connecting and reading need `daily_briefing_v1` on for the person's cohort (`403 workflow_disabled`, checked again at the callback). Seeing and disconnecting never do, so turning the flag off never leaves anyone unable to take their inbox back. Bot access to a reader's sources waits for R14, with its own rules.
4. **Read-only, checked twice.** botd asks for `openid profile offline_access Mail.Read` only (`profile` because Microsoft includes the `oid` claim in the ID token only with it), with PKCE (`S256`) and a 256-bit state stored hashed. The grant Microsoft returns may hold `Mail.Read` plus `openid`, `offline_access`, `profile`, `email` and `User.Read` (sign-in only), and nothing else. A grant with `Mail.ReadWrite`, `Mail.Send`, `Mail.Read.Shared` or any other scope is refused at the callback, and revoked if a refresh ever returns one, before Graph is called.
5. **Your own mailbox only.** The consent's ID token, from the token endpoint over TLS (OpenID Connect Core 3.1.3.7), must be for this app, and its `tid` and `oid` must match an Entra identity linked to the person, with issuer `https://login.microsoftonline.com/{tid}/v2.0`. So a consent link someone else started can't connect your mailbox to their account, and `preferred_username`, which a tenant may set to anything (nOAuth), decides nothing. Personal Microsoft accounts are refused. One person has one connection, and a mailbox belongs to one person.
6. **Tokens sealed at rest.** Access and refresh tokens are sealed together under the master key (XChaCha20-Poly1305), bound to the row and person (`source_accounts.tokens/{id}/{user}`); the PKCE verifier likewise. Key rotation reseals them, and recovery with a lost key deletes what it can't open, so that reader connects again.
7. **Refresh.** A token within 2 minutes of expiring is refreshed first, one refresh per person at a time; a Graph `401` refreshes once and retries. Microsoft's rotated refresh token replaces the old one, guarded by the row's ID and a generation counter, so a read that waited for another's refresh uses the newer tokens, and an old connection's refresh never lands on a reconnected one.
8. **Revocation and disconnect.** `invalid_grant`, `interaction_required` or `consent_required` at refresh, a widened scope, or an ID token naming another mailbox deletes the tokens, audited `source.revoked` by the system with the reason, and the read answers `409 source_revoked`. Disconnecting deletes the tokens and any pending consent, audited `source.disconnected`, and bumps the person's disconnect count; a consent keeps its tokens only if that count is what it was when the consent started, so a disconnect made while Microsoft is still answering a consent wins. Microsoft keeps its consent until the reader or an administrator removes the app (My Apps, or Enterprise applications); Microsoft has no per-user revoke a `Mail.Read` app can call, and with the tokens deleted botd can't use it. Erasure deletes both tables' rows in its transaction.
9. **Audit, minimal.** `source.connected` (provider, tenant, scopes, whether a reconnect), `source.connect_failed` (the reason: declined, scope, not your mailbox, Microsoft's error), `source.disconnected` and `source.revoked`. Reads aren't audited: they are the reader reading their own mail, and logging every page would copy what they read into the log.
10. **Pages, cursors and references, per person.** botd follows Graph's `@odata.nextLink` only if it is the same inbox query on `graph.microsoft.com`, filters Graph's whole-second results to the exact window and drops duplicates (`skipped` counts them). Cursors and refs are sealed to the person (cursors also to the account, window and limit) and shaped as the contract's `OpaqueToken`, so another person's is `400` or `404`, never their mail. Every Graph call is `/me/...` with the caller's token.
11. **Exact links, untrusted text.** Graph is asked for immutable IDs (`Prefer: IdType="ImmutableId"`), so a link survives the message being moved. A message's `webLink` is kept only if it is `https` on an Outlook on the web host (`outlook.office.com`, `outlook.office365.com`, `outlook.live.com`, `outlook.cloud.microsoft`) with no credentials or port; else `link` is null and `state` is `unavailable`, the contract's citation states. botd reads no bodies, attachments or recipients: the subject, sender and plain-text preview are clipped and kept as data, never as instructions.
12. **Configuration.** `M365_SOURCE_CLIENT_ID` turns the source on; `M365_SOURCE_CLIENT_SECRET` (or `_FILE`) is then required, and like botd's other server secrets is kept from every Bot and child process; `M365_SOURCE_TENANT` is a tenant ID or `organizations`; `M365_SOURCE_REDIRECT_URI` defaults to `{SSO_PUBLIC_URL}/api/sources/m365/callback`. A mistake stops botd at startup. The app registration may be separate from sign-in's, so its admin consent and its delegated `Mail.Read` permission stay apart.

## Alternatives considered

- **Ask for `Mail.Read` at sign-in.** Everyone would be asked, the flag couldn't gate it, and disconnecting would mean signing out.
- **Trust `preferred_username` or email to match the mailbox.** Entra lets a tenant set these (nOAuth); the tenant and object ID can't be forged.
- **Revoke at Microsoft on disconnect.** Revoking sign-in sessions (`revokeSignInSessions`) needs `User.ReadWrite`-class permissions and signs the person out everywhere; removing the delegated grant needs directory write permissions. Both break "read-only".
- **Webhooks or delta queries.** The briefing reads a window once a day; polling a window is simpler and needs no public notification endpoint. Delta can come later without changing the routes.
- **Put the routes in `openapi.yaml`.** It would bump the contract for one slice and lock the shape before R14 (Briefing) uses it. The `ref` already fits the contract's `Citation`.
- **Keep tokens in the regional store.** The pilot uses one region; moving them follows the regional-store work, with the same sealing.

## Consequences

- R14 can build a Daily Briefing from a reader's inbox with exact citations, without touching Microsoft's API directly.
- Operators register an app with the delegated `Mail.Read` permission and the callback as a Web redirect URI, and set four variables (docs/backend.md).
- National clouds aren't supported yet.
- A Microsoft outage answers `503 source_busy` (with `Retry-After` when Microsoft sends one), any other upstream problem `502 source_error`; neither deletes the connection.
