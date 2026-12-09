# 0353: Account-first sign-in, several servers, and keys

## Status

Accepted (9 Dec 2026). The full design, with screens, journeys, migration and the credentials each provider needs, is [Account sign-in, servers and keys](../design/account-sign-in-and-servers.md). Amends [ADR 0012](0012-users-sessions-rbac.md) (people get passwords of their own), [ADR 0016](0016-sso-multi-provider.md) (providers turn on from their credentials), [ADR 0022](0022-landing-and-signups.md) (accounts can be created, not only requested) and [ADR 0103](0103-sso-jit-needs-an-allow-list.md) (sign-up without a provider allow-list under an explicit policy). Keeps [ADR 0014](0014-oidc-sso-entra.md)'s rule that accounts are never merged by email.

## Context

The product owner found the first run confusing. The first screen asks for a server URL and then for a "sign-in code or password", where the code is a one-time `sbc_` code an admin made (people call it the device code) and the password is the owner's shared break-glass one. Nobody has an account they own. SSO for Microsoft, Google, GitHub and Apple is built, but turns on only when listed in `SSO_PROVIDERS`, and lets in only people an admin linked or whose domain, tenant or organisation is listed, so a newcomer is usually turned away. Personal Microsoft accounts are refused outright. The app holds one server at a time, and each server has its own personal secrets, so someone with several servers re-pastes codes and keys.

## Decision

1. **The first screen is an account.** "Sign in" with provider buttons first, then email and password; "Create an account" when the server allows it. The server is a line under the title (fixed on the web build a server serves; one "Where is your SuperBot?" step before it in the native and desktop apps). The code and the break-glass password move to "Link a device with a code" and "Owner recovery".
2. **Passwords of their own.** Argon2id (m = 64 MiB, t = 3, p = 1, PHC strings), 12 to 256 characters with a common-password check, per-IP and per-account limits, generic errors, email verification (`sbv_`, 24 h) and reset (`sbr_`, 1 h) tokens stored as SHA-256 only. Email goes over the existing SMTP sender when configured; otherwise admins hand over links, and the app never says it emailed anyone when it can't. `PASSWORD_SIGNIN=off` turns passwords off for SSO-only servers.
3. **`ACCOUNT_SIGNUP` says who may create an account:** `off` (default, today's behaviour: admins invite), `approval` (anyone; pending until an admin approves), `domains` (verified emails at `ACCOUNT_SIGNUP_DOMAINS`), `open` (any verified email, warned about at every start). New accounts take `ACCOUNT_SIGNUP_ROLE`, `member` by default, never `admin`. A pending account can't sign in and takes a seat only once approved.
4. **SSO providers turn on from their credentials.** Without `SSO_PROVIDERS`, each of `entra`, `google`, `github` and `apple` is on exactly when all of its settings are present (client id and secret; for Apple the Services ID, Team ID, Key ID and `.p8` key). `SSO_PUBLIC_URL` falls back to `PUBLIC_URL`. A partial setup logs what's missing and stays off instead of stopping botd. With `SSO_PROVIDERS` set, it rules as before. The app shows only enabled providers.
5. **Sign-up through SSO** follows `ACCOUNT_SIGNUP` for providers without `JIT_ROLE`; a provider with `JIT_ROLE` keeps today's just-in-time rules and allow-lists. Microsoft's tenant may then be `common` or `consumers` (work, school and personal accounts), with the issuer checked against each token's own `tid`. Entra emails count as verified only with `xms_edov`.
6. **Linking, never merging.** A provider whose verified email is already an account's gets "sign in the usual way, then link it in Settings". Linking needs a session that signed in within 10 minutes and a one-time ticket; the last sign-in method can't be removed.
7. **Sessions stay server-side and sliding** (ADR 0012); no refresh tokens. The app keeps one session per server in the keychain; the web build keeps its own server's session in the HttpOnly cookie.
8. **The app holds several servers.** A local list (name, URL, last email; no secrets) with one default and one current server, per-server tokens in SecureStore, a switcher with health (OK, signed out, can't reach, update needed, waiting for approval), and migration of today's single saved server into the list. Servers don't trust each other; there is no cross-server account. On web, another server opens on its own origin, so a page never holds another server's token.
9. **Two kinds of keys, kept apart.** Provider keys are today's personal secrets (sealed, write-only), gaining a label, the last four characters and rotate. API keys are new: `sbk_` keys for scripts and `botctl`, shown once, stored as SHA-256 with the last four, with label, expiry, optional read-only scope, rotate with a grace period, revoke, and no power over keys, passwords or sign-in methods.
10. **Settings in sections:** Account, Sign-in methods, Servers & keys, Devices, Security, Notifications, Appearance, Data and privacy, and Server for admins (provider status with redirect URIs, a hide switch per provider, the sign-up policy and pending accounts). Secrets are never entered in the UI's admin screens; they stay in `.env` or `botctl secret set`.

## Alternatives considered

- **Keep codes first and explain them better.** Cheaper, but the owner's point stands: people expect an account, and codes have no recovery when lost.
- **A central SuperBot identity service across servers.** Would give one login for every server, but every self-hosted server would trust a third party for who its people are, and air-gapped installs couldn't use it. The app remembering servers gives most of the benefit with none of that trust.
- **Merging accounts by verified email.** Convenient, and many consumer apps do it. Rejected as in ADR 0014: an email claim, especially Entra's, isn't proof of owning the account, and a merge is an account takeover when it's wrong.
- **Refresh tokens beside short access tokens.** Adds a second long-lived secret in the same keychain without a server-side benefit: sessions are already revocable server-side on every request.
- **bcrypt or PBKDF2 for passwords.** Both are fine; Argon2id is RFC 9106's and OWASP's first choice, memory-hard, and a small pure-Rust crate.
- **Open sign-up by default.** Every account gets Bots with a real computer; the default has to be the admin's choice. `approval` is recommended for team servers.

## Consequences

- New settings: `ACCOUNT_SIGNUP`, `ACCOUNT_SIGNUP_ROLE`, `ACCOUNT_SIGNUP_DOMAINS`, `PASSWORD_SIGNIN`, `API_KEY_MAX_DAYS`. Without them, a server behaves as today, except the sign-in screen's layout.
- New public endpoints (`/api/auth/options`, sign-up, verify, forgot, reset) join the auth review's route list, rate-limited and enumeration-safe.
- `secrets::redact` learns the `sbk_`, `sbr_`, `sbv_` and `sbi_` prefixes.
- The SOC 2 readiness checklist's CC6.2 row covers `ACCOUNT_SIGNUP`; `open` and `domains` show in the onboarding check and the configuration baseline.
- Work is split into the slices listed at the end of the design document.
