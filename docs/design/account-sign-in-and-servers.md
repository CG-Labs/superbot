# Account sign-in, servers and keys

Status: accepted design, 9 Dec 2026. Decision record: [ADR 0353](../adr/0353-account-first-sign-in-and-several-servers.md). Implementation is tracked as slices at the end of this document.

## Why

The product owner, after using the dogfood server, said:

> The login still confuses me. We need to have a user account login generally, not the device code, straight off. The user needs to be able to first login. The user might have more than one Hermes server. They might need to put in quite a few of these keys. We need to think long, hard and deep about the user interface, the settings, all of that features. Use SSO for the likes of Microsoft, Google, Apple, GitHub.

What a new person meets today, on the app or at `/app/`:

1. A card titled "Connect to your self-hosted server" with a **Server URL** field first.
2. SSO buttons, but only after a valid URL is typed, and only for providers in `SSO_PROVIDERS`.
3. A field called **Sign-in code or password**, with the placeholder `sbc_… or AUTH_PASSWORD`.
4. The hint "Ask an admin for a one-time sign-in code. The owner can use the server password."

So the first thing anyone has to understand is infrastructure (a URL) and a credential they don't have (a one-time code an admin made, which the owner calls "the device code"). There is no account they own: nobody has a password of their own, only the owner's shared break-glass password. SSO works, but only for people an admin linked first, so for a newcomer it usually ends in "Your account isn't set up on this server yet". And the app holds exactly one server: someone with a work server and a personal one signs out and pastes another code each time they switch. Each server also has its own personal secrets (the model API keys their Bots use), so "quite a few of these keys" is real.

"Hermes server" in the feedback means a SuperBot server (botd), whose Bots mostly run on Hermes Agent. This document says **server**.

## Principles

1. **An account first, infrastructure second.** The first screen is "Sign in" or "Create account", with Microsoft, Google, Apple and GitHub on top. The server is a quiet line under the title, prefilled when the app was opened from the server itself.
2. **One person, one account per server, many ways in.** An account has an email, an optional password, and any number of linked sign-in methods. Each sign-in method still names exactly one account.
3. **Never merge accounts by email alone.** An email claim proves what a provider says, not who owns the SuperBot account. Linking a second method is something the signed-in owner of the account does (ADR 0014 stays true).
4. **Who may get an account is the server admin's decision, and the default doesn't change.** A new `ACCOUNT_SIGNUP` setting says whether people may create accounts, and whether an admin approves them first. Existing servers stay invite-only.
5. **Off until configured.** A provider shows only when its credentials are set. A server with no SMTP still works; email steps fall back to links an admin hands over.
6. **Codes are for devices, not people.** The one-time code survives as "Link a device or the CLI", one level down.
7. **Secrets are shown once, stored sealed, never logged.** Applies to passwords, reset links, API keys, provider keys and session tokens alike.
8. **On the design system.** Every screen uses the tokens and the shared kit (ADR 0335, 0336, 0337), with the empty, loading and error states of ADR 0339 and 0345.

## Terms

| Term | Meaning |
|------|---------|
| Server | One SuperBot install (botd), at one URL, like `https://bot.example.com`. |
| Account | A user row on one server: email, name, role, status. |
| Sign-in method | A password, or a linked SSO identity (provider + subject). |
| Session | A server-side sign-in (`sbs_` token or `__Host-` cookie), as today (ADR 0012). |
| Device code | The one-time `sbc_` code an admin makes, kept for linking a device or `botctl`. |
| API key | A long-lived `sbk_` key the account owner makes for scripts and the CLI. |
| Provider key | A secret the person's Bots use, such as `OPENROUTER_API_KEY`: today's personal secrets (ADR 0044). |

## First run

### What the app shows

```
┌──────────────────────────────────────────┐
│              (SuperBot mark)             │
│            Sign in to SuperBot           │
│     bot.example.com  ·  Change server     │
│                                          │
│  [  Continue with Microsoft           ]  │
│  [  Continue with Google              ]  │
│  [  Continue with GitHub              ]  │
│  [ ■ Sign in with Apple               ]  │  (black on light, white on dark)
│  ──────────────── or ────────────────    │
│  Email     [ ada@example.com         ]   │
│  Password  [ ••••••••••          👁  ]   │
│                        Forgot password?  │
│  [            Sign in                 ]  │  (the one accent pill)
│                                          │
│  New here?  Create an account            │  (only when ACCOUNT_SIGNUP allows)
│  Link a device with a code               │  (text button, secondary)
└──────────────────────────────────────────┘
```

- **The server line.** On the web build served by a server, it is that server's host and can't be wrong, so it is text with "Change server". In the native and desktop apps the first run has no server yet, so the card starts with one step before it: "Where is your SuperBot?" with one URL field, a "Continue" button, and the hint "The address your admin gave you, like bot.example.com". Typing `bot.example.com` is enough: `https://` is added, and the app checks `GET /api/auth/options` before moving on, so a wrong address is caught on that step with "Can't find a SuperBot server at bot.example.com" instead of on the password.
- **Provider buttons** come from `GET /api/auth/options`, in a fixed order: Microsoft, Google, GitHub, Apple, then other OIDC and SAML providers. A provider without credentials isn't in the list, so no button. With no providers, the divider goes too.
- **Create an account** shows only when the server's `ACCOUNT_SIGNUP` isn't `off`.
- **Link a device with a code** opens the old code field on its own small screen, explained: "An admin can make a one-time code to sign in a device or the CLI. Codes start with sbc_." The owner's break-glass password is accepted there too, under "Owner recovery".

### Create an account

```
┌──────────────────────────────────────────┐
│           Create your account            │
│            on bot.example.com             │
│  [  Continue with Microsoft           ]  │
│  ...                                     │
│  ──────────────── or ────────────────    │
│  Name      [                         ]   │
│  Email     [                         ]   │
│  Password  [                     👁  ]   │
│            At least 12 characters.       │
│  [          Create account            ]  │
│  Already have an account?  Sign in       │
└──────────────────────────────────────────┘
```

After it, one of three screens, by the server's `ACCOUNT_SIGNUP`:

- **`open` or `domains`, with email:** "Check your inbox. We sent a link to ada@example.com." with "Resend" (rate-limited) and "Use a different email". The account works for sign-in only once verified.
- **`approval`:** "Thanks, Ada. An admin will review your account. We'll email you when it's ready." Admins get a notice (email if SMTP, and the Requests count in the admin area).
- **Without SMTP, `open`:** verification can't be sent, so the account is made pending as with `approval` and the screen says an admin will turn it on. A server never claims to email someone when it can't.

### Forgot password

"Forgot password?" asks for the email and always answers "If an account uses that email, we sent a reset link", whether or not it exists. The link opens `/app/reset#token=…` (or `superbot://reset?token=…` in the native app), which asks for a new password twice and signs in. Without SMTP the screen says "Ask an admin for a reset link", and admins make one in Users (`POST /api/users/{key}/password-reset`), shown once, like codes today.

### Invited people

An admin invites by email (Users → Invite). With SMTP the person gets "Ada invited you to SuperBot" with a link that opens **Set up your account**: name and password prefilled with the invited email, or any provider button. Without SMTP the admin copies the same link. The link carries a one-time `sbi_` token, not a device code. The existing invite link with `#code=` keeps working: it signs in with the code and then offers "Set a password so you can sign in next time".

## Accounts and passwords

- **Hashing.** Argon2id (RFC 9106's second recommended option: m = 64 MiB, t = 3, p = 1), with a random 16-byte salt, stored as a PHC string so parameters can rise later; a hash with older parameters is redone on the next good sign-in. Hashing runs on a blocking thread, and sign-in attempts are rate-limited per IP (the existing limiter) and per account (10 failures per 15 minutes, then a wait, never a lock-out an attacker can cause forever).
- **Rules.** 12 to 256 characters; no composition rules (NIST 800-63B). Refused when it's the email, the name, or in a short built-in list of the most common passwords. The app shows a strength line but the server decides.
- **No user enumeration.** Sign-in failure is always "Wrong email or password". Sign-up with a taken email answers like success and emails the owner "Someone tried to sign up with your email" (or nothing without SMTP).
- **Email verification.** A `sbv_` token, 24 hours, one use, sent to the address. Changing your email sends a new one to the new address and a notice to the old one; the change takes effect only once verified.
- **Reset.** A `sbr_` token, 1 hour, one use. Using it ends every session of the account and audits `user.password_reset`. Two-factor still applies after a reset.
- **Two-factor** (ADR 0094) applies to passwords exactly as it does to codes today: a person with TOTP on gets the second step, and `MFA_REQUIRED` covers password sign-ins.
- **Tokens at rest.** Every token (`sbv_`, `sbr_`, `sbi_`, `sbk_`) is 256 random bits, stored only as its SHA-256, compared in constant time.
- **Audit.** `user.signed_up`, `user.email_verified`, `user.password_set`, `user.password_changed`, `user.password_reset_requested`, `user.password_reset`, `auth.login` with `method: "password"`. Never the password, the token, or the hash.

### Sign-up policy (`ACCOUNT_SIGNUP`)

| Value | Who can create an account | New account |
|-------|---------------------------|-------------|
| `off` (default) | Nobody: admins invite people. The "Create account" link is hidden. | n/a |
| `approval` | Anyone, with a password or any enabled provider. | `pending` until an admin approves it. |
| `domains` | People with a verified email at `ACCOUNT_SIGNUP_DOMAINS`. | Active with `ACCOUNT_SIGNUP_ROLE` once the email is verified. |
| `open` | Anyone with a verified email. | Active with `ACCOUNT_SIGNUP_ROLE` once the email is verified. |

- `ACCOUNT_SIGNUP_ROLE` is `member` by default; `admin` is refused.
- `ACCOUNT_SIGNUP=open` logs a warning at every start and in the onboarding check, because every account gets Bots with a real computer. The recommended setting for a team server, and for our own team server, is `approval`.
- `ACCOUNT_SIGNUP_DOMAINS` is checked on the verified email, as SSO's `ALLOWED_DOMAINS` are.
- A `pending` account can't sign in. It sees "Your account is waiting for an admin" and nothing else. Seats (licences) are taken on approval, not on sign-up.
- The existing get-started request form on the landing page (`SIGNUPS`, ADR 0022) stays for servers with `ACCOUNT_SIGNUP=off`: it asks; it doesn't create anything. The two names differ on purpose: `SIGNUPS` is the form, `ACCOUNT_SIGNUP` is accounts.

This amends ADR 0103: just-in-time SSO accounts without a provider allow-list are allowed when `ACCOUNT_SIGNUP` is `approval` (an admin authorises each account before it can do anything) or `open`/`domains` (the operator chose it, and it is logged). With `ACCOUNT_SIGNUP=off`, every rule of ADR 0103 stays.

## Single sign-on

### Providers turn on when their credentials are set

Today a provider is on only when it is listed in `SSO_PROVIDERS`. That stays, and wins when set. When `SSO_PROVIDERS` isn't set, botd turns on each of the four built-in providers whose credentials are all present:

| Provider | On when these are set |
|----------|----------------------|
| Microsoft (`entra`) | `SSO_ENTRA_CLIENT_ID` and a client secret (`SSO_ENTRA_CLIENT_SECRET`, `_FILE`, or `botctl secret set`) |
| Google (`google`) | `SSO_GOOGLE_CLIENT_ID` and `SSO_GOOGLE_CLIENT_SECRET` |
| GitHub (`github`) | `SSO_GITHUB_CLIENT_ID` and `SSO_GITHUB_CLIENT_SECRET` |
| Apple (`apple`) | `SSO_APPLE_CLIENT_ID`, `SSO_APPLE_TEAM_ID`, `SSO_APPLE_KEY_ID` and `SSO_APPLE_PRIVATE_KEY` |

`SSO_PUBLIC_URL` defaults to `PUBLIC_URL` (which billing already reads) when unset. A provider with only some of its settings logs which one is missing and stays off; it doesn't stop botd, so half-done setup on the dogfood server never takes it down. `GET /api/auth/options` and `GET /api/auth/sso` list only providers that are on, so the app hides the rest.

### Microsoft: work, school and personal accounts

`SSO_ENTRA_TENANT` becomes optional and defaults to:

- `common` (work, school and personal Microsoft accounts) when `ACCOUNT_SIGNUP` isn't `off`;
- required, as today, when `ACCOUNT_SIGNUP=off`, unless `SSO_ENTRA_ALLOWED_TENANTS` is set.

With `common` or `consumers`, botd accepts any tenant's issuer (`https://login.microsoftonline.com/{tid}/v2.0`, checked against the token's own `tid`, as the multi-tenant guidance asks), and personal accounts come with the consumer tenant id `9188040d-6c67-4c5b-b112-36a304b66dad`. An identity is `(issuer, oid)`, so the same person in two tenants is two identities. The `email` claim from Entra is not verified for work accounts, so Microsoft emails are never trusted for `domains` sign-up or for the "email already used" hint unless the token carries `xms_edov: true` (the optional "email domain owner verified" claim, which the app registration asks for).

### Google, GitHub, Apple

As today (docs/sso/), with sign-up allowed by `ACCOUNT_SIGNUP` instead of only by each provider's `JIT_ROLE` and allow-list:

- Google: `email_verified` must be true. `SSO_GOOGLE_HOSTED_DOMAINS` still limits to Workspace domains when set.
- GitHub: the primary verified email from `/user/emails`. `SSO_GITHUB_ALLOWED_ORGS` still limits when set.
- Apple: the web flow with `response_mode=form_post` (already built), `email_verified` true; the name comes only on the first sign-in, in the form post, and is kept then. Hide My Email addresses are valid for sign-in and sign-up but never match `ACCOUNT_SIGNUP_DOMAINS`. In the iOS app, Sign in with Apple goes through the same web flow in the system browser (ASWebAuthenticationSession); a native `expo-apple-authentication` button is a later slice that needs the App ID's capability and posts Apple's identity token to `POST /api/auth/sso/apple/native`.

### The app's flow (web and Expo)

Unchanged in its safety, and already built (ADR 0014, 0018): the app opens `GET /api/auth/sso/{id}/start?redirect=…&challenge=…` in the system browser with a PKCE S256 challenge; botd runs the provider's code flow with its own PKCE, state and nonce; the callback sends a one-time code to the app's redirect (`superbot://auth` natively, `/app/auth` on web, both in `SSO_APP_REDIRECTS`); the app trades the code and its verifier at `POST /api/auth/login {sso, verifier}` for a session. Expo uses `expo-web-browser`'s `openAuthSessionAsync`, which is the AuthSession primitive, with the deep link from `expo-linking`. On web served by the server, the session is the HttpOnly cookie, and the token never touches script.

New: the callback can end in more ways, each a plain page in the app:

- `sso_signup_pending`: the account was made and waits for an admin.
- `sso_not_linked` (as before, so older apps understand it): nobody has linked this identity and `ACCOUNT_SIGNUP=off`. "Your account isn't set up on this server yet. Ask an admin to invite you."
- `sso_wrong_account`: `ACCOUNT_SIGNUP=domains` and the provider gave no verified email at those domains.
- `sso_email_in_use`: the provider's verified email is already an account's email. "There's already an account for ada@example.com. Sign in with your password or the method you used before, then link Google in Settings → Sign-in methods." Nothing is merged.

### Linking more sign-in methods

Settings → Sign-in methods lists the password (set or not) and every linked identity, with "Link" buttons for enabled providers not yet linked:

1. "Link Google" starts the same flow with `?link=<one-time link ticket>`. The ticket comes from `POST /api/me/identities/link`, which needs a session that signed in within the last 10 minutes (else the app asks for the password or a provider sign-in again), so a stolen idle session can't attach an attacker's identity.
2. The callback attaches the identity to the ticket's account, unless the identity is someone else's (`sso_identity_taken`).
3. Audited `user.identity_linked` with `self: true`, and emailed to the account's address when SMTP is on.

Unlinking needs another way in left: the last method can't be removed. Admins keep linking from Users as today.

### Sessions and refresh

Sessions stay server-side and sliding (ADR 0012): every request moves the idle timer (`SESSION_IDLE_TIMEOUT`, 7 days), up to `SESSION_MAX_AGE` (30 days). There is no separate refresh token: a long-lived refresh token in the keychain would be the same secret with more steps. The app keeps the session token in the keychain (Expo SecureStore) per server; web uses the cookie. When a session ends (401), the app goes to that server's sign-in with the email filled in, keeps the other servers signed in, and says "Your session on bot.example.com ended. Sign in again." Settings → Devices lists sessions with their device label, place and last use, and ends any of them.

### Admin controls

Console and app, admin only, Settings → Sign-in (server):

- Each built-in provider: on (credentials found) or off, with which setting is missing, and the exact redirect URI to register. Credentials stay in `.env` or `botctl secret set`; the screen never takes a secret, so a stolen admin session can't swap a provider's client secret.
- A switch per enabled provider, "Show on the sign-in screen" (`sso.<id>.hidden` in settings), for turning one off quickly without editing `.env`.
- Sign-up: shows `ACCOUNT_SIGNUP`, `ACCOUNT_SIGNUP_ROLE` and `ACCOUNT_SIGNUP_DOMAINS` and how to change them; lists pending accounts with Approve and Reject (Users → Pending).
- Password sign-in: on unless `PASSWORD_SIGNIN=off` (for SSO-only organisations). With it off, password fields hide, existing passwords stay but can't be used, and resets are refused.

## Several servers in the app

One person may have a work server, a personal one and a test one. The app holds a list; each server has its own account and session. There is no cross-server account: servers are self-hosted and don't trust each other, so linking them would mean one server vouching for people on another. The app is the thing that remembers them.

### Model

```ts
interface SavedServer {
  id: string;            // random, local
  url: string;           // normalised https URL
  name: string;          // "Work", defaults to the host
  email?: string;        // last account email, to prefill sign-in
  addedAt: number;
  lastUsedAt?: number;
}
// Stored: the list (no secrets) under superbot.servers, the default id under
// superbot.defaultServer; each session token under superbot.token.<id> in the
// keychain (SecureStore) on phones and desktop, and never in localStorage on web.
```

- The current single-server keys (`superbot.server`, `superbot.token`) are moved into the list as the first, default server on first start of the new version, so nobody is signed out by the upgrade.
- On web served by a server, that server is always in the list and current. Others may be added, but switching to one opens that server's own `/app/` in the tab, on its own origin with its own HttpOnly cookie. A page never holds another server's token, so a server that is compromised can't take sessions for the others.
- One server is the **default**: the app opens on it. The **current** server is the one on screen.

### Switching

The sidebar's top shows the current server's name and a health dot. Tapping it opens the server switcher:

```
┌─ Servers ───────────────────────────┐
│ ● Work            bot.example.com  ✓ │  current, default
│ ● Personal        bots.ada.dev      │
│ ○ Test            10.0.0.5:3000  !  │  can't reach
│ ─────────────────────────────────── │
│ + Add a server                      │
│ Manage servers…                     │
└─────────────────────────────────────┘
```

Switching closes the event stream of the old server and opens the new one's. In the native and desktop apps, unread counts and approvals for other servers are fetched in the background every few minutes and shown as a dot by the server's name. The web page can't sign requests to other servers (it holds no token for them, and their cookies are `SameSite=Strict`), so on web other servers show only whether they answer `/healthz`; their status and counts show once you switch to them. Push notifications carry the server's URL, so tapping one opens the right server.

### Health

Each server's status is `GET /healthz` (no auth) plus the session's `GET /api/me` (native and desktop; on web only for the page's own server): **OK**, **Signed out** (401), **Can't reach** (network), **Update needed** (the server is older than the app needs: no `/api/auth/options`), **Waiting for approval** (pending account). Shown as a dot with words for screen readers, never colour alone.

### Manage servers (Settings → Servers & keys)

A list of servers, each with name, URL, account email, status, "Default" tag. Per server: Rename, Make default, Sign out, Remove (signs out and forgets it; asks first). "Add a server" goes to the URL step and then that server's sign-in. Removing the current server switches to the default; removing the last one goes to first run.

## Keys

"Quite a few of these keys" means two different things, and the UI keeps them apart:

### Provider keys (what your Bots use)

These are today's personal secrets (ADR 0044): environment variables such as `OPENROUTER_API_KEY` or `ANTHROPIC_API_KEY` that your Bots get. Already sealed at rest with the server's key, write-only (never sent back), and redacted from logs and audit. This design adds:

- **A label** ("Personal OpenRouter", shown above the variable name) and **the last four characters**, kept when saved, so a list of eight keys can be told apart without revealing any.
- **Rotate**: paste a new value over the old one, audited `secret.rotated`, the label kept.
- **Known names**: a picker of common providers (OpenRouter, Anthropic, OpenAI, Google AI, xAI, Groq, Mistral) that fills in the variable name, and a "Custom" option.
- **Test** (later slice): for known providers, a harmless call (listing models) from the server, reporting "Works" or the provider's error, never the key.

### API keys (what scripts and the CLI use)

New: long-lived keys that act as the account on that server, for `botctl`, scripts and other tools, so nobody needs a device code for them.

- **Create**: a label ("Laptop CLI"), an expiry (30, 90 or 365 days, or none for admins only when `API_KEY_MAX_DAYS` allows), and optional read-only. The key (`sbk_` + 256 bits) is shown **once** with Copy and "I've saved it"; only its SHA-256 and its last four characters are kept.
- **List**: label, last four, created, last used (time and IP region), expiry, scope.
- **Rotate**: makes a new key with the same label and scope, shows it once, and ends the old one after a grace period the person picks (now, 1 hour, 24 hours).
- **Revoke**: ends it now.
- **Limits**: at most 20 per account; each request with one is audited with the key's id (never the key), and the key carries no more than its owner's permissions, now.
- A key can't create or rotate keys, change the password, or link sign-in methods: those need a session.

## Settings

The settings screen becomes one list in sections. On wide windows the list is a pane beside the selected section (ADR 0337).

| Section | What's in it |
|---------|--------------|
| **Account** | Name, email (verified or not, with Resend), avatar initials, role on this server, Sign out, Delete my account (when the server allows; otherwise "Ask an admin"). |
| **Sign-in methods** | Password (Set, Change), linked providers with Link and Unlink, last used for each, then your API keys (Create, Rotate, Revoke). |
| **Servers & keys** | The servers list (above); for the current server, its Provider keys. |
| **Devices** | This server's sessions: this device first, then the rest with label, last seen, place, "Sign out" each and "Sign out everywhere else". Plus "Link a device with a code" for admins making codes for a CLI. |
| **Security** | Two-factor authentication (ADR 0094), recovery codes, app lock (ADR 0078), recent sign-ins (from the audit log). |
| **Notifications** | Push (ADR 0080), as today. |
| **Appearance** | System, Light or Dark; text size follows the device. |
| **Data and privacy** | Residency (ADR 0168) and what's shown today. |
| **Server (admins)** | Sign-in providers and sign-up policy (Admin controls above), and links to Users, Roles, Audit. |

### Empty and error states

- No provider keys: "Your Bots use your server's models. Add a key to use your own account at OpenRouter, Anthropic and others." with "Add a key".
- No API keys: "Use an API key to sign in botctl or a script without a code." with "Create an API key".
- One server: the switcher still shows, with "+ Add a server", so the feature is findable.
- Server can't be reached: the server's row shows "Can't reach bot.example.com. Check your connection, or that the server is running." with Try again; other servers keep working.
- Signed out of a server: its row shows "Signed out" with "Sign in".
- Every list loads with a skeleton and says what failed with Try again (ADR 0345).

## Journeys

### Brand-new person, team server with `ACCOUNT_SIGNUP=approval`

1. Ada opens `https://bot.example.com/app/`. She sees "Sign in to SuperBot · bot.example.com", Microsoft and Google buttons (the server has those two set up), and email and password.
2. She taps "Create an account", then "Continue with Google". Google returns her verified email.
3. botd makes a pending account linked to her Google identity, audits `user.signed_up`, and tells admins.
4. The app shows "An admin will review your account." An admin taps Approve in Users → Pending; Ada gets an email (with SMTP) and signs in with Google: home, with her main Bot.

### Returning person

Opens the app: the default server's session is still good, so it goes straight to home. After 7 idle days it shows that server's sign-in with her email filled in; Google is one tap.

### Someone with three servers

1. Signed in to Work. Sidebar → server name → "+ Add a server" → `bots.ada.dev` → "Sign in with GitHub" → back, now on Personal.
2. Adds Test the same way, with a password.
3. In Settings → Servers & keys, renames them, makes Work the default, and adds an OpenRouter key to Personal (Provider keys) and an API key for her laptop's `botctl` on Test.
4. A push from Work arrives while she's on Personal: tapping it switches to Work and opens the approval.

### Admin, on the first day of the new version

1. The owner signs in as before (break-glass password, under "Link a device with a code → Owner recovery", or an existing session that survives the upgrade).
2. The app shows a one-time card: "Give your owner account an email and password, so you won't need the server password." Saving it sends a verification link (SMTP) or verifies at once when they type the password twice (no SMTP: they're the owner and the server can't check anyway; audited as `verifiedBy: "owner"`).
3. In Settings → Server → Sign-in, they see Microsoft, Google, GitHub and Apple as "Off: set SSO_GOOGLE_CLIENT_ID and SSO_GOOGLE_CLIENT_SECRET", each with the redirect URI to copy.
4. They set `ACCOUNT_SIGNUP=approval` in `.env` and restart; "Create an account" appears for everyone.

## Migration

- **The owner (`operator`).** Keeps its id, role and sessions. `AUTH_PASSWORD` keeps working as break-glass (unless `AUTH_BREAK_GLASS=off`), now only in Owner recovery. The owner sets an email and password with the first-day card or `botctl user password operator`.
- **Just-in-time SSO sign-up.** A provider with `JIT_ROLE` keeps making accounts on first sign-in under its allow-list (tenant, Workspace domains, GitHub orgs), whatever `ACCOUNT_SIGNUP` says. `ACCOUNT_SIGNUP` only decides for providers without `JIT_ROLE`, so servers that onboard people that way keep doing so.
- **People who sign in with codes or SSO.** Nothing changes; they may add a password from Settings → Sign-in methods (with a recent sign-in).
- **Existing sessions and paired devices** stay valid: same tokens, same table. The app moves the saved token into the server list without asking the server anything.
- **`botctl`** already signs in with a code (`botctl login`); it also accepts an API key (`SUPERBOT_API_KEY` or `botctl login --key`).
- **Invite links** with `#code=` keep working and offer to set a password after.
- **Settings.** `ACCOUNT_SIGNUP` defaults to `off`, `PASSWORD_SIGNIN` to `on`. Without new settings, a server behaves as today, except that the sign-in screen leads with email and password (which only invited people or the owner have) and the code field moves one tap down.

## Security notes

- Threats covered: credential stuffing (rate limits per IP and per account, generic errors, Argon2id), account takeover by email (no merges; linking needs a fresh session), stolen idle session adding a method (fresh sign-in), token theft from logs (tokens never logged; `secrets::redact` knows the new prefixes `sbk_`, `sbr_`, `sbv_`, `sbi_`), open redirects (only `SSO_APP_REDIRECTS`), CSRF (same-origin checks on cookie writes, as today), enumeration (same answers for known and unknown emails), mass sign-up (`ACCOUNT_SIGNUP=approval`, per-IP sign-up limit of 5 per hour, Turnstile when configured, the pending cap of 1000 from ADR 0022).
- Passwords never reach Bots, harnesses or the audit log; Argon2id runs in botd only.
- SOC 2 CC6.2: with `ACCOUNT_SIGNUP=off` or `approval`, every account is authorised by an admin before access; with `open` or `domains`, the operator's choice is in the onboarding check and the evidence bundle's configuration baseline.

## Owner setup: credentials to create

Nothing here has been created; these are the steps for whoever owns each account. `bot.example.com` below is a placeholder: replace it with your server's own host in every redirect URI you register with a provider and in `SSO_PUBLIC_URL`. Put values in the server's `.env`, and secrets with `botctl secret set NAME < file` (never in Git).

### Microsoft (Entra ID app registration)

1. [Entra admin center](https://entra.microsoft.com) → App registrations → New registration. Name `SuperBot`. Supported account types: **Accounts in any organizational directory and personal Microsoft accounts** (multi-tenant and personal).
2. Redirect URI, platform **Web**: `https://bot.example.com/api/auth/sso/entra/callback`.
3. Certificates & secrets → New client secret. Copy its **Value**.
4. Token configuration → Add optional claim → ID → `email` and `xms_edov`. API permissions: `openid`, `profile`, `email` (Microsoft Graph, delegated; no admin consent needed).
5. Set:

```bash
SSO_ENTRA_CLIENT_ID=<application (client) id>
SSO_ENTRA_TENANT=common             # or leave unset when ACCOUNT_SIGNUP is not off
botctl secret set SSO_ENTRA_CLIENT_SECRET < entra-secret.txt
```

### Google (OAuth client)

1. [Google Cloud console](https://console.cloud.google.com) → Google Auth Platform. Branding: `SuperBot`, support email, authorised domain `example.com`. Audience: **External**, then Publish (in Testing, only listed test users can sign in). Data access: `openid`, `email`, `profile`.
2. Clients → Create client → **Web application**. Authorised redirect URI: `https://bot.example.com/api/auth/sso/google/callback`.
3. Set:

```bash
SSO_GOOGLE_CLIENT_ID=<id>.apps.googleusercontent.com
botctl secret set SSO_GOOGLE_CLIENT_SECRET < google-secret.txt
```

### Apple (Sign in with Apple, web)

Needs a paid Apple Developer account.

1. Certificates, Identifiers & Profiles → Identifiers → **App ID** (e.g. `com.example.superbot`) with Sign in with Apple on. (The iOS app's own bundle id works.)
2. Identifiers → **Services ID**, e.g. `com.example.superbot.web`. Configure Sign in with Apple: primary App ID from step 1, domain `bot.example.com`, return URL `https://bot.example.com/api/auth/sso/apple/callback`.
3. Keys → new key with **Sign in with Apple**, same primary App ID. Download `AuthKey_<KEYID>.p8` (only once). Note the Key ID and your Team ID.
4. Set:

```bash
SSO_APPLE_CLIENT_ID=com.example.superbot.web   # the Services ID
SSO_APPLE_TEAM_ID=<team id>
SSO_APPLE_KEY_ID=<key id>
botctl secret set SSO_APPLE_PRIVATE_KEY < AuthKey_<KEYID>.p8
```

### GitHub (OAuth app)

1. GitHub → Settings → Developer settings → **OAuth Apps** → New OAuth App (under the CG-Labs organisation if it should show that name). Homepage `https://bot.example.com`. Authorization callback URL: `https://bot.example.com/api/auth/sso/github/callback`.
2. Generate a client secret.
3. Set:

```bash
SSO_GITHUB_CLIENT_ID=<client id>
botctl secret set SSO_GITHUB_CLIENT_SECRET < github-secret.txt
```

### Shared settings for a team server

```bash
SSO_PUBLIC_URL=https://bot.example.com          # or rely on PUBLIC_URL
SSO_APP_REDIRECTS=superbot://auth,https://bot.example.com/app/auth
ACCOUNT_SIGNUP=approval
# Email for verification, reset and invites (optional but recommended):
SMTP_HOST=<smtp-host>
SMTP_TLS=starttls                              # or tls (port 465)
SMTP_USERNAME=<smtp-user>
SMTP_FROM=SuperBot <no-reply@<your-domain>>
# and the password as a secret: botctl secret set SMTP_PASSWORD
```

Leave `SSO_PROVIDERS` unset to have each provider turn on as soon as its credentials are in place.

## Implementation slices

Each slice is one pull request with tests, a CHANGELOG entry and docs.

- [x] **1. Design** (this document and ADR 0353).
- [x] **2. Password accounts (server).** Argon2id, `POST /api/auth/login {email, password}`, `POST /api/auth/signup` under `ACCOUNT_SIGNUP`, pending accounts and approval, email verification and reset tokens over SMTP with the no-SMTP fallbacks, `GET /api/auth/options`, `PUT /api/me/password`, owner migration, `botctl user password`, audit events.
- [x] **3. Providers by credentials (server).** Turn on built-in providers when their credentials are set and `SSO_PROVIDERS` isn't; `SSO_PUBLIC_URL` from `PUBLIC_URL`; partial setups log and stay off; options list only enabled providers; admin view of provider status and redirect URIs.
- [x] **4. Sign-up and linking with SSO (server).** Sign-up through providers under `ACCOUNT_SIGNUP`, Entra `common`/`consumers`, the three new callback outcomes, self-service linking with a fresh-session ticket, unlinking with a method left.
- [x] **5. Account-first sign-in (app).** The server step, sign in, create account, forgot and reset, verify, pending, "Link a device with a code" and Owner recovery, deep links for reset and verify.
- [x] **6. Several servers (app).** The server list and migration of saved credentials, switcher with health, Settings → Servers & keys list, per-server sessions, push routing by server.
- [x] **7. API keys (server and app).** `sbk_` keys: create, reveal once, list, rotate with grace, revoke, audit, `botctl login --key`.
- [x] **8. Settings sections (app).** Account, Sign-in methods, Devices, Security, Appearance; labels, last four and rotate for provider keys.
  - Built: `SettingsView` lists Account (`GET /api/auth/me`), Sign-in methods (`PUT /api/me/password`, `/api/me/identities`, linking through `src/sso.ts` with the ticket, then API keys from slice 7, which hide on a server without them), Devices (`GET /api/me/sessions`, `DELETE /api/me/sessions/{id}`, new in this slice), Security (two-factor authentication, then App lock), Notifications, Data and privacy, and Appearance (follows the device).
  - Left: provider key labels, last four and rotate; a System, Light or Dark choice; email Resend and Delete my account; the wide-window pane.
- [x] **9. Admin sign-in controls (app and console).** Provider status, hide switch, sign-up policy, pending approvals.
- [ ] **10. Native Sign in with Apple (iOS)** and provider key tests, after the store release.
