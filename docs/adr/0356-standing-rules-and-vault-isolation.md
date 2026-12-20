# 0356: Standing Rules and personal Vault isolation

## Status

Accepted (20 Dec 2026). Part of the [iPhone and desktop-first product plan](../product-plan.md), locked by the product owner, David Kennedy, on 20 Dec 2026. Q2 of [Round 1](../product-decisions.md#round-1) settles Approval by default with opt-in Standing Rules; Q19 of [Round 2](../product-decisions.md#round-2) settles the three eligible classes; Q22 and Q26 of [Round 3](../product-decisions.md#round-3) settle rule authoring and the payment mandate. The enforcement design and the meaning of total limits below are engineering's, accepted with the plan. Builds on [ADR 0007](0007-approvals.md) and [ADR 0051](0051-approve-once-per-run.md), and on the Q8 decision rule in [ADR 0354](0354-shared-client-protocol-one-brain-window-clients.md). Terms are defined in the [glossary](../GLOSSARY.md).

## Context

The tool checks in [`server/src/approvals.rs`](../../server/src/approvals.rs) and the run grants of ADR 0051 cannot establish the final recipient or charge. The classifier in [`server/src/policy.rs`](../../server/src/policy.rs) explicitly limits its guarantees. Run secrets can reach the harness environment (`run_space_with` in [`server/src/runner.rs`](../../server/src/runner.rs)), and external storage ([`server/src/secrets/vault.rs`](../../server/src/secrets/vault.rs)) alone cannot isolate a personal Vault while it is used.

An earlier review recommended keeping automated spending off for the pilot. Q19 overrides that; the restricted executor, reservations, audit and stop controls from that review are kept. Each integration is qualified on its own. No payment provider is chosen here.

## Decision

### Authority and v1 scope

Evaluation order is deny, then Policy ceiling, then Standing Rule, then ask. The Server decides at the last point able to commit the action. Denials and hard limits always win. The Administrator sets the Policy ceiling and publishes templates; members choose and narrow templates within it, and the Administrator may allow custom internal-action and report rules inside the same ceiling (Q22). An Administrator may narrow or disable each class, require Approval every time, and cap duration, frequency and spend. Raising the Policy ceiling grants nothing. Creating, replacing or renewing a rule needs fresh authentication and the Requester's explicit opt-in to the terms the Server displays. Revocation is immediate.

| Eligible class | Matching conditions |
|---|---|
| Reversible internal action | Pin the operation, resource and parameters, for example one specified label in one connected inbox, with a tested undo. |
| Fixed single-recipient report | Pin one Connector, sender, verified recipient ID and delivery address, template, allowed fields and trusted sources. Freeze each rendered report. Reject groups, extra recipients, hidden copies, and unapproved content or attachments. Require a frequency cap such as once per rolling 24 hours, and deduplicate each scheduled occurrence. |
| Repeat purchase from one merchant | Bind one verified merchant and payee, item, quantity, delivery destination, payment account, currency, and per-order and total limits. Require a separate payment mandate, below. |

Every rule binds Server, team, Requester Account, Bot, Hosted Computer, operation, destination, trigger, constraints, expiry and version, and pins any Routine revision. Shared Bots and child Runs cannot borrow another person's authority. Scheduling, voice, control, remembered commands and run grants create no rule. Existing "remember" allows, allow globs, bypasses and run grants are never imported as Standing Rules, and denials are preserved. Alternate paths through shell, browser, tools or delegated workers that could bypass the executor are blocked.

The full effect is frozen from authenticated sources. At dispatch the Server rechecks rights, Policy ceiling, rule version, expiry, stops and quotas. A miss needs an exact one-time Approval where allowed. Unknown effects and hard violations are blocked. Under Q8 the Server accepts the first valid decision from an unlocked, signed-in device on that Account and closes the card everywhere. Any change invalidates earlier decisions. Consent is never queued offline.

### Vault and purchase execution

1. Card entry happens on the payment provider's private form, outside chat and capture, so only the provider receives the card number and security code. The isolated Vault broker holds a Payment Token. The Bot gets only an opaque, non-redeemable reference and a limited outcome. Tokens, logins and privileged sessions stay out of run secrets, screens, accessibility, clipboard, model input, logs and child jobs.
2. A Purchase Rule acts only together with a separately authorised, revocable Payment Mandate from the Requester for that merchant, token version, purpose, limits and expiry (Q26). Rotation, relinking or withdrawal suspends dependent authority. Logins need separate consent for one origin and purpose, use an isolated filler, and the session is destroyed afterwards. Using a login grants no downstream permission. Where isolation fails, it becomes a private Handoff.
3. The Server verifies the merchant and payee IDs against the payment service and the pinned Connector; a display name or domain is not enough. It verifies a fresh, immutable quote with exact items, delivery, and amount in integer minor units and currency, including tax, shipping, fees and tips. Substitutions, redirects, currency conversion, open totals, subscriptions and adjustable captures are rejected.
4. The Server atomically deduplicates the occurrence, reserves every quota and the spend, and persists the frozen order, execution ID and audit event. Competing workers are serialised across all affected budgets. Just before submission the Server and the Vault gateway revalidate the quote, reservation, live authority and mandate, and consume a single-use authorisation bound to that execution, merchant, amount, currency and expiry. Only the gateway submits the tokenised payment. Missing evidence, unavailable authority or changed terms fail closed.

### Total limits

Purchases need **both a rolling 24-hour total and a lifetime total**, at **both rule and Account scope**, beside the per-order limit. Each Account has one budget currency. The strictest applicable rule, mandate, Account and Administrator limit applies, including any team or linked payment account caps.

- A rule's lifetime starts at first activation and spans its edits, replacements and renewals. An Account's lifetime spans all SuperBot purchases on that Server for that Account, across merchants, Bots, rules and payment methods. Deleting and recreating a rule cannot reset Account usage. One-time purchases also consume the hard Account and Administrator budgets.
- The Spend Ledger counts gross confirmed charges in the preceding 24 hours by charge time, plus **all** outstanding reservations and uncertain charges regardless of age. Lifetime counts all gross charges plus the same holds. A hold is replaced by its charge exactly once. Time is authoritative UTC; uncertain time or arithmetic overflow blocks.
- For example, CHF 40 charged and CHF 5 held against CHF 60 rolling leaves CHF 15. With CHF 12 left under the Account's lifetime limit, at most CHF 12 qualifies even if the order cap is CHF 25. Exhaustion needs fresh authorisation for any higher limit within the ceiling. Lifetime never resets automatically.

### Stops, reconciliation and audit

Each order keeps one stable operation ID and provider idempotency key across retries, including after a crash; a changed payload under that key is rejected. Ordering and charging both need safe deduplication and status lookup. On a timeout or inconsistent result the order shows **Outcome unknown**, keeps its hold and blocks duplicates. It is reconciled by provider reference and verified events, or escalated for documented manual resolution. Nothing is resubmitted blindly.

Cancellation releases undispatched reservations. After submission, the Server requests cancellation and waits for proof of no charge before releasing the hold; an acknowledgement alone may still leave a charge. Partial and full refunds are recorded against the original charge once per provider event, with net cost shown separately. Caps are gross, so refunds give no spending credit back. A Purchase Rule grants no right to start a refund or cancellation.

Stops exist per rule, for the Requester themselves, per member and team for Administrators, and Server-wide. Stops are serialised with dispatch commitment, durably invalidate outstanding permissions and cancel queued work before they are acknowledged. Clearing a stop never replays work. For earlier commitments the Server attempts authorised cancellation and reconciles even while stopped, and never promises a recall.

Rule changes, matches, denials, revocations, stops, reservations, dispatches and outcomes are recorded with actor, scope, time, revisions, execution reference and ledger deltas, without secrets or raw payloads. An audit failure blocks new grants and dispatch, while Stop stays available.

## Alternatives considered

- **Tool grants and redaction.** They cannot prove the final effect or hide a credential from its own process.
- **Ask on every repeat.** Loses the trusted exceptions the owner chose in Q2 and Q19.
- **No automated spending in the pilot.** Safer, but overridden by Q19; the same executor and limits make it safe enough to qualify per integration.

## Consequences

- Tests cover concurrent orders against the last allowance, rule recreation, merchant swaps, changed quotes, duplicate callbacks, a crash after submission, partial refunds, stop races and synthetic secret leakage.
- Unsupported adapters are blocked one by one.
- Standing Rules stay off until audit and the kill switches pass. They are a later phase of the [product plan](../product-plan.md), after the Daily Briefing pilot.
