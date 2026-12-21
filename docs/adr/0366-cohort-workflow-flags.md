# 0366: Cohort workflow flags in botd

## Status

Accepted (20 Dec 2026). Slice R3 of the [product plan](../product-plan.md#4-phase-1-slices). Serves the Q20 part of [ADR 0354](0354-shared-client-protocol-one-brain-window-clients.md) ([product decisions](../product-decisions.md), Round 2): builds ship separately, but each new core workflow turns on for the pilot only once iPhone, Mac, Windows and web all pass it, and turns off together on a regression. The wire is [ADR 0360](0360-protocol-v1-contract.md)'s `protocol/v1/openapi.yaml` and its Q20 trace (`protocol/v1/fixtures/q20-cohort-flag.json`); the version gate is [ADR 0362](0362-protocol-version-gate.md)'s. Existing `/api/*` routes are unchanged.

## Context

The contract has `GET /api/v1/capabilities` (`{revision, workflows: [{id, revision, cohort, enabled}]}`), the same value in the snapshot, a `capabilities.changed` change in the ordered log, and `403 workflow_disabled` (`{code, error, workflow, revision}`) for a command whose workflow is off. It says capabilities describe what is switched on and never grant rights: botd rechecks. After R2, botd answered `501` for capabilities and had no flags, no cohorts and no way to change them.

The first flag is `daily_briefing_v1` (product plan, section 3). The C4 candidate gate rehearses enabling and rolling it back on the internal cohort, so every change needs to say who made it, what it was before and after, and why.

## Decision

1. **One module.** `server/src/protocol/cohort.rs` holds the flags, the check, the capabilities route and the admin routes. `protocol::routes` mounts them; the App's `protocol::Gate` notes whether the tables exist. Its three tables (`protocol_cohort_revision`, `protocol_cohort_members`, `protocol_cohort_flags`) are created on first use with `CREATE TABLE IF NOT EXISTS`, so the parallel protocol slices don't all edit botd's migration list.
2. **Known workflows only.** `cohort::WORKFLOWS` lists the core workflows that have flags, today `daily_briefing_v1`. An admin can't flag a workflow botd doesn't know, and a check for one fails.
3. **A person is in at most one cohort.** Cohorts are contract `Id`s, named by admins; one exists while it has a member or a flag. A Bot counts in the cohort of the teammate its token is bound to, else its owner's, since it acts with their access ([ADR 0017](0017-bot-acls.md), [ADR 0048](0048-teammates-own-os-user-on-machines.md)).
4. **Off by default.** A flag nobody set is off at revision `0`. Capabilities list every known workflow for a member's cohort and nothing for someone in no cohort.
5. **One revision for all cohort state.** Every flag or membership change takes the next value of one counter, kept in the database. `Capabilities.revision` is that counter, and each flag's `revision` is the change that last set it. A window keeps the highest revision it has seen, so a slow response from before a change can't turn a workflow back on (the trace's last step).
6. **Server-side checks fail closed.** `cohort::require(app, account, workflow)` passes only when the workflow is on for that account's cohort now; no account, no cohort, an unknown workflow or an unreadable database are refused with `403 workflow_disabled` (`Cache-Control: no-store`), its `revision` being the current one. `cohort::check` is the same as middleware for a workflow's routes, after sign-in, role checks and the version gate. Every route and job that starts a flagged workflow (R12's source reads, R13's Routine runs) calls one of them, whatever a client shows.
7. **Admins change flags.** Under the existing API, not behind the version gate, admin only (`rbac::classify` gives `/api/admin/*` `Admin`):
   - `GET /api/admin/cohorts`: the revision, the known workflows, and each cohort with its members and every workflow's flag with who changed it last and when.
   - `PUT /api/admin/cohorts/{cohort}/workflows/{workflow} {enabled, reason}`: turns a workflow on or off for a cohort. The reason is required (1 to 500 characters). Turning it off is the rollback.
   - `PUT /api/admin/cohorts/{cohort}/members/{user} {reason?}` and `DELETE` the same: puts a person (by id or email) in the cohort, moving them out of another, or takes them out.

   A request that changes nothing answers `changed: false` and writes nothing.
8. **Each change is audited in its own transaction.** A change is planned on the state botd reads (whether there's anything to do, and which event it is), then made only if that state is unchanged inside the transaction; if another admin's change landed in between, it rolls back and plans again. A request that finds nothing to change moves no revision and records nothing. The change and its audit event (`cohort.workflow_enabled`, `cohort.workflow_disabled`, `cohort.member_added`, `cohort.member_moved`, `cohort.member_removed`) commit together through `Db::record_with`, under the audit log's write lock, so there is never a change without its event or the reverse. The event names the admin, the target (the `cohort` for a flag, with the workflow in the details, or the `user`), and details with the state before and after, the new revision and the reason. The audit log is append-only and hash-chained ([ADR 0009](0009-audit-events.md), [ADR 0122](0122-siem-export-and-tamper-evident-audit.md)); `GET /api/audit?action=cohort.*` shows the history, and `target=cohort:<id>` narrows it to one cohort's flags.

9. **Erasure takes a person out.** `Db::erase_user` deletes their membership in its own transaction ([ADR 0102](0102-erasing-a-users-data.md)) and moves the revision if they had one; the erasure's audit event covers it. A Server whose cohort tables don't exist yet has nothing to delete. Adding someone rechecks, inside its transaction, that they still exist unerased, so an erasure that lands mid-request can't put them back. An admin can still remove an erased person by id.

## Alternatives considered

- **Flags in settings or environment variables.** No revision, no per-cohort value, and a restart to roll back.
- **Per-flag revisions only.** A window couldn't tell a stale answer from a fresh one when a membership change, not a flag, changed what it may see.
- **Flags per person.** Q20 turns workflows on per cohort, for all four clients together; per-person flags would let a pilot drift apart.
- **A migration in botd's list.** The usual way, but R4 and R5 land in parallel and would all edit the same array; the tables are the module's own, as R5's log keeps its own schema.
- **The change, then a separate audit write.** A crash between the two would leave a flag change nobody can account for.
- **Optional reasons.** Rollout and rollback are the evidence the C4 gate collects; a flag change without a reason says little later.

## Consequences

- A2 and W1 can read real capabilities, and the Q20 trace's capabilities steps replay through the real router. The snapshot and stream steps answer `501` until R6.
- R6 puts `cohort::capabilities` in the snapshot and, for each change, appends `capabilities.changed` to the log of every Account whose capabilities it changed (the cohort's members, or the one person moved).
- R6's command handler and later workflow routes call `cohort::require` or `cohort::check`; R12 and R13 check `daily_briefing_v1` before reading a source or running a Routine.
- A new core workflow adds itself to `cohort::WORKFLOWS`, off for every cohort until an admin turns it on.
- There is no admin screen yet; admins call the routes above with a session or an admin's API key, and the audit log shows every change.
