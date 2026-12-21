# The candidate gate

How to check that a commit is a Phase 1 release candidate, rehearse enabling and rolling back the Daily Briefing for the internal cohort, and record the evidence ([ADR 0392](../adr/0392-candidate-gate.md)).

A candidate needs both halves:

1. **CI's evidence**: a passing `candidate-gate` run for the commit, and its `candidate-evidence` bundle.
2. **The human sign-off**: the checks below that CI can't do, each recorded by a person.

## Run the gate in CI

The `candidate-gate` workflow runs on every `v*` tag, and on pull requests and `main` when the gate itself changes. To run it on any other branch or commit:

1. Open the repository's **Actions** tab, pick **candidate-gate**, then **Run workflow**, and choose the branch.
2. When it finishes, open the run. The `bundle` job's summary shows the matrix: each requirement against `server`, `windows`, `web` and `apple`, C2 and C3, every suite, and any failure.
3. Download the **candidate-evidence** artifact. It holds `candidate.json`, `candidate.md`, every runner's report and C3's `report.json`, and is kept for 90 days.

The run uses no secrets. Microsoft, Entra and push are in memory.

## Run the gate locally

Needs Rust (stable), Node 20 or later, and Swift 6.2 or later (Linux or macOS).

```bash
protocol/checkpoints/candidate.sh all
```

This runs every suite, C2's contract gate (`protocol/v1/check.sh`) and C3's checkpoint (`protocol/checkpoints/entra.sh all`), then writes `target/candidate-gate/candidate.json` and `candidate.md`. Without Swift, the Apple suite and C2 can't run, so the bundle fails and says why. Each step also runs alone; `--help` lists them.

## Rehearse enable and rollback

CI rehearses on every run (the `rehearsal` suite). To run only that:

```bash
protocol/checkpoints/candidate.sh rehearsal
```

It enables `daily_briefing_v1` for the `internal` cohort, runs the journey, rolls back, restarts botd on the same database, re-enables, and checks the audit log. It fails if a rolled-back pilot still connects, schedules, resumes or delivers, an approval is left waiting, a session is lost or leaks, another cohort's flag changes, or the database isn't whole.

## On the real Server

After CI passes and before the sign-off, an admin rehearses on the internal Server:

1. Check the internal cohort's members: `GET /api/admin/cohorts`.
2. Enable, with a reason: `PUT /api/admin/cohorts/internal/workflows/daily_briefing_v1` with `{"enabled": true, "reason": "C4 candidate <commit>"}`.
3. A member of the cohort runs the journey on each app.
4. Roll back: the same call with `{"enabled": false, "reason": "Rollback rehearsal"}`. Each app hides setup without a reload, still offers pause and disconnect, and no new briefing arrives.
5. Check the audit log: `GET /api/audit?action=cohort.*` shows both changes with their reasons.
6. Enable again only once the release owner approves.

Rolling back for real is step 4. It never deletes anyone's briefings, inbox connection or Routine; people can still pause and disconnect.

## Human sign-off

The bundle lists these under `signOff`, unchecked. CI checks none of them. For each, record who did it, when, and a link to the proof (a screenshot, recording or audit entry):

- [ ] The Mac app, signed and notarized, and the iPhone app from TestFlight each run the journey on a real device (C1's Mac runner covers the Mac build).
- [ ] The packaged Windows app runs the journey on a real Windows machine.
- [ ] The internal cohort's real Entra tenant signs in, and a real Microsoft 365 inbox connects read-only and gets one briefing.
- [ ] A real APNs alert reaches an iPhone for a Review Card, and the decision closes it on every device.
- [ ] The rehearsal, on the real Server: enable for the internal cohort, then roll back, then check the audit log shows both with their reasons.
- [ ] The release owner records this bundle's commit, attaches it, and approves enabling `daily_briefing_v1` for the internal cohort.

## Attach the evidence

On the release (or the issue that approves enabling the pilot):

1. Attach `candidate-evidence` from the passing run, and link the run.
2. Check that `candidate.json`'s `commit` is the commit being released and `result` is `pass`.
3. Paste the sign-off list with each item's record.

## When it fails

`candidate.md` lists each failure, one per line, starting with the surface or suite:

- **`<surface>: <requirement>: <suite>: <test>: not run`**: the test was renamed or moved, or its suite's filter no longer matches. Fix the manifest or the test; `cargo test candidate_http_tests` checks the manifest.
- **`... skipped`** or **`... failed`**: the runner says so; its report is in `results/<suite>/`.
- **`<suite>: didn't run`** or **`exited with status N`**: the job failed before or during the suite.
- **`C2: ...`** or **`C3: ...`**: that gate failed in the same run; see its jobs.
