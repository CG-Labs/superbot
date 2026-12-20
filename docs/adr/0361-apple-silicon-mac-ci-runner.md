# 0361: A self-hosted Apple silicon Mac builds the Apple apps unsigned

## Status

Accepted (20 Dec 2026). Slice C1 of the [product plan](../product-plan.md#4-phase-1-slices). Builds on [ADR 0359](0359-native-apple-apps-scaffold.md), which left the Xcode build, simulator tests and signing to a Mac runner kept away from untrusted pull requests. Signing and distribution stay later decisions.

## Context

The apps in `apps/apple` need Xcode, so only their portable packages are tested today, on Linux. GitHub's hosted macOS runners would work but cost far more per minute, and the owner has an Apple silicon Mac to give CI.

This repository is public. A self-hosted runner in a public repository is dangerous: anyone can open a pull request from a fork, and a `pull_request` run uses the workflow file from the pull request itself, so a fork can rewrite any job to run on the Mac. Whatever runs there runs as the runner's user, can read what that user can read, and can leave things behind for the next job. The Mac must therefore hold nothing worth stealing, run only code from people with write access, and never sign: signing identities and notarization credentials belong somewhere else entirely.

## Decision

1. **One job, one label set.** The `apple` workflow's `mac` job runs on `[self-hosted, macOS, ARM64, superbot-apple-unsigned]`. No other job in any workflow names a self-hosted runner.
2. **Only trusted events.** The job runs for a manual run (`workflow_dispatch`), a push to `main`, or a pull request whose head is a branch of this repository and that Dependabot didn't open. Never for a fork's pull request, and the workflow has no `pull_request_target`, `workflow_run` or comment triggers.
3. **Off until the Mac is.** Pushes and pull requests also need the repository variable `APPLE_MAC_RUNNER_ENABLED` set to `true`; without it the job is skipped, so nothing waits on a runner that isn't registered. A manual run always tries, to test the Mac before the switch is flipped.
4. **The Mac checks again.** Because a fork can edit the workflow, the runner's pre-job hook ([`job-started.sh`](../../apps/apple/scripts/runner-hooks/job-started.sh)), installed outside the checkout and read-only to the runner user, refuses any job that isn't this repository's `apple` workflow on one of those events. A post-job hook empties the checkout and deletes leftover simulators. The repository also requires approval before workflows run for outside contributors' pull requests.
5. **Unsigned, always.** The job has no secrets, no environment and only `contents: read`; its checkout keeps no token, and it uses only `actions/checkout` and `actions/upload-artifact`. Every `xcodebuild` call goes through one wrapper that adds `CODE_SIGNING_ALLOWED=NO`, `CODE_SIGNING_REQUIRED=NO`, `CODE_SIGN_IDENTITY=""` and an empty team, which beat `project.yml` and any `Local.xcconfig`. In CI, preflight fails if the runner user can reach any code-signing identity or is an admin, and packaging fails on an app with a provisioning profile or a signature from an identity (the ad-hoc signature Apple silicon's linker adds is allowed).
6. **What it does.** [`ci-mac.sh`](../../apps/apple/scripts/ci-mac.sh) runs preflight; generates the Xcode project with XcodeGen and checks the generation is clean and repeatable; lints (text checks, every package built with warnings as errors in Swift 6 mode, SwiftLint when configured); builds the Mac app and the iOS Simulator app with warnings as errors; runs the package tests, the macOS scheme's tests and the iOS scheme's tests on a throwaway simulator; and packs both apps as tarballs with `SHA256SUMS`, kept 14 days as a workflow artifact.
7. **Checked without the Mac.** A Linux job runs `shellcheck`, [`test-scripts.sh`](../../apps/apple/scripts/test-scripts.sh) (arguments, a dry run in which every `xcodebuild` is unsigned, the pre-job hook against fork, Dependabot and `pull_request_target` events, cleanup, and packaging), `actionlint`, and [`apple_mac_runner.rs`](../../server/tests/apple_mac_runner.rs), which evaluates the job's `if:` for each kind of event and checks the job and scripts hold nothing that signs. The `docs` workflow runs that test on any change under `.github/`.
8. **Signing is a separate lane, later.** When release signing and notarization come, they run on a different runner label, as a different macOS user and ideally a different Mac, only from protected tags on `main`, with credentials in a GitHub environment that needs a reviewer. The unsigned runner never gets that label or those credentials.

Setup and operation: [runbook](../ops/apple-mac-runner.md).

## Alternatives considered

- **GitHub-hosted macOS runners.** No machine to look after and no fork risk, but much more expensive per minute, and the owner's Mac is available. The scripts don't depend on the runner, so moving later is a one-line change.
- **Rely on the workflow's `if:` alone.** Simple, but a fork's pull request can change the workflow, so the check has to live on the machine too.
- **Run only on pushes to `main`.** Safest, but feedback comes only after merging. Same-repository pull requests come from people with write access, who can already push to `main`.
- **Ephemeral runners or a fresh VM per job.** Stronger isolation, but registering a runner per job needs a token or app on the Mac, and macOS VMs need extra tooling. Worth revisiting if the runner ever takes less trusted work.
- **Sign in the same job, with secrets gated by an environment.** Fewer moving parts, but any code that reaches the unsigned runner could reach the identity. Keeping them on different machines and users means a compromised CI job can't sign anything.

## Consequences

- One Mac is a single point of failure: when it's offline, jobs queue for up to a day. Setting `APPLE_MAC_RUNNER_ENABLED` to anything but `true` stops new ones. Don't make `mac (unsigned)` a required check until it has run reliably.
- Pull requests from forks get no Mac build. A maintainer can push the branch to this repository, or run the workflow by hand on it, after reading the change.
- The Mac app has never been built in CI before this; the first runs may surface SwiftUI warnings that Linux never compiled.
- The unsigned apps are for testing: Gatekeeper blocks the Mac app, and the iOS build runs only in a simulator.
