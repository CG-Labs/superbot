# The Apple silicon Mac CI runner

One self-hosted Mac builds the native Apple apps unsigned, lints them, runs the package, macOS and iOS Simulator tests, and keeps the unsigned apps as a workflow artifact. This is the `mac (unsigned)` job in [`.github/workflows/apple.yml`](../../.github/workflows/apple.yml). Design and threat model: [ADR 0361](../adr/0361-apple-silicon-mac-ci-runner.md).

The rules, in short:

- The Mac only ever runs this repository's `apple` workflow, for a manual run, a push to `main`, or a pull request from a branch of this repository. Never a fork's pull request, and never Dependabot's.
- The Mac never signs. Its runner user has no signing identity, no Apple ID, no tokens and no SSH keys. Signing and notarization will run on a different runner, as a different user, ideally on a different Mac.
- Until you set the repository variable `APPLE_MAC_RUNNER_ENABLED` to `true`, the job is skipped on pushes and pull requests. A manual run always tries it.

## What you need

- An Apple silicon Mac on macOS 14.5 or later, kept for CI. Turn on FileVault, automatic security updates and the firewall.
- An admin account on the Mac for setup, and admin on the GitHub repository.
- About 60 GB free for Xcode, a simulator runtime and builds.

## 1. Install Xcode and the simulator (as admin)

1. Install Xcode 26 or later (the protocol bindings' generator needs Swift 6.2) from the App Store or [Apple's developer downloads](https://developer.apple.com/download/applications/).
2. Select it, accept the license and finish its first launch:

   ```sh
   sudo xcode-select -s /Applications/Xcode.app/Contents/Developer
   sudo xcodebuild -license accept
   sudo xcodebuild -runFirstLaunch
   xcodebuild -downloadPlatform iOS
   xcrun simctl list runtimes available   # shows an iOS runtime
   ```

## 2. Install XcodeGen (as admin)

Install [Homebrew](https://brew.sh) (it goes in `/opt/homebrew`, which every user can read), then:

```sh
brew install xcodegen
```

`jq` and `swiftlint` are optional. SwiftLint only runs once `apps/apple/.swiftlint.yml` exists.

Rust is optional too. With `cargo` on the runner user's `PATH` (for example from [rustup](https://rustup.rs)), each Mac run also runs the Entra checkpoint's iPhone, iPad and Mac suite on the Mac and keeps its evidence as `entra-checkpoint-evidence-mac-*` ([ADR 0380](../adr/0380-entra-checkpoint.md)). Without it the step is skipped.

## 3. Make the runner user

Create a standard (not admin) user that only runs CI, for example `superbot-ci`: System Settings > Users & Groups > Add User, or:

```sh
sudo sysadminctl -addUser superbot-ci -fullName "SuperBot CI" -password -
dseditgroup -o checkmember -m superbot-ci admin   # must say "no"
```

Don't sign this user into an Apple ID, and never import a certificate or key into its keychain. Log in as it once, then check it has an iPhone simulator:

```sh
xcrun simctl list devices available | grep iPhone || xcrun simctl create "iPhone 16" "iPhone 16"
```

## 4. Install the runner hooks (as admin)

The hooks refuse any job that isn't trusted (a fork can edit the workflow in its pull request, but not these copies) and clean up after each job. From a checkout of `main` that you've reviewed:

```sh
sudo mkdir -p /usr/local/libexec/superbot-runner
sudo cp apps/apple/scripts/runner-hooks/job-started.sh apps/apple/scripts/runner-hooks/job-completed.sh \
  /usr/local/libexec/superbot-runner/
sudo chown -R root:wheel /usr/local/libexec/superbot-runner
sudo chmod 755 /usr/local/libexec/superbot-runner /usr/local/libexec/superbot-runner/*.sh
```

They are owned by root, so a job running as the runner user can't change them. Copy them again whenever they change on `main`.

## 5. Register the runner (as the runner user)

Register it on the repository, not the organization, so no other repository can use it.

1. On GitHub: the repository's Settings > Actions > Runners > New self-hosted runner, macOS, ARM64. Keep the page open for its download link, checksum and token.
2. Logged in as `superbot-ci`:

   ```sh
   mkdir ~/actions-runner && cd ~/actions-runner
   curl -o actions-runner-osx-arm64.tar.gz -L <download link from the page>
   shasum -a 256 actions-runner-osx-arm64.tar.gz   # compare with the page
   tar xzf actions-runner-osx-arm64.tar.gz
   export PATH="/opt/homebrew/bin:$PATH"
   ./config.sh --unattended --url https://github.com/CG-Labs/superbot --token <token from the page> \
     --name superbot-mac-unsigned-1 --labels superbot-apple-unsigned --work _work
   ```

   The runner keeps its default labels `self-hosted`, `macOS` and `ARM64` and adds `superbot-apple-unsigned`. Never give it a signing label.
3. Add the hooks and the repository to `~/actions-runner/.env`:

   ```sh
   ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/libexec/superbot-runner/job-started.sh
   ACTIONS_RUNNER_HOOK_JOB_COMPLETED=/usr/local/libexec/superbot-runner/job-completed.sh
   SUPERBOT_RUNNER_REPOSITORY=CG-Labs/superbot
   ```

   Check `~/actions-runner/.path` includes `/opt/homebrew/bin`.
4. Run it as a service:

   ```sh
   ./svc.sh install
   ./svc.sh start
   ```

   On macOS the service is a LaunchAgent: it runs while `superbot-ci` is logged in, which the simulator needs too. Keep the user logged in (Fast User Switching lets you use your own account alongside), and log it back in after a restart.

## 6. Set the repository's Actions settings (GitHub admin)

In Settings > Actions > General:

- **Approval for running fork pull request workflows from contributors:** Require approval for all external contributors. The workflow and the hook already keep forks off the Mac; this stops a fork's edited workflow from even being scheduled until a maintainer has read it. Approving a fork's run doesn't put it on the Mac: the hook still refuses it.
- **Workflow permissions:** Read repository contents and packages permissions.

## 7. Test it, then turn it on

1. As `superbot-ci`, in a clone of the repository: `apps/apple/scripts/preflight.sh --runner`. It checks Xcode, XcodeGen, the simulator, that the user isn't an admin and that it can reach no signing identity.
2. Run the workflow by hand: Actions > apple > Run workflow, on `main`. In the `mac (unsigned)` job, "Set up runner" should say `superbot runner: accepted workflow_dispatch`, and the run should keep a `superbot-apple-unsigned-<commit>` artifact with two tarballs, `SHA256SUMS` and `BUILD-INFO.txt`.
3. Turn it on for pushes to `main` and same-repository pull requests: Settings > Secrets and variables > Actions > Variables > New repository variable `APPLE_MAC_RUNNER_ENABLED` with value `true`, or:

   ```sh
   gh variable set APPLE_MAC_RUNNER_ENABLED --body true --repo CG-Labs/superbot
   ```

Once it has run reliably for a while, you can make `mac (unsigned)` a required check.

## Day to day

- **The Mac is going offline.** Set `APPLE_MAC_RUNNER_ENABLED` to `false` (or delete it) so new jobs are skipped instead of queuing for up to a day, and cancel any queued ones. Set it back to `true` when the Mac is back.
- **A fork's pull request.** It gets no Mac build. After reading the change, push its branch to this repository, or run the workflow by hand on such a branch.
- **Between jobs.** The post-job hook empties the checkout, deletes the throwaway simulators a cancelled job left, and removes Xcode's default DerivedData. The runner empties its temporary directory, where the scripts build, by itself. Now and then, check free disk space and run `xcrun simctl delete unavailable` as `superbot-ci`.
- **Updating Xcode.** Update as admin, run `sudo xcodebuild -runFirstLaunch` and `xcodebuild -downloadPlatform iOS`, then run the workflow by hand. The runner software updates itself.
- **Removing the runner.** Set the variable to `false`, then as `superbot-ci`: `./svc.sh stop && ./svc.sh uninstall && ./config.sh remove --token <token>`, with a removal token from Settings > Actions > Runners.

## Keeping signing apart

- Preflight fails the job if `superbot-ci` can reach any code-signing identity (`security find-identity -v -p codesigning` must find 0), if it is an admin, or if `apps/apple/Config/Local.xcconfig` exists.
- Every `xcodebuild` the scripts run passes `CODE_SIGNING_ALLOWED=NO`, `CODE_SIGNING_REQUIRED=NO`, `CODE_SIGN_IDENTITY=""` and an empty team, and packaging refuses an app with a provisioning profile or a signature from an identity.
- The job has no secrets and no environment. A test fails CI if anyone adds them, or adds a self-hosted runner to any other job.
- When signing and notarization arrive, they get their own runner label, their own macOS user (ideally their own Mac), run only from protected tags on `main`, and keep their credentials in a GitHub environment that needs a reviewer. Never register that label on this runner.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "Set up runner" fails with `superbot runner: refusing this job: ...` | The hook refused an untrusted event, as it should. If it says `SUPERBOT_RUNNER_REPOSITORY isn't set`, add it to `.env` and restart the service |
| The job waits for a runner | The Mac is offline or the service isn't running: `./svc.sh status` as `superbot-ci`. Or set the variable to `false` |
| `can reach N code-signing identities` | Remove them from `superbot-ci`'s keychain in Keychain Access. This user must hold none |
| `the runner user ... is an admin` | Make `superbot-ci` a standard user in System Settings > Users & Groups |
| `no iOS Simulator runtime` or `no available iPhone simulator` | Run step 1's `xcodebuild -downloadPlatform iOS`, and step 3's `simctl create` as `superbot-ci` |
| `xcodegen not found` | Add `/opt/homebrew/bin` to `~/actions-runner/.path` and restart the service |

## Running it on your own Mac

The same scripts work on any Mac with Xcode and XcodeGen, without the runner checks:

```sh
apps/apple/scripts/ci-mac.sh                          # everything, into apps/apple/build/ci
apps/apple/scripts/ci-mac.sh --steps generate,build   # some steps
apps/apple/scripts/ci-mac.sh --dry-run                # print the commands (works on Linux too)
apps/apple/scripts/test-scripts.sh                    # the scripts' own tests
```
