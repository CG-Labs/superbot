#!/usr/bin/env bash
# Post-job hook for the unsigned Apple runner (ADR 0361, docs/ops/apple-mac-runner.md).
# Install it beside job-started.sh and point ACTIONS_RUNNER_HOOK_JOB_COMPLETED at it. It
# leaves nothing from one job for the next: the checkout, throwaway simulators a cancelled job
# left behind, and Xcode's default DerivedData. The runner empties RUNNER_TEMP, where the
# scripts build, by itself. Best effort: a cleanup problem never fails the job.
set -uo pipefail
set +e

workspace="${GITHUB_WORKSPACE:-}"
if [[ -n "$workspace" && -d "$workspace" && "$workspace" == */_work/* ]]; then
  find "$workspace" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
  echo "superbot runner: emptied $workspace"
fi

if command -v xcrun >/dev/null 2>&1; then
  xcrun simctl list devices 2>/dev/null \
    | sed -nE 's/^[[:space:]]+superbot-ci-[^ ]* \(([0-9A-Fa-f-]{36})\).*/\1/p' \
    | while read -r udid; do
      xcrun simctl shutdown "$udid" >/dev/null 2>&1
      xcrun simctl delete "$udid" >/dev/null 2>&1 && echo "superbot runner: deleted simulator $udid"
    done
  xcrun simctl delete unavailable >/dev/null 2>&1
fi

rm -rf "${HOME:?}/Library/Developer/Xcode/DerivedData"
exit 0
