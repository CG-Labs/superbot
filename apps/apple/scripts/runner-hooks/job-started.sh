#!/usr/bin/env bash
# Pre-job hook for the unsigned Apple runner (ADR 0361, docs/ops/apple-mac-runner.md).
#
# Install a copy outside the checkout and the runner's directory, owned by an admin and
# read-only to the runner user, and point ACTIONS_RUNNER_HOOK_JOB_STARTED at it. A pull
# request can change the workflow, and this file, in its own branch, but not the copy the
# runner runs, so this keeps a fork's code off the Mac even if the workflow's gate is edited
# away. Any non-zero exit fails the job before its first step.
#
# Accepts only: the configured repository's apple workflow, on a push to main, a manual run
# (workflow_dispatch), or a pull request from a branch of that same repository that Dependabot
# didn't open. Refuses everything else, pull_request_target included.
set -euo pipefail

refuse() {
  echo "superbot runner: refusing this job: $*" >&2
  exit 1
}

expected_repo="${SUPERBOT_RUNNER_REPOSITORY:-}"
workflow="${SUPERBOT_RUNNER_WORKFLOW:-.github/workflows/apple.yml}"

[[ -n "$expected_repo" ]] || refuse "SUPERBOT_RUNNER_REPOSITORY isn't set in the runner's .env"
[[ "${GITHUB_REPOSITORY:-}" == "$expected_repo" ]] \
  || refuse "repository ${GITHUB_REPOSITORY:-unset} isn't $expected_repo"
case "${GITHUB_WORKFLOW_REF:-}" in
  "$expected_repo/$workflow@"*) ;;
  *) refuse "workflow ${GITHUB_WORKFLOW_REF:-unset} isn't $workflow" ;;
esac

# The value at a dotted path in the event payload; empty when missing or null.
event_value() {
  if command -v jq >/dev/null 2>&1; then
    jq -r --arg p "$1" 'getpath($p | split(".")) // empty' "$GITHUB_EVENT_PATH"
  else
    python3 - "$GITHUB_EVENT_PATH" "$1" <<'EOF'
import json, sys
value = json.load(open(sys.argv[1]))
for key in sys.argv[2].split("."):
    value = value.get(key) if isinstance(value, dict) else None
print("" if value is None else value)
EOF
  fi
}

case "${GITHUB_EVENT_NAME:-}" in
  push)
    [[ "${GITHUB_REF:-}" == refs/heads/main ]] || refuse "a push to ${GITHUB_REF:-unset}; only main"
    ;;
  workflow_dispatch) ;;
  pull_request)
    [[ -r "${GITHUB_EVENT_PATH:-}" ]] || refuse "no event payload to check where the pull request comes from"
    head="$(event_value pull_request.head.repo.full_name)"
    [[ "$head" == "$expected_repo" ]] || refuse "a pull request from ${head:-an unknown repository}, not a branch of $expected_repo"
    author="$(event_value pull_request.user.login)"
    [[ "$author" != "dependabot[bot]" ]] || refuse "a Dependabot pull request; run the workflow by hand once it's reviewed"
    ;;
  *)
    refuse "event ${GITHUB_EVENT_NAME:-unset}; only push to main, workflow_dispatch and same-repository pull requests"
    ;;
esac

echo "superbot runner: accepted ${GITHUB_EVENT_NAME} for ${GITHUB_REF:-unknown ref} at ${GITHUB_SHA:-unknown commit}"
