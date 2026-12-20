#!/usr/bin/env bash
# Tests the Apple CI scripts without a Mac, so Linux CI checks them on every pull request
# before the Mac runner is on (ADR 0361): arguments, a dry run of the whole Mac run (every
# xcodebuild unsigned), the runner's pre-job hook against trusted and untrusted events, the
# post-job cleanup, packaging from stand-in app bundles, and the text lint. Runs on macOS too.
set -euo pipefail

scripts="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
out="$tmp/out"

passed=0
failed=0
ok() { passed=$((passed + 1)); echo "ok - $1"; }
not_ok() {
  failed=$((failed + 1))
  echo "not ok - $1"
  sed 's/^/    /' "$out"
}

# expect NAME STATUS COMMAND...: runs COMMAND, output to $out, and checks its exit status.
expect() {
  local name="$1" want="$2" got=0
  shift 2
  "$@" >"$out" 2>&1 || got=$?
  if [[ "$got" == "$want" ]]; then ok "$name"; else not_ok "$name (exit $got, want $want)"; fi
}
has() { if grep -qF -- "$2" "$out"; then ok "$1"; else not_ok "$1 (no '$2')"; fi; }
lacks() { if grep -qF -- "$2" "$out"; then not_ok "$1 (found '$2')"; else ok "$1"; fi; }

echo "# arguments"
for s in preflight generate-project lint build test package ci-mac; do
  expect "$s.sh --help" 0 "$scripts/$s.sh" --help
  expect "$s.sh rejects an unknown argument" 2 "$scripts/$s.sh" --no-such-flag
done
expect "build.sh rejects an unknown platform" 2 "$scripts/build.sh" --platform windows --dry-run
expect "build.sh --out needs a value" 2 "$scripts/build.sh" --out
expect "test.sh rejects an unknown platform" 2 "$scripts/test.sh" --platform tvos --dry-run
expect "package.sh rejects an unknown configuration" 2 "$scripts/package.sh" --configuration Profile --dry-run
expect "ci-mac.sh rejects an unknown step" 2 "$scripts/ci-mac.sh" --steps lint,sign --dry-run

echo "# dry run of the whole Mac run"
expect "ci-mac.sh --dry-run --runner" 0 env -u GITHUB_ACTIONS "$scripts/ci-mac.sh" --dry-run --runner --out "$tmp/ci"
has "generates the project" "+ xcodegen generate --spec project.yml"
has "lints packages with warnings as errors" "--build-tests -Xswiftc -warnings-as-errors"
has "runs the package tests" "test-packages.sh -Xswiftc -warnings-as-errors"
has "builds the Mac app" "-scheme SuperBot-macOS -destination generic/platform=macOS build"
has "builds the iOS Simulator app" "-sdk iphonesimulator"
has "tests on macOS" "-destination platform=macOS\,arch=arm64"
has "tests on an iOS Simulator" "-scheme SuperBot-iOS -destination"
has "keeps result bundles" "-resultBundlePath $tmp/ci/results/iOS.xcresult"
has "packs the apps" "SuperBot-iOS-Simulator-unsigned.tar.gz"
has "treats app warnings as errors" "SWIFT_TREAT_WARNINGS_AS_ERRORS=YES"
for banned in -allowProvisioningUpdates notarytool "codesign --sign" "codesign -s" "security import" altool; do
  lacks "never runs $banned" "$banned"
done
xcodebuilds="$(grep -c '^+ xcodebuild ' "$out" || true)"
unsigned="$(grep '^+ xcodebuild ' "$out" | grep -F 'CODE_SIGNING_ALLOWED=NO' | grep -F 'CODE_SIGNING_REQUIRED=NO' \
  | grep -F 'DEVELOPMENT_TEAM=' | grep -cE "CODE_SIGN_IDENTITY=(''|\"\")?( |$)" || true)"
if [[ "$xcodebuilds" -ge 4 && "$xcodebuilds" == "$unsigned" ]]; then
  ok "all $xcodebuilds xcodebuild commands are unsigned"
else
  not_ok "xcodebuild commands: $xcodebuilds, unsigned: $unsigned"
fi
expect "ci-mac.sh --steps picks steps" 0 env -u GITHUB_ACTIONS "$scripts/ci-mac.sh" --dry-run --steps build --out "$tmp/ci"
lacks "--steps build skips the tests" "-resultBundlePath"

echo "# pre-job hook"
hook="$scripts/runner-hooks/job-started.sh"
repo="CG-Labs/superbot"
payload() { # payload FILE HEAD_REPO AUTHOR
  printf '{"pull_request":{"head":{"repo":{"full_name":"%s"}},"user":{"login":"%s"},"milestone":null}}\n' "$2" "$3" >"$1"
}
payload "$tmp/same.json" "$repo" someone
payload "$tmp/fork.json" "someone/superbot" someone
payload "$tmp/dependabot.json" "$repo" "dependabot[bot]"
echo '{"ref":"refs/heads/main"}' >"$tmp/push.json"

# run_hook PATH EVENT REF PAYLOAD [WORKFLOW] [REPOSITORY]: runs the hook as the runner does.
run_hook() {
  env -i PATH="$1" HOME="$tmp" \
    SUPERBOT_RUNNER_REPOSITORY="$repo" \
    GITHUB_REPOSITORY="${6:-$repo}" \
    GITHUB_WORKFLOW_REF="${6:-$repo}/${5:-.github/workflows/apple.yml}@$3" \
    GITHUB_EVENT_NAME="$2" GITHUB_REF="$3" GITHUB_EVENT_PATH="$4" GITHUB_SHA=0123abc \
    "$BASH" -e "$hook"
}
nojq="$tmp/nojq"
mkdir -p "$nojq"
ln -s "$(command -v python3)" "$nojq/python3"
for path in "$PATH" "$nojq"; do
  if [[ "$path" == "$nojq" ]]; then via="python3"; else via="$(command -v jq >/dev/null && echo jq || echo python3)"; fi
  expect "accepts a same-repository pull request ($via)" 0 run_hook "$path" pull_request refs/pull/1/merge "$tmp/same.json"
  expect "refuses a fork's pull request ($via)" 1 run_hook "$path" pull_request refs/pull/2/merge "$tmp/fork.json"
  has "says why it refused a fork ($via)" "from someone/superbot"
  expect "refuses a Dependabot pull request ($via)" 1 run_hook "$path" pull_request refs/pull/3/merge "$tmp/dependabot.json"
done
expect "accepts a push to main" 0 run_hook "$PATH" push refs/heads/main "$tmp/push.json"
expect "refuses a push to another branch" 1 run_hook "$PATH" push refs/heads/feature "$tmp/push.json"
expect "accepts a manual run" 0 run_hook "$PATH" workflow_dispatch refs/heads/feature "$tmp/push.json"
expect "refuses pull_request_target, even from the same repository" 1 run_hook "$PATH" pull_request_target refs/heads/main "$tmp/same.json"
expect "refuses issue_comment" 1 run_hook "$PATH" issue_comment refs/heads/main "$tmp/same.json"
expect "refuses workflow_run" 1 run_hook "$PATH" workflow_run refs/heads/main "$tmp/same.json"
expect "refuses another workflow" 1 run_hook "$PATH" push refs/heads/main "$tmp/push.json" .github/workflows/release.yml
expect "refuses another repository" 1 run_hook "$PATH" push refs/heads/main "$tmp/push.json" "" someone/superbot
expect "refuses a pull request with no payload" 1 run_hook "$PATH" pull_request refs/pull/1/merge "$tmp/missing.json"
expect "refuses when the repository isn't configured" 1 \
  env -i PATH="$PATH" GITHUB_REPOSITORY="$repo" GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main \
  GITHUB_WORKFLOW_REF="$repo/.github/workflows/apple.yml@refs/heads/main" "$BASH" -e "$hook"

echo "# post-job hook"
work="$tmp/runner/_work/superbot/superbot"
outside="$tmp/elsewhere"
mkdir -p "$work/apps" "$outside" "$tmp/home/Library/Developer/Xcode/DerivedData/x"
touch "$work/.hidden" "$work/apps/file" "$outside/keep"
expect "post-job hook succeeds" 0 env -i PATH="$PATH" HOME="$tmp/home" GITHUB_WORKSPACE="$work" \
  "$BASH" -e "$scripts/runner-hooks/job-completed.sh"
if [[ -d "$work" && -z "$(ls -A "$work")" ]]; then ok "empties the checkout"; else not_ok "empties the checkout"; fi
if [[ ! -e "$tmp/home/Library/Developer/Xcode/DerivedData" ]]; then ok "removes DerivedData"; else not_ok "removes DerivedData"; fi
expect "post-job hook ignores a workspace outside _work" 0 env -i PATH="$PATH" HOME="$tmp/home" \
  GITHUB_WORKSPACE="$outside" "$BASH" -e "$scripts/runner-hooks/job-completed.sh"
if [[ -f "$outside/keep" ]]; then ok "leaves a workspace outside _work alone"; else not_ok "leaves a workspace outside _work alone"; fi

echo "# packaging"
pkg="$tmp/pkg"
products="$pkg/DerivedData/Build/Products"
mkdir -p "$products/Release/SuperBot.app/Contents/MacOS" "$products/Release-iphonesimulator/SuperBot.app"
echo mac >"$products/Release/SuperBot.app/Contents/MacOS/SuperBot"
echo ios >"$products/Release-iphonesimulator/SuperBot.app/SuperBot"
expect "packs stand-in apps" 0 "$scripts/package.sh" --out "$pkg"
artifacts="$pkg/artifacts"
for f in SuperBot-macOS-unsigned.tar.gz SuperBot-iOS-Simulator-unsigned.tar.gz SHA256SUMS BUILD-INFO.txt; do
  if [[ -s "$artifacts/$f" ]]; then ok "writes $f"; else not_ok "writes $f"; fi
done
verify_sums() (
  cd "$artifacts" || exit 1
  if command -v shasum >/dev/null 2>&1; then shasum -a 256 -c SHA256SUMS; else sha256sum -c SHA256SUMS; fi
)
expect "SHA256SUMS verifies" 0 verify_sums
expect "the macOS tarball holds SuperBot.app" 0 tar -tzf "$artifacts/SuperBot-macOS-unsigned.tar.gz"
has "the macOS tarball holds the executable" "SuperBot.app/Contents/MacOS/SuperBot"
expect "BUILD-INFO.txt" 0 cat "$artifacts/BUILD-INFO.txt"
has "BUILD-INFO.txt says unsigned" "signing: none"
touch "$products/Release-iphonesimulator/SuperBot.app/embedded.mobileprovision"
expect "refuses an app with a provisioning profile" 1 "$scripts/package.sh" --out "$pkg"
has "names the profile" "provisioning profile"
rm -rf "$products/Release"
expect "fails when an app wasn't built" 1 "$scripts/package.sh" --out "$pkg"

echo "# text lint"
expect "lint.sh --text-only passes on this checkout" 0 "$scripts/lint.sh" --text-only

echo "# $passed passed, $failed failed"
((failed == 0))
