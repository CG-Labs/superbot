#!/usr/bin/env bash
# Lints apps/apple. Text checks run anywhere (Linux CI runs them with --text-only): Swift
# formatting basics, no signing team or profile committed, no generated project committed,
# scripts executable, warnings as errors in every package manifest and in project.yml. On a Mac
# it then builds every package in Swift 6 mode (complete concurrency checking), SwiftUI included, and runs SwiftLint when it is
# installed and apps/apple/.swiftlint.yml exists.
set -euo pipefail
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "$0")/lib.sh"

usage() {
  cat <<'EOF'
Usage: lint.sh [--text-only] [--dry-run]

  --text-only  Only the text checks (no Swift toolchain needed)
  --dry-run    Print the compiler and SwiftLint commands without running them
EOF
}

text_only=0
while (($#)); do
  case "$1" in
    --text-only) text_only=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; usage_error "unknown argument: $1" ;;
  esac
  shift
done

require_tool git
cd "$REPO_DIR"

failures=0
fail() { printf 'lint: %s\n' "$*" >&2; failures=$((failures + 1)); }

files=()
while IFS= read -r -d '' f; do files+=("$f"); done < <(git ls-files -z -- apps/apple)
((${#files[@]})) || die "git lists no files under apps/apple"

for f in "${files[@]}"; do
  [[ -f "$f" ]] || continue
  case "$f" in
    *.swift)
      grep -n $'\t' "$f" >/dev/null && fail "$f: tab characters; indent with spaces"
      grep -nE '[[:space:]]+$' "$f" >/dev/null && fail "$f: trailing whitespace"
      [[ -z "$(tail -c 1 "$f")" ]] || fail "$f: no newline at end of file"
      ;;
    *.xcodeproj/* | *.xcworkspace/* | */Local.xcconfig)
      fail "$f: generated or personal file committed" ;;
    *.mobileprovision | *.provisionprofile | *.p12 | *.cer | *.p8)
      fail "$f: signing material committed" ;;
  esac
  # The project's name is SuperBot (AGENTS.md); the pattern is split so this file passes.
  grep -n 'G''rok' "$f" >/dev/null && fail "$f: use SuperBot, never that trademark"
done

if grep -nE '^[[:space:]]*DEVELOPMENT_TEAM[[:space:]]*=[[:space:]]*[^[:space:]]' apps/apple/Config/SuperBot.xcconfig >/dev/null; then
  fail "apps/apple/Config/SuperBot.xcconfig: DEVELOPMENT_TEAM must stay empty; set yours in Local.xcconfig"
fi
if grep -nE 'DEVELOPMENT_TEAM|PROVISIONING_PROFILE' apps/apple/project.yml >/dev/null; then
  fail "apps/apple/project.yml: no team or provisioning profile in the spec; use Local.xcconfig"
fi

# Per target, so generated and third-party code keeps its warnings (ADR 0364).
for manifest in apps/apple/Packages/*/Package.swift; do
  grep -qF '.treatAllWarnings(as: .error)' "$manifest" || fail "$manifest: no .treatAllWarnings(as: .error)"
done
for setting in SWIFT_TREAT_WARNINGS_AS_ERRORS GCC_TREAT_WARNINGS_AS_ERRORS; do
  grep -qE "^[[:space:]]+$setting: YES\$" apps/apple/project.yml || fail "apps/apple/project.yml: $setting isn't YES"
done

while read -r mode _ _ path; do
  [[ "$path" == */lib.sh ]] && continue
  [[ "$mode" == 100755 ]] || fail "$path: not executable (git update-index --chmod=+x $path)"
done < <(git ls-files -s -- 'apps/apple/scripts/*.sh' 'apps/apple/scripts/**/*.sh')

((failures == 0)) || die "$failures lint problem(s)"
log "text checks passed"
((text_only)) && exit 0

require_macos
require_tool swift
for package in BotAPI BotAuth BotStore BotSync BotDesign BotFeatures; do
  run swift build --package-path "apps/apple/Packages/$package" --build-tests --force-resolved-versions
done

if command -v swiftlint >/dev/null 2>&1 && [[ -f apps/apple/.swiftlint.yml ]]; then
  run swiftlint lint --strict --config apps/apple/.swiftlint.yml apps/apple
else
  log "SwiftLint skipped (needs swiftlint installed and apps/apple/.swiftlint.yml)"
fi

log "lint passed"
