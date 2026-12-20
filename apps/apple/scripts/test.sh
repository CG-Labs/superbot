#!/usr/bin/env bash
# Runs the tests on a Mac: every package with `swift test`, then each scheme's tests with
# `xcodebuild test`, unsigned, on this Mac and on an iOS Simulator. Unless --simulator names
# one, the iOS tests run on a throwaway clone of an available iPhone, deleted afterwards.
# Result bundles go to <out>/results.
set -euo pipefail
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "$0")/lib.sh"

usage() {
  cat <<'EOF'
Usage: test.sh [--out DIR] [--platform packages|macos|ios|all] [--simulator DESTINATION] [--dry-run]

  --out DIR      Where DerivedData and results go (default apps/apple/build/ci)
  --platform     Which tests to run (default all)
  --simulator    An xcodebuild destination for the iOS tests, such as
                 'platform=iOS Simulator,name=iPhone 16' (or set SUPERBOT_IOS_SIMULATOR)
EOF
}

out="$DEFAULT_OUT"
platform=all
simulator="${SUPERBOT_IOS_SIMULATOR:-}"
while (($#)); do
  case "$1" in
    --out) [[ $# -ge 2 ]] || usage_error "--out needs a directory"; out="$2"; shift ;;
    --platform) [[ $# -ge 2 ]] || usage_error "--platform needs a value"; platform="$2"; shift ;;
    --simulator) [[ $# -ge 2 ]] || usage_error "--simulator needs a destination"; simulator="$2"; shift ;;
    --dry-run) DRY_RUN=1 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; usage_error "unknown argument: $1" ;;
  esac
  shift
done
case "$platform" in packages | macos | ios | all) ;; *) usage_error "--platform must be packages, macos, ios or all" ;; esac
out="$(abs_path "$out")"

require_macos
wants() { [[ "$platform" == all || "$platform" == "$1" ]]; }

if wants packages; then
  log "Swift package tests"
  require_tool swift
  run "$SCRIPTS_DIR/test-packages.sh" -Xswiftc -warnings-as-errors
fi

wants macos || wants ios || exit 0

require_tool xcodebuild
dry_run || [[ -d "$PROJECT" ]] || die "no SuperBot.xcodeproj; run scripts/generate-project.sh first"
dry_run || mkdir -p "$out/results"

common=(-project "$PROJECT" -configuration Debug -derivedDataPath "$out/DerivedData" "${STRICT_SETTINGS[@]}")
[[ -z "$(xcodebuild_quiet_flag)" ]] || common+=(-quiet)

if wants macos; then
  log "macOS scheme tests"
  dry_run || rm -rf "$out/results/macOS.xcresult"
  xcodebuild_unsigned "${common[@]}" -scheme SuperBot-macOS -destination 'platform=macOS,arch=arm64' \
    -resultBundlePath "$out/results/macOS.xcresult" test
fi

wants ios || exit 0

clone=""
cleanup() {
  [[ -n "$clone" ]] || return 0
  xcrun simctl shutdown "$clone" >/dev/null 2>&1 || true
  xcrun simctl delete "$clone" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [[ -z "$simulator" ]]; then
  if dry_run; then
    simulator='id=<throwaway clone of an available iPhone simulator>'
  else
    # The first iPhone of the newest iOS runtime that has one.
    line="$(xcrun simctl list devices available | awk '
      /^-- iOS /{ios=1; first=""; next}
      /^-- /{ios=0; next}
      ios && first == "" && /^[[:space:]]+iPhone/ {first=$0; pick=$0}
      END {print pick}')"
    [[ -n "$line" ]] || die "no available iPhone simulator; install one with: xcodebuild -downloadPlatform iOS"
    udid="$(sed -E 's/.*\(([0-9A-Fa-f-]{36})\).*/\1/' <<<"$line")"
    name="$(sed -E 's/^[[:space:]]+(.*) \([0-9A-Fa-f-]{36}\).*/\1/' <<<"$line")"
    if clone="$(xcrun simctl clone "$udid" "superbot-ci-${GITHUB_RUN_ID:-local}-$$" 2>/dev/null)"; then
      log "iOS tests on a clone of $name ($clone)"
      simulator="id=$clone"
    else
      clone=""
      log "couldn't clone $name; testing on it directly ($udid)"
      simulator="id=$udid"
    fi
  fi
fi

log "iOS Simulator scheme tests"
dry_run || rm -rf "$out/results/iOS.xcresult"
xcodebuild_unsigned "${common[@]}" -scheme SuperBot-iOS -destination "$simulator" \
  -resultBundlePath "$out/results/iOS.xcresult" test
