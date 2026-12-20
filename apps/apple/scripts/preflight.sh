#!/usr/bin/env bash
# Checks this Mac can build the Apple apps: Apple silicon, Xcode 26 or later, XcodeGen and an
# iOS Simulator runtime. With --runner it also checks it is fit to be the unsigned CI runner
# (docs/ops/apple-mac-runner.md): not root, not an admin, no code-signing identity in reach,
# and no Local.xcconfig with a team in the checkout.
set -euo pipefail
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "$0")/lib.sh"

usage() {
  cat <<'EOF'
Usage: preflight.sh [--runner] [--dry-run]

  --runner   Also check the unsigned CI runner's isolation (fails instead of warning)
  --dry-run  Print the checks without running them
EOF
}

runner=0
while (($#)); do
  case "$1" in
    --runner) runner=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; usage_error "unknown argument: $1" ;;
  esac
  shift
done

if dry_run; then
  log "preflight (dry run): macOS on arm64, Xcode >= 16, xcodegen, an iOS Simulator runtime"
  ((runner)) && log "preflight (dry run): not root or admin, no signing identities, no Config/Local.xcconfig"
  exit 0
fi

problem() {
  if ((runner)); then die "$1"; else warn "$1"; fi
}

on_macos || die "needs macOS; this is $(uname -s)"
[[ "$(uname -m)" == arm64 ]] || die "needs Apple silicon (arm64); this is $(uname -m)"

require_tool xcodebuild "install Xcode 26 or later and run xcode-select"
xcode_version="$(xcodebuild -version | awk '/^Xcode /{print $2; exit}')"
[[ -n "$xcode_version" ]] || die "couldn't read the Xcode version from xcodebuild -version"
# Swift 6.2, for the protocol bindings' generator (ADR 0364).
((${xcode_version%%.*} >= 26)) || die "needs Xcode 26 or later; found $xcode_version"
log "Xcode $xcode_version at $(xcode-select -p)"

require_tool xcodegen "brew install xcodegen"
log "XcodeGen $(xcodegen --version 2>/dev/null | awk '{print $NF}')"

xcrun simctl list runtimes available | grep -q '^iOS ' \
  || die "no iOS Simulator runtime; install one with: xcodebuild -downloadPlatform iOS"
xcrun simctl list devices available | grep -q 'iPhone' \
  || die "no available iPhone simulator; create one in Xcode > Window > Devices and Simulators"

if ((runner)); then
  [[ "$(id -u)" != 0 ]] || die "don't run the runner as root"
  if id -Gn | tr ' ' '\n' | grep -qx admin; then
    die "the runner user $(id -un) is an admin; use a standard user (docs/ops/apple-mac-runner.md)"
  fi
fi

identities="$(security find-identity -v -p codesigning 2>/dev/null | awk '/valid identities found/{print $1}')"
if [[ "${identities:-0}" != 0 ]]; then
  problem "$(id -un) can reach $identities code-signing identities; the unsigned runner must hold none"
fi

if [[ -f "$APPLE_DIR/Config/Local.xcconfig" ]]; then
  problem "apps/apple/Config/Local.xcconfig exists; the unsigned runner builds without a team"
fi

log "preflight passed"
