#!/usr/bin/env bash
# Builds the Mac app and the iOS Simulator app, unsigned, with warnings as errors, into
# <out>/DerivedData. Run generate-project.sh first.
set -euo pipefail
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "$0")/lib.sh"

usage() {
  cat <<'EOF'
Usage: build.sh [--out DIR] [--platform macos|ios|all] [--configuration Release|Debug] [--dry-run]

  --out DIR        Where DerivedData goes (default apps/apple/build/ci)
  --platform       Which app to build (default all)
  --configuration  Build configuration (default Release)
EOF
}

out="$DEFAULT_OUT"
platform=all
configuration=Release
while (($#)); do
  case "$1" in
    --out) [[ $# -ge 2 ]] || usage_error "--out needs a directory"; out="$2"; shift ;;
    --platform) [[ $# -ge 2 ]] || usage_error "--platform needs a value"; platform="$2"; shift ;;
    --configuration) [[ $# -ge 2 ]] || usage_error "--configuration needs a value"; configuration="$2"; shift ;;
    --dry-run) DRY_RUN=1 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; usage_error "unknown argument: $1" ;;
  esac
  shift
done
case "$platform" in macos | ios | all) ;; *) usage_error "--platform must be macos, ios or all" ;; esac
case "$configuration" in Release | Debug) ;; *) usage_error "--configuration must be Release or Debug" ;; esac
out="$(abs_path "$out")"

require_macos
require_tool xcodebuild
dry_run || [[ -d "$PROJECT" ]] || die "no SuperBot.xcodeproj; run scripts/generate-project.sh first"

common=(-project "$PROJECT" -configuration "$configuration" -derivedDataPath "$out/DerivedData" "${XCODEBUILD_FLAGS[@]}")
[[ -z "$(xcodebuild_quiet_flag)" ]] || common+=(-quiet)

if [[ "$platform" == macos || "$platform" == all ]]; then
  log "macOS app, $configuration, unsigned"
  xcodebuild_unsigned "${common[@]}" -scheme SuperBot-macOS -destination 'generic/platform=macOS' build
fi

if [[ "$platform" == ios || "$platform" == all ]]; then
  log "iOS Simulator app, $configuration, unsigned"
  xcodebuild_unsigned "${common[@]}" -scheme SuperBot-iOS -sdk iphonesimulator \
    -destination 'generic/platform=iOS Simulator' build
fi
