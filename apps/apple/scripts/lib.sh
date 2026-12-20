# shellcheck shell=bash
# shellcheck disable=SC2034 # the scripts that source this use its variables
# Shared by the Apple build scripts (ADR 0361). Source it; don't run it.

APPLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_DIR="$(cd "$APPLE_DIR/../.." && pwd)"
SCRIPTS_DIR="$APPLE_DIR/scripts"
DEFAULT_OUT="$APPLE_DIR/build/ci"
PROJECT="$APPLE_DIR/SuperBot.xcodeproj"
export APPLE_DIR REPO_DIR SCRIPTS_DIR

# On every xcodebuild command line. Command-line settings beat project.yml and Local.xcconfig,
# so these builds never sign, even on a Mac that holds an identity.
UNSIGNED_SETTINGS=(
  CODE_SIGNING_ALLOWED=NO
  CODE_SIGNING_REQUIRED=NO
  CODE_SIGN_IDENTITY=""
  DEVELOPMENT_TEAM=""
  PROVISIONING_PROFILE_SPECIFIER=""
)

# On every xcodebuild that builds. The only package plugin is the pinned OpenAPI generator that
# writes protocol v1's Swift bindings (ADR 0364); this trusts it without Xcode's prompt.
# Warnings are errors per target, in project.yml and each package's manifest, never here: a
# command-line setting reaches every target, the generated protocol code included.
XCODEBUILD_FLAGS=(
  -skipPackagePluginValidation
)

DRY_RUN="${DRY_RUN:-0}"
export DRY_RUN

log() { printf '==> %s\n' "$*" >&2; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
usage_error() { printf '%s\n' "$*" >&2; exit 2; }

dry_run() { [[ "$DRY_RUN" == 1 ]]; }

# Prints the command, then runs it unless this is a dry run.
run() {
  local quoted
  quoted="$(printf '%q ' "$@")"
  printf '+ %s\n' "${quoted% }" >&2
  dry_run && return 0
  "$@"
}

xcodebuild_unsigned() {
  run xcodebuild "$@" "${UNSIGNED_SETTINGS[@]}"
}

xcodebuild_quiet_flag() {
  [[ "${SUPERBOT_XCODEBUILD_VERBOSE:-0}" == 1 ]] || printf '%s\n' -quiet
}

on_macos() { [[ "$(uname -s)" == Darwin ]]; }

require_macos() {
  dry_run && return 0
  on_macos || die "$(basename "$0") needs macOS with Xcode; use --dry-run to see what it would do"
}

require_tool() {
  dry_run && return 0
  command -v "$1" >/dev/null 2>&1 || die "$1 not found${2:+: $2}"
}

# Absolute path, without requiring it to exist yet.
abs_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "$PWD" "$1" ;;
  esac
}

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$@"
  else
    sha256sum "$@"
  fi
}
