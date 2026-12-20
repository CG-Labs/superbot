#!/usr/bin/env bash
# Generates SuperBot.xcodeproj from project.yml with XcodeGen, then checks the generation is
# clean: it changes no tracked file, the project stays gitignored, and generating again gives
# the same project.pbxproj.
set -euo pipefail
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "$0")/lib.sh"

usage() {
  cat <<'EOF'
Usage: generate-project.sh [--dry-run]

Writes apps/apple/SuperBot.xcodeproj (gitignored) and checks the generation is clean.
EOF
}

while (($#)); do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; usage_error "unknown argument: $1" ;;
  esac
  shift
done

require_macos
require_tool xcodegen "brew install xcodegen"
require_tool git

cd "$APPLE_DIR"

if dry_run; then
  run xcodegen generate --spec project.yml --quiet
  log "(dry run) would check: no tracked changes, project gitignored, a second generation identical"
  exit 0
fi

# What git sees under apps/apple: status, the tracked changes' contents and each untracked
# file's hash, so a file you were already editing can't hide a change generation makes.
snapshot() {
  git -C "$REPO_DIR" status --porcelain -- apps/apple
  git -C "$REPO_DIR" diff HEAD --binary -- apps/apple | sha256_file
  git -C "$REPO_DIR" ls-files -z --others --exclude-standard -- apps/apple \
    | while IFS= read -r -d '' f; do sha256_file "$REPO_DIR/$f"; done
}

before="$(snapshot)"
run xcodegen generate --spec project.yml --quiet
[[ -f "$PROJECT/project.pbxproj" ]] || die "xcodegen wrote no $PROJECT/project.pbxproj"

after="$(snapshot)"
if [[ "$before" != "$after" ]]; then
  diff <(printf '%s\n' "$before") <(printf '%s\n' "$after") >&2 || true
  die "xcodegen generate changed files git tracks or doesn't ignore"
fi

git -C "$REPO_DIR" check-ignore -q apps/apple/SuperBot.xcodeproj \
  || die "SuperBot.xcodeproj isn't gitignored; it must never be committed"
if [[ -n "$(git -C "$REPO_DIR" ls-files -- 'apps/apple/*.xcodeproj' 'apps/apple/*.xcworkspace')" ]]; then
  die "a generated Xcode project is committed under apps/apple; remove it"
fi

first="$(mktemp)"
trap 'rm -f "$first"' EXIT
cp "$PROJECT/project.pbxproj" "$first"
run xcodegen generate --spec project.yml --quiet
cmp -s "$first" "$PROJECT/project.pbxproj" \
  || die "a second xcodegen generate wrote a different project.pbxproj; generation isn't deterministic"

log "SuperBot.xcodeproj generated cleanly"
