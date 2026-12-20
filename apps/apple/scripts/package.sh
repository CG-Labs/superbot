#!/usr/bin/env bash
# Packages the unsigned apps that build.sh made: one tarball per app in <out>/artifacts, with
# SHA256SUMS and BUILD-INFO.txt. Refuses an app carrying a provisioning profile or a signature
# from an identity; the only signature allowed is the ad-hoc one Apple silicon's linker adds.
# These are for testing, not distribution: Gatekeeper blocks them.
set -euo pipefail
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "$0")/lib.sh"

usage() {
  cat <<'EOF'
Usage: package.sh [--out DIR] [--configuration Release|Debug] [--dry-run]

  --out DIR        The directory build.sh used (default apps/apple/build/ci)
  --configuration  The configuration build.sh built (default Release)
EOF
}

out="$DEFAULT_OUT"
configuration=Release
while (($#)); do
  case "$1" in
    --out) [[ $# -ge 2 ]] || usage_error "--out needs a directory"; out="$2"; shift ;;
    --configuration) [[ $# -ge 2 ]] || usage_error "--configuration needs a value"; configuration="$2"; shift ;;
    --dry-run) DRY_RUN=1 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; usage_error "unknown argument: $1" ;;
  esac
  shift
done
case "$configuration" in Release | Debug) ;; *) usage_error "--configuration must be Release or Debug" ;; esac
out="$(abs_path "$out")"

products="$out/DerivedData/Build/Products"
artifacts="$out/artifacts"
apps=(
  "macOS:$products/$configuration/SuperBot.app"
  "iOS-Simulator:$products/$configuration-iphonesimulator/SuperBot.app"
)

assert_unsigned() {
  local app="$1" profiles info
  profiles="$(find "$app" \( -name embedded.mobileprovision -o -name embedded.provisionprofile \) -print)"
  [[ -z "$profiles" ]] || die "$app carries a provisioning profile: $profiles"
  if ! command -v codesign >/dev/null 2>&1; then
    log "codesign not found; checked $app for provisioning profiles only"
    return 0
  fi
  # Fails with "code object is not signed at all" when there's no signature.
  info="$(codesign -dvv "$app" 2>&1)" || return 0
  if grep -q '^Authority=' <<<"$info" || grep '^TeamIdentifier=' <<<"$info" | grep -vq '=not set$'; then
    printf '%s\n' "$info" >&2
    die "$app is signed by an identity; the unsigned lane must never sign"
  fi
}

if dry_run; then
  for entry in "${apps[@]}"; do
    log "(dry run) would check ${entry#*:} is unsigned and pack it as SuperBot-${entry%%:*}-unsigned.tar.gz"
  done
  log "(dry run) would write $artifacts/SHA256SUMS and BUILD-INFO.txt"
  exit 0
fi

rm -rf "$artifacts"
mkdir -p "$artifacts"
names=()
for entry in "${apps[@]}"; do
  label="${entry%%:*}"
  app="${entry#*:}"
  [[ -d "$app" ]] || die "no $app; run scripts/build.sh --configuration $configuration first"
  assert_unsigned "$app"
  name="SuperBot-$label-unsigned.tar.gz"
  run env COPYFILE_DISABLE=1 tar -C "$(dirname "$app")" -czf "$artifacts/$name" SuperBot.app
  names+=("$name")
done

(cd "$artifacts" && sha256_file "${names[@]}" >SHA256SUMS)

{
  echo "SuperBot Apple apps, unsigned (ADR 0361). For testing only: not for distribution."
  echo "commit: $(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "configuration: $configuration"
  echo "signing: none (CODE_SIGNING_ALLOWED=NO, CODE_SIGNING_REQUIRED=NO, CODE_SIGN_IDENTITY=\"\")"
  if command -v xcodebuild >/dev/null 2>&1; then
    echo "xcode: $(xcodebuild -version | tr '\n' ' ')"
  fi
  echo "built: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} >"$artifacts/BUILD-INFO.txt"

log "unsigned apps packed in $artifacts:"
cat "$artifacts/SHA256SUMS" >&2
