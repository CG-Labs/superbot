#!/usr/bin/env bash
# The Mac CI run (ADR 0361): preflight, generate the Xcode project, lint, build both apps
# unsigned, run the package, macOS and iOS Simulator tests, run the Entra checkpoint's Apple
# suite when Rust is installed (ADR 0380), and pack the unsigned apps. The apple workflow's
# `mac` job runs it with --runner on the self-hosted unsigned runner; on your own Mac, run it
# without. --dry-run prints every command, and works on Linux.
set -euo pipefail
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "$0")/lib.sh"

all_steps="preflight,generate,lint,build,test,checkpoint,package"

usage() {
  cat <<EOF
Usage: ci-mac.sh [--out DIR] [--steps LIST] [--runner] [--dry-run]

  --out DIR     Build output: DerivedData, results/, artifacts/ (default apps/apple/build/ci)
  --steps LIST  Comma-separated, in order, from: $all_steps (default all)
  --runner      Enforce the unsigned runner's isolation checks in preflight
  --dry-run     Print the commands without running them
EOF
}

out="$DEFAULT_OUT"
steps="$all_steps"
runner=0
while (($#)); do
  case "$1" in
    --out) [[ $# -ge 2 ]] || usage_error "--out needs a directory"; out="$2"; shift ;;
    --steps) [[ $# -ge 2 ]] || usage_error "--steps needs a list"; steps="$2"; shift ;;
    --runner) runner=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; usage_error "unknown argument: $1" ;;
  esac
  shift
done
out="$(abs_path "$out")"

IFS=, read -r -a chosen <<<"$steps"
((${#chosen[@]})) || usage_error "--steps is empty"
for step in "${chosen[@]}"; do
  case ",$all_steps," in *",$step,"*) ;; *) usage_error "unknown step: $step (from $all_steps)" ;; esac
done

begin() {
  if [[ "${GITHUB_ACTIONS:-}" == true ]]; then echo "::group::$1"; else log "step: $1"; fi
}
end() {
  if [[ "${GITHUB_ACTIONS:-}" == true ]]; then echo "::endgroup::"; fi
}

for step in "${chosen[@]}"; do
  begin "$step"
  case "$step" in
    preflight)
      if ((runner)); then "$SCRIPTS_DIR/preflight.sh" --runner; else "$SCRIPTS_DIR/preflight.sh"; fi ;;
    generate) "$SCRIPTS_DIR/generate-project.sh" ;;
    lint) "$SCRIPTS_DIR/lint.sh" ;;
    build) "$SCRIPTS_DIR/build.sh" --out "$out" --configuration Release ;;
    test) "$SCRIPTS_DIR/test.sh" --out "$out" ;;
    checkpoint)
      # C3 (ADR 0380) on a real Mac, against botds built from this checkout: evidence in
      # $out/checkpoint for C4. Without Rust the Linux run's evidence stands alone.
      if dry_run || command -v cargo >/dev/null; then
        run "$REPO_DIR/protocol/checkpoints/entra.sh" --out "$out/checkpoint" apple
      else
        log "no cargo on this Mac: skipping the Entra checkpoint"
      fi ;;
    package) "$SCRIPTS_DIR/package.sh" --out "$out" --configuration Release ;;
  esac
  end
done

if dry_run; then log "dry run done: $steps"; else log "done: $steps"; fi
