#!/usr/bin/env bash
# C4, the candidate gate (ADR 0392): for one commit, the evidence that botd and every Window
# Client hold M1 to M5, carry the Daily Briefing journey, and enable and roll back cleanly.
#
# Each suite runs through its own runner, and its report goes to DIR/results/<suite>/ with a
# meta.json holding how it exited. `bundle` reads those, C2's conformance reports (DIR/c2) and
# C3's report (DIR/c3/report.json) against protocol/checkpoints/candidate.json, and writes
# DIR/candidate.json and DIR/candidate.md. Anything missing, skipped or failed fails it.
#
# Usage: protocol/checkpoints/candidate.sh [--bin FILE] [--out DIR] COMMAND
#   bin         build botd's test binary if needed and print its path
#   server      botd's M1 to M5, Daily Briefing, source, Routine and sign-out tests
#   rehearsal   the enable and rollback rehearsal on the internal cohort
#   client      Windows and the web: apps/client's protocol tests in Jest, and Electron's
#               main process under node --test
#   apple       iPhone, iPad and Mac: apps/apple's packages (needs Swift)
#   c2          C2's conformance reports, from protocol/v1/check.sh (needs Swift)
#   c3          C3's report, from protocol/checkpoints/entra.sh all
#   parity      C2's parity check over DIR/c2
#   bundle      check everything and write the bundle
#   all         every step, then bundle; a step this machine can't run fails the bundle
#
# --bin defaults to $SUPERBOT_CANDIDATE_BIN or a fresh build; --out to target/candidate-gate.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
bin="${SUPERBOT_CANDIDATE_BIN:-}"
out="$root/target/candidate-gate"
botd_filters=(protocol:: briefing:: daily_routine:: source::http_tests checkpoint_http_tests::signing_out_ends_that_session_and_its_streams_only)
rehearsal=candidate_http_tests::rehearsal_the_internal_cohort_enables_and_rolls_back_cleanly
apple_packages=(BotAPI BotStore BotSync BotFeatures)
electron_tests=(electron/transport.test.mjs electron/sessions.test.mjs electron/desktop.test.mjs)

die() {
  echo "candidate.sh: $*" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin) bin="${2:?--bin needs a file}"; shift 2 ;;
    --out) out="${2:?--out needs a directory}"; shift 2 ;;
    -h | --help) sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) break ;;
  esac
done
[[ $# -gt 0 ]] || die "no command; try --help"
mkdir -p "$out/results"
out="$(cd "$out" && pwd)"

botd_bin() {
  if [[ -z "$bin" ]]; then
    bin="$(cd "$root" && cargo test --locked --bin botd --no-run --message-format=json 2>/dev/null |
      sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1)"
    [[ -n "$bin" ]] || die "couldn't build botd's test binary"
  fi
  [[ -x "$bin" ]] || die "$bin isn't an executable"
  bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"
  echo "$bin"
}

# run_suite SUITE RUNNER COMMAND FUNCTION: runs FUNCTION with the suite's fresh results
# directory, then records how it exited. Keeps the exit status, so CI fails the step too.
run_suite() {
  local suite="$1" runner="$2" command="$3" fn="$4" dir status=0
  dir="$out/results/$suite"
  rm -rf "$dir"
  mkdir -p "$dir"
  "$fn" "$dir" || status=$?
  printf '{"suite":"%s","status":%d,"runner":"%s","command":"%s"}\n' "$suite" "$status" "$runner" "$command" >"$dir/meta.json"
  echo "candidate.sh: $suite exited $status"
  return "$status"
}

botd_suite() { (cd "$root/server" && "$bin" "${botd_filters[@]}") 2>&1 | tee "$1/botd.log"; }
rehearsal_suite() { (cd "$root/server" && "$bin" --exact "$rehearsal") 2>&1 | tee "$1/rehearsal.log"; }
jest_suite() { (cd "$root/apps/client" && npx jest --ci --json --outputFile="$1/client.json" src/__tests__/protocol); }
electron_suite() {
  (cd "$root/apps/client" && node --test \
    --test-reporter=spec --test-reporter-destination=stdout \
    --test-reporter="$root/protocol/checkpoints/candidate-node-reporter.mjs" --test-reporter-destination="$1/electron.jsonl" \
    "${electron_tests[@]}")
}
apple_suite() {
  local package status=0
  for package in "${apple_packages[@]}"; do
    swift test --package-path "$root/apps/apple/Packages/$package" --force-resolved-versions --disable-xctest --xunit-output "$1/$package.xml" || status=$?
  done
  return "$status"
}
parity_suite() {
  (cd "$root" && SUPERBOT_CONFORMANCE_DIR="$out/c2" cargo test --locked --test protocol_contracts -- --ignored --exact every_runtime_covered_every_fixture) 2>&1 | tee "$1/c2-parity.log"
}

client_deps() {
  [[ -d "$root/apps/client/node_modules" ]] || (cd "$root/apps/client" && npm ci --no-audit --no-fund)
}

case "$1" in
  bin) botd_bin ;;
  server) botd_bin >/dev/null && run_suite "botd" "botd test binary" "cargo test --bin botd -- ${botd_filters[*]}" botd_suite ;;
  rehearsal) botd_bin >/dev/null && run_suite "rehearsal" "botd test binary" "cargo test --bin botd -- --exact $rehearsal" rehearsal_suite ;;
  client)
    client_deps
    status=0
    run_suite "client" "jest, Node $(node --version)" "npx jest --ci --json src/__tests__/protocol" jest_suite || status=$?
    run_suite "electron" "node --test, Node $(node --version)" "node --test ${electron_tests[*]}" electron_suite || status=$?
    exit "$status"
    ;;
  apple)
    command -v swift >/dev/null || die "swift not found: install Swift 6.2 or later"
    run_suite "apple" "swift test, $(swift --version 2>/dev/null | head -n 1)" "swift test --disable-xctest --xunit-output for ${apple_packages[*]}" apple_suite
    ;;
  c2)
    rm -rf "$out/c2"
    mkdir -p "$out/c2"
    SUPERBOT_CONFORMANCE_DIR="$out/c2" "$root/protocol/v1/check.sh"
    ;;
  c3) botd_bin >/dev/null && "$root/protocol/checkpoints/entra.sh" --bin "$bin" --out "$out/c3" all ;;
  parity) run_suite "c2-parity" "cargo test" "cargo test --test protocol_contracts -- --ignored --exact every_runtime_covered_every_fixture" parity_suite ;;
  bundle)
    botd_bin >/dev/null
    commit="${GITHUB_SHA:-$(git -C "$root" rev-parse HEAD 2>/dev/null || true)}"
    status=0
    (cd "$root/server" && SUPERBOT_CANDIDATE_DIR="$out" SUPERBOT_CANDIDATE_COMMIT="$commit" "$bin" --ignored --exact candidate_http_tests::candidate_bundle) || status=$?
    [[ -f "$out/candidate.md" ]] && cat "$out/candidate.md"
    echo "candidate.sh: wrote $out/candidate.json and $out/candidate.md"
    exit "$status"
    ;;
  all)
    botd_bin >/dev/null
    rm -rf "$out/results" "$out/c2" "$out/c3" "$out/candidate.json" "$out/candidate.md"
    mkdir -p "$out/results"
    for step in server rehearsal client apple c2 c3 parity; do
      "$0" --bin "$bin" --out "$out" "$step" || echo "candidate.sh: $step failed; the bundle will say so" >&2
    done
    "$0" --bin "$bin" --out "$out" bundle
    ;;
  *) die "unknown command $1; try --help" ;;
esac
