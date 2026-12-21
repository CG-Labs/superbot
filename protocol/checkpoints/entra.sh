#!/usr/bin/env bash
# C3, the Entra checkpoint (ADR 0380): two people, two Servers, one shared Bot, four clients.
#
# The Rust harness in botd's test binary serves the topology (two botds and a fake Entra
# tenant); each client suite signs in against it and writes evidence; `report` checks that
# every surface proved every invariant protocol/checkpoints/entra.json lists for it.
#
# Usage: protocol/checkpoints/entra.sh [--bin FILE] [--out DIR] COMMAND
#   bin            build botd's test binary if needed and print its path
#   server         run the Server suite
#   with CMD...    serve the topology while CMD runs (it reads SUPERBOT_CHECKPOINT_HARNESS)
#   windows        the Windows (Electron main process) suite
#   web            the web app's BrowserSession suite
#   apple          the iPhone, iPad and Mac suite (needs Swift)
#   report         check the evidence and write DIR/report.json
#   all            every suite this machine can run, then report; a suite it can't run
#                  leaves its surfaces unproved, so the report fails
#
# --bin defaults to $SUPERBOT_CHECKPOINT_BIN or a fresh build; --out to target/entra-checkpoint.
# Evidence goes to DIR/evidence/<surface>/<invariant>.json; each suite clears its own first.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
bin="${SUPERBOT_CHECKPOINT_BIN:-}"
out="$root/target/entra-checkpoint"

die() {
  echo "entra.sh: $*" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin) bin="${2:?--bin needs a file}"; shift 2 ;;
    --out) out="${2:?--out needs a directory}"; shift 2 ;;
    -h | --help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) break ;;
  esac
done
[[ $# -gt 0 ]] || die "no command; try --help"
mkdir -p "$out/evidence"
out="$(cd "$out" && pwd)"
export SUPERBOT_CHECKPOINT_DIR="$out/evidence"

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

# Serves the topology while "$@" runs, then stops it.
with_harness() {
  local descriptor pid status=0
  botd_bin >/dev/null
  descriptor="$out/harness.json"
  rm -f "$descriptor" "$descriptor.stop"
  SUPERBOT_CHECKPOINT_HARNESS="$descriptor" "$bin" --ignored --exact checkpoint_http_tests::harness --nocapture >"$out/harness.log" 2>&1 &
  pid=$!
  for _ in $(seq 1 600); do
    [[ -s "$descriptor" ]] && break
    kill -0 "$pid" 2>/dev/null || { cat "$out/harness.log" >&2; die "the harness stopped before it was up"; }
    sleep 0.1
  done
  [[ -s "$descriptor" ]] || { kill "$pid"; die "the harness didn't come up"; }
  SUPERBOT_CHECKPOINT_HARNESS="$descriptor" "$@" || status=$?
  touch "$descriptor.stop"
  wait "$pid" || { cat "$out/harness.log" >&2; [[ $status -ne 0 ]] || status=1; }
  return "$status"
}

client() {
  (cd "$root/apps/client" && "$@")
}

# Drops the named surfaces' evidence, so a suite that doesn't run this time proves nothing.
fresh() {
  local surface
  for surface in "$@"; do rm -rf "${SUPERBOT_CHECKPOINT_DIR:?}/$surface"; done
}

case "$1" in
  bin) botd_bin ;;
  server) fresh server && botd_bin >/dev/null && "$bin" checkpoint_http_tests:: ;;
  with) shift; [[ $# -gt 0 ]] || die "with needs a command"; with_harness "$@" ;;
  windows) fresh windows && with_harness client node --test electron/checkpoint.test.mjs ;;
  web) fresh web && with_harness client npx jest --ci src/__tests__/entraCheckpoint.test.ts ;;
  apple) fresh ios macos && with_harness swift test --package-path "$root/apps/apple/Packages/BotAuth" --force-resolved-versions --disable-xctest --filter EntraCheckpointTests ;;
  report)
    botd_bin >/dev/null
    SUPERBOT_CHECKPOINT_REPORT="$out/report.json" "$bin" --ignored --exact checkpoint_http_tests::every_surface_proved_every_invariant --nocapture
    echo "entra.sh: wrote $out/report.json"
    ;;
  all)
    botd_bin >/dev/null
    rm -rf "$out/evidence" "$out/report.json"
    mkdir -p "$out/evidence"
    "$0" --bin "$bin" --out "$out" server
    "$0" --bin "$bin" --out "$out" windows
    "$0" --bin "$bin" --out "$out" web
    if command -v swift >/dev/null; then "$0" --bin "$bin" --out "$out" apple; else echo "entra.sh: no Swift here, so no iPhone, iPad or Mac evidence" >&2; fi
    "$0" --bin "$bin" --out "$out" report
    ;;
  *) die "unknown command $1; try --help" ;;
esac
