#!/usr/bin/env bash
# Protocol v1's contract gate (Phase 1 slice C2, ADR 0368), run locally the way CI runs it:
#
#   1. Drift: the committed TypeScript bindings match openapi.yaml, and the Swift package's
#      inputs (contract symlink, exact generator pins) and every Protocol Version agree.
#   2. Fixtures: every canonical and negative trace in fixtures/ replays through Rust (server/),
#      Swift (SuperBotProtocol and apps/apple's BotAPI) and TypeScript (apps/client).
#   3. Parity: each runtime reported every fixture with the outcome conformance.json names.
#
# Needs cargo, Node 20 or later, and Swift 6.2 or later (Linux or macOS).
# Usage: protocol/v1/check.sh [--skip-swift]
set -euo pipefail

cd "$(dirname "$0")/../.."

skip_swift=false
for arg in "$@"; do
  case "$arg" in
    --skip-swift) skip_swift=true ;;
    *) echo "usage: protocol/v1/check.sh [--skip-swift]" >&2; exit 2 ;;
  esac
done

if ! $skip_swift && ! command -v swift >/dev/null; then
  echo "swift not found: install Swift 6.2 or later, or pass --skip-swift (parity is then not checked)" >&2
  exit 1
fi

# A directory given in SUPERBOT_CONFORMANCE_DIR keeps the reports (C4's candidate.sh reads them).
if [ -z "${SUPERBOT_CONFORMANCE_DIR:-}" ]; then
  SUPERBOT_CONFORMANCE_DIR="$(mktemp -d)"
  trap 'rm -rf "$SUPERBOT_CONFORMANCE_DIR"' EXIT
fi
mkdir -p "$SUPERBOT_CONFORMANCE_DIR"
export SUPERBOT_CONFORMANCE_DIR

step() { printf '\n=== %s\n' "$1"; }

step "TypeScript bindings against openapi.yaml"
(cd protocol/v1/codegen/typescript && npm ci --ignore-scripts --no-audit --no-fund --silent && npm run --silent check)

step "Rust: contract, every fixture, pins and versions"
cargo test --locked --test protocol_v1 --test protocol_contracts

step "TypeScript: apps/client replays every fixture"
(
  cd apps/client
  [ -d node_modules ] || npm ci --no-audit --no-fund
  npx jest --ci src/__tests__/protocol
)

if $skip_swift; then
  step "Swift skipped: cross-runtime parity not checked"
  exit 0
fi

step "Swift: SuperBotProtocol decodes every fixture"
swift test --package-path protocol/v1/codegen/swift --force-resolved-versions

step "Swift: BotAPI replays every fixture"
swift test --package-path apps/apple/Packages/BotAPI --force-resolved-versions

step "Parity: Rust, Swift and TypeScript each covered every fixture"
cargo test --locked --test protocol_contracts -- --ignored every_runtime_covered_every_fixture

step "Protocol v1 contracts hold in Rust, Swift and TypeScript"
