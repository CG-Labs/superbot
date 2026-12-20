#!/usr/bin/env bash
# Builds and tests every local Swift package with `swift test`, on macOS or Linux.
# On Linux the SwiftUI parts compile out and only the portable code is tested.
# Each package's committed Package.resolved must match its manifest.
set -euo pipefail

cd "$(dirname "$0")/../Packages"

packages=(BotAPI BotAuth BotStore BotSync BotDesign BotFeatures)
for package in "${packages[@]}"; do
  echo "--- $package"
  swift test --package-path "$package" --force-resolved-versions "$@"
done
