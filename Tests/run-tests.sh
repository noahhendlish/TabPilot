#!/bin/bash
# Compiles the app source without its @main entry point, plus the unit tests, then runs them.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="$(mktemp -d)"
swiftc -DTABPILOT_TESTS -O -Xfrontend -disable-sandbox -o "$OUT/tests" TabPilot.swift Tests/MockCodexServer.swift Tests/main.swift
"$OUT/tests"
rm -rf "$OUT"
