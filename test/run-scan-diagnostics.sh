#!/usr/bin/env bash
# PS5 Etcher - focused read-only recovery-diagnostic tests (host build)
# File fixtures only; no real block device is opened or written.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
BIN="$ROOT/build-host/scan-diagnostics-test"

mkdir -p "$ROOT/build-host"

# Compile only the independent scan/platform layer (not the concurrently
# edited API/flash/update sources) so this focused suite stays runnable.
# shellcheck disable=SC2086
cc -O1 -g -Wall -Wextra -Wno-unused-parameter -Isrc -I"$ROOT/build-host" \
  -D_GNU_SOURCE -o "$BIN" "$HERE/scan_diagnostics_test.c" \
  "$ROOT/src/scan.c" "$ROOT/src/log.c" \
  "$ROOT/src/util.c" "$ROOT/src/platform_host.c" \
  -lpthread

timeout 120 "$BIN"
