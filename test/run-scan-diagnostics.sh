#!/usr/bin/env bash
# PS5 Etcher - focused read-only recovery-diagnostic tests (host build)
# File fixtures only; no real block device is opened or written.
# REG-12: output dir + sanitizer flags follow the gate pass
# (ETCHER_BUILD_DIR/ETCHER_SANITIZE), asserted instrumented in ASan.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
# shellcheck source=test/gate-env.sh
. "$HERE/gate-env.sh"
BUILD_DIR="$(gate_build_dir)"
SANFLAGS="$(gate_sanitize_cflags)"
BIN="$BUILD_DIR/scan-diagnostics-test"

mkdir -p "$BUILD_DIR"
echo "scan-diagnostics: binary=$BIN sanitize=${ETCHER_SANITIZE:-0}"

# Compile only the independent scan/platform layer (not the concurrently
# edited API/flash/update sources) so this focused suite stays runnable.
# shellcheck disable=SC2086
cc -O1 -g $SANFLAGS -Wall -Wextra -Wno-unused-parameter -Isrc -I"$BUILD_DIR" \
  -D_GNU_SOURCE -o "$BIN" "$HERE/scan_diagnostics_test.c" \
  "$ROOT/src/scan.c" "$ROOT/src/log.c" \
  "$ROOT/src/util.c" "$ROOT/src/platform_host.c" \
  -lpthread

gate_instrumented_assert "$BIN"
timeout 120 "$BIN"
