#!/usr/bin/env bash
# PS5 Etcher - sector-enforcing regression
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds the sector_guard LD_PRELOAD shim and runs the FAT32 recovery
# builder regression against a file-backed device.  With --full, the
# complete host suite (test/run.sh) runs under the same guard so any
# unaligned raw I/O in image mode fails too.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
# shellcheck source=test/gate-env.sh
. "$HERE/gate-env.sh"
CC="${CC:-cc}"
# REG-12: in the ASan pass the fat32 test binary is instrumented
# (asserted below) and the ASan runtime must precede the guard preload.
SANFLAGS="$(gate_sanitize_cflags)"
TMP="$(mktemp -d /tmp/opencode/sector-align-XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

"$CC" -O1 -g -Wall -Wextra -fPIC -shared \
  -o "$TMP/sector_guard.so" "$HERE/sector_guard.c" -ldl
# shellcheck disable=SC2086
"$CC" -O1 -g $SANFLAGS -Wall -Wextra -I"$ROOT/src" \
  -o "$TMP/fat32_align_test" "$HERE/fat32_align_test.c" \
  "$ROOT/src/fat32.c" "$ROOT/src/sha256.c"
gate_instrumented_assert "$TMP/fat32_align_test"
echo "sector-align: binary=$TMP/fat32_align_test sanitize=${ETCHER_SANITIZE:-0}"

if [ "${1:-}" = "--full" ]; then
  LD_PRELOAD="${ETCHER_PRELOAD_PREFIX:-}$TMP/sector_guard.so" "$HERE/run.sh"
else
  LD_PRELOAD="${ETCHER_PRELOAD_PREFIX:-}$TMP/sector_guard.so" "$TMP/fat32_align_test"
fi
