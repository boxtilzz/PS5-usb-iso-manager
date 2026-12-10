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
CC="${CC:-cc}"
TMP="$(mktemp -d /tmp/opencode/sector-align-XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

"$CC" -O1 -g -Wall -Wextra -fPIC -shared \
  -o "$TMP/sector_guard.so" "$HERE/sector_guard.c" -ldl
"$CC" -O1 -g -Wall -Wextra -I"$ROOT/src" \
  -o "$TMP/fat32_align_test" "$HERE/fat32_align_test.c" \
  "$ROOT/src/fat32.c" "$ROOT/src/sha256.c"

if [ "${1:-}" = "--full" ]; then
  LD_PRELOAD="$TMP/sector_guard.so" "$HERE/run.sh"
else
  LD_PRELOAD="$TMP/sector_guard.so" "$TMP/fat32_align_test"
fi
