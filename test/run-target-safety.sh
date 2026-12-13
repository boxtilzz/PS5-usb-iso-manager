#!/usr/bin/env bash
# PS5 Etcher - dedicated target-safety regressions (host build only)
# Mount-error fail-closed handling, pinned-descriptor target identity /
# same-size node replacement, hash-loop cancellation, PUP overwrite_all.
# This is separate from the main suites (test/run.sh, test/run-asan.sh).
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
BIN="$ROOT/build-host/target-safety-test"

make -C "$ROOT" -f Makefile.host >/dev/null

# shellcheck disable=SC2086
cc -O1 -g -Wall -Wextra -Wno-unused-parameter -Isrc -I"$ROOT/build-host" \
  -D_GNU_SOURCE -o "$BIN" "$HERE/target_safety_test.c" \
  "$ROOT/build-host/flash.o" "$ROOT/build-host/image.o" \
  "$ROOT/build-host/fat32.o" "$ROOT/build-host/scan.o" \
  "$ROOT/build-host/log.o" "$ROOT/build-host/util.o" \
  "$ROOT/build-host/sha256.o" "$ROOT/build-host/platform_host.o" \
  -Wl,--wrap=platform_open_media -Wl,--wrap=platform_unmount -lpthread -llzma

timeout 300 "$BIN"
