#!/usr/bin/env bash
# PS5 Etcher - dedicated target-safety regressions (host build only)
# Mount-error fail-closed handling, pinned-descriptor target identity /
# same-size node replacement, hash-loop cancellation, PUP overwrite_all.
# This is separate from the main suites (test/run.sh, test/run-asan.sh).
#
# REG-12: build dir, objects and sanitizer flags follow the gate pass
# (ETCHER_BUILD_DIR / ETCHER_HOST_BIN / ETCHER_SANITIZE from
# test/gate-env.sh).  The ASan pass links build-asan objects and
# compiles this test instrumented, asserted by path+symbol — never
# hardcoded build-host objects, which silently ran uninstrumented.
# The test binary itself picks a roomy, preflighted sandbox
# (ETCHER_TEST_TMPDIR / TMPDIR / /workspace/home/.c / ...).
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
# shellcheck source=test/gate-env.sh
. "$HERE/gate-env.sh"

BUILD_DIR="$(gate_build_dir)"
SANFLAGS="$(gate_sanitize_cflags)"
BIN="$BUILD_DIR/target-safety-test"

case "$BUILD_DIR" in
  *"/build-asan"|*"/build-asan/"*)
    make -C "$ROOT" -f Makefile.asan >/dev/null
    ;;
  *)
    make -C "$ROOT" -f Makefile.host >/dev/null
    ;;
esac

for obj in flash image fat32 scan log util sha256 platform_host; do
  [ -f "$BUILD_DIR/$obj.o" ] || {
    echo "FAIL: expected object $BUILD_DIR/$obj.o missing -- WHY: this suite links the gate pass's own objects by path; HOW: check ETCHER_BUILD_DIR/ETCHER_HOST_BIN and rebuild (make -f Makefile.host or Makefile.asan)" >&2
    exit 1
  }
done

echo "target-safety: binary=$BIN build_dir=$BUILD_DIR sanitize=${ETCHER_SANITIZE:-0} flags=${SANFLAGS:-none}"
# shellcheck disable=SC2086
cc -O1 -g $SANFLAGS -Wall -Wextra -Wno-unused-parameter -Isrc -I"$BUILD_DIR" \
  -D_GNU_SOURCE -o "$BIN" "$HERE/target_safety_test.c" \
  "$BUILD_DIR/flash.o" "$BUILD_DIR/image.o" \
  "$BUILD_DIR/fat32.o" "$BUILD_DIR/scan.o" \
  "$BUILD_DIR/log.o" "$BUILD_DIR/util.o" \
  "$BUILD_DIR/sha256.o" "$BUILD_DIR/platform_host.o" \
  -Wl,--wrap=platform_open_media -Wl,--wrap=platform_unmount -lpthread -llzma

gate_instrumented_assert "$BIN"

timeout 300 "$BIN"
