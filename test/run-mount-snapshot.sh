#!/usr/bin/env bash
# PS5 Etcher - mount-snapshot fixture (host build, fake kernel)
# Exercises src/mount_snapshot.h - the same algorithm platform_ps5.c
# drives with a direct getfsstat(MNT_NOWAIT) syscall on the console.
# No hardware, no root, no real mounts are involved.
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
BIN="$BUILD_DIR/mount-snapshot-test"

mkdir -p "$BUILD_DIR"
echo "mount-snapshot: binary=$BIN sanitize=${ETCHER_SANITIZE:-0}"

# shellcheck disable=SC2086
cc -O1 -g $SANFLAGS -Wall -Wextra -Wno-unused-parameter -Isrc \
  -o "$BIN" "$HERE/mount_snapshot_test.c" -lpthread

gate_instrumented_assert "$BIN"
timeout 60 "$BIN"
