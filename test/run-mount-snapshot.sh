#!/usr/bin/env bash
# PS5 Etcher - mount-snapshot fixture (host build, fake kernel)
# Exercises src/mount_snapshot.h - the same algorithm platform_ps5.c
# drives with a direct getfsstat(MNT_NOWAIT) syscall on the console.
# No hardware, no root, no real mounts are involved.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
BIN="$ROOT/build-host/mount-snapshot-test"

mkdir -p "$ROOT/build-host"

cc -O1 -g -Wall -Wextra -Wno-unused-parameter -Isrc \
  -o "$BIN" "$HERE/mount_snapshot_test.c" -lpthread

timeout 60 "$BIN"
