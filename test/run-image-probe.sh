#!/usr/bin/env bash
# PS5 Etcher - source-format probe / GPT parser regressions (host build)
# Regular-file fixtures only; no real device is opened.  Covers
# image_probe_test (structure recognition, recovery gate, wrapping-LBA
# bounds) and gpt_exact_fit_test (GPT grow / in-place rewrite on
# exact-fit and larger targets).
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

mkdir -p "$BUILD_DIR"
echo "image-probe: build_dir=$BUILD_DIR sanitize=${ETCHER_SANITIZE:-0}"

# shellcheck disable=SC2086
cc -O1 -g $SANFLAGS -Wall -Wextra -Wno-unused-parameter -Isrc -I"$BUILD_DIR" \
  -D_GNU_SOURCE -o "$BUILD_DIR/image-probe-test" \
  "$HERE/image_probe_test.c" \
  "$ROOT/src/image.c" "$ROOT/src/util.c" -lpthread

gate_instrumented_assert "$BUILD_DIR/image-probe-test"
timeout 120 "$BUILD_DIR/image-probe-test"

# shellcheck disable=SC2086
cc -O1 -g $SANFLAGS -Wall -Wextra -Wno-unused-parameter -Isrc -I"$BUILD_DIR" \
  -D_GNU_SOURCE -o "$BUILD_DIR/gpt-exact-fit-test" \
  "$HERE/gpt_exact_fit_test.c" \
  "$ROOT/src/image.c" "$ROOT/src/util.c" -lpthread

gate_instrumented_assert "$BUILD_DIR/gpt-exact-fit-test"
timeout 120 "$BUILD_DIR/gpt-exact-fit-test"
