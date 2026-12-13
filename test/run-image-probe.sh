#!/usr/bin/env bash
# PS5 Etcher - source-format probe / GPT parser regressions (host build)
# Regular-file fixtures only; no real device is opened.  Covers
# image_probe_test (structure recognition, recovery gate, wrapping-LBA
# bounds) and gpt_exact_fit_test (GPT grow / in-place rewrite on
# exact-fit and larger targets).
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
mkdir -p "$ROOT/build-host"

# shellcheck disable=SC2086
cc -O1 -g -Wall -Wextra -Wno-unused-parameter -Isrc -I"$ROOT/build-host" \
  -D_GNU_SOURCE -o "$ROOT/build-host/image-probe-test" \
  "$HERE/image_probe_test.c" \
  "$ROOT/src/image.c" "$ROOT/src/util.c" -lpthread

timeout 120 "$ROOT/build-host/image-probe-test"

# shellcheck disable=SC2086
cc -O1 -g -Wall -Wextra -Wno-unused-parameter -Isrc -I"$ROOT/build-host" \
  -D_GNU_SOURCE -o "$ROOT/build-host/gpt-exact-fit-test" \
  "$HERE/gpt_exact_fit_test.c" \
  "$ROOT/src/image.c" "$ROOT/src/util.c" -lpthread

timeout 120 "$ROOT/build-host/gpt-exact-fit-test"
