#!/usr/bin/env bash
# PS5 Etcher - pinned Bluefin preset backend regression
#
# Builds test/download_preset_test.c against the real src/download.c
# with a stub transport serving canned bytes (no network), and runs
# it: preset table pins, restart-proof reference lookup, invalid
# preset rejection, fail-closed preset downloads (nothing published),
# plus the custom-download publish/mismatch regression.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
CC="${CC:-cc}"
TMP="$(mktemp -d /tmp/opencode/download-preset-XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

"$CC" -O1 -g -Wall -Wextra -Werror -I"$ROOT/src" \
  -o "$TMP/download_preset_test" "$HERE/download_preset_test.c" \
  "$ROOT/src/download.c" "$ROOT/src/sha256.c" -lpthread

"$TMP/download_preset_test"
