#!/usr/bin/env bash
# PS5 Etcher - pinned Bluefin preset backend regression
#
# Builds test/download_preset_test.c against the real src/download.c
# with a stub transport serving canned bytes (no network), and runs
# it: preset table pins, restart-proof reference lookup, invalid
# preset rejection, fail-closed preset downloads (nothing published),
# plus the custom-download publish/mismatch regression, the
# mid-download destination race, and the non-directory-root error.
# The suite runs twice: normally (hard-link publish), then under
# LD_PRELOAD of test/linkat_fail_preload.c, which fails every
# linkat() with EOPNOTSUPP to prove the atomic O_EXCL-claim rename
# fallback publishes (and refuses to clobber) identically.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
# shellcheck source=test/gate-env.sh
. "$HERE/gate-env.sh"
# REG-12: instrumented in the ASan pass (asserted), ASan runtime first
# under the fault-injection preload.
SANFLAGS="$(gate_sanitize_cflags)"
CC="${CC:-cc}"
mkdir -p "${TMPDIR:-/tmp/opencode}"
TMP="$(mktemp -d "${TMPDIR:-/tmp/opencode}/download-preset-XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# shellcheck disable=SC2086
"$CC" -O1 -g $SANFLAGS -Wall -Wextra -Werror -I"$ROOT/src" \
  -o "$TMP/download_preset_test" "$HERE/download_preset_test.c" \
  "$ROOT/src/download.c" "$ROOT/src/download_range.c" "$ROOT/src/download_netinit.c" "$ROOT/src/util.c" "$ROOT/src/sha256.c" -lpthread

gate_instrumented_assert "$TMP/download_preset_test"
echo "download-preset: binary=$TMP/download_preset_test sanitize=${ETCHER_SANITIZE:-0}"
"$TMP/download_preset_test"

"$CC" -O1 -g -Wall -Wextra -Werror -shared -fPIC \
  -o "$TMP/linkat_fail_preload.so" "$HERE/linkat_fail_preload.c"

echo "--- second pass: linkat() unsupported (EOPNOTSUPP preload) ---"
LD_PRELOAD="${ETCHER_PRELOAD_PREFIX:-}$TMP/linkat_fail_preload.so" "$TMP/download_preset_test"
