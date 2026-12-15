#!/usr/bin/env bash
# PS5 Etcher - payload self-update unit test (host, hermetic).
#
# Compiles src/update.c against the local mock transport in
# test/update_test.c (no network: fixtures are synthetic PS5-shaped
# ELFs served from a mkdtemp sandbox, and the install directory is
# redirected with ETCHER_UPDATE_DIR).  The mock transport also
# implements download_http_json() (the transport's explicit JSON
# purpose, used by the updater for api.github.com release metadata)
# and serves generated metadata JSON for the fixture.  Extra CFLAGS
# can be passed via CFLAGS, e.g. sanitizers:
#
#   CFLAGS="-fsanitize=address,undefined" test/run-update.sh
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
# shellcheck source=test/gate-env.sh
. "$HERE/gate-env.sh"
# REG-12: the gate's ASan pass sets ETCHER_SANITIZE=1; honor it here
# (explicit CFLAGS still wins) and assert instrumentation below.
if [ -z "${CFLAGS:-}" ] && [ "${ETCHER_SANITIZE:-0}" = "1" ]; then
  CFLAGS="$(gate_sanitize_cflags)"
  export CFLAGS
fi
CC="${CC:-cc}"

SB="$(mktemp -d "${TMPDIR:-/tmp}/etcher-update-test.XXXXXX")"
cleanup() {
  [ "${ETCHER_KEEP:-0}" = 1 ] || rm -rf "$SB"
}
trap cleanup EXIT

echo "=== update test (sandbox: $SB) ==="
# shellcheck disable=SC2086 # CFLAGS word-splitting is intended
"$CC" -O1 -g -Wall -Wextra -Wno-unused-parameter ${CFLAGS:-} \
  -D_GNU_SOURCE -I"$ROOT/src" \
  -o "$SB/update-test" \
  "$HERE/update_test.c" "$ROOT/src/update.c" "$ROOT/src/util.c" "$ROOT/src/sha256.c" \
  -pthread

gate_instrumented_assert "$SB/update-test"
echo "update-test: binary=$SB/update-test sanitize=${ETCHER_SANITIZE:-0} cflags=${CFLAGS:-none}"
"$SB/update-test"
echo "update test passed"
