#!/usr/bin/env bash
# PS5 Etcher - native download transport regression (host-simulated Sce)
#
# Builds test/download_http_native_test.c, which compiles the real
# src/download_http.c with __SCE__ defined against scripted
# libSceHttp/libSceSsl stubs: oversized-response-header (GitHub 302)
# decoding, DNS/TLS/status error text, the raised response-header
# ceiling, and a GitHub-shaped redirect happy path.  No console and
# no network are involved.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
# shellcheck source=test/gate-env.sh
. "$HERE/gate-env.sh"
# REG-12: instrumented in the ASan pass (asserted by path+symbol).
SANFLAGS="$(gate_sanitize_cflags)"
CC="${CC:-cc}"
TMP="$(mktemp -d /tmp/opencode/download-http-native-XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

# shellcheck disable=SC2086
"$CC" -O1 -g $SANFLAGS -Wall -Wextra -Werror -Wno-unused-parameter -I"$ROOT/src" \
  -o "$TMP/download_http_native_test" "$HERE/download_http_native_test.c" \
  -lpthread

gate_instrumented_assert "$TMP/download_http_native_test"
echo "download-http-native: binary=$TMP/download_http_native_test sanitize=${ETCHER_SANITIZE:-0}"
"$TMP/download_http_native_test"
