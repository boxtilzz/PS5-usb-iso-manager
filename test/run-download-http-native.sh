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
CC="${CC:-cc}"
TMP="$(mktemp -d /tmp/opencode/download-http-native-XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

"$CC" -O1 -g -Wall -Wextra -Werror -Wno-unused-parameter -I"$ROOT/src" \
  -o "$TMP/download_http_native_test" "$HERE/download_http_native_test.c" \
  -lpthread

"$TMP/download_http_native_test"
