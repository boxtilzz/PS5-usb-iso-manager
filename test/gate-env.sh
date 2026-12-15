#!/usr/bin/env bash
# gate-env.sh - gate binary/build contract for test/run-*.sh (sourced)
#
# test/check-host.sh run_all() sets, per pass:
#   ETCHER_HOST_BIN        absolute path of THE host binary this pass
#                          must run (build-host/etcher-host or
#                          build-asan/etcher-asan)
#   ETCHER_BUILD_DIR       directory holding that binary + its .o files
#   ETCHER_SANITIZE        1 in the ASan pass, 0 otherwise
#   ETCHER_PRELOAD_PREFIX  libasan prefix for fault-injection preloads
#                          (ASan pass only; already exported by the gate)
#
# Standalone runs default to build-host (normal objects, no sanitize).
# Suites MUST resolve their server binary / object dir through these
# variables and assert them (gate_binary_assert): hardcoded
# build-host paths silently ran the non-instrumented normal binary
# during the ASan pass (REG-12).
# SPDX-License-Identifier: GPL-3.0-or-later

gate_build_dir() {
  if [ -n "${ETCHER_BUILD_DIR:-}" ]; then
    printf '%s\n' "$ETCHER_BUILD_DIR"
  elif [ -n "${ETCHER_HOST_BIN:-}" ]; then
    dirname "$ETCHER_HOST_BIN"
  else
    printf '%s\n' "${ROOT:-.}/build-host"
  fi
}

gate_sanitize_cflags() {
  # Matches Makefile.asan (-fsanitize=address) so auxiliary test
  # binaries are instrumented at the same level as the server binary.
  if [ "${ETCHER_SANITIZE:-0}" = "1" ]; then
    printf '%s\n' "-fsanitize=address"
  fi
}

gate_binary_is_instrumented() {
  local bin="${1:-}"

  [ -n "$bin" ] && [ -f "$bin" ] || return 1
  if command -v nm >/dev/null 2>&1; then
    if nm "$bin" 2>/dev/null | grep -q '__asan_init\|__asan_report'; then
      return 0
    fi
  fi
  grep -a -q '__asan_init' "$bin" 2>/dev/null
}

gate_binary_assert() {
  local bin="${1:-}"

  if [ -z "$bin" ] || [ ! -x "$bin" ]; then
    echo "FAIL: gate binary not executable: '${bin:-}' -- WHY: suites must run the binary built for this gate pass, asserted by path; HOW: run via test/check-host.sh, or build it (make -f Makefile.host / Makefile.asan) and set ETCHER_HOST_BIN" >&2
    exit 1
  fi
  if [ "${ETCHER_SANITIZE:-0}" = "1" ]; then
    case "$bin" in
      *"/build-asan/"*) ;;
      *)
        echo "FAIL: ASan gate must use the instrumented build-asan binary, got '$bin' -- WHY: a hardcoded build-host path silently runs the non-instrumented normal binary; HOW: set ETCHER_HOST_BIN to build-asan/etcher-asan (test/check-host.sh does this per pass)" >&2
        exit 1
        ;;
    esac
    if ! gate_binary_is_instrumented "$bin"; then
      echo "FAIL: '$bin' is not ASan-instrumented (no __asan_init) -- WHY: the ASan pass would be vacuous; HOW: rebuild with make -f Makefile.asan and point ETCHER_HOST_BIN at build-asan/etcher-asan" >&2
      exit 1
    fi
  fi
}

gate_instrumented_assert() {
  # For freshly compiled auxiliary test binaries in the ASan pass.
  local bin="${1:-}"

  if [ -z "$bin" ] || [ ! -x "$bin" ]; then
    echo "FAIL: auxiliary test binary not executable: '${bin:-}' -- WHY: the suite must run the binary it just built for this pass; HOW: check the compile step and ETCHER_BUILD_DIR" >&2
    exit 1
  fi
  if [ "${ETCHER_SANITIZE:-0}" = "1" ] && ! gate_binary_is_instrumented "$bin"; then
    echo "FAIL: auxiliary binary '$bin' is not ASan-instrumented -- WHY: compiling without the gate sanitizer flags silently skips sanitizer coverage; HOW: add \$(gate_sanitize_cflags) to the compile line (test/gate-env.sh)" >&2
    exit 1
  fi
}
