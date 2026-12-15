#!/usr/bin/env bash
# PS5 USB ISO Manager - unified host-only release gate.
#
#   bash test/check-host.sh [normal|asan|all]     (default: all)
#
# Builds the host binary (clean) and runs ONE identical suite list
# against it; "asan" rebuilds with Address/UndefinedBehavior
# sanitizers and runs the same list, failing on any sanitizer
# diagnostic in captured logs.  The real-Chromium browser suite
# runs against the normal binary only.  fsck.fat is mandatory
# (dosfstools) — suites must not silently skip their external
# filesystem checks.  Everything runs in owned temporary dirs
# under ${TMPDIR:-/tmp}; nothing touches real disks.
#
# Physical PS5/USB compatibility is a separate, explicit release
# gate and is NOT proven by this script.
#
# Cleanup contract (REG-12): this run creates ONE unique root via
# fixture_root_create (test/fixture-root.sh) and removes only that
# root on success.  It never deletes fixture dirs belonging to other
# (possibly concurrent) runs across shared paths.  An aborted run
# keeps its root+logs for inspection; remove it manually by its
# exact printed path if disk space is needed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
# shellcheck source=test/fixture-root.sh
. "$ROOT/test/fixture-root.sh"
# shellcheck source=test/gate-env.sh
. "$ROOT/test/gate-env.sh"
# Prefer the roomy workspace filesystem for gate temp dirs when
# present (the overlay root can be nearly full on shared boxes).
# Keep the prefix SHORT: product device paths are capped at 64
# bytes (/dev/daN on PS5), so sandbox dev paths must stay short.
if [ -z "${TMPDIR:-}" ] && [ -d /workspace/home ]; then
  TMPDIR=/workspace/home/.c
  mkdir -p "$TMPDIR"
  export TMPDIR
fi
MODE="${1:-all}"
case "$MODE" in
  normal|asan|all) ;;
  *) echo "usage: $0 [normal|asan|all]" >&2; exit 2 ;;
esac

for tool in cc python3 node; do
  command -v "$tool" >/dev/null || { echo "FAIL: required tool missing: $tool" >&2; exit 1; }
done
command -v fsck.fat >/dev/null || {
  echo "FAIL: fsck.fat required for the release gate (install dosfstools)" >&2
  exit 1
}
if [ "$MODE" != asan ] && ! command -v chromium >/dev/null && ! command -v google-chrome >/dev/null; then
  echo "FAIL: chromium required for the browser suite (set CHROMIUM_BIN)" >&2
  exit 1
fi

WORK_PARENT="${TMPDIR:-/tmp}"
WORK="$(fixture_root_create "$WORK_PARENT")"
[ -n "$WORK" ] && [ -d "$WORK" ] || { echo "FAIL: cannot create temp root under $WORK_PARENT -- HOW: point TMPDIR at a writable, roomy directory" >&2; exit 1; }
export TMPDIR="$WORK/tmp"
mkdir -p "$TMPDIR" "$WORK/logs"
echo "check-host: mode=$MODE work=$WORK"
echo "note: fsck.fat present (mandatory); hardware/PS5 compatibility is a separate gate"

fail_in() {
  echo "FAIL: $1" >&2
  echo "logs kept in $WORK/logs" >&2
  exit 1
}

run_cmd() {
  local name="$1"; shift
  local log="$WORK/logs/$name.log"
  echo "=== $name: $* ==="
  if ! "$@" >"$log" 2>&1; then
    tail -40 "$log"
    fail_in "$name"
  fi
  # Sanitizer diagnostics must fail even when a suite itself passes.
  if [ "$MODE_LABEL" = asan ] && grep -Eq 'AddressSanitizer|runtime error:|ERROR: LeakSanitizer' "$log"; then
    tail -40 "$log"
    fail_in "sanitizer diagnostic in $name"
  fi
  echo "ok: $name"
}

run_all() {
  local bin="$1" include_browser="$2"
  export ETCHER_HOST_BIN="$ROOT/$bin"
  export ETCHER_BUILD_DIR="$(dirname "$ETCHER_HOST_BIN")"
  if [ "$MODE_LABEL" = asan ]; then
    export ETCHER_SANITIZE=1
  else
    export ETCHER_SANITIZE=0
  fi
  # REG-12: assert-by-path that this pass runs the binary it built
  # (and, in the ASan pass, that it is the instrumented build-asan
  # binary).  Suites inherit ETCHER_HOST_BIN/ETCHER_BUILD_DIR/
  # ETCHER_SANITIZE and must not fall back to hardcoded build-host.
  gate_binary_assert "$ETCHER_HOST_BIN"
  echo "gate binary: $ETCHER_HOST_BIN sanitize=$ETCHER_SANITIZE build_dir=$ETCHER_BUILD_DIR"

  run_cmd fixture-root-isolation bash test/run-fixture-root-isolation.sh
  run_cmd js-reset-ui        node test/reset-ui.js
  run_cmd js-update-ui       node test/update-ui.js
  run_cmd js-job-diag-ui     node test/job-diag-ui.js
  run_cmd js-download-check  node test/download-checksum.js
  # run.sh keeps its sandbox with ETCHER_KEEP=1 so the ASan pass can
  # inspect server.log for sanitizer diagnostics after the suite.
  echo "=== core (run.sh) ==="
  if ! ETCHER_KEEP=1 bash test/run.sh >"$WORK/logs/core.log" 2>&1; then
    tail -40 "$WORK/logs/core.log"
    fail_in "core run.sh"
  fi
  local sb
  sb="$(grep '^sandbox: ' "$WORK/logs/core.log" | tail -1 | awk '{print $2}')"
  if [ -n "$sb" ] && [ -f "$sb/server.log" ] && [ "$MODE_LABEL" = asan ] \
     && grep -Eq 'AddressSanitizer|runtime error:' "$sb/server.log"; then
    grep -E 'AddressSanitizer|runtime error:' "$sb/server.log" | head -10
    fail_in "sanitizer diagnostic in core server.log"
  fi
  # Core sandbox lives under this run's $TMPDIR ($WORK/tmp); remove
  # only that exact root, through the same constrained helper.
  if [ -n "$sb" ]; then
    fixture_root_remove "$sb" "$TMPDIR" \
      || echo "note: core sandbox $sb kept (removed with gate root)"
  fi
  echo "ok: core run.sh"
  run_cmd usb-reset        python3 test/run-usb-reset.py
  run_cmd target-safety    bash test/run-target-safety.sh
  run_cmd confirmation-api python3 test/run-confirmation-api.py
  run_cmd image-delete     python3 test/run-image-delete.py
  run_cmd pc-recovery      python3 test/run-pc-recovery.py
  run_cmd native-download  python3 test/run-native-download.py
  run_cmd range-download   python3 test/run-range-download.py
  run_cmd torrent          bash -c 'make -f Makefile.torrent clean >/dev/null && make -f Makefile.torrent check'
  run_cmd download-preset  bash test/run-download-preset.sh
  run_cmd download-native  bash test/run-download-http-native.sh
  run_cmd async-scan       python3 test/run-async-scan.py
  run_cmd mount-snapshot   bash test/run-mount-snapshot.sh
  run_cmd view-listener    bash test/run-view-listener.sh
  run_cmd scan-diagnostics bash test/run-scan-diagnostics.sh
  run_cmd image-probe      bash test/run-image-probe.sh
  run_cmd sector-align     bash test/run-sector-align.sh
  run_cmd image-align      bash test/run-image-align.sh
  run_cmd updater          bash test/run-update.sh
  run_cmd tile-header      bash test/run-tile-header.sh
  if [ "$include_browser" = 1 ]; then
    run_cmd browser-ui node test/browser-ui.js
  else
    echo "skip: browser-ui (normal binary only)"
  fi
}

if [ "$MODE" = normal ] || [ "$MODE" = all ]; then
  echo "=== build (normal) ==="
  make -f Makefile.host clean >/dev/null
  make -f Makefile.host -j4 >"$WORK/logs/build-normal.log" 2>&1 \
    || { tail -40 "$WORK/logs/build-normal.log"; fail_in "normal build"; }
  MODE_LABEL=normal run_all build-host/etcher-host 1
fi

if [ "$MODE" = asan ] || [ "$MODE" = all ]; then
  echo "=== build (asan/ubsan) ==="
  make -f Makefile.asan clean >/dev/null
  make -f Makefile.asan -j4 >"$WORK/logs/build-asan.log" 2>&1 \
    || { tail -40 "$WORK/logs/build-asan.log"; fail_in "asan build"; }
  export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1"
  export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"
  # Fault-injection preloads must not displace the ASan runtime.
  export ETCHER_PRELOAD_PREFIX="$(cc -print-file-name=libasan.so):"
  MODE_LABEL=asan run_all build-asan/etcher-asan 0
fi

echo "check-host: PASS (mode=$MODE, logs in $WORK/logs)"
# Success cleanup: only this run's unique root (REG-12).
fixture_root_remove "$WORK" "$WORK_PARENT"
