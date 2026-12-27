#!/usr/bin/env bash
# PS5 small-stack regression for .xz / staging flashes.
#
# WHY: stage_source_copy() held a 256 KiB compressed-input buffer on
# the stack.  PS5 payload worker threads have small default stacks (a
# 64 KiB frame has already crashed a PS5 std::thread), so on the
# console the flash worker overflowed its stack before decoding a
# single .xz byte — while the Linux host's 8 MiB default stack hid it.
# HOW TO FIX: keep the decompression input buffer on the heap, keep
# flash worker frames bounded, and spawn the flash worker with an
# explicit stack size (the worker now asks for 512 KiB).  The first
# check below fails at build time if any flash.c function grows a
# large frame; the runtime check runs the host binary under a 256 KiB
# stack rlimit with a worker stack attribute, proving the thread-start
# path and xz staging succeed without relying on the host default.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
. "$HERE/gate-env.sh"
CC="${CC:-cc}"
BIN="${ETCHER_HOST_BIN:-$ROOT/build-host/etcher-host}"
gate_binary_assert "$BIN"
mkdir -p "${TMPDIR:-/tmp/opencode}"
TMP="$(mktemp -d "${TMPDIR:-/tmp/opencode}/xz-smallstack-XXXXXX")"
SRV_PID=""
cleanup() {
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

# Static frame guard: flash.c is compiled alone with a 32 KiB frame
# warning threshold.  Pre-fix stage_source_copy's 263,272-byte frame
# trips this even before the runtime case.  (Host flags match -O2 to
# expose real frame sizes; system liblzma headers only.)
# shellcheck disable=SC2086
"$CC" -O2 -Wall -Wextra -I"$ROOT/src" -I"$ROOT/build-host" \
  -Wframe-larger-than=32768 -c "$ROOT/src/flash.c" -o "$TMP/flash.o" \
  >"$TMP/flash-build.log" 2>&1 || {
    cat "$TMP/flash-build.log" >&2
    echo "FAIL: flash.c failed to compile in the stack-frame guard — HOW: fix the compile error above"
    exit 1
  }
if grep -qi "frame size" "$TMP/flash-build.log"; then
  cat "$TMP/flash-build.log" >&2
  echo "FAIL: flash.c has a stack frame > 32 KiB — WHY: PS5 payload worker stacks are small and large stack frames crash the console before staging starts; HOW: move large buffers to malloc()/heap and keep worker paths bounded"
  exit 1
fi

mkdir -p "$TMP/images" "$TMP/dev" "$TMP/stage"
: > "$TMP/fake-mounts"
python3 - "$TMP" <<'PY'
import lzma, os, sys
sb = sys.argv[1]
raw = bytes((i * 37 + 11) & 0xff for i in range(2 * 1024 * 1024))
open(os.path.join(sb, "images", "small.iso"), "wb").write(raw)
open(os.path.join(sb, "images", "small.iso.xz"), "wb").write(
    lzma.compress(raw, format=lzma.FORMAT_XZ))
# file-backed fake whole disk like the other host suites
with open(os.path.join(sb, "dev", "da3"), "wb") as f:
    f.write(b"\x41" * (8 * 1024 * 1024))
PY

export ETCHER_ROOTS="$TMP/images"
export ETCHER_DEV_DIR="$TMP/dev"
export ETCHER_FAKE_MOUNTS="$TMP/fake-mounts"
export ETCHER_STAGING_DIR="$TMP/stage"
PORT=$((41000 + ($$ % 10000)))
KEY="smallstack-0123456789"
export STACK_LABEL="256"
STACK_KB=256
# ASan runs need a larger main-thread stack for its runtime; the
# static frame guard above still enforces the actual regression.
if [ "${ETCHER_SANITIZE:-0}" = "1" ]; then
  STACK_KB=1024
  export STACK_LABEL="1024 (ASan)"
fi
( ulimit -s "$STACK_KB"; exec "$BIN" --port "$PORT" --key "$KEY" ) \
  >"$TMP/server.log" 2>&1 &
SRV_PID=$!

ready=0
for _ in $(seq 1 50); do
  if curl -sf -H "X-UsbIsoKey: $KEY" "http://127.0.0.1:$PORT/api/status" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.2
done
[ "$ready" = 1 ] || { echo "FAIL: server did not start under ${STACK_KB} KiB stack — WHY: startup/main-thread stack regression? HOW: inspect server log below"; cat "$TMP/server.log"; exit 1; }

python3 - "$PORT" "$KEY" "$TMP" <<'PY'
import json, os, sys, time, urllib.error, urllib.request
port, key, sb = sys.argv[1], sys.argv[2], sys.argv[3]
base = "http://127.0.0.1:%s" % port
headers = {"Content-Type": "application/json", "X-UsbIsoKey": key}

def req(method, path, body=None):
    r = urllib.request.Request(base + path, method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers=headers)
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

preview_body = {
    "source": os.path.join(sb, "images", "small.iso.xz"),
    "device": os.path.join(sb, "dev", "da3"),
    "verify": True, "fill": False, "uuid": "keep",
}
code, preview = req("POST", "/api/flash/preview", preview_body)
assert code == 200 and isinstance(preview, dict) and preview.get("token"), (code, preview)
code, accepted = req("POST", "/api/flash",
                     {"token": preview["token"], "confirm": "ERASE da3"})
assert code == 202, (code, accepted)
state = None
for _ in range(900):
    code, st = req("GET", "/api/status")
    assert code == 200, (code, st)
    state = st["job"]["state"]
    if state not in ("preparing", "filling", "writing", "sealing", "verifying"):
        break
    time.sleep(0.05)
assert state == "done", (state, st.get("job"))
raw = open(os.path.join(sb, "images", "small.iso"), "rb").read()
dev = open(os.path.join(sb, "dev", "da3"), "rb").read(len(raw))
assert dev == raw, "decoded xz bytes differ on the target device"
print("xz-smallstack: decoded .xz written byte-identically under %s KiB stack" % os.environ.get("STACK_LABEL", "small"))
PY

echo "xz-smallstack: PASS"
