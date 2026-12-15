#!/usr/bin/env bash
# PS5 Etcher - image-mode partial-sector regression under the sector guard
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Flashes an image whose size is NOT a multiple of 512 with fill+verify on.
# The server runs with sector_guard preloaded, so any unaligned raw read or
# write (write, padding verify, fill verify, seal) fails the job.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
# shellcheck source=test/gate-env.sh
. "$HERE/gate-env.sh"
CC="${CC:-cc}"
PORT="${PORT:-5123}"
KEY="img-align-test-key-0123456789"
SB="$(mktemp -d /tmp/opencode/image-align-XXXXXX)"
SRV=""

cleanup() {
  [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
  wait 2>/dev/null
  rm -rf "$SB"
}
trap cleanup EXIT

say() { printf '%s\n' "$*"; }
ok()  { say "  ok: $*"; }
bad() { say "  FAIL: $*"; FAILED=1; }
FAILED=0

mkdir -p "$SB/images" "$SB/dev"
"$CC" -O1 -g -Wall -Wextra -fPIC -shared \
  -o "$SB/sector_guard.so" "$HERE/sector_guard.c" -ldl || exit 1

# REG-12: run the gate-pass binary (ETCHER_HOST_BIN), asserted by
# path; a standalone run without it builds the normal host binary.
BIN="${ETCHER_HOST_BIN:-$ROOT/build-host/etcher-host}"
if [ ! -x "$BIN" ] && [ -z "${ETCHER_HOST_BIN:-}" ]; then
  ( cd "$ROOT" && make -f Makefile.host ) || exit 1
fi
gate_binary_assert "$BIN"
echo "image-align: binary=$BIN sanitize=${ETCHER_SANITIZE:-0}"

# 1 MiB + 123 bytes: exercises the final partial sector and its padding.
python3 - "$SB" <<'EOF'
import os, sys
sb = sys.argv[1]
dev = os.path.join(sb, "dev/da0")
with open(dev, "wb") as f:
    f.truncate(8 * 1024 * 1024)
    f.write(b"\x41" * (8 * 1024 * 1024))
size = 1024 * 1024 + 123
data = bytearray(b"\x55" * size)
data[510:512] = b"\x55\xaa"          # plausible MBR tail, no partitions
with open(os.path.join(sb, "images/part.img"), "wb") as f:
    f.write(data)
EOF

export ETCHER_ROOTS="$SB/images"
export ETCHER_DEV_DIR="$SB/dev"

LD_PRELOAD="${ETCHER_PRELOAD_PREFIX:-}$SB/sector_guard.so" \
  "$BIN" --port "$PORT" --key "$KEY" \
  >"$SB/server.log" 2>&1 &
SRV=$!

ready=0
for _ in $(seq 1 50); do
  if curl -sf -H "X-UsbIsoKey: $KEY" \
       "http://127.0.0.1:$PORT/api/status" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.2
done
if [ "$ready" = 1 ]; then ok "server reachable"; else
  bad "server did not start"; cat "$SB/server.log"; exit 1
fi

python3 - "$SB" "$PORT" "$KEY" <<'EOF'
import json, sys, urllib.request
sb, port, key = sys.argv[1], sys.argv[2], sys.argv[3]
headers = {"Content-Type": "application/json", "X-UsbIsoKey": key}
# Preview carries every flash option except confirm and returns the
# bound token; the final call takes only {token, confirm}.
preview_body = {"source": sb + "/images/part.img", "device": sb + "/dev/da0",
                "verify": True, "fill": True, "uuid": "keep"}
req = urllib.request.Request("http://127.0.0.1:%s/api/flash/preview" % port,
    data=json.dumps(preview_body).encode(), headers=headers)
with urllib.request.urlopen(req) as r:
    assert r.status == 200, r.status
    preview = json.loads(r.read().decode())
token = preview.get("token")
assert isinstance(token, str) and token, preview
assert "da0" in str(preview.get("device")), preview
assert preview.get("size") and preview.get("sector"), preview
body = {"token": token, "confirm": "ERASE da0"}
req = urllib.request.Request("http://127.0.0.1:%s/api/flash" % port,
    data=json.dumps(body).encode(), headers=headers)
print(urllib.request.urlopen(req).status)
EOF
[ $? -eq 0 ] && ok "flash accepted" || { bad "flash request"; exit 1; }

state=""
for _ in $(seq 1 900); do
  state=$(curl -sf -H "X-UsbIsoKey: $KEY" \
            "http://127.0.0.1:$PORT/api/status" |
          python3 -c 'import json,sys; print(json.load(sys.stdin)["job"]["state"])')
  case "$state" in
    idle|preparing|filling|writing|sealing|verifying) sleep 0.2 ;;
    *) break ;;
  esac
done
if [ "$state" = done ]; then ok "job state: $state"; else
  bad "job state: $state"
  curl -sf -H "X-UsbIsoKey: $KEY" "http://127.0.0.1:$PORT/api/status" \
    | python3 -c 'import json,sys; j=json.load(sys.stdin)["job"]; print(j["error"])'
  exit 1
fi

python3 - "$SB" <<'EOF'
import os, sys
sb = sys.argv[1]
src  = open(os.path.join(sb, "images/part.img"), "rb").read()
disk = open(os.path.join(sb, "dev/da0"), "rb").read()
written = (len(src) + 511) & ~511
assert disk[:len(src)] == src, "image bytes differ"
assert disk[len(src):written] == b"\x00" * (written - len(src)), \
    "final sector padding is not zero"
tail = disk[written:]
assert len(tail) > 4096
assert b"\x41" * 4096 not in tail[:1024 * 1024], "leftover space not filled"
print("image %d bytes written, %d bytes zero padding, filler present"
      % (len(src), written - len(src)))
EOF
[ $? -eq 0 ] && ok "partial-sector write + padding + fill verified" \
             || bad "image verification"

say ""
if [ "$FAILED" = 0 ]; then say "PASS"; else say "FAIL"; exit 1; fi
